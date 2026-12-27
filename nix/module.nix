{
  config,
  lib,
  pkgs,
  ...
}:

with lib;

let
  cfg = config.services.luks-ssh-unlock;
  escapeEnvironmentFileValue = value: replaceStrings [ "\\" "\"" ] [ "\\\\" "\\\"" ] value;
  passphraseCredential =
    instance:
    optional (instance.passphraseFile != null) "luks-passphrase:${toString instance.passphraseFile}";
  pathOrStr = types.either types.path types.str;
  nullPathOrStr = types.nullOr pathOrStr;
  inherit (cfg) package;
  receivers = filterAttrs (_: instance: instance.initrdCheck.pushReceiver.enable) cfg.instances;
  receiverUser =
    instance:
    if instance.initrdCheck.pushReceiver.user == null then
      "luks-ssh-unlock-push-${head (splitString "." instance.hostname)}"
    else
      instance.initrdCheck.pushReceiver.user;
  receiverProgram = pkgs.replaceVars ./checksum-receiver.py {
    logger = "${pkgs.util-linux}/bin/logger";
  };
  receiverCommand =
    name: instance:
    pkgs.writeShellScript "luks-checksum-receiver-${name}" ''
      exec ${pkgs.python3}/bin/python3 ${receiverProgram} ${
        escapeShellArgs [
          "${toString instance.initrdCheck.dir}/${instance.hostname}/initrd-checksum"
          name
          (if instance.initrdCheck.pushReceiver.allowPush then "push" else "status-only")
          (toString cfg.holdsDir)
          instance.hostname
        ]
      }
    '';
  approvalSsh = cfg.approvals.ssh;
  approvalsUsed =
    approvalSsh.enable || any (instance: instance.approvals.enable) (attrValues cfg.instances);
  approvalCommand = pkgs.writeShellScript "luks-ssh-unlock-approve" ''
    export APPROVALS_DIR=${escapeShellArg (toString cfg.approvals.dir)}
    export APPROVAL_TTL=${toString cfg.approvals.ttl}
    exec ${package}/bin/luks-ssh-unlock approve-ssh
  '';
  initrdBaseline = pkgs.writeShellScript "luks-ssh-unlock-initrd-checksum" ''
    set -euo pipefail
    MODE="''${1:-}"
    if [[ -n "$MODE" && "$MODE" != --prepare-only && "$MODE" != --check-collected ]]
    then
      echo "Usage: $0 [--prepare-only|--check-collected]" >&2
      exit 2
    fi
    # Nothing from the activation's PATH: it differs between a switch,
    # a boot and a nixos-enter.
    export PATH=${
      makeBinPath [
        pkgs.coreutils
        pkgs.diffutils
        pkgs.gnused
        pkgs.jq
        pkgs.openssh
        pkgs.gnutar
        pkgs.util-linux
      ]
    }

    CHECKSUM_DIR="${cfg.activationScript.dir}"
    CHECKSUM_FILE="''${CHECKSUM_DIR}/checksum"
    SIG_FILE="''${CHECKSUM_FILE}.sig"
    META_FILE="''${CHECKSUM_DIR}/meta.json"
    SSH_HOST_KEY="/etc/ssh/ssh_host_ed25519_key"

    # initrd-checksum keeps its output in a mktemp file. Inside nixos-enter
    # TMPDIR may be unset or name a directory that does not exist, and
    # /tmp may not exist yet either.
    if [ -z "''${TMPDIR:-}" ] || [ ! -d "$TMPDIR" ]
    then
      export TMPDIR=/tmp
    fi
    mkdir -p "$TMPDIR" "$CHECKSUM_DIR"

    # Activation and a pre-reboot publisher must not interleave their files.
    mkdir -p /run/lock
    exec 9>/run/lock/luks-ssh-unlock-initrd-baseline.lock
    flock -x 9

    if [[ "$MODE" == --check-collected ]]
    then
      ${optionalString (!cfg.activationScript.push.enable) ''
        echo "luks-ssh-unlock: no controllers configured" >&2
        exit 1
      ''}
      EXPECTED=$(mktemp "$TMPDIR/luks-initrd-expected.XXXXXX")
      trap 'rm -f "$EXPECTED"' EXIT
      ${package}/bin/initrd-checksum check \
        --format ${toString cfg.activationScript.format} \
        --initrd="${config.system.build.initialRamdisk}/${config.system.boot.loader.initrdFile}" \
        > "$EXPECTED"
      if [[ ! -s "$EXPECTED" || ! -s "$CHECKSUM_FILE" || ! -s "$SIG_FILE" ]] || ! cmp -s "$EXPECTED" "$CHECKSUM_FILE"
      then
        echo "luks-ssh-unlock: local baseline does not match the pending initrd" >&2
        exit 1
      fi
      CHECKSUM_HASH=$(sha256sum "$CHECKSUM_FILE" | cut -d' ' -f1)
      SIGNATURE_HASH=$(sha256sum "$SIG_FILE" | cut -d' ' -f1)
      ${optionalString cfg.activationScript.push.enable ''
        COLLECTED=0
        for PUSH_HOST in ${
          escapeShellArgs (
            if cfg.activationScript.push.controllers != [ ] then
              cfg.activationScript.push.controllers
            else
              [ cfg.activationScript.push.host ]
          )
        }
        do
          if ! timeout -k 5s ${toString cfg.activationScript.push.timeout}s ssh \
            -o BatchMode=yes -o StrictHostKeyChecking=yes -o ControlPath=none \
            -o UserKnownHostsFile=${escapeShellArg (toString cfg.activationScript.push.knownHostsFile)} \
            -o GlobalKnownHostsFile=/dev/null -o IdentitiesOnly=yes \
            -i ${escapeShellArg (toString cfg.activationScript.push.identityFile)} \
            -p ${toString cfg.activationScript.push.port} \
            -l ${escapeShellArg cfg.activationScript.push.user} \
            "$PUSH_HOST" "check $CHECKSUM_HASH $SIGNATURE_HASH" </dev/null
          then
            echo "luks-ssh-unlock: controller has not collected the pending baseline: $PUSH_HOST" >&2
          else
            echo "luks-ssh-unlock: controller has collected the pending baseline: $PUSH_HOST"
            COLLECTED=1
          fi
        done
        if [[ "$COLLECTED" != 1 ]]
        then
          echo "luks-ssh-unlock: no controller confirmed the pending baseline" >&2
          exit 1
        fi
      ''}
      exit 0
    fi

    INITRD_PATH="${config.system.build.initialRamdisk}/${config.system.boot.loader.initrdFile}"
    # Which measurer (and which rules for what it leaves out) wrote the
    # baseline, so a controller can tell a version skew from a real change.
    MEASURER=$(${package}/bin/initrd-checksum version 2>/dev/null || true)

    # Every boot activates the system again. Measuring an unchanged initrd
    # costs over a second, so reuse the baseline when it was measured from
    # this very initrd (same store path), by the same measurer, in the same
    # format, and its signature still verifies with this host's key.
    REUSE=0
    SIGNED=0
    if [[ -n "$MEASURER" && -s "$CHECKSUM_FILE" && -s "$SIG_FILE" && -s "$META_FILE" && -r "$SSH_HOST_KEY.pub" ]] \
      && jq -e \
        --arg initrd "$INITRD_PATH" \
        --arg measurer "$MEASURER" \
        --argjson format ${toString cfg.activationScript.format} \
        '.initrd == $initrd and .measurer == $measurer and .format == $format' \
        "$META_FILE" >/dev/null 2>&1 \
      && ssh-keygen -Y verify \
        -f <(printf 'host %s\n' "$(cut -d' ' -f1,2 "$SSH_HOST_KEY.pub")") \
        -I host -n initrd-checksum -s "$SIG_FILE" \
        < "$CHECKSUM_FILE" >/dev/null 2>&1
    then
      REUSE=1
      SIGNED=1
      echo "luks-ssh-unlock: the initrd is unchanged; keeping its signed baseline"
    fi

    if [[ "$REUSE" != 1 ]]
    then
    # Build the new baseline next to the old one (same file system, so
    # mv is an atomic rename) and keep the old one intact until the new
    # one is complete: a failure leaves the previous baseline as it was.
    TMP_DIR=$(mktemp -d "''${CHECKSUM_DIR}/.tmp.XXXXXX")
    trap 'rm -rf "$TMP_DIR"' EXIT

    ${package}/bin/initrd-checksum check \
      --format ${toString cfg.activationScript.format} \
      --initrd="$INITRD_PATH" \
      > "''${TMP_DIR}/checksum"
    if [ ! -s "''${TMP_DIR}/checksum" ]
    then
      echo "luks-ssh-unlock: initrd-checksum produced no output" >&2
      exit 1
    fi

    # Sign the checksum baseline with this host's regular SSH host key, so
    # the operator (whose known_hosts already pins that key) can detect a
    # baseline that was tampered with after being fetched off-host.
    if [ -r "$SSH_HOST_KEY" ]
    then
      ssh-keygen -q -Y sign \
        -f "$SSH_HOST_KEY" \
        -n initrd-checksum \
        "''${TMP_DIR}/checksum"
      SIGNED=1
    else
      echo "luks-ssh-unlock: warning: $SSH_HOST_KEY not readable, skipping initrd checksum signature" >&2
    fi
    if [[ "$MODE" == --prepare-only && "$SIGNED" != 1 ]]
    then
      echo "luks-ssh-unlock: refusing to prepare an unsigned baseline" >&2
      exit 1
    fi

    # The generation is null when the system profile does not exist yet
    # (nixos-install) or does not have the usual system-N-link form.
    GENERATION=null
    if PROFILE_LINK=$(readlink /nix/var/nix/profiles/system 2>/dev/null)
    then
      GENERATION=$(basename "$PROFILE_LINK" | sed -n 's/^system-\([0-9]\+\)-link$/\1/p')
      GENERATION=''${GENERATION:-null}
    fi
    DATE_STR=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
    CHECKSUM=$(sha256sum "''${TMP_DIR}/checksum" | cut -d' ' -f1)

    jq -n \
      --argjson generation "$GENERATION" \
      --arg date "$DATE_STR" \
      --arg checksum "$CHECKSUM" \
      --arg measurer "$MEASURER" \
      --arg initrd "$INITRD_PATH" \
      --argjson format ${toString cfg.activationScript.format} \
      '{generation: $generation, date: $date, checksum: $checksum, measurer: $measurer, initrd: $initrd, format: $format}' \
      > "''${TMP_DIR}/meta.json"

    # Swap the files in. The old signature goes first, so no reader ever
    # sees an old signature next to a new checksum that it does not cover
    # (a missing or mismatched signature fails closed either way).
    rm -f "$SIG_FILE"
    mv -f "''${TMP_DIR}/checksum" "$CHECKSUM_FILE"
    if [ "$SIGNED" = 1 ]
    then
      mv -f "''${TMP_DIR}/checksum.sig" "$SIG_FILE"
    fi
    mv -f "''${TMP_DIR}/meta.json" "$META_FILE"
    fi
    ${optionalString cfg.activationScript.push.enable ''
      # Never publish an unsigned baseline or hold up activation when
      # the controller is unreachable. The controller stages the files
      # before replacing its existing baseline.
      if [[ "$MODE" == --prepare-only ]] || [[ "$MODE" != --prepare-only && "${
        if cfg.activationScript.push.onActivation then "1" else "0"
      }" == 0 ]]
      then
        :
      elif [ "$SIGNED" = 1 ]
      then
        for PUSH_HOST in ${
          escapeShellArgs (
            if cfg.activationScript.push.controllers != [ ] then
              cfg.activationScript.push.controllers
            else
              [ cfg.activationScript.push.host ]
          )
        }
        do
        if ! tar -C "$CHECKSUM_DIR" -cf - checksum checksum.sig meta.json | \
          timeout -k 5s ${toString cfg.activationScript.push.timeout}s ssh \
            -o BatchMode=yes -o StrictHostKeyChecking=yes -o ControlPath=none \
            -o UserKnownHostsFile=${escapeShellArg (toString cfg.activationScript.push.knownHostsFile)} \
            -o GlobalKnownHostsFile=/dev/null -o IdentitiesOnly=yes \
            -i ${escapeShellArg (toString cfg.activationScript.push.identityFile)} \
            -p ${toString cfg.activationScript.push.port} \
            -l ${escapeShellArg cfg.activationScript.push.user} \
            "$PUSH_HOST" \
            ${escapeShellArg ''
              set -eu
              dest=${escapeShellArg cfg.activationScript.push.destination}
              mkdir -p "$dest"
              # Serialize with the controller's polling fetch, which
              # locks the per-host parent directory before copying.
              exec 9<"$dest/.."
              flock -x 9
              tmp=$(mktemp -d "$dest/.push.XXXXXX")
              trap 'rm -rf "$tmp"' EXIT
              tar -xf - -C "$tmp"
              test -s "$tmp/checksum" && test -s "$tmp/checksum.sig" && test -s "$tmp/meta.json"
              rm -f "$dest/checksum.sig"
              mv -f "$tmp/checksum" "$dest/checksum"
              mv -f "$tmp/checksum.sig" "$dest/checksum.sig"
              mv -f "$tmp/meta.json" "$dest/meta.json"
              logger -t ${escapeShellArg "luks-ssh-unlock-push-${cfg.activationScript.push.instance}"} "Received signed initrd baseline" || :
            ''}
        then
          echo "luks-ssh-unlock: warning: could not push the initrd checksum baseline to $PUSH_HOST" >&2
        fi
        done
      else
        echo "luks-ssh-unlock: warning: not pushing an unsigned initrd checksum baseline" >&2
      fi
    ''}

  '';
  # Settings of one graphical source that the others' files must not carry
  # (the file rejects settings it does not know).
  openstackOnly = [
    "server"
    "cloud"
    "cloudsFile"
    "caFile"
    "allowInsecure"
    "openstackBin"
  ];
  pikvmOnly = [
    "url"
    "user"
    "tlsFingerprint"
    "switchOutput"
    "switchInput"
  ];
  ociOnly = [
    "instance"
    "identity"
    "configFile"
    "cliRcFile"
    "profile"
    "compartmentId"
    "keep"
    "closeOthers"
  ];
  adHocUnlockers = mapAttrsToList (
    name: instance:
    pkgs.writeShellApplication {
      name = "luks-ssh-unlock-${name}";
      runtimeInputs = [
        pkgs.coreutils
        pkgs.systemd
      ];
      text = ''
        # The dashboard acts as the invoking user and never runs as root: what
        # needs root goes through the privileged helper.
        case "''${1:-}" in
          tui|ui)
            shift
            exec ${package}/bin/luks-ssh-unlock tui "$@" /etc/luks-ssh-unlock/${name}.env
            ;;
        esac

        if [[ "$EUID" -ne 0 ]]
        then
          exec /run/wrappers/bin/sudo -- "$0" "$@"
        fi

        credential_properties=()
        ${optionalString (instance.passphraseFile != null) ''
          credential_properties+=(--property=${escapeShellArg "LoadCredential=luks-passphrase:${toString instance.passphraseFile}"})
        ''}

        case "''${1:-}" in
          logs|l)
            shift
            exec journalctl \
              --follow \
              --unit=luks-ssh-unlock-${name}.service \
              "$@" \
              --output=cat
            ;;
          start|stop)
            if [[ $# -ne 1 ]]
            then
              printf 'Usage: luks-ssh-unlock-${name} start|stop\n' >&2
              exit 2
            fi
            exec systemctl "$1" luks-ssh-unlock-${name}.service
            ;;
          status)
            if [[ $# -ne 1 ]]
            then
              printf 'Usage: luks-ssh-unlock-${name} status\n' >&2
              exit 2
            fi
            status_exit=0
            status_environment=()
            if [[ -t 1 && "''${TERM:-}" != dumb ]]
            then
              status_environment+=(--property=Environment=FORCE_COLOR=1)
            fi
            systemd-run \
              --system \
              --quiet \
              --wait \
              --pipe \
              --collect \
              --unit=${escapeShellArg "luks-ssh-unlock-status-${name}-"}"$$" \
              --property=${escapeShellArg "EnvironmentFile=/etc/luks-ssh-unlock/${name}.env"} \
              "''${status_environment[@]}" \
              -- ${package}/bin/luks-ssh-unlock status || status_exit=$?
            service_state=$(systemctl is-active luks-ssh-unlock-${name}.service 2>/dev/null) || :
            service_label=$service_state
            if [[ "$service_state" == inactive ]]
            then
              service_label='stopped (inactive)'
            elif [[ -z "$service_label" ]]
            then
              service_label=unknown
            fi
            service_color=
            service_reset=
            if [[ -n "''${FORCE_COLOR:-}" || ( -t 1 && "''${TERM:-}" != dumb ) ]]
            then
              service_reset=$'\033[0m'
              if [[ "$service_state" == active ]]
              then
                service_color=$'\033[32m'
              else
                service_color=$'\033[1;31m'
              fi
            fi
            printf '\nUnlock service: %s%s%s\n' "$service_color" "$service_label" "$service_reset"
            last_unlock=$(journalctl \
              --quiet \
              --grep=${escapeShellArg "^Unlocked ${instance.hostname}; "} \
              --no-pager \
              --output=short-iso \
              -n 1) || last_unlock=
            if [[ -n "$last_unlock" ]]
            then
              last_unlock=$(LC_ALL=C date --date="''${last_unlock%% *}" '+%d %b %Y, %H:%M:%S %Z')
              printf '\nLast successful unlock: %s\n' "$last_unlock"
            else
              printf '\nLast successful unlock: none recorded\n'
            fi
            printf '\nRecent daemon logs for ${name}:\n'
            log_lines=$(journalctl _SYSTEMD_UNIT=luks-ssh-unlock-${name}.service --no-pager --output=cat -n 5) || log_lines=
            log_color=
            log_reset=
            if [[ -n "''${FORCE_COLOR:-}" || ( -t 1 && "''${TERM:-}" != dumb ) ]]
            then
              log_color=$'\033[90m'
              log_reset=$'\033[0m'
            fi
            if [[ -n "$log_lines" ]]
            then
              while IFS= read -r log_line
              do
                printf '%s%s%s\n' "$log_color" "$log_line" "$log_reset"
              done <<< "$log_lines"
            fi
            exit "$status_exit"
            ;;
        esac

        exec systemd-run \
          --system \
          --quiet \
          --wait \
          --pipe \
          --collect \
          --unit=${escapeShellArg "luks-ssh-unlock-manual-${name}-"}"$$" \
          --property=${escapeShellArg "EnvironmentFile=/etc/luks-ssh-unlock/${name}.env"} \
          --property=TimeoutStartSec=infinity \
          "''${credential_properties[@]}" \
          -- ${package}/bin/luks-ssh-unlock run --once "$@"
      '';
    }
  ) cfg.instances;
in
{
  config = mkIf cfg.enable {
    environment.systemPackages = [ package ] ++ adHocUnlockers;

    users.users =
      optionalAttrs approvalSsh.enable {
        ${approvalSsh.user} = {
          isSystemUser = true;
          group = cfg.approvals.group;
          home = "/var/empty";
          createHome = false;
          shell = pkgs.bashInteractive;
          openssh.authorizedKeys.keys = approvalSsh.authorizedKeys;
        };
      }
      // mapAttrs (_: instance: {
        name = receiverUser instance;
        isSystemUser = true;
        group = receiverUser instance;
        home = "/var/empty";
        createHome = false;
        shell = pkgs.bashInteractive;
        openssh.authorizedKeys.keys = instance.initrdCheck.pushReceiver.authorizedKeys;
      }) (mapAttrs' (_: instance: nameValuePair (receiverUser instance) instance) receivers);
    users.groups =
      mapAttrs' (_: instance: nameValuePair (receiverUser instance) { }) receivers
      // optionalAttrs approvalsUsed { ${cfg.approvals.group} = { }; };
    services = {
      openssh.enable = mkIf (receivers != { } || approvalSsh.enable) (mkDefault true);
      openssh.extraConfig =
        optionalString approvalSsh.enable ''
          Match User ${approvalSsh.user}
            ForceCommand ${approvalCommand}
            PAMServiceName luks-ssh-unlock-push
            ${optionalString (
              approvalSsh.authorizedKeysFile != null
            ) "AuthorizedKeysFile ${approvalSsh.authorizedKeysFile}"}
            DisableForwarding yes
            PermitTTY no
            PermitUserRC no
            PasswordAuthentication no
            KbdInteractiveAuthentication no
          Match all
        ''
        + concatStringsSep "\n" (
          mapAttrsToList (name: instance: ''
            Match User ${receiverUser instance}
              ForceCommand ${receiverCommand name instance}
              PAMServiceName luks-ssh-unlock-push
              ${optionalString (
                instance.initrdCheck.pushReceiver.authorizedKeysFile != null
              ) "AuthorizedKeysFile ${instance.initrdCheck.pushReceiver.authorizedKeysFile}"}
              DisableForwarding yes
              PermitTTY no
              PermitUserRC no
              PasswordAuthentication no
              KbdInteractiveAuthentication no
            Match all
          '') receivers
        );
    };
    # A checksum-only SSH login needs no logind user session. Avoid creating
    # transient user managers that can race a NixOS switch's user activation.
    security.pam.services.luks-ssh-unlock-push = mkIf (receivers != { } || approvalSsh.enable) {
      startSession = false;
    };
    # `d` creates the directory and sets its mode, and never touches what is
    # in it: holds placed at run time survive activations and reboots. World
    # readable (the files hold only a reason and a time), writable by root,
    # which is also who the helper runs as.
    # Approvals: root writes refusals, the approvers' group writes
    # approvals; set-group-id so every file there belongs to that group.
    systemd.tmpfiles.rules = [
      "d ${toString cfg.holdsDir} 0755 root root - -"
    ]
    ++ optionals approvalsUsed (
      [ "d ${toString cfg.approvals.dir} 2770 root ${cfg.approvals.group} - -" ]
      # The parent may be private (the push receivers' baselines live
      # there too): let the approvers pass through it, like the receivers.
      ++ optional (
        dirOf (toString cfg.approvals.dir) != "/"
      ) "a+ ${dirOf (toString cfg.approvals.dir)} - - - - g:${cfg.approvals.group}:--x"
    )
    ++ concatLists (
      mapAttrsToList (
        _: instance:
        let
          baseDir = toString instance.initrdCheck.dir;
          parentDir = dirOf baseDir;
          hostDir = "${baseDir}/${instance.hostname}";
          user = receiverUser instance;
        in
        [ "d ${baseDir} :0700 :root :root - -" ]
        ++ optional (parentDir != "/") "a+ ${parentDir} - - - - u:${user}:--x"
        ++ [
          "a+ ${baseDir} - - - - u:${user}:--x"
          "d ${hostDir} 0755 root root - -"
          "d ${hostDir}/initrd-checksum 0755 ${user} ${user} - -"
        ]
      ) receivers
    );

    # Define environment files
    environment.etc =
      (mapAttrs' (
        name: instance:
        nameValuePair "luks-ssh-unlock/${name}.env" {
          text =
            with instance;
            let
              knownHostsPath =
                if sshKnownHosts != "" then
                  "/etc/luks-ssh-unlock/${name}.known_hosts"
                else if sshKnownHostsFile != null then
                  toString sshKnownHostsFile
                else
                  "";
              initrdKnownHostsPath =
                if initrdKnownHosts != "" then
                  "/etc/luks-ssh-unlock/${name}.initrd_known_hosts"
                else if initrdKnownHostsFile != null then
                  toString initrdKnownHostsFile
                else
                  "";
              initrdChecksumDir = if initrdCheck.dir != null then toString initrdCheck.dir else null;
              initrdChecksumFile =
                if initrdCheck.file != null then
                  toString initrdCheck.file
                else if initrdChecksumDir != null then
                  "${initrdChecksumDir}/${hostname}/initrd-checksum/checksum"
                else
                  null;
            in
            ''
              DEBUG=${optionalString debug "1"}
              TARGET_NAME=${name}
              HOLDS_DIR=${toString cfg.holdsDir}
              SLEEP_INTERVAL=${toString sleepInterval}
              TICK_TIMEOUT=${toString tickTimeout}

              SSH_HOSTNAME=${hostname}
              SSH_USERNAME=${username}
              SSH_CONNECTION_TIMEOUT=${toString connectionTimeout}
              SSH_KEY=${toString key}
              SSH_PORT=${toString port}

              ${optionalString forceIpv4 ''
                FORCE_IPV4=1
              ''}
              ${optionalString forceIpv6 ''
                FORCE_IPV6=1
              ''}

              ${optionalString (knownHostsPath != "") ''
                SSH_KNOWN_HOSTS_FILE=${knownHostsPath}
              ''}
              ${optionalString (initrdKnownHostsPath != "") ''
                SSH_INITRD_KNOWN_HOSTS_FILE=${initrdKnownHostsPath}
              ''}

              ${optionalString (sshProxyProgram != null) "SSH_PROXY_PROGRAM=${toString sshProxyProgram}"}

              ${optionalString (jumpHost != null && jumpHost.enable) ''
                SSH_JUMPHOST=${jumpHost.hostname}
                SSH_JUMPHOST_USERNAME=${jumpHost.username}
                SSH_JUMPHOST_PORT=${toString jumpHost.port}
                SSH_JUMPHOST_KEY=${toString jumpHost.key}
              ''}

              LUKS_TYPE=${type}
              ${optionalString (passphrase != "") ''
                LUKS_PASSPHRASE=${passphrase}
              ''}
              ${optionalString (passphraseFile != null) ''
                LUKS_PASSPHRASE_FILE=${toString passphraseFile}
              ''}

              ${optionalString initrdCheck.enable ''
                ${optionalString (initrdChecksumFile != null) ''
                  INITRD_CHECKSUM_FILE=${initrdChecksumFile}
                ''}
                ${optionalString (initrdChecksumDir != null) ''
                  INITRD_CHECKSUM_DIR=${initrdChecksumDir}
                ''}
                INITRD_CHECKSUM_SCRIPT=${toString initrdCheck.script}
                INITRD_CHECKSUM_MEASURE_DIR=${toString initrdCheck.measureDir}
                ${optionalString initrdCheck.requireSignature ''
                  INITRD_CHECKSUM_REQUIRE_SIGNATURE=1
                ''}
                ${optionalString initrdCheck.tpm.enable ''
                  INITRD_TPM_ENABLE=1
                  ${optionalString (initrdCheck.tpm.file != null) ''
                    INITRD_TPM_PCR_FILE=${toString initrdCheck.tpm.file}
                  ''}
                  INITRD_TPM_PCRS=${concatStringsSep "," (map toString initrdCheck.tpm.pcrs)}
                  INITRD_TPM_PCR_BANK=${initrdCheck.tpm.bank}
                ''}
              ''}

              ${optionalString (eventsFile != null) ''
                EVENTS_FILE=${toString eventsFile}
              ''}
              ${optionalString skipSshPortCheck ''
                SKIP_SSH_PORT_CHECK=1
              ''}
              ${optionalString (tmpdir != null) ''
                TMPDIR=${toString tmpdir}
              ''}

              ${optionalString instance.approvals.enable ''
                APPROVALS_ENABLE=1
                APPROVALS_DIR=${toString cfg.approvals.dir}
                APPROVAL_TTL=${toString cfg.approvals.ttl}
              ''}
              ${optionalString notifications.enable ''
                ${optionalString (notifications.webhook.urlFile != null) ''
                  WEBHOOK_URL_FILE=${toString notifications.webhook.urlFile}
                ''}
                ${optionalString notifications.apprise.enable ''
                  ${optionalString (notifications.apprise.url != "") ''
                    APPRISE_URL=${escapeShellArg notifications.apprise.url}
                  ''}
                  ${optionalString (notifications.apprise.tag != "") ''
                    APPRISE_TAG=${escapeShellArg notifications.apprise.tag}
                  ''}
                  ${optionalString (notifications.apprise.title != "") ''
                    APPRISE_TITLE=${escapeShellArg notifications.apprise.title}
                  ''}
                ''}

                ${optionalString (notifications.msmtp.account != "") ''
                  MSMTP_ACCOUNT=${escapeShellArg notifications.msmtp.account}
                ''}

                ${optionalString notifications.mail.enable ''
                  EMAIL_RECIPIENT="${
                    optionalString (notifications.mail.recipient != "") notifications.mail.recipient
                  }"
                  EMAIL_FROM="${optionalString (notifications.mail.from != "") notifications.mail.from}"
                  EMAIL_SUBJECT=${escapeShellArg notifications.mail.subject}
                ''}
              ''}

              ${optionalString healthcheck.enable ''
                HEALTHCHECK_PORT=${optionalString (healthcheck.port != null) (toString healthcheck.port)}
                HEALTHCHECK_REMOTE_HOSTNAME="${optionalString (healthcheck.hostname != "") healthcheck.hostname}"
                HEALTHCHECK_REMOTE_USERNAME="${optionalString (healthcheck.username != "") healthcheck.username}"
                HEALTHCHECK_REMOTE_CMD="${escapeEnvironmentFileValue healthcheck.command}"
                SSH_HEALTHCHECK_KNOWN_HOSTS_TYPE=${healthcheck.knownHostsType}
              ''}

              ${concatStringsSep "\n" (mapAttrsToList (k: v: "${k}=${escapeShellArg v}") extraEnvironment)}
            '';
        }
      ) cfg.instances)
      // (mapAttrs' (
        name: instance:
        nameValuePair "luks-ssh-unlock/${name}.known_hosts" { text = instance.sshKnownHosts; }
      ) (filterAttrs (_: instance: instance.sshKnownHosts != "") cfg.instances))
      // (mapAttrs' (
        name: instance:
        nameValuePair "luks-ssh-unlock/${name}.initrd_known_hosts" { text = instance.initrdKnownHosts; }
      ) (filterAttrs (_: instance: instance.initrdKnownHosts != "") cfg.instances))
      // (mapAttrs' (
        name: instance:
        nameValuePair "luks-ssh-unlock/${name}.tui-commands" {
          text = concatStringsSep "\n" instance.tuiCommands + "\n";
        }
      ) (filterAttrs (_: instance: instance.tuiCommands != [ ]) cfg.instances))
      // (mapAttrs' (
        name: instance:
        nameValuePair "luks-ssh-unlock/${name}.console.json" {
          text = builtins.toJSON (
            instance.serialConsole
            // optionalAttrs (instance.defaultView == "serialConsole") { default = true; }
          );
        }
      ) (filterAttrs (_: instance: instance.serialConsole != null) cfg.instances))
      // (mapAttrs' (
        name: instance:
        nameValuePair "luks-ssh-unlock/${name}.vnc.json" {
          text = builtins.toJSON {
            inherit (instance.console) type;
            default = elem instance.defaultView [
              "console"
              "vnc"
            ];
            # Each source takes only its own settings (the file rejects others).
            parameters = filterAttrs (_: value: value != null) (
              removeAttrs instance.console (
                [ "type" ]
                ++ (
                  if instance.console.type == "openstack" then
                    [
                      "host"
                      "port"
                      "allowRemote"
                    ]
                    ++ ociOnly
                    ++ pikvmOnly
                  else if instance.console.type == "oci" then
                    [
                      "host"
                      "port"
                      "allowRemote"
                    ]
                    ++ openstackOnly
                    ++ pikvmOnly
                  else if instance.console.type == "pikvm" then
                    [
                      "host"
                      "port"
                      "allowRemote"
                      "quality"
                      "compression"
                      "resizeRemote"
                    ]
                    ++ ociOnly
                    ++ remove "caFile" openstackOnly
                  else
                    openstackOnly ++ ociOnly ++ pikvmOnly
                )
              )
            );
          };
        }
      ) (filterAttrs (_: instance: instance.console != null) cfg.instances))
      // (mapAttrs' (
        name: instance:
        nameValuePair "luks-ssh-unlock/${name}.console-name.json" {
          text = builtins.toJSON {
            name = instance.consoleName;
            config = cfg.tui.consoleConfigFile;
            default = instance.defaultView;
          };
        }
      ) (filterAttrs (_: instance: instance.consoleName != null) cfg.instances))
      // optionalAttrs (cfg.tui.extraCommands != [ ]) {
        "luks-ssh-unlock/tui-commands".text = concatStringsSep "\n" cfg.tui.extraCommands + "\n";
      }
      // optionalAttrs cfg.tui.autoOpenConsoles {
        "luks-ssh-unlock/tui-auto-open-consoles".text = "";
      };

    warnings = concatLists (
      mapAttrsToList (
        name: instance:
        optional (instance.passphrase != "") ''
          services.luks-ssh-unlock.instances.${name}.passphrase is set: the LUKS
          passphrase is written in plain text to an EnvironmentFile in the
          world-readable Nix store (and into every system closure that contains it).
          Use passphraseFile with a secret path (e.g. sops-nix or agenix) instead;
          it is passed to the service as a systemd credential.
        ''
      ) cfg.instances
    );

    assertions = [
      {
        assertion = hasPrefix "/" cfg.tui.consoleConfigFile;
        message = "services.luks-ssh-unlock.tui.consoleConfigFile must be an absolute runtime path.";
      }
    ]
    ++ mapAttrsToList (name: instance: {
      assertion =
        instance.sshProxyProgram == null
        || (
          builtins.match "/[^[:space:]#%]+" (toString instance.sshProxyProgram) != null
          && (instance.jumpHost == null || !instance.jumpHost.enable)
        );
      message = "services.luks-ssh-unlock.instances.${name}.sshProxyProgram must be an absolute path without whitespace, # or %, and cannot be combined with jumpHost.";
    }) cfg.instances
    ++ mapAttrsToList (name: instance: {
      assertion =
        instance.consoleName == null || (instance.console == null && instance.serialConsole == null);
      message = "services.luks-ssh-unlock.instances.${name}.consoleName cannot be combined with console or serialConsole.";
    }) cfg.instances
    ++ (mapAttrsToList (name: instance: {
      assertion =
        instance.initrdCheck.dir != null
        && (
          instance.initrdCheck.pushReceiver.authorizedKeys != [ ]
          || instance.initrdCheck.pushReceiver.authorizedKeysFile != null
        )
        && !(
          instance.initrdCheck.pushReceiver.authorizedKeys != [ ]
          && instance.initrdCheck.pushReceiver.authorizedKeysFile != null
        )
        && (
          instance.initrdCheck.pushReceiver.authorizedKeysFile == null
          || builtins.match "/[^[:space:]#%]+" instance.initrdCheck.pushReceiver.authorizedKeysFile != null
        )
        &&
          builtins.match "(luks-ssh-unlock-push-[a-z0-9_-]{1,11}|luks-push-[a-z0-9_-]{1,22})" (
            receiverUser instance
          ) != null
        && builtins.match "[A-Za-z0-9][A-Za-z0-9._-]*" instance.hostname != null
        && instance.hostname != "."
        && instance.hostname != "..";
      message = "services.luks-ssh-unlock.instances.${name}.initrdCheck.pushReceiver needs a safe username, hostname, checksum directory and at least one authorized key";
    }) receivers)
    ++ [
      {
        assertion =
          !cfg.activationScript.push.enable
          || cfg.activationScript.push.controllers != [ ]
          || cfg.activationScript.push.host != "";
        message = "Checksum push requires a controller host";
      }
      {
        assertion =
          length (unique (mapAttrsToList (_: receiverUser) receivers)) == length (attrNames receivers);
        message = "Each initrd checksum push receiver needs a distinct user";
      }
      {
        assertion =
          length (
            unique (
              mapAttrsToList (_: instance: "${toString instance.initrdCheck.dir}/${instance.hostname}") receivers
            )
          ) == length (attrNames receivers);
        message = "Each initrd checksum push receiver needs a distinct baseline directory";
      }
    ]
    ++ (mapAttrsToList (name: instance: {
      assertion = !(instance.sshKnownHosts != "" && instance.sshKnownHostsFile != null);
      message = "services.luks-ssh-unlocker.instances.${name} cannot set both sshKnownHosts and sshKnownHostsFile";
    }) cfg.instances)
    ++ (mapAttrsToList (name: instance: {
      assertion = !(instance.initrdKnownHosts != "" && instance.initrdKnownHostsFile != null);
      message = "services.luks-ssh-unlocker.instances.${name} cannot set both initrdKnownHosts and initrdKnownHostsFile";
    }) cfg.instances)
    ++ (mapAttrsToList (name: instance: {
      assertion = !(instance.notifications.apprise.enable && !instance.notifications.enable);
      message = "services.luks-ssh-unlocker.instances.${name} cannot enable notifications.apprise when notifications.enable is false";
    }) cfg.instances)
    ++ (mapAttrsToList (name: instance: {
      assertion = !(instance.notifications.mail.enable && !instance.notifications.enable);
      message = "services.luks-ssh-unlocker.instances.${name} cannot enable notifications.mail when notifications.enable is false";
    }) cfg.instances)
    ++ (mapAttrsToList (name: instance: {
      assertion =
        !(
          instance.initrdCheck.enable
          && instance.initrdCheck.requireSignature
          && instance.initrdCheck.dir == null
        );
      message = ''
        services.luks-ssh-unlocker.instances.${name} sets initrdCheck.requireSignature
        without initrdCheck.dir. fetch_initrd_checksum() only refreshes the signed
        baseline when INITRD_CHECKSUM_DIR is set (via initrdCheck.dir); without it, no
        baseline is ever fetched and, with requireSignature enabled, every unlock
        attempt is silently skipped forever ("file not readable"). Set initrdCheck.dir
        to the directory checksum snapshots should be cached under (a per-hostname
        subdirectory is created automatically).
      '';
    }) cfg.instances)
    ++ (mapAttrsToList (name: instance: {
      assertion = !(instance.initrdCheck.tpm.enable && !instance.initrdCheck.enable);
      message = "services.luks-ssh-unlocker.instances.${name} sets initrdCheck.tpm.enable without initrdCheck.enable: the TPM gate would silently be off";
    }) cfg.instances)
    ++ (mapAttrsToList (name: instance: {
      assertion =
        !(
          instance.initrdCheck.tpm.enable
          && instance.initrdCheck.tpm.file == null
          && instance.sshKnownHosts == ""
          && instance.sshKnownHostsFile == null
        );
      message = "services.luks-ssh-unlocker.instances.${name} sets initrdCheck.tpm.enable without sshKnownHosts or sshKnownHostsFile: the PCR baseline is only collected from a booted host whose key is verified";
    }) cfg.instances)
    ++ (mapAttrsToList (name: instance: {
      assertion =
        !(
          instance.initrdCheck.enable
          && instance.initrdCheck.tpm.enable
          && instance.initrdCheck.tpm.file == null
          && instance.initrdCheck.dir == null
        );
      message = ''
        services.luks-ssh-unlocker.instances.${name} sets initrdCheck.tpm.enable
        without initrdCheck.tpm.file or initrdCheck.dir. The PCR baseline is
        collected from the booted host into the checksum directory, which
        needs INITRD_CHECKSUM_DIR (via initrdCheck.dir); without either,
        the unlocker refuses to start. Set initrdCheck.dir, or
        initrdCheck.tpm.file to a baseline you manage yourself.
      '';
    }) cfg.instances)
    ++ (mapAttrsToList (name: instance: {
      assertion =
        !instance.dhcpListener.enable
        || (instance.dhcpListener.interface != "" && instance.dhcpListener.clientHostname != "");
      message = ''
        services.luks-ssh-unlock.instances.${name}.dhcpListener.enable requires
        both interface and clientHostname.
      '';
    }) cfg.instances)
    ++ (mapAttrsToList (name: instance: {
      assertion =
        instance.console == null
        || instance.console.passwordFile == null
        || (
          hasPrefix "/" instance.console.passwordFile
          && !hasPrefix builtins.storeDir instance.console.passwordFile
        );
      message = ''
        services.luks-ssh-unlock.instances.${name}.console.passwordFile must be an absolute
        runtime path outside the Nix store (the store is world-readable).
      '';
    }) cfg.instances)
    ++ (mapAttrsToList (name: instance: {
      assertion =
        instance.console == null
        || instance.console.type != "pikvm"
        || (
          instance.console.url != null
          && hasPrefix "https://" instance.console.url
          && instance.console.passwordFile != null
          && (instance.console.switchOutput == null) == (instance.console.switchInput == null)
          && !(instance.console.tlsFingerprint != null && instance.console.caFile != null)
        );
      message = ''
        services.luks-ssh-unlock.instances.${name}.console (type pikvm) needs an
        https:// url and a passwordFile; switchOutput and switchInput go together,
        and tlsFingerprint and caFile exclude each other.
      '';
    }) cfg.instances)
    ++ (mapAttrsToList (name: instance: {
      assertion =
        instance.console == null
        || instance.console.type != "vnc"
        || instance.console.allowRemote
        || instance.console.host == "127.0.0.1"
        || instance.console.host == "::1"
        || instance.console.host == "localhost";
      message = ''
        services.luks-ssh-unlock.instances.${name}.console.host is not a loopback address:
        raw VNC is not encrypted. Tunnel it to a loopback port, or set
        console.allowRemote = true to accept the risk.
      '';
    }) cfg.instances)
    ++ (mapAttrsToList (name: instance: {
      assertion =
        instance.console == null
        || instance.console.type != "openstack"
        || (
          all (path: path == null || hasPrefix "/" path) [
            instance.console.cloudsFile
            instance.console.caFile
            instance.console.openstackBin
          ]
          && (instance.console.cloudsFile == null || !hasPrefix builtins.storeDir instance.console.cloudsFile)
        );
      message = ''
        services.luks-ssh-unlock.instances.${name}.console: cloudsFile, caFile and
        openstackBin must be absolute paths, and cloudsFile (it holds
        credentials) must be a runtime path outside the Nix store.
      '';
    }) cfg.instances)
    ++ (mapAttrsToList (name: instance: {
      assertion =
        instance.console == null
        || instance.console.type != "oci"
        || (
          all (path: path == null || hasPrefix "/" path) [
            instance.console.configFile
            instance.console.cliRcFile
          ]
          && (
            instance.console.identity == null
            || (
              (hasPrefix "/" instance.console.identity || hasPrefix "~/" instance.console.identity)
              && !hasPrefix builtins.storeDir instance.console.identity
            )
          )
        );
      message = ''
        services.luks-ssh-unlock.instances.${name}.console: configFile and cliRcFile
        must be absolute paths, and identity (a private key) must be an
        absolute or ~/ runtime path outside the Nix store.
      '';
    }) cfg.instances);

    systemd.services =
      if cfg.instances == { } then
        { }
      else
        mapAttrs' (
          name: instance:
          nameValuePair "luks-ssh-unlock-${name}" {
            wantedBy = [ "multi-user.target" ];
            after = [ "network.target" ];
            # EnvironmentFile points at a stable /etc path, so the unit
            # text itself never changes when only an instance's options
            # do; without this, switch-to-configuration has nothing to
            # detect and the running process keeps using its stale
            # environment until the next reboot or manual restart.
            restartTriggers = [ config.environment.etc."luks-ssh-unlock/${name}.env".source ];
            serviceConfig = {
              Type = "simple";
              EnvironmentFile = "/etc/luks-ssh-unlock/${name}.env";
              LoadCredential = passphraseCredential instance;
              ExecStart = "${package}/bin/luks-ssh-unlock run";
            };
          }
        ) cfg.instances
        // mapAttrs' (
          name: instance:
          nameValuePair "luks-ssh-unlock-dhcp-listener-${name}" {
            wantedBy = [ "multi-user.target" ];
            after = [ "network.target" ];
            serviceConfig = {
              Type = "simple";
              Restart = "always";
              RestartSec = 5;
              AmbientCapabilities = [ "CAP_NET_RAW" ];
              CapabilityBoundingSet = [ "CAP_NET_RAW" ];
              LoadCredential = passphraseCredential instance;
              ExecStart =
                "${package}/bin/luks-ssh-unlock-dhcp-listener "
                + escapeShellArgs [
                  "--interface"
                  instance.dhcpListener.interface
                  "--client-hostname"
                  instance.dhcpListener.clientHostname
                  "--target-hostname"
                  instance.hostname
                  "--ssh-port"
                  (toString instance.port)
                  "--ssh-wait-timeout"
                  (toString instance.dhcpListener.sshWaitTimeout)
                  "--environment-file"
                  "/etc/luks-ssh-unlock/${name}.env"
                  "--unlocker"
                  "${package}/bin/luks-ssh-unlock"
                ];
            };
          }
        ) (filterAttrs (_: instance: instance.dhcpListener.enable) cfg.instances);

    system.systemBuilderCommands = mkIf cfg.activationScript.enable ''
      ln -s ${initrdBaseline} "$out/luks-ssh-unlock-initrd-baseline"
    '';

    system.activationScripts = {
      # Remove ACLs for the former default accounts before NixOS removes
      # those users; otherwise a subsequently reused UID could inherit them.
      luksPushLegacyAcl = mkIf (receivers != { }) {
        text = concatStringsSep "\n" (
          mapAttrsToList (
            _: instance:
            let
              legacy = "luks-push-${head (splitString "." instance.hostname)}";
              activeUsers = mapAttrsToList (_: receiverUser) receivers;
              baseDir = toString instance.initrdCheck.dir;
            in
            optionalString (!(elem legacy activeUsers)) ''
              if ${pkgs.coreutils}/bin/id -u ${escapeShellArg legacy} >/dev/null 2>&1
              then
                for dir in ${
                  escapeShellArgs [
                    (dirOf baseDir)
                    baseDir
                  ]
                }
                do
                  if [ -d "$dir" ]
                  then
                    ${pkgs.acl}/bin/setfacl -n -x ${escapeShellArg "u:${legacy}"} "$dir" || \
                      echo "luks-ssh-unlock: warning: could not remove legacy receiver ACL" >&2
                  fi
                done
              fi
            ''
          ) receivers
        );
      };
      users.deps = mkIf (receivers != { }) [ "luksPushLegacyAcl" ];
      luksInitrdChecksum = mkIf cfg.activationScript.enable {
        deps = [ "etc" ];
        text = ''
          # Activation snippets share one shell, and a failure here would abort
          # every snippet after it (the setuid wrappers, for one). The body is
          # its own script, so `set -e` applies to it alone; warn on failure.
          ${initrdBaseline} || echo "luks-ssh-unlock: warning: could not compute the initrd checksum baseline" >&2
        '';
      };
    };
  };

  options.services.luks-ssh-unlock = {
    enable = mkEnableOption "LUKS SSH Unlock Service";
    package = mkOption {
      type = types.package;
      default =
        pkgs.luks-ssh-unlock
          or (throw "services.luks-ssh-unlock.package is not set: import the module through the luks-ssh-unlock flake (nixosModules.default) or add its overlay");
      defaultText = literalExpression "the luks-ssh-unlock flake's package";
      description = "luks-ssh-unlock package to run.";
    };
    holdsDir = mkOption {
      type = types.path;
      default = "/var/lib/luks-ssh-unlock/holds";
      description = ''
        Where per-target holds are kept (`luks-ssh-unlock hold TARGET`). A hold
        stops the passphrase from being sent to a target until it is released.
        It is runtime state: the directory is created with the right ownership,
        but its contents are never written, managed or cleared by Nix, an
        activation or a reboot. Every instance's service and the helper read
        this directory, and the helper writes it for users of its groups.
      '';
    };
    approvals = {
      dir = mkOption {
        type = types.path;
        default = "/var/lib/luks-ssh-unlock/approvals";
        description = ''
          Where refused unlocks wait for an approval and approvals wait to be
          used (`luks-ssh-unlock approvals`, `luks-ssh-unlock approve TARGET
          ID`). Runtime state, like {option}`holdsDir`.
        '';
      };
      group = mkOption {
        type = types.str;
        default = "luks-ssh-unlock-approve";
        description = ''
          Group that may approve refused unlocks: it can read the refusals
          and write approvals. Created when approvals are enabled; add
          people to it to let them run `luks-ssh-unlock approve`.
        '';
      };
      ttl = mkOption {
        type = types.ints.between 60 86400;
        default = 900;
        description = ''
          Seconds a refusal can be approved after it was last seen, and an
          approval stays usable.
        '';
      };
      ssh = {
        enable = mkEnableOption ''
          an SSH account whose only command is `approve TARGET ID [BY]` (and
          `approvals`), for automation such as a Home Assistant action on a
          notification. Whoever holds one of its keys can approve every
          approvable refusal of this controller'';
        user = mkOption {
          type = types.str;
          default = "luks-ssh-unlock-approve";
          description = "Name of the approvers' SSH account.";
        };
        authorizedKeys = mkOption {
          type = types.listOf types.str;
          default = [ ];
          description = "Public keys that may approve.";
        };
        authorizedKeysFile = mkOption {
          type = types.nullOr types.str;
          default = null;
          description = "File with the public keys that may approve, instead of the user's default.";
        };
      };
    };
    tui = {
      extraCommands = mkOption {
        type = types.listOf types.str;
        default = [ ];
        description = ''
          Commands whose output the dashboard (`luks-ssh-unlock tui`) shows for
          the selected target, in an extra pane below the activity. Each is
          `[LABEL=]COMMAND`, run with `sh -c`; `{host}` and `{name}` are replaced
          by the target's host and name. Written to
          `/etc/luks-ssh-unlock/tui-commands`.
        '';
        example = literalExpression ''[ "console=zsh -lc 'zhj openstack::console-log {host}'" ]'';
      };
      autoOpenConsoles = mkOption {
        type = types.bool;
        default = false;
        description = ''
          Connect to the selected target's interactive console or desktop as
          soon as the dashboard shows it. Off, it connects only on `o` or
          Enter: a connection shows up in the provider's audit log and may end
          another session.
        '';
      };
      consoleConfigFile = mkOption {
        type = types.str;
        default = "/etc/console/config.toml";
        description = "Runtime configuration file for shared named consoles.";
      };
      defaultView = mkOption {
        type = types.nullOr (
          types.enum [
            "serialConsole"
            "console"
            "vnc"
          ]
        );
        default = null;
        example = "console";
        description = ''
          The view the dashboard shows first for a target that has it: its text
          `serialConsole` or its graphical `console` (`vnc` is an alias for the
          latter). `null` keeps the order of the extra commands. Each instance can
          override it with `defaultView`.
        '';
      };
    };
    activationScript = {
      enable = mkEnableOption "Generate initrd checksum and metadata during activation";
      push = {
        enable = mkEnableOption "best-effort SSH push of the signed initrd baseline to a controller";
        onActivation = mkOption {
          type = types.bool;
          default = true;
          description = "Push during activation; disable when controllers pull baselines instead.";
        };
        host = mkOption {
          type = types.str;
          default = "";
          description = "Controller SSH host.";
        };
        controllers = mkOption {
          type = types.listOf types.str;
          default = [ ];
          description = "Controller SSH hosts; overrides host when nonempty.";
        };
        user = mkOption {
          type = types.str;
          default = "luks-ssh-unlock-push-${config.networking.hostName}";
          description = "Controller SSH user.";
        };
        port = mkOption {
          type = types.port;
          default = 22;
          description = "Controller SSH port.";
        };
        identityFile = mkOption {
          type = pathOrStr;
          default = "/etc/ssh/ssh_host_ed25519_key";
          description = "Runtime path to the client SSH private key.";
        };
        knownHostsFile = mkOption {
          type = pathOrStr;
          default = "/etc/ssh/ssh_known_hosts";
          description = "Runtime path to pinned controller SSH host keys.";
        };
        destination = mkOption {
          type = types.str;
          default = "/var/lib/luks-ssh-unlock/initrd-checksum/${config.networking.hostName}/initrd-checksum";
          description = "Controller baseline directory, including the target hostname and initrd-checksum components.";
        };
        instance = mkOption {
          type = types.str;
          default = config.networking.hostName;
          description = "Controller instance name, used to show push events in its dashboard activity.";
        };
        timeout = mkOption {
          type = types.ints.positive;
          default = 15;
          description = "Maximum SSH push duration in seconds, plus up to five seconds for forced termination.";
        };
      };
      dir = mkOption {
        type = pathOrStr;
        default = "/etc/initrd-checksum";
        description = "Directory where the activation script stores checksum snapshots and metadata.";
      };
      format = mkOption {
        type = types.enum [
          1
          2
        ];
        default = 2;
        description = ''
          Format of the baseline. 2 also covers symlinks and mount points and
          escapes paths; 1 lists regular files only, as versions before the
          static measurer did. The checker measures in the baseline's format,
          so only a checker older than the static measurer needs 1.
        '';
      };
    };
    instances = mkOption {
      default = { };
      type = types.attrsOf (
        types.submodule {
          # The graphical console was called `vnc`.
          imports = [ (mkAliasOptionModule [ "vnc" ] [ "console" ]) ];
          options = {
            hostname = mkOption {
              type = types.str;
              description = "Hostname of the target machine.";
            };
            username = mkOption {
              type = types.str;
              description = "SSH username for the target machine.";
              default = "root";
            };
            connectionTimeout = mkOption {
              type = types.int;
              description = "SSH connection timeout in seconds.";
              default = 5;
            };
            key = mkOption {
              type = pathOrStr;
              description = "SSH key path for authentication.";
              default = "/etc/ssh/ssh_host_ed25519_key";
            };
            sshKnownHosts = mkOption {
              type = types.str;
              default = "";
              description = "Known hosts entries to validate host keys.";
            };
            sshKnownHostsFile = mkOption {
              type = nullPathOrStr;
              default = null;
              description = "Path to a known hosts file to validate host keys.";
            };
            initrdKnownHosts = mkOption {
              type = types.str;
              default = "";
              description = "Known hosts entries for initrd unlock SSH host keys.";
            };
            initrdKnownHostsFile = mkOption {
              type = nullPathOrStr;
              default = null;
              description = "Path to a known hosts file for initrd unlock SSH host keys.";
            };
            port = mkOption {
              type = types.int;
              default = 22;
              description = "SSH port for the target machine.";
            };
            forceIpv4 = mkOption {
              type = types.bool;
              default = false;
              description = "Force IPv4 for SSH connection.";
            };
            forceIpv6 = mkOption {
              type = types.bool;
              default = false;
              description = "Force IPv6 for SSH connection.";
            };
            type = mkOption {
              type = types.str;
              description = "Type of LUKS operation.";
              default = "systemd";
            };
            passphrase = mkOption {
              type = types.str;
              default = "";
              description = ''
                Passphrase for LUKS. Insecure: it ends up in plain text in the
                world-readable Nix store. Prefer {option}`passphraseFile`.
              '';
            };
            passphraseFile = mkOption {
              type = nullPathOrStr;
              description = "Path to the file containing the passphrase for LUKS.";
              default = null;
            };
            initrdCheck = mkOption {
              type = types.submodule {
                options = {
                  enable = mkEnableOption "Enable initrd integrity validation and snapshot collection.";
                  pushReceiver = {
                    enable = mkEnableOption "a restricted SSH account for this target's checksum pushes";
                    allowPush = mkOption {
                      type = types.bool;
                      default = true;
                      description = "Allow this account to submit baselines; status checks remain available when disabled.";
                    };
                    user = mkOption {
                      type = types.nullOr types.str;
                      default = null;
                      description = "Controller SSH account; null derives it from the target hostname.";
                    };
                    authorizedKeys = mkOption {
                      type = types.listOf types.str;
                      default = [ ];
                      description = "Client public keys authorized to send this target's baseline.";
                    };
                    authorizedKeysFile = mkOption {
                      type = types.nullOr types.str;
                      default = null;
                      description = "Runtime path to this client's authorized public key file; mutually exclusive with authorizedKeys.";
                    };
                  };
                  file = mkOption {
                    type = nullPathOrStr;
                    default = null;
                    description = ''
                      Expected initrd checksum file to validate before unlocking
                      (INITRD_CHECKSUM_FILE). Defaults to
                      "''${dir}/''${hostname}/initrd-checksum/checksum", matching where
                      `dir` (below) fetches the baseline to, so in most setups this does
                      not need to be set explicitly.
                    '';
                  };
                  dir = mkOption {
                    type = nullPathOrStr;
                    default = "/var/lib/luks-ssh-unlock/initrd-checksum";
                    description = ''
                      Directory to store fetched initrd checksum snapshots
                      (INITRD_CHECKSUM_DIR). fetch_initrd_checksum() refreshes the
                      signed baseline here on every successful healthcheck, so leaving
                      this at its default is what makes requireSignature mode
                      self-bootstrapping. Set to null to disable baseline fetching
                      entirely (do not combine with requireSignature = true).
                    '';
                  };
                  script = mkOption {
                    type = pathOrStr;
                    # NixOS deploys this via systemd's EnvironmentFile=,
                    # which takes KEY=VALUE lines literally -- it does not
                    # expand $SCRIPT_DIR (that only works when the .env is
                    # shell-sourced, e.g. the Docker entrypoint). Default
                    # to the real store path so INITRD_CHECKSUM_SCRIPT is
                    # actually executable under NixOS, matching measureDir
                    # below.
                    default = "${package}/bin/initrd-checksum";
                    description = "Path to initrd-checksum helper (INITRD_CHECKSUM_SCRIPT).";
                  };
                  measureDir = mkOption {
                    type = pathOrStr;
                    default = "${package}/libexec/initrd-measure";
                    description = ''
                      Directory of the static measurers (initrd-measure-ARCH) that
                      initrd-checksum uploads to the target (INITRD_CHECKSUM_MEASURE_DIR).
                    '';
                  };
                  paranoid = mkOption {
                    type = types.bool;
                    default = false;
                    description = ''
                      No effect, kept so existing configurations evaluate: the static
                      measurer is now always uploaded to the target, so no check
                      depends on the target's own tools.
                    '';
                  };
                  requireSignature = mkOption {
                    type = types.bool;
                    default = false;
                    description = ''
                      Fail closed if the fetched checksum baseline has no valid
                      ssh-keygen signature from the target host's regular SSH host key
                      (INITRD_CHECKSUM_REQUIRE_SIGNATURE=1). Only enable this once every
                      target host has redeployed with `activationScript.enable` (so a
                      signed baseline actually exists) and a fresh baseline has been
                      fetched into `dir`.
                    '';
                  };
                  tpm = mkOption {
                    type = types.submodule {
                      options = {
                        enable = mkEnableOption ''
                          measured-boot gate (INITRD_TPM_ENABLE): refuse to unlock
                          unless the target's TPM PCRs match the baseline collected
                          from the booted host. The unlocker reads the PCRs once per
                          boot it sees and writes them to
                          `''${dir}/''${hostname}/pcrs`; until then,
                          unlocks are refused. Needs `sshKnownHosts` (or
                          `sshKnownHostsFile`) for the booted host, a TPM 2.0 with
                          its kernel driver in the initrd and Linux 5.12 or later.
                          Lanzaboote / Secure Boot makes PCR 7 meaningful. This is a PCR value
                          check, not a TPM quote
                        '';
                        file = mkOption {
                          type = nullPathOrStr;
                          default = null;
                          description = ''
                            PCR baseline file (INITRD_TPM_PCR_FILE). Defaults to
                            `''${dir}/''${hostname}/pcrs`, where
                            the fetch writes it, so this does not need to be set
                            when `dir` is used.
                          '';
                        };
                        pcrs = mkOption {
                          # 10, 11 and 15-23 are extended after the initrd, so the
                          # booted host's values never match it.
                          type = types.listOf (types.addCheck (types.ints.between 0 14) (i: i != 10 && i != 11));
                          default = [ 7 ];
                          description = ''
                            PCR indices to check (INITRD_TPM_PCRS). The baseline
                            comes from the previous boot, so only PCRs that stay the
                            same from boot to boot belong here: 7 (Secure Boot state
                            and the keys that verified the boot chain) and, if you
                            accept a refused unlock after every firmware update or
                            setting change, 0-3. With Secure Boot off, PCR 7 does
                            not cover the boot loader or kernel. PCR 4 measures the
                            boot loader and kernel (with Lanzaboote, every
                            generation's stub) and 9 the initrd and command line:
                            they change with kernel updates or every generation, so
                            the reboot after one is refused.
                            10, 11 and 15 are extended after the initrd and are
                            rejected.
                          '';
                        };
                        bank = mkOption {
                          type = types.enum [
                            "sha1"
                            "sha256"
                            "sha384"
                            "sha512"
                          ];
                          default = "sha256";
                          description = "Algorithm bank of the PCRs (INITRD_TPM_PCR_BANK).";
                        };
                      };
                    };
                    default = { };
                    description = "Measured-boot (TPM PCR) validation settings.";
                  };
                };
              };
              default = { };
              description = "Initrd integrity validation settings.";
            };
            eventsFile = mkOption {
              type = nullPathOrStr;
              default = null;
              description = "File path to append events to (EVENTS_FILE).";
            };
            approvals.enable = mkEnableOption ''
              approving a refused unlock once. When the initrd differs from
              its baseline or the TPM PCRs differ from theirs, the refusal
              gets an id; `luks-ssh-unlock approve TARGET ID` (or the
              approvers' SSH account) lets the next check unlock if it sees
              exactly the same differences. The SSH host key is always
              verified; missing or unsigned baselines and failed checks are
              never approvable'';
            dhcpListener = mkOption {
              type = types.submodule {
                options = {
                  enable = mkEnableOption "Unlock this target after its DHCP lease becomes reachable.";
                  interface = mkOption {
                    type = types.str;
                    default = "";
                    description = "Interface on which to listen for DHCP ACK packets, or any for all interfaces.";
                  };
                  clientHostname = mkOption {
                    type = types.str;
                    default = "";
                    description = "DHCP option 12 hostname used to identify the target.";
                  };
                  sshWaitTimeout = mkOption {
                    type = types.ints.positive;
                    default = 180;
                    description = "How long to wait for SSH after DHCP assigns an address.";
                  };
                };
              };
              default = { };
              description = "Optional DHCP-triggered unlock listener settings.";
            };
            defaultView = mkOption {
              type = types.nullOr (
                types.enum [
                  "serialConsole"
                  "console"
                  "vnc"
                ]
              );
              default = cfg.tui.defaultView;
              defaultText = literalExpression "config.services.luks-ssh-unlock.tui.defaultView";
              description = "The view the dashboard shows first for this target (see `tui.defaultView`).";
            };
            consoleName = mkOption {
              type = types.nullOr types.str;
              default = null;
              description = ''
                Console name in the file selected by `tui.consoleConfigFile`.
                Its views are available in the dashboard. Use this instead of
                declaring separate `console` and `serialConsole` sidecars.
              '';
            };

            serialConsole = mkOption {
              type = types.nullOr (
                types.submodule (
                  { config, ... }:
                  {
                    options = {
                      type = mkOption {
                        type = types.enum [
                          "command"
                          "oci"
                          "openstack"
                        ];
                        description = ''
                          Console provider. `openstack` is the serial console of an
                          OpenStack server (the `openstack` CLI must be in the console
                          user's PATH, or set `openstackBin`).
                        '';
                      };
                      parameters = mkOption {
                        type =
                          if config.type == "command" then
                            types.submodule {
                              options = {
                                command = mkOption { type = types.str; };
                                interactive = mkOption {
                                  type = types.bool;
                                  default = false;
                                };
                              };
                            }
                          else if config.type == "oci" then
                            types.submodule {
                              options = {
                                instance = mkOption {
                                  type = types.nullOr types.str;
                                  default = null;
                                };
                                identity = mkOption {
                                  type = types.nullOr types.str;
                                  default = null;
                                };
                                configFile = mkOption {
                                  type = types.nullOr types.str;
                                  default = null;
                                };
                                cliRcFile = mkOption {
                                  type = types.nullOr types.str;
                                  default = null;
                                };
                                profile = mkOption {
                                  type = types.nullOr types.str;
                                  default = null;
                                };
                                compartmentId = mkOption {
                                  type = types.nullOr types.str;
                                  default = null;
                                };
                                keep = mkOption {
                                  type = types.bool;
                                  default = false;
                                };
                                closeOthers = mkOption {
                                  type = types.bool;
                                  default = true;
                                  description = ''
                                    Close the instance's other console connections when
                                    they stand in the way: OCI allows one per instance.
                                  '';
                                };
                              };
                            }
                          else if config.type == "openstack" then
                            types.submodule {
                              options = {
                                server = mkOption {
                                  type = types.nullOr types.str;
                                  default = null;
                                  description = "Server name or ID. Defaults to the target name.";
                                };
                                cloud = mkOption {
                                  type = types.nullOr types.str;
                                  default = null;
                                  description = "Cloud name in clouds.yaml (--os-cloud).";
                                };
                                cloudsFile = mkOption {
                                  type = types.nullOr types.str;
                                  default = null;
                                  description = "Runtime path of clouds.yaml (never a Nix store path).";
                                };
                                caFile = mkOption {
                                  type = types.nullOr types.str;
                                  default = null;
                                  description = "CA bundle for the console proxy (wss).";
                                };
                                allowInsecure = mkOption {
                                  type = types.bool;
                                  default = false;
                                  description = "Accept a plain ws:// console proxy on a non-loopback host.";
                                };
                                openstackBin = mkOption {
                                  type = types.nullOr types.str;
                                  default = null;
                                  description = "Absolute path of the openstack CLI.";
                                };
                                mode = mkOption {
                                  type = types.nullOr (
                                    types.enum [
                                      "auto"
                                      "serial"
                                      "log"
                                    ]
                                  );
                                  default = null;
                                  description = ''
                                    `serial` shows the serial console, `log` the console log
                                    (polled, with what is added to it), `auto` (the default)
                                    the serial console, or the console log when the server has
                                    no serial console.
                                  '';
                                };
                              };
                            }
                          else
                            types.attrsOf types.anything;
                        default = { };
                        description = "Provider-specific console parameters. Paths must be runtime path strings, not Nix paths.";
                      };
                    };
                  }
                )
              );
              default = null;
              description = ''
                Text console of this target in the dashboard: a command, or the
                serial console of an OCI instance or OpenStack server. (Called
                `console` before; `console` is now the graphical console.)
              '';
              example = literalExpression ''{ type = "oci"; parameters.identity = "/home/user/.ssh/id_rsa"; }'';
            };
            console = mkOption {
              type = types.nullOr (
                types.submodule {
                  options = {
                    type = mkOption {
                      type = types.enum [
                        "vnc"
                        "openstack"
                        "oci"
                        "pikvm"
                      ];
                      default = "vnc";
                      description = ''
                        Where the desktop comes from: `vnc` is a direct VNC endpoint
                        (`host`, `port`); `openstack` is the noVNC console of an
                        OpenStack server, reached through the `openstack` CLI and
                        its console proxy (`server`, `cloud`, ...); `oci` is the
                        graphical console of an OCI instance, reached through the
                        `oci` CLI and an `ssh` tunnel to a private Unix socket
                        (`instance`, `identity`, `profile`, ...). OCI allows one
                        console client at a time. `pikvm` is a machine behind a
                        PiKVM, through kvmd's own HTTP API (no VNC): `url`, `user`,
                        `passwordFile`, `tlsFingerprint`, and `switchOutput` and
                        `switchInput` for a KVM switch in front of it.
                      '';
                    };
                    url = mkOption {
                      type = types.nullOr types.str;
                      default = null;
                      example = "https://pikvm.example.org";
                      description = "`https://host[:port]` of the PiKVM (type pikvm).";
                    };
                    user = mkOption {
                      type = types.nullOr types.str;
                      default = null;
                      description = "kvmd user (type pikvm; `admin` when null).";
                    };
                    tlsFingerprint = mkOption {
                      type = types.nullOr types.str;
                      default = null;
                      example = "AF:55:29:1D:9A:A4:07:0B:62:ED:50:F5:A9:E0:55:68:8E:2E:0D:BB:7A:B9:4E:D9:78:EF:7E:78:0E:A1:4F:B7";
                      description = ''
                        SHA-256 fingerprint of the PiKVM's TLS certificate, as
                        `openssl x509 -noout -fingerprint -sha256` prints it (type
                        pikvm). A PiKVM's certificate is self-signed for `localhost`
                        unless replaced, so no CA can vouch for it: pin it here.
                        Without it (or `caFile`), the certificate must be valid for
                        the host of `url`.
                      '';
                    };
                    switchOutput = mkOption {
                      type = types.nullOr types.str;
                      default = null;
                      example = "server0_switch";
                      description = ''
                        kvmd GPIO output that selects this machine on a KVM switch
                        in front of the PiKVM (type pikvm). Opening the console
                        pulses it when `switchInput` is off.
                      '';
                    };
                    switchInput = mkOption {
                      type = types.nullOr types.str;
                      default = null;
                      example = "server0_led";
                      description = ''
                        kvmd GPIO input that is on while the KVM switch shows this
                        machine (type pikvm). Should the switch move away while the
                        console is open, the console closes.
                      '';
                    };
                    instance = mkOption {
                      type = types.nullOr types.str;
                      default = null;
                      description = "OCI instance display name or OCID (type oci). Defaults to the target name.";
                    };
                    identity = mkOption {
                      type = types.nullOr types.str;
                      default = null;
                      description = ''
                        Runtime path of the RSA private key whose `.pub` file is
                        registered with the console connection (type oci;
                        `~/.ssh/id_rsa` by default). Never a Nix store path.
                      '';
                    };
                    configFile = mkOption {
                      type = types.nullOr types.str;
                      default = null;
                      description = "Absolute path of the OCI CLI config, --config-file (type oci).";
                    };
                    cliRcFile = mkOption {
                      type = types.nullOr types.str;
                      default = null;
                      description = "Absolute path of the OCI CLI rc file, --cli-rc-file (type oci).";
                    };
                    profile = mkOption {
                      type = types.nullOr types.str;
                      default = null;
                      description = "OCI CLI profile, --profile (type oci).";
                    };
                    compartmentId = mkOption {
                      type = types.nullOr types.str;
                      default = null;
                      description = "Compartment OCID for the lookup of the instance by name (type oci).";
                    };
                    keep = mkOption {
                      type = types.bool;
                      default = false;
                      description = "Keep the console connection at the provider on exit (type oci).";
                    };
                    closeOthers = mkOption {
                      type = types.nullOr types.bool;
                      default = null;
                      description = ''
                        Close the instance's other console connections when they stand
                        in the way, as OCI allows one per instance (type oci; on unless
                        set to false). `Ctrl+R` always closes them.
                      '';
                    };
                    server = mkOption {
                      type = types.nullOr types.str;
                      default = null;
                      description = "OpenStack server name or ID (type openstack). Defaults to the target name.";
                    };
                    cloud = mkOption {
                      type = types.nullOr types.str;
                      default = null;
                      description = "OpenStack cloud name in clouds.yaml, --os-cloud (type openstack).";
                    };
                    cloudsFile = mkOption {
                      type = types.nullOr types.str;
                      default = null;
                      description = ''
                        Runtime path of clouds.yaml (type openstack). It holds
                        credentials: never a Nix store path.
                      '';
                    };
                    caFile = mkOption {
                      type = types.nullOr types.str;
                      default = null;
                      description = "CA bundle for the console proxy (type openstack) or the PiKVM (type pikvm).";
                    };
                    allowInsecure = mkOption {
                      type = types.bool;
                      default = false;
                      description = ''
                        Accept a plain ws:// console proxy on a non-loopback host
                        (type openstack). The pane is then marked UNENCRYPTED.
                      '';
                    };
                    openstackBin = mkOption {
                      type = types.nullOr types.str;
                      default = null;
                      description = "Absolute path of the openstack CLI (type openstack).";
                    };
                    host = mkOption {
                      type = types.str;
                      default = "127.0.0.1";
                      description = ''
                        VNC server host. Raw VNC is not encrypted: keep this on
                        loopback (for example the local end of an SSH tunnel).
                      '';
                    };
                    port = mkOption {
                      type = types.port;
                      default = 5900;
                      description = "VNC server port.";
                    };
                    passwordFile = mkOption {
                      type = types.nullOr types.str;
                      default = null;
                      description = ''
                        Runtime path of a file holding the VNC password, or for type
                        pikvm (where it is required) the kvmd password: mode 0600 or
                        0400, owned by root or the user running the dashboard (a
                        root-owned file is only readable when the dashboard runs as
                        root). It is read by the dashboard when a session starts and
                        is never copied into the Nix store, put on a command line or
                        in a URL. Must not be a Nix store path; a SOPS secret is the
                        usual source.
                      '';
                      example = "/run/secrets/vnc-password";
                    };
                    viewOnly = mkOption {
                      type = types.bool;
                      default = false;
                      description = "Start without forwarding the keyboard and mouse (Ctrl+T toggles).";
                    };
                    quality = mkOption {
                      type = types.nullOr (types.ints.between 0 9);
                      default = null;
                      description = "Tight JPEG quality, 0 to 9.";
                    };
                    compression = mkOption {
                      type = types.nullOr (types.ints.between 0 9);
                      default = null;
                      description = "Tight compression level, 0 to 9.";
                    };
                    resizeRemote = mkOption {
                      type = types.bool;
                      default = false;
                      description = "Ask the remote desktop to take the size of the dashboard pane.";
                    };
                    keymap = mkOption {
                      type = types.nullOr (
                        types.enum [
                          "de"
                          "us"
                        ]
                      );
                      default = null;
                      description = ''
                        Keyboard layout of the guest's console. Keys are sent as the
                        scancodes that type each character in this layout (when the
                        server takes scancodes, as QEMU does), so the guest gets what
                        was typed. `null` assumes the dashboard machine's own console
                        layout (`KEYMAP` in `/etc/vconsole.conf`).
                      '';
                    };
                    allowRemote = mkOption {
                      type = types.bool;
                      default = false;
                      description = ''
                        Accept a host that is not a loopback address. The
                        connection is then unencrypted and the dashboard says so.
                      '';
                    };
                  };
                }
              );
              default = null;
              description = ''
                Graphical console of this target, shown by the dashboard's
                built-in viewer next to the text console (`serialConsole`): a
                direct VNC endpoint, the noVNC console of an OpenStack server
                (`type = "openstack"`), the graphical console of an OCI instance
                (`type = "oci"`) or a machine behind a PiKVM (`type = "pikvm"`).
                (Called `vnc` before, which still works as an alias.)
              '';
              example = literalExpression ''
                {
                  type = "pikvm";
                  url = "https://pikvm.example.org";
                  passwordFile = config.sops.secrets."pikvm/password".path;
                  tlsFingerprint = "AF:55:...:4F:B7";
                  switchOutput = "server0_switch";
                  switchInput = "server0_led";
                }
              '';
            };
            tuiCommands = mkOption {
              type = types.listOf types.str;
              default = [ ];
              description = ''
                Dashboard commands for this target only, `[LABEL=]COMMAND`: they
                replace the common `services.luks-ssh-unlock.tui.extraCommands`
                of the same label, add new ones, and an empty command
                (`"console="`) removes that label for this target.
              '';
              example = literalExpression ''[ "console=ipmi-console {host}" ]'';
            };
            sshProxyProgram = mkOption {
              type = nullPathOrStr;
              default = null;
              description = "Executable SSH proxy, called with the target host and port.";
            };
            skipSshPortCheck = mkOption {
              type = types.bool;
              default = false;
              description = "Skip preflight SSH port probing (SKIP_SSH_PORT_CHECK=1).";
            };
            tmpdir = mkOption {
              type = nullPathOrStr;
              default = null;
              description = "Working directory for temporary files (TMPDIR).";
            };
            extraEnvironment = mkOption {
              type = types.attrsOf types.str;
              default = { };
              description = "Extra environment variables to add to the EnvironmentFile.";
              example = literalExpression ''{ FOO = "bar"; }'';
            };
            debug = mkOption {
              type = types.bool;
              default = false;
              description = "Enable debug mode.";
            };
            jumpHost = mkOption {
              type = types.nullOr (
                types.submodule {
                  options = {
                    enable = mkEnableOption "Enable jumphost.";
                    hostname = mkOption {
                      type = types.str;
                      description = "Jumphost hostname.";
                    };
                    username = mkOption {
                      type = types.str;
                      description = "Jumphost SSH username.";
                      default = "root";
                    };
                    key = mkOption {
                      type = pathOrStr;
                      description = "Jumphost SSH key path.";
                      default = "/etc/ssh/ssh_host_ed25519_key";
                    };
                    port = mkOption {
                      type = types.int;
                      default = 22;
                      description = "Jumphost SSH port.";
                    };
                  };
                }
              );
              default = null;
              description = "Optional jumphost configuration.";
            };
            sleepInterval = mkOption {
              type = types.int;
              default = 15;
              description = "Time to wait between attempts.";
            };
            tickTimeout = mkOption {
              type = types.int;
              default = 120;
              description = "Timeout for each tick.";
            };
            healthcheck = mkOption {
              type = types.submodule {
                options = {
                  enable = mkEnableOption "Healthcheck on/off.";
                  port = mkOption {
                    type = types.nullOr types.int;
                    description = "Health check port.";
                    default = null;
                  };
                  hostname = mkOption {
                    type = types.str;
                    description = "Remote hostname to run the command on.";
                    default = "";
                  };
                  username = mkOption {
                    type = types.str;
                    description = "Remote username for the remote healthcheck command.";
                    default = "";
                  };
                  command = mkOption {
                    type = types.str;
                    description = "Remote command to verify the status.";
                    default = "";
                  };
                  knownHostsType = mkOption {
                    type = types.enum [
                      "default"
                      "initrd"
                    ];
                    description = "Which known_hosts set to use for health-check SSH (SSH_HEALTHCHECK_KNOWN_HOSTS_TYPE).";
                    default = "default";
                  };
                };
              };
              default = { };
              description = "Health check configuration.";
            };
            notifications = mkOption {
              type = types.submodule {
                options = {
                  enable = mkEnableOption "Enable notifications.";
                  webhook = {
                    urlFile = mkOption {
                      type = nullPathOrStr;
                      default = null;
                      description = ''
                        File holding a URL every event is POSTed to as JSON
                        (WEBHOOK_URL_FILE), such as a Home Assistant webhook.
                        Refusals carry what differs and the approval id.
                        Read at each event, so it may be a secret.
                      '';
                    };
                  };
                  apprise = mkOption {
                    type = types.submodule {
                      options = {
                        enable = mkEnableOption "Enable Apprise notifications.";
                        url = mkOption {
                          type = types.str;
                          default = "";
                          description = "Apprise URL (APPRISE_URL).";
                        };
                        tag = mkOption {
                          type = types.str;
                          default = "";
                          description = "Apprise tag (APPRISE_TAG).";
                        };
                        title = mkOption {
                          type = types.str;
                          default = "";
                          description = "Apprise title (APPRISE_TITLE).";
                        };
                      };
                    };
                    default = { };
                    description = "Apprise settings.";
                  };
                  msmtp = mkOption {
                    type = types.submodule {
                      options = {
                        account = mkOption {
                          type = types.str;
                          default = "";
                          description = "msmtp account to use (MSMTP_ACCOUNT).";
                        };
                      };
                    };
                    default = { };
                    description = "msmtp settings.";
                  };
                  mail = mkOption {
                    type = types.submodule {
                      options = {
                        enable = mkEnableOption "Enable email notifications.";
                        recipient = mkOption {
                          type = types.str;
                          default = "";
                          description = "Email recipient address (EMAIL_RECIPIENT).";
                        };
                        from = mkOption {
                          type = types.str;
                          default = "";
                          description = "Email sender address (EMAIL_FROM).";
                        };
                        subject = mkOption {
                          type = types.str;
                          default = "";
                          description = "Email subject (EMAIL_SUBJECT).";
                        };
                      };
                    };
                    default = { };
                    description = "Email settings.";
                  };
                };
              };
              default = { };
              description = "Notification configuration.";
            };
          };
        }
      );
      description = "Configuration for multiple LUKS SSH Unlocker instances.";
    };
  };
}
