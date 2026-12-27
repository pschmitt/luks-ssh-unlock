# A real initrd check: the target stops in its systemd initrd with SSH up,
# and the controller measures it over SSH with initrd-checksum against the
# baseline its image gives. Then it tampers with the running initrd, and
# finally boots the target and compares the baseline its activation wrote.
# The target has a software TPM: its PCRs are read in the initrd and on the
# booted system, and the controller collects them as the gate's baseline.
{
  pkgs,
  nixosModule,
  package,
}:
let
  # The snakeoil keys of nixpkgs' own initrd SSH test.
  keys = "${pkgs.path}/nixos/tests/initrd-network-ssh";
  hostKey = "/etc/ssh/initrd/ssh_host_ed25519_key";
  # The booted target has a host key of its own, as real deployments do.
  bootedKey = pkgs.runCommand "booted-host-key" { nativeBuildInputs = [ pkgs.openssh ]; } ''
    mkdir "$out"
    ssh-keygen -q -t ed25519 -N "" -C booted -f "$out/key"
    echo "target $(cut -d' ' -f1,2 "$out/key.pub")" > "$out/known_hosts"
  '';
in
pkgs.testers.runNixOSTest {
  name = "luks-ssh-unlock-initrd-checksum";

  nodes = {
    target =
      { lib, ... }:
      {
        imports = [ nixosModule ];
        virtualisation = {
          cores = 2;
          # swtpm, with its kernel driver in the initrd.
          tpm.enable = true;
        };
        services.luks-ssh-unlock = {
          # Without instances: only the activation snippet.
          enable = true;
          inherit package;
          activationScript.enable = true;
          activationScript.push = {
            enable = true;
            controllers = [
              "127.0.0.1"
              "controller"
            ];
            identityFile = "/etc/push-key";
            knownHostsFile = "/etc/controller-known-hosts";
            destination = "/tmp/private/baselines/target/initrd-checksum";
            instance = "target";
            timeout = 20;
          };
        };
        environment.etc = {
          "ssh/ssh_host_ed25519_key" = {
            source = "${bootedKey}/key";
            mode = "0600";
          };
          "ssh/ssh_host_ed25519_key.pub".source = "${bootedKey}/key.pub";
          push-key = {
            source = "${keys}/id_ed25519";
            mode = "0600";
          };
          controller-known-hosts.text = "controller ${lib.readFile "${keys}/ssh_host_ed25519_key.pub"}";
        };
        services.openssh.enable = true;
        users.users.root.openssh.authorizedKeys.keys = [ (lib.readFile "${keys}/id_ed25519.pub") ];
        testing.initrdBackdoor = true;
        boot.initrd = {
          kernelModules = [ "tpm_tis" ];
          network = {
            enable = true;
            ssh = {
              enable = true;
              authorizedKeys = [ (lib.readFile "${keys}/id_ed25519.pub") ];
              # Where real deployments keep it, so it is left out like there.
              hostKeys = [ hostKey ];
            };
          };
          secrets.${hostKey} = lib.mkForce "${keys}/ssh_host_ed25519_key";
        };
      };

    controller = { lib, ... }: {
      imports = [ nixosModule ];
      virtualisation.cores = 2;
      services.luks-ssh-unlock = {
        enable = true;
        inherit package;
        # The target's push key doubles as an approver key here.
        approvals.ssh = {
          enable = true;
          authorizedKeysFile = "/etc/target-push-key.pub";
        };
        instances.target = {
          approvals.enable = true;
          hostname = "target";
          key = "/etc/sshKey";
          passphraseFile = "/etc/luks-test-passphrase";
          sshKnownHostsFile = "${bootedKey}/known_hosts";
          initrdKnownHosts = "target ${lib.readFile "${keys}/ssh_host_ed25519_key.pub"}";
          healthcheck = {
            enable = true;
            command = "${pkgs.coreutils}/bin/true";
          };
          initrdCheck = {
            enable = true;
            dir = "/tmp/private/baselines";
            tpm = {
              enable = true;
              pcrs = [
                0
                7
              ];
            };
            pushReceiver = {
              enable = true;
              authorizedKeysFile = "/etc/target-push-key.pub";
            };
          };
        };
      };
      systemd.services.luks-ssh-unlock-target.wantedBy = lib.mkForce [ ];
      users.groups.luks-push-target = { };
      users.users.luks-push-target = {
        isSystemUser = true;
        group = "luks-push-target";
      };
      environment = {
        systemPackages = [ package ];
        etc = {
          "luks-test-passphrase".text = "test passphrase";
          "ssh/test_host_key" = {
            source = "${keys}/ssh_host_ed25519_key";
            mode = "0600";
          };
          sshKey = {
            source = "${keys}/id_ed25519";
            mode = "0600";
          };
          "target-push-key.pub" = {
            source = "${keys}/id_ed25519.pub";
            mode = "0644";
          };
        };
      };
      services.openssh = {
        enable = true;
        settings.PermitRootLogin = "yes";
        hostKeys = [
          {
            path = "/etc/ssh/test_host_key";
            type = "ed25519";
          }
        ];
      };
    };
  };

  testScript =
    { nodes, ... }:
    let
      image = "${nodes.target.system.build.initialRamdisk}/${nodes.target.system.boot.loader.initrdFile}";
    in
    ''
      import json

      check = "initrd-checksum check --quiet --insecure-ssh -i /etc/sshKey -H target"
      pcrs = "initrd-checksum pcrs --quiet --insecure-ssh -i /etc/sshKey -H target --pcr 0 --pcr 7"

      start_all()
      controller.wait_for_unit("network.target")
      controller.wait_for_unit("sshd.service")
      with controller.nested("waiting for the initrd's SSH server"):
          retry(lambda _: controller.execute("nc -z target 22")[0] == 0)

      with subtest("the image gives the baseline, in both formats"):
          controller.succeed("initrd-checksum check --initrd=${image} > /tmp/v2")
          controller.succeed("initrd-checksum check --format 1 --initrd=${image} > /tmp/v1")
          assert controller.succeed("head -n1 /tmp/v2").strip() == "# initrd-measure format 2"
          print(controller.succeed("wc -l /tmp/v1 /tmp/v2; grep -c '^symlink:' /tmp/v2"))

      with subtest("the running initrd matches its image"):
          for fmt in ["v1", "v2"]:
              status, out = controller.execute(f"{check} --diff /tmp/{fmt} 2>&1")
              assert status == 0, f"{fmt} differs from the running initrd:\n{out}"

      with subtest("a new file is found in both formats"):
          target.succeed("echo evil > /etc/evil")
          for fmt in ["v1", "v2"]:
              out = controller.fail(f"{check} --diff /tmp/{fmt} 2>&1")
              assert "+" in out and "/etc/evil" in out, out
          target.succeed("rm /etc/evil")

      with subtest("a redirected symlink is found in format 2 only"):
          line = controller.succeed("grep -m1 '^symlink:/nix/store/.*  /etc/' /tmp/v2").strip()
          value, path = line.split("  ", 1)
          old = value.removeprefix("symlink:")
          target.succeed(f"ln -sfn /run/evil {path}")
          out = controller.fail(f"{check} --diff /tmp/v2 2>&1")
          assert f"symlink:/run/evil  {path}" in out, out
          controller.succeed(f"{check} --diff /tmp/v1")
          target.succeed(f"ln -sfn {old} {path}")
          controller.succeed(f"{check} --diff /tmp/v2")

      with subtest("the TPM PCRs are read in the initrd"):
          initrd_pcrs = controller.succeed(pcrs)
          lines = initrd_pcrs.splitlines()
          assert [l.split()[:3] for l in lines] == [["PCR", "0", "sha256"], ["PCR", "7", "sha256"]], initrd_pcrs
          assert all(len(l.split()[3]) == 64 for l in lines), initrd_pcrs
          controller.fail(f"{pcrs} --bank md5")

      with subtest("the receiver can traverse private parent directories"):
          controller.succeed("${pkgs.acl}/bin/setfacl -b /tmp/private /tmp/private/baselines")
          controller.succeed("chmod 700 /tmp/private /tmp/private/baselines")
          controller.succeed("systemd-tmpfiles --create")
          controller.succeed("runuser -u luks-ssh-unlock-push-target -- test -x /tmp/private/baselines")
          controller.fail("runuser -u luks-ssh-unlock-push-target -- test -r /tmp/private/baselines")

      with subtest("legacy receiver ACLs are removed before users change"):
          controller.succeed("${pkgs.acl}/bin/setfacl -m u:luks-push-target:--x /tmp/private /tmp/private/baselines")
          controller.succeed("/run/current-system/activate")
          controller.fail("${pkgs.acl}/bin/getfacl -cp /tmp/private/baselines | grep '^user:luks-push-target:'")
          controller.succeed("runuser -u luks-ssh-unlock-push-target -- test -x /tmp/private/baselines")

      with subtest("the activation baseline is the image's"):
          target.switch_root()
          target.wait_for_unit("multi-user.target")
          booted = target.succeed("sha256sum < /etc/initrd-checksum/checksum")
          expected = controller.succeed("sha256sum < /tmp/v2")
          assert booted == expected, "activation baseline differs from the image's"

      with subtest("the booted system reports the initrd's firmware PCRs"):
          target.wait_for_unit("sshd.service")
          booted_pcrs = controller.succeed(pcrs)
          assert booted_pcrs == initrd_pcrs, f"initrd:\n{initrd_pcrs}\nbooted:\n{booted_pcrs}"

      with subtest("the baseline is signed with the host key"):
          # A first boot activates before sshd generated its host key; any
          # later activation signs.
          target.wait_for_unit("sshd.service")
          target.succeed("/run/current-system/activate")
          target.succeed(
              "echo \"target $(cat /etc/ssh/ssh_host_ed25519_key.pub)\" > /tmp/signers",
              "ssh-keygen -Y verify -f /tmp/signers -I target -n initrd-checksum"
              + " -s /etc/initrd-checksum/checksum.sig < /etc/initrd-checksum/checksum",
          )
          controller.succeed("cmp /tmp/private/baselines/target/initrd-checksum/checksum /tmp/v2")
          controller.succeed("test -s /tmp/private/baselines/target/initrd-checksum/checksum.sig")
          controller.succeed("journalctl --no-pager _SYSTEMD_UNIT=luks-ssh-unlock-target.service + SYSLOG_IDENTIFIER=luks-ssh-unlock-push-target | grep 'Received signed initrd baseline'")

      with subtest("an unchanged initrd keeps its signed baseline"):
          baseline = "/run/current-system/luks-ssh-unlock-initrd-baseline"
          files = "/etc/initrd-checksum/checksum /etc/initrd-checksum/checksum.sig /etc/initrd-checksum/meta.json"
          before = target.succeed(f"stat -c '%n %Y %s' {files}")
          output = target.succeed(f"{baseline} 2>&1")
          assert "unchanged" in output, output
          after = target.succeed(f"stat -c '%n %Y %s' {files}")
          assert before == after, f"{before}\n{after}"
          target.succeed("${pkgs.jq}/bin/jq -e '.initrd != null and .format == 2 and (.measurer | startswith(\"initrd-measure \"))' /etc/initrd-checksum/meta.json")
          # Another measurer (or a different initrd) measures again.
          target.succeed("${pkgs.jq}/bin/jq '.measurer = \"initrd-measure 0.0.0 rules=000000000000\"' /etc/initrd-checksum/meta.json > /tmp/meta && mv /tmp/meta /etc/initrd-checksum/meta.json")
          output = target.succeed(f"{baseline} 2>&1")
          assert "unchanged" not in output, output
          target.succeed("${pkgs.jq}/bin/jq -e '.measurer != \"initrd-measure 0.0.0 rules=000000000000\"' /etc/initrd-checksum/meta.json")

      with subtest("the controller pulls the pending signed baseline"):
          controller.succeed("rm /tmp/private/baselines/target/initrd-checksum/checksum /tmp/private/baselines/target/initrd-checksum/checksum.sig")
          target.succeed("/run/current-system/luks-ssh-unlock-initrd-baseline --prepare-only")
          target.fail("/run/current-system/luks-ssh-unlock-initrd-baseline --check-collected")
          controller.succeed("systemctl start --no-block luks-ssh-unlock-target.service")
          retry(lambda _: controller.execute("test -s /tmp/private/baselines/target/initrd-checksum/checksum.sig")[0] == 0)
          target.succeed("/run/current-system/luks-ssh-unlock-initrd-baseline --check-collected")
          retry(lambda _: controller.execute("test -s /tmp/private/baselines/target/pcrs")[0] == 0)
          controller.succeed("systemctl stop luks-ssh-unlock-target.service")
          controller.succeed("cmp /tmp/private/baselines/target/initrd-checksum/checksum /tmp/v2")

      with subtest("a held target gets no confirmation to reboot"):
          collected = "/run/current-system/luks-ssh-unlock-initrd-baseline --check-collected"
          hold_file = "/var/lib/luks-ssh-unlock/holds/target.json"
          target.succeed(collected)
          controller.succeed("${package}/bin/luks-ssh-unlock hold target --reason secret-reason --by test")
          output = target.fail(f"{collected} 2>&1")
          assert "on hold" in output, output
          assert "secret-reason" not in output, output
          controller.succeed("${package}/bin/luks-ssh-unlock release target")
          target.succeed(collected)
          # A hold file nobody can parse blocks too.
          controller.succeed(f"echo broken > {hold_file}")
          target.fail(collected)
          controller.succeed(f"rm {hold_file}")
          target.succeed(collected)

      with subtest("the controller collects the PCR baseline from the booted host"):
          collected = controller.succeed("cat /tmp/private/baselines/target/pcrs")
          assert collected == booted_pcrs, f"collected:\n{collected}\nbooted:\n{booted_pcrs}"
          # Out of reach of the account the target pushes to.
          assert controller.succeed("stat -c %U /tmp/private/baselines/target/pcrs").strip() == "root"
          controller.fail("runuser -u luks-ssh-unlock-push-target -- sh -c 'echo x > /tmp/private/baselines/target/pcrs'")

      with subtest("the receiver rejects shell commands and symlink archives"):
          target.fail("ssh -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=/etc/controller-known-hosts -i /etc/push-key luks-ssh-unlock-push-target@controller 'touch /tmp/escaped' </dev/null")
          controller.fail("test -e /tmp/escaped")
          target.succeed("mkdir -p /tmp/evil-archive; ln -s /tmp/escaped /tmp/evil-archive/checksum; echo x > /tmp/evil-archive/checksum.sig; echo x > /tmp/evil-archive/meta.json; tar -C /tmp/evil-archive -cf /tmp/evil.tar checksum checksum.sig meta.json")
          target.fail("ssh -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=/etc/controller-known-hosts -i /etc/push-key luks-ssh-unlock-push-target@controller ignored </tmp/evil.tar")
          controller.fail("test -e /tmp/escaped")

      with subtest("receiver logins do not start a systemd user manager"):
          target.succeed("systemd-run --unit=hold-push-session /bin/sh -c '${pkgs.coreutils}/bin/sleep 120 | ssh -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=/etc/controller-known-hosts -i /etc/push-key luks-ssh-unlock-push-target@controller ignored'")
          retry(lambda _: controller.execute("${pkgs.procps}/bin/pgrep -u $(id -u luks-ssh-unlock-push-target) -f checksum-receiver.py")[0] == 0)
          controller.fail("systemctl is-active user@$(id -u luks-ssh-unlock-push-target).service")
          target.succeed("systemctl stop hold-push-session.service")

      with subtest("a busy controller cannot hold up activation"):
          before = controller.succeed("stat -c %i /tmp/private/baselines/target/initrd-checksum/checksum").strip()
          controller.succeed("systemd-run --unit=hold-baseline-lock ${pkgs.util-linux}/bin/flock /tmp/private/baselines/target ${pkgs.coreutils}/bin/sleep 60")
          retry(lambda _: controller.execute("flock -n /tmp/private/baselines/target true")[0] != 0)
          target.succeed("timeout 120 /run/current-system/activate")
          controller.succeed("systemctl stop hold-baseline-lock.service")
          controller.succeed(f"test $(stat -c %i /tmp/private/baselines/target/initrd-checksum/checksum) = {before}")

      with subtest("the approvers' account can only list and approve"):
          approve_ssh = "ssh -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=/etc/controller-known-hosts -i /etc/push-key luks-ssh-unlock-approve@controller"
          # Its parent may be private, as on a controller with receivers.
          controller.succeed("${pkgs.acl}/bin/setfacl -b /var/lib/luks-ssh-unlock && chmod 700 /var/lib/luks-ssh-unlock")
          controller.succeed("systemd-tmpfiles --create")
          controller.succeed("test $(stat -c %a:%G /var/lib/luks-ssh-unlock/approvals) = 2770:luks-ssh-unlock-approve")
          controller.succeed(
              "printf '%s' '{\"target\":\"target\",\"host\":\"target\",\"id\":\"0123456789abcdef\",\"reason\":\"test\",\"initrd\":null,\"tpm\":null,\"since\":\"2026-01-01T00:00:00Z\",\"expires\":\"2099-01-01T00:00:00Z\"}'"
              " > /var/lib/luks-ssh-unlock/approvals/target.pending.json"
          )
          listed = json.loads(target.succeed(f"{approve_ssh} approvals"))
          assert listed["pending"][0]["id"] == "0123456789abcdef", listed
          wrong = json.loads(target.fail(f"{approve_ssh} approve target fedcba9876543210"))
          assert not wrong["ok"], wrong
          target.fail(f"{approve_ssh} id")
          target.fail(f"{approve_ssh} approve ../etc 0123456789abcdef")
          ok = json.loads(target.succeed(f"{approve_ssh} approve target 0123456789abcdef vm"))
          assert ok["approval"]["by"] == "vm (ssh:luks-ssh-unlock-approve)", ok
          controller.succeed("test -f /var/lib/luks-ssh-unlock/approvals/target.approved.json")
          controller.succeed("luks-ssh-unlock approvals --json | grep -q 0123456789abcdef")
          controller.succeed("rm /var/lib/luks-ssh-unlock/approvals/target.*.json")

      with subtest("an unreachable controller does not fail activation"):
          controller.succeed("systemctl stop sshd.service")
          target.succeed("timeout 120 /run/current-system/activate")
          target.fail("timeout 120 /run/current-system/luks-ssh-unlock-initrd-baseline --check-collected")
    '';
}
