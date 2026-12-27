# Configuration

Every option can be given on the command line or as an environment
variable; the command line wins. Boolean variables are off when empty, `0`,
`false`, `no` or `off`. Run `luks-ssh-unlock --help` for the full list of
flag aliases.

## General

| Variable | Flag | Default | Description |
| --- | --- | --- | --- |
| `DEBUG` | `--debug`, `-D` | off | Debug logging. |
| `RUN_ONCE` | `--once` | off | One attempt, then exit. |
| `FORCE` | `--force`, `-f` | off | Skip the integrity and host-key checks; needs `--once`. |
| `SLEEP_INTERVAL` | `--interval`, `-i` | `10` | Seconds between checks. |
| `TICK_TIMEOUT` | `--tick-timeout` | `120` | Abort a check that takes longer. |
| `EVENTS_FILE` | `--events-file`, `-e` | | Append notification events to this file. |
| `TMPDIR` | | `/tmp` | Where the private scratch directory is created. |

## SSH

| Variable | Flag | Default | Description |
| --- | --- | --- | --- |
| `SSH_HOSTNAME` | `--host`, `-H` | required | Target host. |
| `SSH_PORT` | `--port`, `-P` | `22` | SSH port. |
| `SSH_USERNAME` | `--username`, `-u` | `root` | SSH user. |
| `SSH_KEY` | `--ssh-key`, `-k` | `/run/secrets/ssh_key` | Private key. Copied to a private 0400 file if its permissions are too open for OpenSSH. |
| `SSH_CONNECTION_TIMEOUT` | `--connect-timeout` | `5` | Connect timeout in seconds. |
| `SSH_KNOWN_HOSTS`, `SSH_KNOWN_HOSTS_FILE` | `--ssh-known-hosts[-file]` | | Host keys of the booted system, inline or as a file. Also the allowed signers of the baseline. |
| `SSH_INITRD_KNOWN_HOSTS`, `SSH_INITRD_KNOWN_HOSTS_FILE` | `--ssh-initrd-known-hosts[-file]` | | Host keys of the initrd SSH server. |
| `FORCE_IPV4`, `FORCE_IPV6` | `-4`, `-6` | off | Use one address family. |
| `SSH_PROXY_PROGRAM` | `--ssh-proxy-program` | | Absolute path to a trusted executable called with target host and port. Mutually exclusive with a jumphost; automatically skips the direct TCP port probe. |
| `SKIP_SSH_PORT_CHECK` | `--skip-ssh-port-check` | off | Skip the TCP probe of the SSH port. |
| `SSH_CONNECT_ADDRESS`, `SSH_HOSTKEY_ALIAS` | | | Connect to this address but verify host keys under this name. The DHCP listener sets them. |

Without known_hosts for a key set, host keys of that set are not verified.

## Jumphost

| Variable | Flag | Default | Description |
| --- | --- | --- | --- |
| `SSH_JUMPHOST` | `--jumphost`, `-J` | | Reach the target through this host. |
| `SSH_JUMPHOST_USERNAME` | `--jumphost-username`, `-U` | `root` | Jumphost user. |
| `SSH_JUMPHOST_PORT` | `--jumphost-port` | the SSH port | Jumphost port. |
| `SSH_JUMPHOST_KEY` | `--jumphost-key`, `-K` | the SSH key | Jumphost key. |

The jumphost's host key is checked against both known_hosts sets.

## LUKS

| Variable | Flag | Default | Description |
| --- | --- | --- | --- |
| `LUKS_TYPE` | `--luks-type`, `-t` | `raw` | Unlock method, see [how it works](how-it-works.md#unlock-methods). |
| `LUKS_PASSPHRASE_FILE` | `--luks-passphrase-file`, `-F` | `/run/secrets/luks_password_<host>` | Passphrase file. An empty value disables the default. A systemd credential named `luks-passphrase` takes precedence over the environment. |
| `LUKS_PASSPHRASE` | `--luks-passphrase`, `-p` | | The passphrase itself; visible to other users on the command line. |

## Initrd validation

| Variable | Flag | Default | Description |
| --- | --- | --- | --- |
| `INITRD_CHECKSUM_FILE` | `--initrd-checksum-file` | | Baseline the running initrd must match. |
| `INITRD_CHECKSUM_DIR` | `--initrd-checksum-dir` | | Where baselines fetched from the booted host are stored. |
| `INITRD_CHECKSUM_SCRIPT` | `--initrd-checksum-script` | `initrd-checksum` next to the binary | The checksum helper. |
| `INITRD_CHECKSUM_MEASURE_DIR` | | the packaged measurers | Directory of the static `initrd-measure-ARCH` binaries uploaded to the target. |
| `PARANOID` | `--paranoid` | | No effect; kept for old configurations. The measurer is always uploaded. |
| `INITRD_CHECKSUM_REQUIRE_SIGNATURE` | `--require-signature` | off | Refuse unless the baseline has a valid signature. |
| `INITRD_TPM_ENABLE` | `--tpm` | off | Refuse the unlock unless the target's TPM PCRs match the baseline collected from the booted host into `<INITRD_CHECKSUM_DIR>/<host>/pcrs`. Needs `INITRD_CHECKSUM_DIR` and the booted host's key in `SSH_KNOWN_HOSTS` or `SSH_KNOWN_HOSTS_FILE`. |
| `INITRD_TPM_PCR_FILE` | `--tpm-pcr-file` | | A PCR baseline you manage yourself (`PCR <index> <bank> <hex>` lines); enables the gate without collecting. |
| `INITRD_TPM_PCRS` | `--tpm-pcrs` | `7` | PCR indices to check, comma-separated. 10, 11 and 15-23 are rejected. See [measured boot](how-it-works.md#measured-boot-tpm-pcrs). |
| `INITRD_TPM_PCR_BANK` | `--tpm-pcr-bank` | `sha256` | PCR algorithm bank: `sha1`, `sha256`, `sha384` or `sha512`. |

## Healthcheck

| Variable | Flag | Default | Description |
| --- | --- | --- | --- |
| `HEALTHCHECK_PORT` | `--healthcheck-port` | | TCP port that only opens once the host has booted. |
| `HEALTHCHECK_REMOTE_CMD` | `--healthcheck-cmd`, `--remote-check` | | Command that only succeeds on the booted system. |
| `HEALTHCHECK_REMOTE_HOSTNAME` | `--healthcheck-host` | the target | Host to run it on. |
| `HEALTHCHECK_REMOTE_USERNAME` | `--healthcheck-user` | the SSH user | User to run it as. |
| `SSH_HEALTHCHECK_KNOWN_HOSTS_TYPE` | `--healthcheck-known-hosts-type` | `default` | Host keys for the healthcheck: `default` or `initrd`. |

## Holds

| Variable | Flag | Default | Description |
| --- | --- | --- | --- |
| `HOLDS_DIR` | `--holds-dir` | `/var/lib/luks-ssh-unlock/holds` | Directory of the per-target [holds](usage.md#holds). The privileged helper ignores it and uses its own (`helper serve --holds-dir`, set by the NixOS module). |
| `TARGET_NAME` | `--target-name` | | Instance name the target can be held under, besides its SSH host name. The NixOS module sets it. |

## Approvals

| Variable | Flag | Default | Description |
| --- | --- | --- | --- |
| `APPROVALS_ENABLE` | `--approvals` | off | Let an operator [approve a refused unlock](how-it-works.md#approving-a-refused-unlock) once. |
| `APPROVALS_DIR` | `--approvals-dir` | `/var/lib/luks-ssh-unlock/approvals` | Where refusals wait for an approval. |
| `APPROVAL_TTL` | `--approval-ttl` | `900` | Seconds a refusal can be approved after it was last seen, and an approval stays valid (60 to 86400). |

## Notifications

| Variable | Flag | Default | Description |
| --- | --- | --- | --- |
| `WEBHOOK_URL` | `--webhook-url` | | POST every event as JSON to this URL. |
| `WEBHOOK_URL_FILE` | `--webhook-url-file` | | Read the webhook URL from this file at each event (for a secret URL). |
| `APPRISE_URL` | `--apprise-url`, `-a` | | Apprise API endpoint. |
| `APPRISE_TAG` | `--apprise-tag` | | Apprise tag. |
| `APPRISE_TITLE` | `--apprise-title` | | Title, with placeholders. |
| `EMAIL_RECIPIENT` | `--email-recipient` | | Mail notifications to this address. |
| `EMAIL_FROM` | `--email-from` | | Sender address. |
| `EMAIL_SUBJECT` | `--email-subject` | `luks-ssh-unlock: <host> <event>` | Subject, with placeholders. |
| `MSMTP_ACCOUNT` | `--msmtp-email-account` | | Send with `msmtp -a ACCOUNT` instead of `sendmail`. |

Placeholders in titles and subjects: `#hostname`, `#username`, `#port`,
`#jumphost`, `#jusername`, `#jport`, `#luks_type`, `#event`, `#event_type`,
`#sleep_interval`, `#remote_cmd`, `#remote_hostname`, `#remote_username`.
