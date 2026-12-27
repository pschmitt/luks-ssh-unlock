# How it works

## The checks before an unlock

Each check runs at most `TICK_TIMEOUT` seconds; then it is aborted and the
next one starts after `SLEEP_INTERVAL`.

1. **Healthcheck.** If `HEALTHCHECK_PORT` is open or `HEALTHCHECK_REMOTE_CMD`
   succeeds over SSH, the host has booted and there is nothing to do. With
   `INITRD_CHECKSUM_DIR`, the host's current baseline (`/etc/initrd-checksum/`)
   is copied to `INITRD_CHECKSUM_DIR/<host>/` when its fingerprint (sizes,
   modification times, signature) changed.
2. **SSH port.** If the port does not answer, the host is down. Through a
   jumphost, the jumphost connects and looks for the SSH banner.
3. **Initrd test.** Log in with the initrd host keys and test for
   `/etc/initrd-release`. A failed healthcheck alone never leads to an unlock.
   A host that answers but has no `/etc/initrd-release` is still booting or
   shutting down.
4. **Integrity.** With `INITRD_CHECKSUM_FILE`, verify the baseline's signature
   with `ssh-keygen -Y verify` against the host's regular host keys, then
   compare the running initrd with the baseline using the `initrd-checksum`
   helper. A missing baseline, a bad signature or a difference refuses the
   unlock.
5. **Measured boot.** With the TPM gate enabled, read the running PCRs
   through the same uploaded measurer and compare them with the baseline
   collected from the booted host. A missing baseline or a differing PCR
   refuses the unlock. See [measured boot](#measured-boot-tpm-pcrs).
6. **Unlock.** Send the passphrase with the configured method.

With `--ipv4` or `--ipv6`, the target is resolved once per check (through the
jumphost, if there is one) and SSH connects to that address while verifying
host keys under the host name.

## Unlock methods

| `LUKS_TYPE` | Aliases | How the passphrase is delivered |
| --- | --- | --- |
| `raw` | `direct` | Written to stdin of the SSH session; for a forced command such as dropbear's `cryptroot-unlock`. |
| `systemd` | `dracut`, `dracut-sshd`, `dracut-systemd`, `alt` | Typed into `systemd-tty-ask-password-agent` on a remote TTY, once the TTY has echo turned off. |
| `systemd-tool` | `arch` | `cryptsetup luksOpen` of the device in the `systemd-cryptsetup@` unit, then a restart of that unit. |
| `luks-mount` | | Written to stdin of [`luks-mount`](https://github.com/pschmitt/luks-mount.sh). |

## Initrd baselines

The host computes its baseline itself with `initrd-checksum check` and signs
it with its SSH host key (`ssh-keygen -Y sign -n initrd-checksum`). The NixOS
module does this on activation (`activationScript.enable`). The unlocker
copies the baseline while the host is up and uses it at the next boot.
Optionally, the host also pushes its signed baseline to the controller during
activation. The push has a deadline and failure does not block activation;
the normal polling fetch remains the fallback.

The measuring is done by `initrd-measure`, a static binary (x86_64 or
aarch64, picked by the target's `uname -m`). For a remote check,
`initrd-checksum` sends it over the SSH connection's stdin to a private
directory in `/run` and runs it there. It then removes it. Nothing else of the
target's userland measures: only its shell, `mkdir`, `cat` and `chmod` put
the binary in place.

- In the initrd (`/etc/initrd-release` exists) it hashes the live `/`: every
  regular file, plus (format 2) every symlink target and every directory on
  another file system. It skips `/dev`, `/proc`, `/sys`, `/run` and `/tmp`.
- On a booted host it hashes the initrd image: it unpacks the image in
  memory the way the kernel does (uncompressed, gzip and zstd segments in
  any order, hard links, later entries replacing earlier ones), so the
  image's measurement is what the initrd that boots from it shows.
- A short ignore list leaves out what differs at every boot: the machine ID,
  the initrd SSH host keys, initrd secrets, the early microcode,
  `/etc/resolv.conf`, fontconfig's cache (`/var/cache/fontconfig`, written
  when Plymouth draws the passphrase prompt), and what the systemd initrd
  adds once the root file system is mounted (`/sysroot`, `/nixos-closure`,
  `/etc/switch-root.conf`).

The target measures its own baseline at activation, with its own version of
the measurer, and signs it; the controller only collects it. The controller
measures the running initrd with its own version. So that the two versions'
ignore lists cannot disagree, the controller first removes from the baseline
what its own measurer leaves out, then compares. The signature is checked on
the baseline as collected. A newer controller therefore never refuses a
baseline because an older target listed a path it now ignores. The reverse
can still fail: a newer target that ignores a path an older controller still
lists. `meta.json` records the target's measurer (`initrd-measure VERSION
rules=FINGERPRINT`, also printed by `initrd-checksum version`), and a refusal
says so when the fingerprints differ.

A baseline in format 2 starts with `# initrd-measure format 2`; the checker
measures in the format of the baseline it compares against. Format 1 lists
regular files only and is what versions before the static measurer wrote.

What this does not protect against: the measurer runs on the system it
measures, so a target whose kernel or SSH server was replaced can show it a
clean initrd, for example by running it against a pristine copy. The kernel
and its command line are not measured either. The check makes tampering with
the initrd's files visible; it is not an attestation. Measured boot with a
TPM is the tool for that.

## Measured boot (TPM PCRs)

With `initrdCheck.tpm.enable` (`INITRD_TPM_ENABLE`), the unlock also
requires the target's TPM PCRs to match a baseline. The firmware extends
the PCRs while booting, so they cover what the file checksum cannot see:
the firmware, its settings and the Secure Boot state. With
[Lanzaboote](https://github.com/nix-community/lanzaboote) and Secure Boot,
PCR 7 changes when Secure Boot is turned off or the boot chain is signed
with other keys.

The PCRs of a boot can only be read once it has happened, so the baseline
is the previous boot's: the first time the unlocker sees the host booted
after a reboot (or when there is no baseline yet), it reads the PCRs over
SSH with the uploaded measurer, from
`/sys/class/tpm/tpm0/pcr-<bank>/<index>`, and writes them to
`<dir>/<hostname>/pcrs`. That connection is verified against the regular
host keys, which must be configured. A failed read is retried every five
minutes while the host stays up. Until a baseline exists, unlocks are
refused. The target needs a TPM 2.0, its kernel driver (`tpm_crb` or
`tpm_tis`) in the initrd, and Linux 5.12 or later; no `tpm2-tools`.

Only PCRs that stay the same from one boot to the next work:

- **7** (Secure Boot state and the keys that verified the boot chain), the
  default. With Secure Boot off, it only records that Secure Boot is off:
  a replaced boot loader or kernel leaves it unchanged, so the gate then
  only notices Secure Boot being turned on or its keys changing. Enable
  Secure Boot (Lanzaboote) for PCR 7 to mean something.
- **0-3** (firmware code, settings, option ROMs): they change with a
  firmware update or a changed setting, and the next unlock is refused.
- **4, 8, 9** (boot loader, kernel, initrd, command line): with plain
  systemd-boot, PCR 4 changes with every kernel or boot loader update and
  PCR 9 (initrd, command line) with every generation; with Lanzaboote, the
  stub carries the initrd's hash, so PCR 4 changes with every generation
  too. A reboot after such a change is refused. Use them only with a
  pinned boot chain.
- **10, 11, 15-23** are extended after the initrd (IMA, systemd's boot
  phases, the machine ID), so the booted host's values never match the
  initrd's. They are rejected.

After a legitimate change (a firmware update, new Secure Boot keys), unlock
once with `--force` after checking the target; the running unlocker then
refreshes the baseline when it sees the host booted. A process that is itself
forced never collects one, as it does not verify host keys. Like the
checksum baseline, it trusts what the booted host reports.

This is a PCR *value* check, not attestation: nothing proves the values
came from this machine's TPM rather than its sysfs, so a target whose
kernel was replaced can still lie about them — the same limitation as the
file checksum, one layer earlier. A TPM quote, verified against the TPM's
endorsement key, is the tool that closes that hole.

## What is logged and sent

- States (up, down, in initrd, unlocked, failed) are logged when they change,
  not on every check.
- Failed SSH logins, failed integrity checks, failed unlocks and successful
  unlocks are also sent as notifications. Status checks never notify.
- The passphrase never appears in logs, notifications or the process list,
  unless it is given with `--luks-passphrase`. Remote output is logged at
  debug level without the passphrase, terminal escapes or password masks.
- SSH runs with `BatchMode=yes`, so a missing key fails instead of prompting.
- Under systemd, log lines carry a syslog priority, so journald colors and
  filters them.
