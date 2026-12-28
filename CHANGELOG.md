# Changelog

## 0.2.0 (unreleased)

Rewritten in Rust. `luks-ssh-unlock.sh` and `dhcp-listener.py` are replaced
by one binary; `initrd-checksum.sh` stays a small shell script that uploads
the static `initrd-measure` to the target. The command line, the environment variables, the NixOS module
options and the container interface are compatible.

### Breaking

- External dashboard helpers now use `CONSOLE_TUI=1` and the `console` OSC 777
  progress namespace.

- NixOS module: the per-instance text console option `console` is now
  `serialConsole`, and the graphical console option `vnc` is now `console`
  (`vnc` remains an alias). `defaultView` and `tui.defaultView` take
  `"serialConsole"` and `"console"` (`"vnc"` remains an alias for the latter).
  A configuration that still sets `console` for a serial console fails to
  evaluate when it has `parameters`, but a bare `console.type = "oci"` or
  `"openstack"` now means the graphical console: rename it to
  `serialConsole`.

### New

- Approvals: with `APPROVALS_ENABLE` (NixOS: `instances.<name>.approvals.enable`),
  a refusal because the initrd or the TPM PCRs differ from their baseline gets
  an id, and `luks-ssh-unlock approve TARGET ID` lets the next check unlock
  once if it sees exactly the same differences. `luks-ssh-unlock approvals`
  lists what waits. The SSH host key is still verified, and missing or
  unsigned baselines are never approvable. The NixOS module can add an SSH
  account that runs only `approve` (`approvals.ssh`), for automation.
- Webhook notifications: `WEBHOOK_URL` or `WEBHOOK_URL_FILE` (NixOS:
  `notifications.webhook.urlFile`) POSTs every event as JSON, with the
  differing initrd entries and PCRs and the approval id of a refusal, for
  example to a Home Assistant automation.

- The NixOS module exposes a generation-specific initrd baseline command. Its
  `--prepare-only` and `--check-collected` modes let controllers pull a signed
  baseline and let reboot workflows verify collection before proceeding.
- Restricted receiver accounts can be configured to reject baseline submissions
  while answering baseline status checks.
- A controller does not confirm a baseline (`--check-collected`) while the
  target is on hold, so a reboot workflow that asks first does not reboot a
  host into an initrd that nobody would unlock.
- The dashboard opens a target's console or desktop only when asked (`o`, or
  Enter in its pane), no longer as soon as the target is selected.
  `--auto-open-consoles` or `tui.autoOpenConsoles` brings that back.
- Activation keeps the signed initrd baseline when the initrd is unchanged
  (same store path, measurer and format, and its signature still verifies
  with the host key) instead of measuring it again, which saved over a
  second on every boot. `meta.json` also records the initrd and the format.
  Its `generation` and `date` then name the activation that measured it.
- The controller removes the paths its own measurer ignores from a collected
  baseline before comparing, so a target that measured its baseline with an
  older measurer is no longer refused for paths the newer one leaves out.
  `meta.json` records the measurer that wrote the baseline (with a
  fingerprint of its ignore rules, from the new `initrd-checksum version`),
  and a refusal names both measurers when they differ.
- The initrd check ignores fontconfig's cache (`var/cache/fontconfig/`),
  which Plymouth writes in the running initrd, so a host that shows a
  graphical passphrase prompt is no longer refused with a few changed
  entries.
- Optional measured-boot gate: `initrdCheck.tpm.enable` (`INITRD_TPM_ENABLE`,
  or `INITRD_TPM_PCR_FILE` for a baseline you manage) refuses to unlock
  unless the target's TPM PCRs match the ones collected from the booted host
  at its previous boot. The baseline is collected over a connection verified
  with the regular host keys, which must be set. Defaults to PCR 7 (Secure
  Boot state); PCRs extended after the initrd are rejected. The measurer
  reads the PCRs from `/sys/class/tpm`, so no `tpm2-tools` is needed; a TPM
  quote is not verified. Off by default.

- Holds: `luks-ssh-unlock hold TARGET [--reason TEXT] [--by WHO]`, `release
  TARGET` and `holds [--json]` stop the passphrase from being sent to a target
  until released. A hold is a small JSON file in `/var/lib/luks-ssh-unlock/holds`
  (`HOLDS_DIR`), runtime state that Nix activations and reboots do not clear.
  The watching service, the DHCP one-shot, `run --once` (also `--force`), the
  dashboard and the privileged helper all refuse to send while a target is
  held, and fail closed on a hold file they cannot read. The helper gets the
  verbs `hold` and `holds` (basic and admin socket) and `release` (admin socket
  only); the dashboard marks held targets and has `h` and `H`. The NixOS
  module creates the directory (`holdsDir`) and sets `TARGET_NAME` and
  `HOLDS_DIR` in each instance's environment file.

- SSH connections can use a trusted proxy executable for nonstandard transports.

- `tui`: the host list is back, narrow, on the left of a wide terminal (100
  columns or more): every target with its state icon, the selected one marked;
  a click or the wheel switches. `b` hides or shows it. The switcher
  (`Ctrl+P`, `/`) stays.

- The dashboard uses `console-core` for graphical and cloud text consoles.
  Set an instance's `consoleName` to share its views and credential sources
  with the `console` command. Existing console sidecars are still supported.

- `tui`: graphical consoles of machines behind a PiKVM (`console.type =
  "pikvm"`), through kvmd's HTTP API rather than VNC: the MJPEG stream as the
  picture, keys over kvmd's WebSocket by key position (so `keymap` applies),
  the PiKVM's certificate pinned by its SHA-256 (`tlsFingerprint`), and the
  password from a runtime file (`passwordFile`, for example a SOPS secret).
  With `switchOutput`/`switchInput`, opening the console selects the machine
  on a KVM switch exposed as kvmd GPIO (a TESmart, say), and the console
  closes if the switch moves to another machine.

- The privileged helper accepts a baseline that a checksum push receiver
  owns when `INITRD_CHECKSUM_REQUIRE_SIGNATURE` is set: it reads the baseline
  and its signature once into a private copy and verifies and compares that
  copy. Before, every helper-backed check of such a target was refused
  (`UntrustedConfig`). The helper's journal now names the path it refused and
  why.

- `tui`: a failed status check shows as `✖ check failed` (with the reason in
  the details) instead of an endless `checking`, and a dim state stays
  readable on the switcher's highlighted row.

- Checksum receiver logins avoid creating transient user sessions that can
  interfere with a NixOS switch.

- Default checksum push account names now use `luks-ssh-unlock-push-<hostname>`.
  Legacy default accounts' traversal ACLs are removed before their users are
  replaced, while explicitly configured legacy names remain supported.

- Checksum push accounts default to a hostname-derived username on both sides;
  receiver public keys can also be supplied through a runtime file.

- The NixOS module can provision a dedicated restricted SSH receiver per target
  for checksum pushes, with separate authorized client keys and no shell access.

- The NixOS activation hook can optionally push its signed initrd baseline to
  the controller over SSH immediately. Successful pushes appear in the
  controller's dashboard activity; failures and timeouts only warn.

- `tui`: the host switcher hides the graphical console while it is open, so
  Kitty graphics cannot cover the dialog.

- `tui`: embedded VNC console support uses an in-process RFB client and Kitty
  graphics renderer, including tmux passthrough support.
- `tui`: typed per-target console settings support OCI and OpenStack serial
  consoles and command consoles. OpenStack graphical consoles are also
  supported, including through the NixOS module's `vnc.type = "openstack"`.
  OCI connection management runs in LSU using the OCI CLI and OpenSSH; only
  the connection created by LSU is removed on exit.
- `tui`: restore terminal state and clean up owned Kitty images on SIGTERM,
  SIGHUP or terminal-input hangup as well as normal exit.

- `tui`: OCI graphical consoles are supported through the built-in viewer and
  the NixOS module's `vnc.type = "oci"`.
  It requests a console connection, validates the `vnc-connection-string`
  strictly, rebuilds the `ssh` command and tunnels port 5900 of the instance
  to a Unix socket in a private (`0700`) directory, so that other local users
  cannot take the console (OCI serves one client at a time). The caller gets a
  connected stream from `VncSession::connect`, after the socket is checked to
  be ours and served by our `ssh` (`SO_PEERCRED`). Readiness is read from
  `/proc/net/unix` (a probe connection would use OCI's single client slot),
  and the tunnel, its socket directory and the connection are cleaned up on
  normal close or cancellation. A crash can leave the socket directory behind.

- `tui`: interactive consoles. An extra command marked with `@`
  (`--extra-command 'oci=@COMMAND'`, or in `tui-commands`) runs on a real
  pseudo-terminal of the pane's size, shown through a terminal emulator:
  prompts without a newline, line editing, colors, resizing and scrollback
  (`Shift`+`PageUp`, the wheel) work. While the console pane has the focus it
  captures the keyboard, so `q`, `Esc`, `Ctrl+C` and the arrows reach the
  program. `Ctrl+]` gives the keyboard back to the dashboard (so do
  `Shift`+arrows and clicking another pane), `Ctrl+R` and `F5` restart the
  console. Commands without `@` stream line by line as before.
- `tui`: the target details moved from a pane into a dialog (`i`), which
  leaves more room for the activity and the extra command pane. In wide
  terminals the console spans the full width below the targets and activity;
  healthcheck details remain available in the target details dialog.
- `tui`: `/` filters the targets by name or host as you type (`Enter` keeps
  the filter, `Esc` clears it); `--filter TEXT` starts with one. `--extra-command '[LABEL=]COMMAND'`
  (repeatable) adds an optional pane below the activity that shows
  the selected target's output of that command, streamed live with its
  colors (`{host}` and `{name}` are substituted); `c` switches between
  commands, `C` shows it full screen, and the pane's border can be dragged.
  `?` shows the keys, and `S` stops or starts the target's service. A target can override
  or remove them in `<name>.tui-commands` (NixOS: instance option `tuiCommands`).
- `tui`: dashboard of all targets (`/etc/luks-ssh-unlock/*.env` by default)
  with live state, details and activity, and confirmed
  unlocks and forced unlocks. The module's per-instance command gains `tui`.
  The dashboard supports the mouse: click to select a target, double-click
  to unlock it (after confirmation), and scroll the target list and the
  activity. The activity pane shows the service's journal, live, together
  with the dashboard's own actions (every check result on state changes and
  manual refreshes, unlocks), so it is no longer empty before the first
  unlock. The dashboard re-checks a target
  as soon as its service logs something, instead of waiting for the next
  periodic check. It warns (in the list, the header and the details) when a
  target's systemd service is stopped, failed, disabled or masked.
  On a narrow or tall terminal (a phone) the panes are stacked and the header
  and key hints are shortened. The target list is sized to its content, the
  borders between panes can be dragged with the mouse, `Shift`+arrows or `Tab`
  move the focus between panes, and `l` shows the activity full screen.
  The details show the healthcheck result as a green or red dot next to the
  state, instead of repeating the command; the activity marks service lines
  (magenta) and dashboard lines (blue) with different colors.
- `tui` and the provider consoles never run as root and never re-run under
  `sudo`; `tui` refuses to start as root. OCI and OpenStack use the invoking
  user's own keys and environment. Targets whose configuration, key or
  passphrase only root can read are served by the new privileged helper
  (`luks-ssh-unlock helper serve`, socket-activated per connection by the NixOS
  option `services.luks-ssh-unlock.helper`, with a basic and an admin group).
  It answers with closed states and coarse error codes only, never a secret.
  See "Privileged helper" in `docs/usage.md` for the setup, limitations and a
  recipe to test with a real configuration. Other commands keep the `sudo`
  re-run when interactive (`--no-sudo` or `LUKS_SSH_UNLOCK_NO_SUDO=1` disable
  it); without a terminal nothing changes.
- `status --json`, and a `status` exit status that tells whether the host is
  up or can be unlocked.
- `completions SHELL`; the Nix package installs bash, zsh and fish
  completions.
- `--healthcheck-port`, `--connect-timeout`, `--paranoid`,
  `--require-signature` and `--initrd-checksum-script` options for settings
  that were environment-only.
- Grouped `--help`; every option names its environment variable.
- Nix: crane build with a cached dependency derivation; `nix flake check`
  evaluates the NixOS module; `services.luks-ssh-unlock.package`.
- Container: static musl binary, native amd64/arm64 builds, provenance
  attestations and SBOM.

- `tui`: a target can open with its graphical console: `"default": true` in
  its `vnc.json` or `console.json`, from the NixOS module's per-instance
  `defaultView` or the global `tui.defaultView`.
- `tui`: keys reach QEMU-based VNC consoles (OpenStack, OCI) as the scancodes
  that type each character in the guest's keyboard layout (QEMU's extended key
  event). A guest with a German console layout no longer gets `y` for `z` or
  wrong symbols. The layout is the VNC parameter `keymap` (`de` or `us`), by
  default the dashboard machine's console layout.
- `tui`: OCI consoles make room for themselves. OCI allows one console
  connection per instance, so a leftover or the other view's connection made a
  new one hang on "requesting a new console connection". The other
  connections are now deleted (setting `closeOthers`, on by default; `Ctrl+R`
  always does it), and with `closeOthers = false` LSU says the instance is busy
  at once instead of retrying for minutes.
- `tui`: the OpenStack serial console falls back to the console log
  (`openstack console log show`, polled, only new lines) when the server has no
  serial console; per target `mode = "auto"` (default), `"serial"` or `"log"`.
- `tui`: every console view (VNC, serial, console log, commands) shows the
  same loading screen (spinner, current step, elapsed time, a hint when it
  takes long) until the console is there. LSU's own console commands report
  their steps to it instead of printing them into the pane.
- `tui`: panes are framed by their title line only, and the pane hints sit in
  that line, so consoles and pictures get the space the boxes took.
- `tui`: no permanent target list. The top line names the selected target and
  its state and counts the fleet's states; `Ctrl+P` or `/` (or a click on the
  top line) opens a host switcher popup (type to filter, `Enter` switches,
  `Esc` goes back). The console and the activity take the full width, the
  console on top.
- `tui`: the streamed OpenStack console log keeps its colours: Nova drops the
  ESC bytes of the guest's escape sequences, LSU puts them back for colours
  and drops what is left of every other control sequence, redraws and lines
  with nothing to show.
- `tui`: in tmux, the VNC picture leaves with its window. Explicit Kitty
  placements are the terminal's, and tmux drops graphics sent from a hidden
  pane (`allow-passthrough on`), so the picture stayed over the other window;
  the delete now goes straight to the terminals that showed the pane.
- `tui`: the console takes 80% of the space by default (the border can still
  be dragged), beside the activity on a wide terminal and above it on a
  narrow or tall one.
- `tui`: `Alt`+`Shift`+`Q` quits at once, from anywhere (also while a
  console has the keyboard), without waiting for consoles to end.
- `tui`: in tmux, hiding the picture deletes every placement of the renderer's
  image ring: an upload that completed while the pane was being hidden had
  been dropped by tmux, so the older picture stayed over the other window.
- `tui`: a console that only shows output (the OpenStack console log) is
  marked READ-ONLY and never takes the keyboard; nothing typed is echoed.
- helper: the sockets accept 64 connections, 32 per user (were 16 and 8).
  Two dashboards checking every target at once went over the limit, systemd
  dropped connections, and checks failed with "the helper gave an unexpected
  answer". A connection closed unanswered is now reported as such, and the
  read-only requests (list, check) are tried again a few times.
- `tui`: the details dialog (`i`) of a target behind the privileged helper
  shows the route, LUKS method, healthcheck, uptime and baseline dates. The
  helper sends them as values (filtered names, numbers, times), never as text
  that came from the target or a command.

### Fixed

- A controller that finds its target gone from the initrd while it still
  checks it (another controller or someone at the console unlocked it first)
  no longer logs a refusal such as "cannot detect the architecture"; it notes
  it and checks again.

- Update `url` to 2.5.9 to address RUSTSEC-2026-0592.

- Receiver accounts can traverse existing private baseline parent directories
  without granting them permission to list those directories.
- A busy receiver refuses a push immediately, preventing an SSH session that
  timed out from later installing an outdated baseline.

- `tui`: VNC uses explicit Kitty placements in tmux, including normal panes,
  avoiding blank frames from rapidly changing virtual placeholders. Placements
  remain pane-sized and are redrawn when the tmux layout changes. On pane resize,
  old placements are deleted in the same synchronized frame as their replacements
  to avoid a blank interval.
- `tui`: VNC frames are sent to the terminal zlib-compressed (Kitty `o=z`), as
  RGB instead of RGBA for tmux virtual placements. A typical console frame
  shrinks from about 4 MB to well under 100 kB, so a typed character no
  longer queues dozens of 64 kB writes through tmux before it shows.
- `tui`: an unchanged VNC picture is no longer placed again on every pass of
  the event loop (about 50 times a second).
- `tui`: when the terminal or tmux layout changes, the VNC picture stays up
  until its rescaled replacement is placed, instead of being deleted first and
  leaving the pane blank during the upload.
- `tui`: VNC scaling averages source pixel coverage when shrinking and
  interpolates between pixels when enlarging, rather than selecting only
  nearest-neighbor samples. The viewer uses terminal-reported cell dimensions
  for aspect fitting and pointer mapping, with a safe fallback when unavailable;
  the captured-key footers only advertise F6 when another view is available.
- `SSH_PORT` is now used for every SSH connection. Before, only scp and the
  port probe used it, so non-22 ports could never be unlocked.
- The jumphost's own SSH (name resolution, port probe) now uses
  `SSH_JUMPHOST_PORT`.
- An unset `LUKS_PASSPHRASE_FILE` defaulted to `-/run/secrets/…` (a stray
  `-`); it is `/run/secrets/luks_password_<host>` as documented.
- An unknown `LUKS_TYPE` reported a successful unlock without sending
  anything; it is now a configuration error.
- When Apprise was configured, mail notifications were never sent.
- Notification mails had no blank line between the headers and the body.
- `systemd-tool`: escaped unit names (`luks\x2d…`) were passed unquoted to the
  remote shell and used as the mapper name; the mapper name is now unescaped
  and every argument quoted. Several cryptsetup units no longer produce a
  multi-line device name.
- Inline known_hosts of several instances shared one file in `$TMPDIR`; each
  run now has a private scratch directory that is removed on exit.
- A failed initrd checksum was notified on every check; like other failures,
  it is now reported once per change.
- `dig +short` output starting with a CNAME made the jumphost probe connect
  to the CNAME's name.
- The container entrypoint failed when no msmtp configuration was mounted.
- While a host was up, its whole initrd baseline was copied on every check
  (about 150 KB every 30 s per target); it is now copied only when its
  fingerprint (sizes, modification times, signature) changes.
- The daily image rebuild ran every minute between 16:00 and 16:59.
- `nixosModules.default` can be imported by several modules of one system;
  it is imported once.
- The module's `status` looked for a log message that was never written, so
  the last successful unlock was always "none recorded".
- `initrd-checksum` kept its `#!/usr/bin/env bash` shebang in the Nix package
  (`patchShebangs` does nothing under `strictDeps`), so it failed wherever
  `/usr/bin/env` does not exist yet, such as the `nixos-enter` activation of a
  nixos-anywhere install. The shebang is now substituted and the build fails if
  it cannot be.
- The `activationScript` no longer aborts the rest of the system activation
  when computing the baseline fails (the setuid wrappers were skipped, and
  `nixos-install` then failed on UEFI systems with `mount: command not found`).
  It prints a warning instead. Its `set -euo pipefail` also no longer leaks
  into the activation snippets that run after it.
- The `activationScript` writes the new baseline to a temporary directory and
  renames it into place, so a failure keeps the previous `checksum`,
  `checksum.sig` and `meta.json` intact instead of leaving an empty checksum
  next to a stale signature. It no longer depends on the activation's `PATH`
  or on a usable `TMPDIR` (it falls back to `/tmp` and creates it),
  and `meta.json` records `"generation": null` when the system profile does not
  exist yet (`nixos-install`) instead of failing.
- `initrd-checksum` in the Nix package did not have `grep` on its `PATH` and
  relied on the caller's. Since the `activationScript` uses a fixed `PATH`,
  hashing an initrd with a concatenated payload (an early microcode archive
  followed by a compressed one) failed on every switch. `grep` is now part of
  the wrapper, and the package build runs `initrd-checksum` with an empty
  environment on such an initrd, so a missing tool fails the build.
- `initrd-checksum` no longer passes an initrd tail that is neither compressed
  nor a cpio archive to `cpio`, which printed an error line for every byte
  (hundreds of thousands of lines, enough for journald to drop the rest of the
  activation output). It fails with one error line instead, and shows at most
  five lines of `cpio` errors when unpacking fails.

### Changed

- The initrd is measured by `initrd-measure`, a static Rust binary for
  x86_64 and aarch64, instead of the shell pipeline and the BusyBox bundle.
  `initrd-checksum` uploads it to the target and runs it in one SSH
  connection, so the measurement no longer runs the target's bash, `find`,
  `sha256sum`, `cpio` or decompressors; only its shell, `mkdir`, `cat` and
  `chmod` put the binary in place. Images are unpacked in memory the way the
  kernel unpacks them (any number of uncompressed, gzip and zstd segments,
  hard links, symlinked parents), and nothing is written to disk.
  `initrd-checksum` itself needs only bash, coreutils, diffutils and ssh.
- Baselines have a new default format 2 (first line
  `# initrd-measure format 2`). It also covers symlinks (most of a NixOS
  initrd: a redirected symlink went unnoticed before) and directories on
  another file system, escapes control characters in paths, and leaves out
  only the exact paths on its ignore list, not every path that starts with
  one. The checker measures in the baseline's format, so existing format 1
  baselines keep working; update the unlocking hosts before the targets, or
  set `activationScript.format = 1` until they are.
- `--paranoid`, `PARANOID` and the module's `initrdCheck.paranoid` have no
  effect: every check uploads the measurer. `INITRD_CHECKSUM_BUSYBOX_DIR`,
  `initrdCheck.busyboxDir` and the `busybox-static` package are gone;
  `INITRD_CHECKSUM_MEASURE_DIR` (`initrdCheck.measureDir`) names the
  measurers, and `packages.<system>.initrd-measure` builds them.
- SSH runs with `BatchMode=yes`: a missing key fails instead of prompting.
- `--once` runs are also bounded by `TICK_TIMEOUT`.
- Boolean variables are off when `0`, `false`, `no` or `off` (before, any
  non-empty value was on).
- `SSH_HOSTNAME` is required; the `example.com` default is gone.
- SSH keys are only copied to a private 0400 file when their permissions are
  too open for OpenSSH.
- The jumphost's host key is checked against both known_hosts sets.
- Debug mail no longer includes the environment.
- The README is a short overview; the details moved to `docs/`.
- Status probes (CLI `status` and the dashboard) never send notifications.
  The dashboard skips the initrd checksum while probing; it always runs
  before an unlock.
