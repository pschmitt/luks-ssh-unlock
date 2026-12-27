//! luks-ssh-unlock: unlock LUKS-encrypted hosts by feeding their initrd the
//! passphrase over SSH, after making sure it is the initrd we expect.

mod approval;
mod checksum;
mod console;
mod ctx;
mod daemon;
mod dhcp;
mod elevate;
mod helper;
mod hold;
mod log;
mod notify;
mod probe;
mod process;
mod settings;
mod status;
mod timestamp;
mod tpm;
mod tui;
mod unlock;

use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use anyhow::{Result, bail};
use clap::{CommandFactory, Parser, Subcommand};

use crate::ctx::{Ctx, Exit, Mode};
use crate::log::Logger;
use crate::settings::{GlobalOpts, Settings};

/// Unlock LUKS-encrypted hosts over SSH.
///
/// Watches a host and, whenever it waits in its initrd, verifies that initrd
/// (host keys, optional checksum baseline and signature) and sends it the
/// passphrase. Every option can also be set through the environment variable
/// named in its help.
#[derive(Parser, Debug)]
#[command(
    name = "luks-ssh-unlock",
    version,
    propagate_version = true,
    max_term_width = 100
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Cmd>,

    /// Do not re-run with sudo when root is needed to read keys or
    /// passphrases [env: LUKS_SSH_UNLOCK_NO_SUDO]
    #[arg(long, global = true)]
    no_sudo: bool,

    #[command(flatten)]
    opts: GlobalOpts,
}

/// Seconds between two status checks of a target in the dashboard.
const TUI_REFRESH_SECS: u64 = 30;

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Watch the target and unlock it when it waits in its initrd
    Run,
    /// Show the configuration and what the target is doing, without unlocking
    Status {
        /// Print the report as JSON
        #[arg(long)]
        json: bool,
    },
    /// Put a target on hold: no passphrase is sent to it until it is released
    Hold {
        /// Target name (the NixOS instance name, or the host name)
        target: String,
        /// Why the target is held
        #[arg(long)]
        reason: Option<String>,
        /// Who or what places the hold [default: the invoking user]
        #[arg(long)]
        by: Option<String>,
    },
    /// Lift the hold of a target
    Release {
        /// Target name
        target: String,
    },
    /// List the held targets
    Holds {
        /// Print the holds as JSON
        #[arg(long)]
        json: bool,
    },
    /// Unlock a refused target once anyway: approve the refusal ID that
    /// `approvals` (or the notification) shows. Only the change that was
    /// shown is approved; the SSH host key is still verified
    Approve {
        /// Target name (the NixOS instance name, or the host name)
        target: String,
        /// The refusal id (16 hex digits)
        id: String,
        /// Who approves [default: the invoking user]
        #[arg(long)]
        by: Option<String>,
    },
    /// List the refused unlocks that wait for an approval
    Approvals {
        /// Print them as JSON
        #[arg(long)]
        json: bool,
    },
    /// The forced command of the approvers' SSH account: runs
    /// `approve TARGET ID [BY]` or `approvals` from SSH_ORIGINAL_COMMAND
    #[command(hide = true)]
    ApproveSsh,
    /// Interactive dashboard of all targets (default without any argument)
    #[command(visible_alias = "ui")]
    Tui {
        /// Environment files or directories of targets
        /// [default: /etc/luks-ssh-unlock/*.env, else the current options]
        files: Vec<PathBuf>,
        /// Seconds between two status checks of a target
        #[arg(long, default_value_t = TUI_REFRESH_SECS, value_name = "SECONDS")]
        refresh: u64,
        /// Only show targets whose name or host contains this text
        /// (case-insensitive); `/` changes it in the dashboard
        #[arg(long, value_name = "TEXT")]
        filter: Option<String>,
        /// Show a command's output in a pane below the activity
        /// (repeatable; `c` switches). `{host}` and `{name}` are replaced by
        /// the selected target's host and name. Run with `sh -c` while the target is
        /// selected; the output is streamed.
        /// [default: /etc/luks-ssh-unlock/tui-commands]
        #[arg(long = "extra-command", value_name = "[LABEL=]COMMAND")]
        extra_commands: Vec<String>,
        /// Connect to the selected target's console right away, instead of
        /// waiting for `o` or Enter
        /// [default: whether /etc/luks-ssh-unlock/tui-auto-open-consoles exists]
        #[arg(long)]
        auto_open_consoles: bool,
    },
    /// Connect to a provider's interactive console
    Console {
        #[command(subcommand)]
        provider: ConsoleProvider,
    },
    /// Print shell completions
    Completions { shell: clap_complete::Shell },
    /// Start a one-shot unlock when the target's initrd requests a DHCP lease
    #[command(hide = true)]
    DhcpListener(dhcp::DhcpArgs),
    /// Serve the privileged helper on the connection given as standard input
    /// (started by its systemd socket unit, never by hand)
    #[command(hide = true, subcommand)]
    Helper(HelperCmd),
}

#[derive(Subcommand, Debug)]
enum HelperCmd {
    /// Answer the requests of one connection
    Serve {
        /// What the connection may do: `basic` (list, probe, unlock, place
        /// and list holds) or `admin` (also forced unlock, service start and
        /// stop, and releasing holds)
        #[arg(long, value_enum)]
        policy: HelperPolicy,
        /// The initrd checksum program for configurations that name none
        #[arg(long, value_name = "PATH")]
        checksum_script: Option<PathBuf>,
        // Where holds are kept is the global --holds-dir (never HOLDS_DIR
        // from the environment). A second `holds_dir` here, of another
        // type, made clap panic on every helper connection.
    },
}

#[derive(clap::ValueEnum, Clone, Copy, Debug)]
enum HelperPolicy {
    Basic,
    Admin,
}

#[derive(Subcommand, Debug)]
enum ConsoleProvider {
    /// Open a named text view from a shared console configuration.
    #[command(hide = true)]
    Named {
        name: String,
        #[arg(long)]
        config: PathBuf,
        #[arg(long = "mode")]
        view: console_core::ViewKind,
    },
    /// Connect to an OpenStack serial console
    Openstack(console::OpenstackSerialArgs),
    /// Connect to an Oracle Cloud Infrastructure serial console
    Oci {
        /// Instance display name or OCID
        #[arg(long)]
        instance: String,
        /// RSA private key (defaults to ~/.ssh/id_rsa)
        #[arg(long)]
        identity: Option<PathBuf>,
        /// OCI CLI configuration file
        #[arg(long)]
        config_file: Option<PathBuf>,
        /// OCI CLI defaults file
        #[arg(long)]
        cli_rc_file: Option<PathBuf>,
        /// OCI CLI profile
        #[arg(long)]
        profile: Option<String>,
        /// Compartment for instance name lookup
        #[arg(long)]
        compartment_id: Option<String>,
        /// Keep the console connection after disconnecting
        #[arg(long)]
        keep: bool,
        /// Leave the instance's other console connections alone (by default
        /// they are closed when they stand in the way: OCI allows one)
        #[arg(long)]
        keep_others: bool,
    },
}

fn process_env(key: &str) -> Option<String> {
    std::env::var(key).ok()
}

fn hold_store(opts: &GlobalOpts) -> hold::HoldStore {
    hold::HoldStore::new(hold::dir_from(
        opts.holds_dir.as_deref(),
        process_env("HOLDS_DIR"),
    ))
}

fn approval_store(opts: &GlobalOpts) -> approval::ApprovalStore {
    let dir = opts
        .approvals_dir
        .clone()
        .or_else(|| process_env("APPROVALS_DIR"))
        .filter(|d| !d.trim().is_empty())
        .unwrap_or_else(|| approval::DEFAULT_DIR.into());
    let ttl = opts
        .approval_ttl
        .clone()
        .or_else(|| process_env("APPROVAL_TTL"))
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|s| (60..=86_400).contains(s))
        .map_or(approval::DEFAULT_TTL, std::time::Duration::from_secs);
    approval::ApprovalStore::new(dir, ttl)
}

fn context(opts: &GlobalOpts, mode: Mode) -> Result<Ctx> {
    let settings = Settings::resolve(opts, &process_env).map_err(|e| Exit(2, format!("{e:#}")))?;
    let log = Logger::stderr(settings.debug);
    if settings.passphrase.is_some() && opts.luks_passphrase.is_some() {
        log.warn(
            "Passing the LUKS passphrase on the command line exposes it to other users (ps, /proc/*/cmdline) and shell history; use --luks-passphrase-file instead",
        );
    }
    Ctx::new(settings, log, mode)
}

fn real_main() -> Result<bool> {
    let cli = Cli::parse();
    if matches!(cli.command, Some(Cmd::Console { .. } | Cmd::Helper(_))) {
        elevate::forbid();
    }
    // No argument at all opens the dashboard; options alone keep meaning
    // `run`, as they did before commands existed.
    let command = match cli.command {
        Some(command) => command,
        None if std::env::args_os().len() <= 1 => Cmd::Tui {
            files: Vec::new(),
            refresh: TUI_REFRESH_SECS,
            filter: None,
            extra_commands: Vec::new(),
            auto_open_consoles: false,
        },
        None => Cmd::Run,
    };
    match command {
        Cmd::Run => {
            let mut ctx = context(&cli.opts, Mode::Run)?;
            if ctx.s.force && !ctx.s.once {
                bail!(Exit(2, "--force can only be used with --once".into()));
            }
            if ctx.s.once {
                ctx.run_once()
            } else {
                ctx.run_forever().map(|()| true)
            }
        }
        Cmd::Hold { target, reason, by } => {
            elevate::forbid();
            let store = hold_store(&cli.opts);
            hold::cli::hold(&store, &target, reason.as_deref(), by.as_deref())
        }
        Cmd::Release { target } => {
            elevate::forbid();
            hold::cli::release(&hold_store(&cli.opts), &target)
        }
        Cmd::Holds { json } => {
            elevate::forbid();
            hold::cli::list(&hold_store(&cli.opts), json)
        }
        Cmd::Approve { target, id, by } => {
            elevate::forbid();
            let by = by.map_or_else(hold::default_author, |b| {
                hold::display_safe(&b, hold::MAX_BY)
            });
            approval::cli::approve(&approval_store(&cli.opts), &target, &id, &by)
        }
        Cmd::Approvals { json } => {
            elevate::forbid();
            approval::cli::list(&approval_store(&cli.opts), json)
        }
        Cmd::ApproveSsh => {
            elevate::forbid();
            let line = process_env("SSH_ORIGINAL_COMMAND").unwrap_or_default();
            let user = process_env("USER").unwrap_or_else(|| "?".into());
            approval::cli::ssh(&approval_store(&cli.opts), &line, &user)
        }
        Cmd::Status { json } => {
            let mut ctx = context(&cli.opts, Mode::Status)?;
            ctx.force = false;
            let report = ctx.status(true)?;
            if json {
                let mut out = std::io::stdout().lock();
                serde_json::to_writer_pretty(&mut out, &report)?;
                writeln!(out)?;
            } else {
                status::print_text(&report);
            }
            Ok(report.ok())
        }
        Cmd::Tui {
            files,
            refresh,
            filter,
            extra_commands,
            auto_open_consoles,
        } => {
            // The dashboard and the consoles it starts act as the invoking
            // user, with that user's keys and environment: root is neither
            // wanted nor accepted, and what needs it goes to the helper.
            elevate::forbid();
            if elevate::is_root() {
                bail!(Exit(
                    2,
                    "the dashboard must not run as root: run it as your own user, with the privileged helper enabled for the targets whose configuration is protected".into()
                ));
            }
            let mut sources = tui::discover(&files)?;
            if sources.is_empty()
                && (cli.opts.host.is_some() || process_env("SSH_HOSTNAME").is_some())
            {
                let name = cli
                    .opts
                    .host
                    .clone()
                    .or_else(|| process_env("SSH_HOSTNAME"))
                    .unwrap_or_default();
                sources.push(tui::Source {
                    name,
                    env: None,
                    extras: Vec::new(),
                    privileged: tui::Privileged::Never,
                    default_view: None,
                });
            }
            let extras = if extra_commands.is_empty() {
                tui::default_extras()
            } else {
                extra_commands
                    .iter()
                    .map(|s| tui::ExtraCmd::parse(s))
                    .collect()
            };
            tui::run(
                sources,
                &cli.opts,
                Duration::from_secs(refresh.max(5)),
                extras,
                filter.unwrap_or_default(),
                auto_open_consoles || tui::default_auto_open(),
            )?;
            Ok(true)
        }
        Cmd::Console {
            provider: ConsoleProvider::Named { name, config, view },
        } => {
            let code = console::run_named(&config, &name, view)?;
            if code != 0 {
                bail!(Exit(code, "Console ended unsuccessfully".into()));
            }
            Ok(true)
        }
        Cmd::Console {
            provider:
                ConsoleProvider::Oci {
                    instance,
                    identity,
                    config_file,
                    cli_rc_file,
                    profile,
                    compartment_id,
                    keep,
                    keep_others,
                },
        } => {
            // A restart from the dashboard (Ctrl+R) always makes room.
            let forced = console::force_close_others();
            let code = console_core::oci::run(&console_core::oci::Options {
                instance,
                identity,
                config_file,
                cli_rc_file,
                profile,
                compartment_id,
                keep,
                keep_others: keep_others && !forced,
                ..Default::default()
            })?;
            if code != 0 {
                bail!(Exit(code, "OCI console ended unsuccessfully".into()));
            }
            Ok(true)
        }
        Cmd::Console {
            provider: ConsoleProvider::Openstack(args),
        } => {
            let code = console::run_openstack_serial(&args)?;
            if code != 0 {
                bail!(Exit(code, "OpenStack console ended unsuccessfully".into()));
            }
            Ok(true)
        }
        Cmd::Completions { shell } => {
            clap_complete::generate(
                shell,
                &mut Cli::command(),
                "luks-ssh-unlock",
                &mut std::io::stdout(),
            );
            Ok(true)
        }
        Cmd::Helper(HelperCmd::Serve {
            policy,
            checksum_script,
        }) => {
            let holds_dir = cli
                .opts
                .holds_dir
                .as_deref()
                .map_or_else(|| PathBuf::from(hold::DEFAULT_DIR), PathBuf::from);
            let policy = match policy {
                HelperPolicy::Basic => helper::Policy::default(),
                HelperPolicy::Admin => helper::Policy {
                    allow_force: true,
                    allow_service: true,
                    allow_release: true,
                },
            };
            helper::server::run_stdio(policy, checksum_script, holds_dir)
                .map_err(|e| Exit(1, format!("helper: {e}")))?;
            Ok(true)
        }
        Cmd::DhcpListener(args) => {
            let port = match cli.opts.port.as_deref().map(str::parse::<u16>) {
                None => 22,
                Some(Ok(p)) => p,
                Some(Err(e)) => bail!(Exit(2, format!("--ssh-port: {e}"))),
            };
            dhcp::run(args, port, Logger::stderr(cli.opts.debug))?;
            Ok(true)
        }
    }
}

fn main() -> ExitCode {
    match real_main() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(e) => {
            let needs_root = elevate::needs_root(&e);
            if needs_root {
                // Only returns without a terminal, with --no-sudo, or when
                // sudo cannot be run.
                elevate::reexec();
            }
            let code = if let Some(Exit(code, msg)) = e.downcast_ref::<Exit>() {
                eprintln!("luks-ssh-unlock: {msg}");
                *code as u8
            } else {
                eprintln!("luks-ssh-unlock: {e:#}");
                1
            };
            if needs_root {
                eprintln!("luks-ssh-unlock: hint: run as root, for example with sudo");
            }
            ExitCode::from(code)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_is_consistent() {
        Cli::command().debug_assert();
    }

    /// The command line the helper units run (nix/helper.nix).
    #[test]
    fn helper_serve_invocation_parses() {
        let cli = Cli::try_parse_from([
            "luks-ssh-unlock",
            "helper",
            "serve",
            "--policy",
            "basic",
            "--holds-dir",
            "/var/lib/luks-ssh-unlock/holds",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Some(Cmd::Helper(HelperCmd::Serve { .. }))
        ));
        assert_eq!(
            cli.opts.holds_dir.as_deref(),
            Some("/var/lib/luks-ssh-unlock/holds")
        );
    }

    #[test]
    fn oci_console_invocation_parses() {
        let cli = Cli::try_parse_from([
            "luks-ssh-unlock",
            "console",
            "oci",
            "--instance",
            "example",
            "--identity",
            "/home/user/.ssh/id_rsa",
            "--profile",
            "DEFAULT",
            "--keep",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Some(Cmd::Console {
                provider: ConsoleProvider::Oci { keep: true, .. }
            })
        ));
    }

    #[test]
    fn openstack_console_invocation_parses() {
        let cli = Cli::try_parse_from([
            "luks-ssh-unlock",
            "console",
            "openstack",
            "--server",
            "example",
            "--cloud",
            "example-cloud",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Some(Cmd::Console {
                provider: ConsoleProvider::Openstack(_)
            })
        ));
    }

    #[test]
    fn no_arguments_parse_without_a_command() {
        // main() turns that into the dashboard.
        let cli = Cli::try_parse_from(["luks-ssh-unlock"]).unwrap();
        assert!(cli.command.is_none());
    }

    #[test]
    fn legacy_invocations_parse() {
        for argv in [
            vec!["luks-ssh-unlock", "run", "--once", "-f"],
            vec!["luks-ssh-unlock", "--once", "run"],
            vec![
                "luks-ssh-unlock",
                "-H",
                "h",
                "-u",
                "root",
                "-J",
                "jump",
                "--jport",
                "22",
                "-t",
                "systemd",
            ],
            vec![
                "luks-ssh-unlock",
                "status",
                "--hc-host",
                "x",
                "--rcmd",
                "true",
            ],
            vec![
                "luks-ssh-unlock",
                "--sleep-interval",
                "5",
                "--event-file",
                "/tmp/e",
                "--tag",
                "t",
            ],
        ] {
            Cli::try_parse_from(&argv).unwrap_or_else(|e| panic!("{argv:?}: {e}"));
        }
    }
}
