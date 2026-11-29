//! Typed configuration for a target's console.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use console_core::config::{Entry, Target, ViewKind};
use console_core::endpoint::OpenStackConsole;
use serde::Deserialize;

use crate::tui::ExtraCmd;

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
enum Console {
    Command {
        parameters: CommandParameters,
    },
    Oci {
        parameters: OciParameters,
    },
    Openstack {
        parameters: OpenstackSerialParameters,
    },
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CommandParameters {
    command: String,
    #[serde(default)]
    interactive: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct OciParameters {
    instance: Option<String>,
    identity: Option<String>,
    config_file: Option<String>,
    cli_rc_file: Option<String>,
    profile: Option<String>,
    compartment_id: Option<String>,
    #[serde(default)]
    keep: bool,
    /// Close the instance's other console connections when they stand in the
    /// way (OCI allows one per instance). On unless set to false.
    close_others: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct OpenstackSerialParameters {
    /// Server name or ID; the target's name when absent.
    server: Option<String>,
    cloud: Option<String>,
    clouds_file: Option<String>,
    ca_file: Option<String>,
    #[serde(default)]
    allow_insecure: bool,
    openstack_bin: Option<String>,
    /// `serial`, `log` (the polled console log) or `auto` (the serial console,
    /// the log when it is not available; the default).
    mode: Option<LogMode>,
}

/// What an OpenStack console view shows.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum LogMode {
    /// The serial console, else the console log.
    #[default]
    Auto,
    /// The serial console only.
    Serial,
    /// The console log only, polled.
    Log,
}

/// A sidecar's optional top-level `"default": true` (show this view first),
/// taken out so that the strict typed parsing below never sees it.
fn take_default(data: &[u8]) -> Result<(Vec<u8>, bool)> {
    let Ok(serde_json::Value::Object(mut map)) = serde_json::from_slice(data) else {
        // Not an object: let the typed parser say what is wrong.
        return Ok((data.to_vec(), false));
    };
    let default = match map.remove("default") {
        None => false,
        Some(serde_json::Value::Bool(b)) => b,
        Some(_) => bail!("\"default\" must be true or false"),
    };
    Ok((serde_json::to_vec(&map)?, default))
}

/// A view read from a sidecar, and whether it is the target's default view.
pub type Sidecar = Option<(ExtraCmd, bool)>;

pub fn read(path: &Path, target: &str) -> Result<Sidecar> {
    let data = match std::fs::read(path) {
        Ok(data) => data,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("cannot read {}", path.display())),
    };
    let (data, default) = take_default(&data)
        .with_context(|| format!("invalid console configuration in {}", path.display()))?;
    let config: Console = serde_json::from_slice(&data)
        .with_context(|| format!("invalid console configuration in {}", path.display()))?;
    let (command, interactive) = match config {
        Console::Command { parameters } => (parameters.command, parameters.interactive),
        Console::Oci { parameters } => {
            let binary = std::env::current_exe().context("cannot find the LSU executable")?;
            let mut args = vec![
                binary.to_string_lossy().into_owned(),
                "console".into(),
                "oci".into(),
                "--instance".into(),
                parameters.instance.unwrap_or_else(|| target.to_string()),
            ];
            for (flag, value) in [
                ("--identity", parameters.identity),
                ("--config-file", parameters.config_file),
                ("--cli-rc-file", parameters.cli_rc_file),
                ("--profile", parameters.profile),
                ("--compartment-id", parameters.compartment_id),
            ] {
                if let Some(value) = value {
                    args.extend([flag.to_string(), value]);
                }
            }
            if parameters.keep {
                args.push("--keep".into());
            }
            if parameters.close_others == Some(false) {
                args.push("--keep-others".into());
            }
            (
                args.iter()
                    .map(|s| {
                        crate::process::shell_quote(s)
                            .replace("{host}", "{'\"\"'host}")
                            .replace("{name}", "{'\"\"'name}")
                    })
                    .collect::<Vec<_>>()
                    .join(" "),
                true,
            )
        }
        Console::Openstack { parameters } => {
            let console = OpenStackConsole::from_parameters(
                parameters.server.unwrap_or_else(|| target.to_string()),
                parameters.cloud,
                parameters.clouds_file,
                parameters.ca_file,
                parameters.allow_insecure,
                parameters.openstack_bin,
            )?;
            let binary = std::env::current_exe().context("cannot find the LSU executable")?;
            let mut args = vec![
                binary.to_string_lossy().into_owned(),
                "console".into(),
                "openstack".into(),
                "--server".into(),
                console.server.clone(),
            ];
            for (flag, value) in [
                ("--cloud", console.cloud.clone()),
                (
                    "--clouds-file",
                    console
                        .clouds_file
                        .as_ref()
                        .map(|p| p.to_string_lossy().into_owned()),
                ),
                (
                    "--ca-file",
                    console
                        .ca_file
                        .as_ref()
                        .map(|p| p.to_string_lossy().into_owned()),
                ),
                (
                    "--openstack-bin",
                    console
                        .openstack_bin
                        .as_ref()
                        .map(|p| p.to_string_lossy().into_owned()),
                ),
            ] {
                if let Some(value) = value {
                    args.extend([flag.to_string(), value]);
                }
            }
            if console.allow_insecure {
                args.push("--allow-insecure".into());
            }
            match parameters.mode.unwrap_or_default() {
                LogMode::Auto => {}
                LogMode::Serial => args.extend(["--mode".into(), "serial".into()]),
                LogMode::Log => args.extend(["--mode".into(), "log".into()]),
            }
            (
                args.iter()
                    .map(|s| {
                        crate::process::shell_quote(s)
                            .replace("{host}", "{'\"\"'host}")
                            .replace("{name}", "{'\"\"'name}")
                    })
                    .collect::<Vec<_>>()
                    .join(" "),
                true,
            )
        }
    };
    if command.trim().is_empty() {
        bail!("console command cannot be empty");
    }
    Ok(Some((
        ExtraCmd {
            label: "console".into(),
            command,
            interactive,
            vnc: None,
        },
        default,
    )))
}

/// Label of the VNC pane in the dashboard.
pub const VNC_LABEL: &str = "vnc";
/// Text standing in for the command of a VNC pane: it runs no command.
pub const VNC_COMMAND: &str = "(built-in VNC viewer)";
/// Translate the legacy JSON sidecar to the shared entry format. Keep the
/// wrapper and the camelCase spellings for existing installations.
pub fn read_vnc(path: &Path, target: &str) -> Result<Sidecar> {
    let data = match std::fs::read(path) {
        Ok(data) => data,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("cannot read {}", path.display())),
    };
    let parse = || -> Result<_> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct SidecarFile {
            #[serde(rename = "type")]
            kind: console_core::Kind,
            parameters: serde_json::Map<String, serde_json::Value>,
            #[serde(default)]
            default: bool,
        }
        let SidecarFile {
            kind,
            parameters,
            default,
        } = serde_json::from_slice(&data).map_err(|_| anyhow::anyhow!("invalid sidecar fields"))?;
        let fields = [
            ("allowRemote", "allow_remote"),
            ("passwordFile", "password_file"),
            ("viewOnly", "view_only"),
            ("resizeRemote", "resize_remote"),
            ("cloudsFile", "clouds_file"),
            ("caFile", "ca_file"),
            ("allowInsecure", "allow_insecure"),
            ("openstackBin", "openstack_bin"),
            ("configFile", "config_file"),
            ("cliRcFile", "cli_rc_file"),
            ("compartmentId", "compartment_id"),
            ("closeOthers", "close_others"),
            ("user", "username"),
            ("tlsFingerprint", "tls_fingerprint"),
            ("switchOutput", "switch_output"),
            ("switchInput", "switch_input"),
        ];
        let mut settings = serde_json::Map::new();
        for (key, value) in parameters {
            let key = fields
                .iter()
                .find_map(|(old, new)| (*old == key).then_some(*new))
                .unwrap_or(&key);
            if settings.insert(key.to_string(), value).is_some() {
                bail!("duplicate sidecar field");
            }
        }
        if settings.contains_key("type") || settings.contains_key("views") {
            bail!("type and views are fixed by the graphical sidecar");
        }
        let mut entry: Entry = serde_json::from_value(settings.into())
            .map_err(|_| anyhow::anyhow!("invalid graphical console parameters"))?;
        entry.kind = Some(kind);
        entry.views = Some(vec![ViewKind::Vnc]);
        let console = entry.resolve(target, &Entry::default())?;
        let Target::Vnc(endpoint) = console
            .views
            .into_iter()
            .next()
            .context("no graphical view")?
            .target
        else {
            bail!("expected a graphical console");
        };
        Ok(Some((graphical(endpoint), default)))
    };
    parse().with_context(|| format!("invalid VNC configuration in {}", path.display()))
}

fn graphical(endpoint: console_core::VncEndpoint) -> ExtraCmd {
    ExtraCmd {
        label: VNC_LABEL.into(),
        command: VNC_COMMAND.into(),
        interactive: false,
        vnc: Some(endpoint),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NamedSidecar {
    name: String,
    config: PathBuf,
    default: Option<String>,
}

pub fn read_named(path: &Path) -> Result<Vec<(ExtraCmd, bool)>> {
    let data = match std::fs::read(path) {
        Ok(data) => data,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e).with_context(|| format!("cannot read {}", path.display())),
    };
    let reference: NamedSidecar = serde_json::from_slice(&data)
        .with_context(|| format!("invalid console reference in {}", path.display()))?;
    let config = console_core::Config::load(Some(&reference.config))?;
    let console = config.console(&reference.name)?;
    let binary = std::env::current_exe().context("cannot find the LSU executable")?;
    let preferred_view = console
        .views
        .iter()
        .find(|view| match reference.default.as_deref() {
            Some("console" | "vnc") => view.kind.graphical(),
            Some("serialConsole") => !view.kind.graphical(),
            _ => true,
        })
        .map(|view| view.kind);
    let more_text_views = console.views.iter().filter(|v| !v.kind.graphical()).count() > 1;
    Ok(console
        .views
        .into_iter()
        .map(|view| {
            let preferred = preferred_view == Some(view.kind);
            let extra = match view.target {
                Target::Vnc(endpoint) => graphical(endpoint),
                _ => ExtraCmd {
                    label: if more_text_views {
                        view.kind.as_str().into()
                    } else {
                        "console".into()
                    },
                    command: command_line(&[
                        binary.to_string_lossy().as_ref(),
                        "console",
                        "named",
                        "--config",
                        reference.config.to_string_lossy().as_ref(),
                        "--view",
                        view.kind.as_str(),
                        &reference.name,
                    ]),
                    interactive: true,
                    vnc: None,
                },
            };
            (extra, preferred)
        })
        .collect())
}

fn command_line(args: &[&str]) -> String {
    args.iter()
        .map(|s| {
            crate::process::shell_quote(s)
                .replace("{host}", "{'\"\"'host}")
                .replace("{name}", "{'\"\"'name}")
        })
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn run_named(path: &Path, name: &str, view: ViewKind) -> Result<i32> {
    let config = console_core::Config::load(Some(path))?;
    let console = config.console(name)?;
    match &console.view(Some(view))?.target {
        Target::OpenstackSerial { console: os, mode } => {
            console_core::serial::run_openstack(os, *mode, console.read_only)
        }
        Target::OciSerial(opts) if !console.read_only => {
            let mut opts = opts.clone();
            opts.keep_others &= !force_close_others();
            console_core::oci::run(&opts)
        }
        Target::Command(command) if !console.read_only => {
            let status = std::process::Command::new("sh")
                .args(["-c", command])
                .status()?;
            Ok(status.code().unwrap_or(1))
        }
        Target::Vnc(_) => bail!("open graphical views in the dashboard"),
        _ => bail!("this text console cannot be opened read-only"),
    }
}

pub fn force_close_others() -> bool {
    std::env::var_os("LUKS_SSH_UNLOCK_OCI_CLOSE_OTHERS").is_some_and(|v| v == "1")
}

/// `console openstack`: the serial console of an OpenStack server on this
/// terminal. The dashboard runs it in an interactive pane, like the OCI one.
#[derive(clap::Args, Debug)]
pub struct OpenstackSerialArgs {
    /// Server name or ID
    #[arg(long)]
    pub server: String,
    /// Entry of clouds.yaml (the OS_* variables apply otherwise)
    #[arg(long)]
    pub cloud: Option<String>,
    /// clouds.yaml to use (sets OS_CLIENT_CONFIG_FILE for the client)
    #[arg(long)]
    pub clouds_file: Option<PathBuf>,
    /// Extra PEM CA certificates for the console proxy
    #[arg(long)]
    pub ca_file: Option<PathBuf>,
    /// Accept a plain ws:// console proxy that is not on loopback
    #[arg(long)]
    pub allow_insecure: bool,
    /// The openstack client to run [default: openstack from PATH]
    #[arg(long)]
    pub openstack_bin: Option<PathBuf>,
    /// The serial console, the polled console log, or the serial console and
    /// the log when there is none
    #[arg(long, value_enum, default_value_t = LogMode::Auto)]
    pub mode: LogMode,
}

pub fn run_openstack_serial(args: &OpenstackSerialArgs) -> Result<i32> {
    let path = |p: &Option<PathBuf>| p.as_ref().map(|p| p.to_string_lossy().into_owned());
    let console = OpenStackConsole::from_parameters(
        args.server.clone(),
        args.cloud.clone(),
        path(&args.clouds_file),
        path(&args.ca_file),
        args.allow_insecure,
        path(&args.openstack_bin),
    )?;
    let mode = match args.mode {
        LogMode::Auto => console_core::serial::LogMode::Auto,
        LogMode::Serial => console_core::serial::LogMode::Serial,
        LogMode::Log => console_core::serial::LogMode::Log,
    };
    console_core::serial::run_openstack(&console, mode, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn named_consoles_use_shared_settings_and_respect_the_default_view() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("console.toml");
        let sidecar = dir.path().join("console-name.json");
        std::fs::write(
            &config,
            r#"
[consoles.web]
type = "openstack"
views = ["vnc", "log", "serial"]
"#,
        )
        .unwrap();
        std::fs::write(
            &sidecar,
            serde_json::to_vec(&serde_json::json!({
                "name": "web",
                "config": config,
                "default": "serialConsole"
            }))
            .unwrap(),
        )
        .unwrap();
        let views = read_named(&sidecar).unwrap();
        assert_eq!(views.len(), 3);
        assert!(views[0].0.vnc.is_some());
        assert!(views[1].0.interactive && views[1].1);
        assert!(!views[0].1 && !views[2].1);
    }

    #[test]
    fn absent_configuration_preserves_legacy_commands() {
        let dir = tempfile::tempdir().unwrap();
        assert!(
            read(&dir.path().join("missing.console.json"), "target")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn command_configuration_and_validation() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("target.console.json");
        std::fs::write(
            &path,
            r#"{"type":"command","parameters":{"command":"printf hello","interactive":true}}"#,
        )
        .unwrap();
        let command = read(&path, "target").unwrap().unwrap().0;
        assert_eq!(command.label, "console");
        assert_eq!(command.command, "printf hello");
        assert!(command.interactive);
        std::fs::write(&path, r#"{"type":"command","parameters":{"command":" "}}"#).unwrap();
        assert!(read(&path, "target").is_err());
        std::fs::write(
            &path,
            r#"{"type":"command","parameters":{"command":"true","typo":true}}"#,
        )
        .unwrap();
        assert!(read(&path, "target").is_err());
    }

    #[test]
    fn oci_configuration_builds_interactive_command() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("target.console.json");
        std::fs::write(&path, r#"{"type":"oci","parameters":{"identity":"/path with spaces/key","profile":"profile","keep":true}}"#).unwrap();
        let command = read(&path, "target").unwrap().unwrap().0;
        assert!(command.interactive);
        assert!(command.command.contains("--instance"));
        assert!(command.command.contains("target"));
        assert!(command.command.contains("'/path with spaces/key'"));
        assert!(command.command.contains("--profile"));
        assert!(command.command.contains("--keep"));
        assert!(
            !command.command.contains("--keep-others"),
            "closing others is the default"
        );
        std::fs::write(
            &path,
            r#"{"type":"oci","parameters":{"closeOthers":false}}"#,
        )
        .unwrap();
        let command = read(&path, "target").unwrap().unwrap().0;
        assert!(command.command.contains("--keep-others"));
        std::fs::write(
            &path,
            r#"{"type":"oci","parameters":{"instance":"{name}","profile":"{host}"}}"#,
        )
        .unwrap();
        let command = read(&path, "target").unwrap().unwrap().0;
        assert!(!command.command.contains("{name}"));
        assert!(!command.command.contains("{host}"));
    }

    #[test]
    fn openstack_serial_console_builds_an_interactive_command() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("target.console.json");
        std::fs::write(
            &path,
            r#"{"type":"openstack","parameters":{"cloud":"prod","caFile":"/path with spaces/ca.pem","allowInsecure":true}}"#,
        )
        .unwrap();
        let c = read(&path, "web").unwrap().unwrap().0;
        assert!(c.interactive && c.vnc.is_none());
        for needle in [
            "console openstack",
            "--server web",
            "--cloud prod",
            "'/path with spaces/ca.pem'",
            "--allow-insecure",
        ] {
            assert!(c.command.contains(needle), "{needle} in {}", c.command);
        }
        // Placeholders in values are not expanded by the dashboard.
        std::fs::write(
            &path,
            r#"{"type":"openstack","parameters":{"server":"{name}","cloud":"{host}"}}"#,
        )
        .unwrap();
        let c = read(&path, "web").unwrap().unwrap().0;
        assert!(!c.command.contains("{name}") && !c.command.contains("{host}"));
        std::fs::write(
            &path,
            r#"{"type":"openstack","parameters":{"server":"-x"}}"#,
        )
        .unwrap();
        assert!(read(&path, "web").is_err());
        std::fs::write(&path, r#"{"type":"openstack","parameters":{"typo":1}}"#).unwrap();
        assert!(read(&path, "web").is_err());
    }

    #[test]
    fn a_sidecar_can_mark_its_view_as_the_default() {
        let dir = tempfile::tempdir().unwrap();
        let vnc = dir.path().join("t.vnc.json");
        std::fs::write(&vnc, r#"{"type":"vnc","parameters":{}}"#).unwrap();
        assert!(!read_vnc(&vnc, "t").unwrap().unwrap().1);
        std::fs::write(&vnc, r#"{"default":true,"type":"vnc","parameters":{}}"#).unwrap();
        let (cmd, default) = read_vnc(&vnc, "t").unwrap().unwrap();
        assert!(default && cmd.vnc.is_some());
        std::fs::write(&vnc, r#"{"default":"yes","type":"vnc","parameters":{}}"#).unwrap();
        assert!(read_vnc(&vnc, "t").is_err());
        let console = dir.path().join("t.console.json");
        std::fs::write(
            &console,
            r#"{"type":"command","default":true,"parameters":{"command":"echo"}}"#,
        )
        .unwrap();
        assert!(read(&console, "t").unwrap().unwrap().1);
        // Anything else unknown is still refused.
        std::fs::write(&vnc, r#"{"type":"vnc","dflt":true,"parameters":{}}"#).unwrap();
        assert!(read_vnc(&vnc, "t").is_err());
    }
}
