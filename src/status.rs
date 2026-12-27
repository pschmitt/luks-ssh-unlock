//! `status`: what is configured and what the target is doing right now,
//! without sending anything. Shared by the CLI (text or JSON) and the TUI.

use std::fs;
use std::io::IsTerminal;
use std::time::Instant;

use anyhow::Result;
use jiff::Timestamp;
use serde::Serialize;

use crate::checksum::ChecksumResult;
use crate::ctx::Ctx;
use crate::probe::InitrdProbe;
use crate::settings::KnownHostsKind;
use crate::tpm::TpmResult;

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "kebab-case", tag = "state", content = "detail")]
pub enum TargetState {
    /// Booted and unlocked.
    Unlocked(String),
    /// Waiting in its initrd; the detail says whether it may be unlocked.
    Initrd(String),
    /// SSH answers but it is not the initrd.
    NotInitrd,
    /// The initrd SSH login failed.
    SshFailed(String),
    /// Nothing answers.
    Unreachable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Warn,
    Error,
}

#[derive(Clone, Debug, Serialize)]
pub struct Note {
    pub severity: Severity,
    pub text: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct Report {
    pub hostname: String,
    pub route: String,
    pub luks_type: &'static str,
    pub healthcheck: Option<String>,
    pub checksum_file: Option<String>,
    pub signature_required: bool,
    pub tpm_pcr_file: Option<String>,
    /// The TPM PCR gate, not the checksum, is why this is not unlockable.
    #[serde(skip)]
    pub tpm_failed: bool,
    pub host_keys_pinned: bool,
    #[serde(serialize_with = "crate::timestamp::serialize_optional")]
    pub baseline_refreshed: Option<Timestamp>,
    pub uptime: Option<String>,
    pub remote_baseline_date: Option<String>,
    /// The same date as a time, when it could be read.
    #[serde(serialize_with = "crate::timestamp::serialize_optional")]
    pub remote_baseline_at: Option<Timestamp>,
    pub state: TargetState,
    /// The initrd would be unlocked by `run` right now.
    pub unlockable: bool,
    pub notes: Vec<Note>,
    #[serde(serialize_with = "crate::timestamp::serialize")]
    pub checked_at: Timestamp,
    pub duration_ms: u128,
}

impl Report {
    pub fn ok(&self) -> bool {
        matches!(self.state, TargetState::Unlocked(_)) || self.unlockable
    }
}

fn parse_date(text: &str) -> Option<Timestamp> {
    Timestamp::strptime("%Y-%m-%d %H:%M:%S%.f %z", text.trim()).ok()
}

fn format_date(text: &str) -> String {
    parse_date(text).map_or_else(|| text.to_string(), |d| format_time(&d))
}

/// A time as the details show it.
pub fn format_time(d: &Timestamp) -> String {
    crate::timestamp::local(*d)
        .strftime("%d %b %Y, %H:%M:%S %:z")
        .to_string()
}

const UPTIME_UNITS: [(&str, u64); 6] = [
    ("year", 365 * 86400),
    ("week", 7 * 86400),
    ("day", 86400),
    ("hour", 3600),
    ("minute", 60),
    ("second", 1),
];

/// The seconds in what `uptime -p` prints (`up 2 weeks, 3 days, 4 minutes`).
pub fn uptime_seconds(text: &str) -> Option<u64> {
    let rest = text.trim().strip_prefix("up")?.trim();
    if rest.is_empty() {
        return None;
    }
    let mut total = 0u64;
    for part in rest.split(',') {
        let mut words = part.split_whitespace();
        let n: u64 = words.next()?.parse().ok()?;
        let unit = words.next()?.trim_end_matches('s');
        let (_, secs) = UPTIME_UNITS.iter().find(|(name, _)| *name == unit)?;
        total = total.checked_add(n.checked_mul(*secs)?)?;
    }
    Some(total)
}

/// Seconds the way `uptime -p` says them (minutes are its finest unit).
pub fn format_uptime(secs: u64) -> String {
    let mut left = secs;
    let mut parts = Vec::new();
    for (name, unit) in &UPTIME_UNITS[..5] {
        let n = left / unit;
        left %= unit;
        if n > 0 {
            parts.push(format!("{n} {name}{}", if n == 1 { "" } else { "s" }));
        }
    }
    if parts.is_empty() {
        "up 0 minutes".into()
    } else {
        format!("up {}", parts.join(", "))
    }
}

impl Ctx {
    /// Probe the target. With VERIFY, a target in its initrd also gets its
    /// checksum verified (it uploads and runs the measurer, so the TUI skips it).
    pub fn status(&mut self, verify: bool) -> Result<Report> {
        let started = Instant::now();
        self.start_check();
        self.pin_connect_address()?;
        let s = &self.s;
        let mut notes = Vec::new();
        let mut note = |severity, text: String| notes.push(Note { severity, text });

        let healthcheck = match (&s.healthcheck.port, &s.healthcheck.command) {
            (Some(p), Some(c)) => Some(format!("port {p} or `{c}`")),
            (Some(p), None) => Some(format!("port {p}")),
            (None, Some(c)) => Some(format!("`{c}`")),
            (None, None) => None,
        };
        let baseline_refreshed = s
            .initrd
            .file
            .as_ref()
            .and_then(|f| fs::metadata(f).ok())
            .and_then(|m| m.modified().ok())
            .and_then(|time| Timestamp::try_from(time).ok());

        let mut report = Report {
            hostname: s.hostname.clone(),
            route: s.route(),
            luks_type: s.luks_type.as_str(),
            healthcheck,
            checksum_file: s.initrd.file.as_ref().map(|f| f.display().to_string()),
            signature_required: s.initrd.require_signature,
            tpm_pcr_file: s
                .initrd
                .tpm_pcr_file
                .as_ref()
                .map(|f| f.display().to_string()),
            tpm_failed: false,
            host_keys_pinned: s.has_regular_host_keys() && s.has_initrd_host_keys(),
            baseline_refreshed,
            uptime: None,
            remote_baseline_date: None,
            remote_baseline_at: None,
            state: TargetState::Unreachable,
            unlockable: false,
            notes: Vec::new(),
            checked_at: Timestamp::now(),
            duration_ms: 0,
        };
        if !report.host_keys_pinned {
            note(
                Severity::Warn,
                "host keys are not pinned for both the booted system and the initrd".into(),
            );
        }
        if s.initrd.file.is_none() {
            note(
                Severity::Warn,
                "initrd checksum validation is not configured".into(),
            );
        }

        let booted = self.healthcheck()?;
        if booted {
            let kind = if s.healthcheck.port.is_some() {
                KnownHostsKind::Default
            } else {
                s.healthcheck.known_hosts
            };
            (report.uptime, report.remote_baseline_date) = self.remote_metadata(kind)?;
            // The command itself is shown once, in the "Healthcheck" row.
            report.state = TargetState::Unlocked("healthcheck passed".into());
        } else {
            if s.healthcheck.port.is_none() && s.healthcheck.command.is_none() {
                note(
                    Severity::Warn,
                    "no healthcheck configured: a booted host cannot be told apart".into(),
                );
            }
            report.state = match self.is_initrd()? {
                InitrdProbe::Yes => {
                    (report.uptime, report.remote_baseline_date) =
                        self.remote_metadata(KnownHostsKind::Initrd)?;
                    let result = if verify || self.s.initrd.file.is_none() {
                        self.check_initrd_checksum()?
                    } else {
                        ChecksumResult::Skipped
                    };
                    // The PCR gate runs only on a verifying probe (it uploads
                    // the measurer, like the checksum check does), and only
                    // where the unlock would get to it: after a checksum
                    // that passed or is not configured.
                    let tpm = match result {
                        ChecksumResult::Passed | ChecksumResult::NotConfigured if verify => {
                            self.check_tpm_pcrs()?
                        }
                        _ if self.s.initrd.tpm_pcr_file.is_some() => TpmResult::Skipped,
                        _ => TpmResult::NotConfigured,
                    };
                    let tpm = match tpm {
                        TpmResult::Differs { reason, .. } => TpmResult::Failed(reason),
                        t => t,
                    };
                    if let TpmResult::Failed(reason) = &tpm {
                        note(Severity::Error, reason.clone());
                        report.tpm_failed = true;
                        TargetState::Initrd(format!("refusing to unlock: {reason}"))
                    } else {
                        match result {
                            ChecksumResult::Skipped => {
                                report.unlockable = true;
                                TargetState::Initrd(
                                "waiting for its passphrase (checksum is verified before unlocking)".into(),
                            )
                            }
                            ChecksumResult::Passed => {
                                report.unlockable = true;
                                TargetState::Initrd(
                                    if tpm == TpmResult::Passed {
                                        "checksum, signature and TPM PCRs verified"
                                    } else {
                                        "checksum and signature verified"
                                    }
                                    .into(),
                                )
                            }
                            ChecksumResult::NotConfigured => {
                                report.unlockable = true;
                                TargetState::Initrd(
                                    if tpm == TpmResult::Passed {
                                        "waiting for its passphrase (TPM PCRs verified, initrd not)"
                                    } else {
                                        "waiting for its passphrase (not verified)"
                                    }
                                    .into(),
                                )
                            }
                            ChecksumResult::Failed(reason)
                            | ChecksumResult::Differs { reason, .. } => {
                                note(Severity::Error, reason.clone());
                                TargetState::Initrd(format!("refusing to unlock: {reason}"))
                            }
                        }
                    }
                }
                InitrdProbe::No => TargetState::NotInitrd,
                InitrdProbe::Unknown(err) => {
                    if self.s.skip_port_check || self.check_ssh_port()? {
                        TargetState::SshFailed(err)
                    } else {
                        TargetState::Unreachable
                    }
                }
            };
        }
        report.remote_baseline_at = report.remote_baseline_date.as_deref().and_then(parse_date);
        report.remote_baseline_date = report.remote_baseline_date.as_deref().map(format_date);
        report.notes = notes;
        report.duration_ms = started.elapsed().as_millis();
        Ok(report)
    }
}

struct Palette {
    reset: &'static str,
    green: &'static str,
    yellow: &'static str,
    red: &'static str,
    cyan: &'static str,
    magenta: &'static str,
    dim: &'static str,
}

impl Palette {
    fn detect() -> Self {
        let force = std::env::var_os("FORCE_COLOR").is_some_and(|v| !v.is_empty());
        let no_color = std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty());
        let tty = std::io::stdout().is_terminal() && std::env::var("TERM").as_deref() != Ok("dumb");
        if force || (tty && !no_color) {
            Self {
                reset: "\x1b[0m",
                green: "\x1b[32m",
                yellow: "\x1b[33m",
                red: "\x1b[31m",
                cyan: "\x1b[36m",
                magenta: "\x1b[35m",
                dim: "\x1b[2m",
            }
        } else {
            Self {
                reset: "",
                green: "",
                yellow: "",
                red: "",
                cyan: "",
                magenta: "",
                dim: "",
            }
        }
    }
}

pub fn print_text(r: &Report) {
    let c = Palette::detect();
    let row = |label: &str, color: &str, value: &str| {
        println!("  {label:<19} {color}{value}{}", c.reset);
    };
    println!("{}LUKS SSH unlock: {}{}", c.cyan, r.hostname, c.reset);
    row("SSH target", c.cyan, &r.route);
    row("LUKS type", c.magenta, r.luks_type);
    row(
        "Healthcheck",
        c.cyan,
        r.healthcheck.as_deref().unwrap_or("not configured"),
    );
    row(
        "Initrd checksum",
        c.cyan,
        r.checksum_file.as_deref().unwrap_or("not configured"),
    );
    row(
        "Signature check",
        if r.signature_required {
            c.green
        } else {
            c.yellow
        },
        if r.signature_required {
            "required"
        } else {
            "optional"
        },
    );
    row(
        "TPM PCR check",
        if r.tpm_pcr_file.is_some() {
            c.green
        } else {
            c.yellow
        },
        r.tpm_pcr_file.as_deref().unwrap_or("not configured"),
    );
    row(
        "Host-key checks",
        if r.host_keys_pinned {
            c.green
        } else {
            c.yellow
        },
        if r.host_keys_pinned {
            "regular and initrd keys pinned"
        } else {
            "not fully configured"
        },
    );
    row(
        "Baseline refreshed",
        c.yellow,
        &r.baseline_refreshed
            .as_ref()
            .map(format_time)
            .unwrap_or_else(|| "not available".into()),
    );

    println!("\n{}Target state{}", c.cyan, c.reset);
    if r.uptime.is_some() || r.remote_baseline_date.is_some() {
        row(
            "Target uptime",
            c.cyan,
            r.uptime.as_deref().unwrap_or("unavailable"),
        );
        row(
            "Checksum date",
            c.yellow,
            r.remote_baseline_date.as_deref().unwrap_or("unavailable"),
        );
    }
    let (color, icon, text) = match &r.state {
        TargetState::Unlocked(d) => (c.green, "✅", format!("Unlocked; {d}")),
        TargetState::Initrd(d) if r.unlockable => (c.yellow, "🔐", format!("In initrd; {d}")),
        TargetState::Initrd(d) => (c.red, "❌", format!("In initrd; {d}")),
        TargetState::NotInitrd => (
            c.yellow,
            "⚠️ ",
            "SSH answers, but this is not the initrd".into(),
        ),
        TargetState::SshFailed(e) => (c.red, "❌", format!("Initrd SSH login failed: {e}")),
        TargetState::Unreachable => (c.red, "❌", "Not reachable over SSH".into()),
    };
    println!("  {color}{icon} {text}{}", c.reset);
    for n in &r.notes {
        let color = match n.severity {
            Severity::Warn => c.yellow,
            Severity::Error => c.red,
        };
        println!("  {color}• {}{}", n.text, c.reset);
    }
    println!(
        "{}Checked in {:.1}s{}",
        c.dim,
        r.duration_ms as f64 / 1000.0,
        c.reset
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uptime_goes_to_seconds_and_back() {
        let secs = uptime_seconds("up 2 weeks, 3 days, 4 hours, 1 minute").unwrap();
        assert_eq!(secs, ((14 + 3) * 24 + 4) * 3600 + 60);
        assert_eq!(format_uptime(secs), "up 2 weeks, 3 days, 4 hours, 1 minute");
        assert_eq!(format_uptime(30), "up 0 minutes");
        for bad in ["", "up", "3 days", "up x days", "up 3 fortnights", "up 3"] {
            assert_eq!(uptime_seconds(bad), None, "{bad}");
        }
    }

    #[test]
    fn remote_baseline_dates_are_read() {
        let d = parse_date("2026-11-13 08:00:01.123456789 +0100").unwrap();
        assert_eq!(d.as_second(), 1_794_553_201);
        assert_eq!(d.subsec_nanosecond(), 123_456_789);
        assert_eq!(
            parse_date("2026-11-13 07:00:01 +0000").unwrap(),
            Timestamp::from_second(1_794_553_201).unwrap()
        );
        assert_eq!(
            parse_date(" 2026-11-13 02:00:01 -0500\n").unwrap(),
            Timestamp::from_second(1_794_553_201).unwrap()
        );
        for invalid in [
            "yesterday",
            "2026-02-30 00:00:00 +0000",
            "2026-11-13 07:00:01",
        ] {
            assert!(parse_date(invalid).is_none(), "{invalid}");
        }
    }
}
