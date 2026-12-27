//! Measured-boot gate: the TPM PCRs of the running boot must match the
//! baseline collected from the booted host.
//!
//! The initrd checksum measures files, on the system it measures. The PCRs
//! are extended by the firmware while booting, so they cover what the
//! checksum cannot see: the firmware, its configuration and the Secure Boot
//! state. They are only known after a real boot, so they are collected from
//! the booted host and compared at the next boot. That only works for PCRs
//! that stay the same from one boot to the next: PCR 7 (Secure Boot state,
//! the default) and the firmware PCRs 0-3. PCR 4 and 8-9 measure the boot
//! loader, kernel and initrd, which change with every generation, and the
//! booted host's 10, 11 and 15 are extended after the initrd, so they never
//! match it (settings refuse those).
//!
//! The gate is opt-in (`INITRD_TPM_ENABLE` or `INITRD_TPM_PCR_FILE`) and
//! fails closed: a missing or malformed baseline, or a PCR that differs,
//! refuses the unlock. It is not a quote: nothing proves the PCR values came
//! from this machine's TPM, only that the initrd's sysfs reports them. A TPM
//! quote, verified against the TPM's endorsement key, would.

use std::fs;
use std::os::fd::AsRawFd;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use anyhow::Result;

use crate::ctx::Ctx;
use crate::settings::KnownHostsKind;

/// How long to wait after a failed collection: each attempt uploads the
/// measurer.
const COLLECT_RETRY: Duration = Duration::from_secs(300);

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TpmResult {
    NotConfigured,
    /// Configured, but not run (status probes).
    Skipped,
    Passed,
    Failed(String),
    /// The PCRs were read and differ from the baseline. Unlike
    /// [`Self::Failed`], an operator may approve this.
    Differs {
        reason: String,
        pcrs: Vec<crate::approval::PcrDiff>,
    },
}

/// Collecting the PCR baseline of the boot the target is in; reset when it
/// is not seen booted.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PcrCollection {
    done: bool,
    /// Not before this, after a failed attempt.
    retry_at: Option<Instant>,
    /// The failure was reported; repeats go to the debug log.
    warned: bool,
}

impl PcrCollection {
    fn due(&self, have_baseline: bool, now: Instant) -> bool {
        !(self.done && have_baseline) && self.retry_at.is_none_or(|at| now >= at)
    }
}

/// One PCR line: `PCR <index> <bank> <hex>`.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Pcr {
    index: u32,
    bank: String,
    hex: String,
}

/// Parse `PCR <index> <bank> <hex>` lines; blank lines and `#` comments are
/// skipped.
fn parse_pcrs(text: &str) -> std::result::Result<Vec<Pcr>, String> {
    let mut pcrs = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split_whitespace();
        let (Some("PCR"), Some(index), Some(bank), Some(hex), None) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        ) else {
            return Err(format!("malformed PCR line {line:?}"));
        };
        let index: u32 = index
            .parse()
            .map_err(|_| format!("PCR index {index:?} is not a number"))?;
        if index > 23 {
            return Err(format!("PCR index {index} is out of range (0-23)"));
        }
        if hex.is_empty()
            || !hex.len().is_multiple_of(2)
            || !hex.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(format!("PCR {index} value {hex:?} is not hex"));
        }
        pcrs.push(Pcr {
            index,
            bank: bank.to_ascii_lowercase(),
            hex: hex.to_ascii_lowercase(),
        });
    }
    if pcrs.is_empty() {
        return Err("no PCR lines".into());
    }
    Ok(pcrs)
}

/// The configured PCRs as `(index, hex)` in the configured order, or why
/// `pcrs` does not cover exactly them, once each, in `bank`.
fn select(
    pcrs: &[Pcr],
    indices: &[u32],
    bank: &str,
) -> std::result::Result<Vec<(u32, String)>, String> {
    let mut out = Vec::with_capacity(indices.len());
    for &index in indices {
        let mut found = pcrs.iter().filter(|p| p.index == index && p.bank == bank);
        match (found.next(), found.next()) {
            (Some(p), None) => out.push((index, p.hex.clone())),
            (None, _) => return Err(format!("PCR {index} ({bank}) is missing")),
            (Some(_), Some(_)) => return Err(format!("PCR {index} ({bank}) is listed twice")),
        }
    }
    if let Some(extra) = pcrs
        .iter()
        .find(|p| p.bank != bank || !indices.contains(&p.index))
    {
        return Err(format!(
            "PCR {} ({}) is not configured",
            extra.index, extra.bank
        ));
    }
    Ok(out)
}

/// Compare the baseline with the running PCRs; `Err` lists the PCRs that
/// differ.
fn compare(
    expected: &[(u32, String)],
    actual: &[(u32, String)],
) -> std::result::Result<(), (String, Vec<crate::approval::PcrDiff>)> {
    let differs: Vec<crate::approval::PcrDiff> = expected
        .iter()
        .filter_map(|(index, hex)| {
            let got = actual.iter().find(|(i, _)| i == index).map(|(_, h)| h);
            (got != Some(hex)).then(|| crate::approval::PcrDiff {
                index: *index,
                expected: Some(hex.clone()),
                actual: got.cloned(),
            })
        })
        .collect();
    if differs.is_empty() {
        Ok(())
    } else {
        let list: Vec<String> = differs.iter().map(|d| d.index.to_string()).collect();
        Err((
            format!("TPM PCRs differ from their baseline: {}", list.join(",")),
            differs,
        ))
    }
}

fn render(pcrs: &[(u32, String)], bank: &str) -> String {
    pcrs.iter()
        .map(|(index, hex)| format!("PCR {index} {bank} {hex}\n"))
        .collect()
}

impl Ctx {
    /// The `--bank`/`--pcr` arguments for the measurer, in the configured
    /// order.
    fn pcr_args(&self) -> Vec<String> {
        let mut args = vec!["--bank".to_string(), self.s.initrd.tpm_pcr_bank.clone()];
        for index in &self.s.initrd.tpm_pcrs {
            args.push("--pcr".into());
            args.push(index.to_string());
        }
        args
    }

    /// Read the configured PCRs of the target, through the same SSH
    /// transport as the checksum check, verified against the KIND host keys.
    /// `Ok(Err)` is a failed read, `Err` an aborted one (timeout).
    fn read_remote_pcrs(
        &self,
        kind: KnownHostsKind,
    ) -> Result<std::result::Result<Vec<(u32, String)>, String>> {
        let script = &self.s.initrd.script;
        let mut cmd = Command::new(script);
        cmd.arg("pcrs")
            .args(self.checksum_ssh_args(kind))
            .args(self.pcr_args());
        if self.log.debug_enabled() {
            cmd.arg("--debug");
        }
        if let Some(dir) = &self.s.initrd.measure_dir {
            cmd.env("INITRD_CHECKSUM_MEASURE_DIR", dir);
        }
        let out = match self.exec(cmd, None) {
            Ok(out) => out,
            Err(e) if crate::process::is_timeout(&e) => return Err(e),
            Err(e) => {
                return Ok(Err(format!("{e:#} ({})", script.display())));
            }
        };
        let text = out.combined();
        for line in text.lines() {
            self.log.debug(format!("initrd-checksum pcrs: {line}"));
        }
        if !out.success() {
            return Ok(Err(text
                .lines()
                .find(|l| l.starts_with("ERR"))
                .map(str::to_string)
                .unwrap_or_else(|| "reading the TPM PCRs failed".into())));
        }
        let i = &self.s.initrd;
        Ok(parse_pcrs(&out.stdout)
            .and_then(|pcrs| select(&pcrs, &i.tpm_pcrs, &i.tpm_pcr_bank))
            .map_err(|why| format!("unusable PCR output: {why}")))
    }

    /// Compare the running PCRs with the stored baseline.
    pub fn check_tpm_pcrs(&self) -> Result<TpmResult> {
        let Some(baseline) = &self.s.initrd.tpm_pcr_file else {
            return Ok(TpmResult::NotConfigured);
        };
        let Ok(text) = fs::read_to_string(baseline) else {
            return Ok(TpmResult::Failed(format!(
                "PCR baseline {} is not readable (has it been collected from the booted host yet?)",
                baseline.display()
            )));
        };
        let i = &self.s.initrd;
        let expected =
            match parse_pcrs(&text).and_then(|p| select(&p, &i.tpm_pcrs, &i.tpm_pcr_bank)) {
                Ok(expected) => expected,
                Err(why) => {
                    return Ok(TpmResult::Failed(format!(
                        "PCR baseline {} does not match the configuration: {why}",
                        baseline.display()
                    )));
                }
            };

        self.log.info(format!(
            "Verifying the TPM PCRs of {} against their baseline",
            self.s.hostname
        ));
        let actual = match self.read_remote_pcrs(KnownHostsKind::Initrd)? {
            Ok(actual) => actual,
            Err(why) => return Ok(TpmResult::Failed(why)),
        };
        if let Err((reason, pcrs)) = compare(&expected, &actual) {
            return Ok(TpmResult::Differs { reason, pcrs });
        }
        self.log.info(format!(
            "The TPM PCRs of {} match their baseline",
            self.s.hostname
        ));
        Ok(TpmResult::Passed)
    }

    /// Collect the booted host's PCRs into the fetched baseline directory,
    /// once per boot this process sees (they change only when the target
    /// reboots) or when the baseline is gone. Best effort: a failure keeps
    /// the previous baseline, or none, and is retried while the host stays
    /// up.
    pub fn fetch_tpm_pcrs(&mut self) -> Result<()> {
        let i = &self.s.initrd;
        let (true, Some(baseline)) = (i.tpm_pcr_fetch, i.tpm_pcr_file.clone()) else {
            return Ok(());
        };
        // Forcing turns host-key verification off, and a baseline must not
        // come from a host nobody verified.
        if self.force || !self.pcr_collection.due(baseline.is_file(), Instant::now()) {
            return Ok(());
        }
        // Set first, so that an attempt that times out waits as well.
        self.pcr_collection.retry_at = Some(Instant::now() + COLLECT_RETRY);
        match self.collect_tpm_pcrs(&baseline)? {
            Ok(()) => {
                self.pcr_collection = PcrCollection {
                    done: true,
                    ..PcrCollection::default()
                };
            }
            Err(why) => {
                let msg = format!(
                    "Cannot collect the TPM PCRs of {}: {why}. Retrying every {}s while it is up.",
                    self.s.hostname,
                    COLLECT_RETRY.as_secs()
                );
                if self.pcr_collection.warned {
                    self.log.debug(msg);
                } else {
                    self.log.warn(msg);
                }
                self.pcr_collection.warned = true;
            }
        }
        Ok(())
    }

    /// Read the booted host's PCRs and store them in BASELINE. Like
    /// [`Ctx::read_remote_pcrs`], `Ok(Err)` is a failure and `Err` a timeout.
    fn collect_tpm_pcrs(&self, baseline: &Path) -> Result<std::result::Result<(), String>> {
        let Some(dir) = baseline.parent() else {
            return Ok(Err(format!("{} has no directory", baseline.display())));
        };
        if let Err(e) = fs::create_dir_all(dir) {
            return Ok(Err(format!("cannot create {}: {e}", dir.display())));
        }
        let actual = match self.read_remote_pcrs(KnownHostsKind::Default)? {
            Ok(actual) => actual,
            Err(why) => return Ok(Err(why)),
        };
        let text = render(&actual, &self.s.initrd.tpm_pcr_bank);
        // The host directory lock fetch_initrd_checksum takes too.
        let lock = match fs::File::open(dir) {
            Ok(lock) => lock,
            Err(e) => return Ok(Err(format!("cannot open {}: {e}", dir.display()))),
        };
        // SAFETY: the descriptor belongs to `lock`, which remains open until
        // this function returns. flock does not access Rust memory.
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) } != 0 {
            let e = std::io::Error::last_os_error();
            return Ok(Err(format!("cannot lock {}: {e}", dir.display())));
        }
        if fs::read_to_string(baseline).ok().as_deref() == Some(text.as_str()) {
            self.log
                .debug(format!("TPM PCR baseline of {} unchanged", self.s.hostname));
            return Ok(Ok(()));
        }
        if let Err(e) = write_atomically(baseline, &text) {
            return Ok(Err(format!("cannot write {}: {e}", baseline.display())));
        }
        self.log.info(format!(
            "Updated the stored TPM PCR baseline of {}",
            self.s.hostname
        ));
        Ok(Ok(()))
    }
}

/// Write next to `path` and rename, so a reader never sees a half-written
/// baseline.
fn write_atomically(path: &Path, text: &str) -> std::io::Result<()> {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let tmp = path.with_file_name(format!(".{name}.tmp"));
    fs::write(&tmp, text)?;
    fs::rename(&tmp, path).inspect_err(|_| {
        let _ = fs::remove_file(&tmp);
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pcr(index: u32, bank: &str, hex: &str) -> Pcr {
        Pcr {
            index,
            bank: bank.into(),
            hex: hex.into(),
        }
    }

    #[test]
    fn parses_pcr_lines() {
        assert_eq!(
            parse_pcrs("# collected\nPCR 2 sha256 AA\n\nPCR 7 sha256 bb\n").unwrap(),
            vec![pcr(2, "sha256", "aa"), pcr(7, "sha256", "bb")]
        );
    }

    #[test]
    fn rejects_malformed_lines() {
        for text in [
            "",
            "# only a comment\n",
            "PCR 2 sha256\n",
            "PCR 2 sha256 aa extra\n",
            "PCR x sha256 aa\n",
            "PCR 24 sha256 aa\n",
            "PCR 2 sha256 zz\n",
            "PCR 2 sha256 abc\n",
            "FOO 2 sha256 aa\n",
        ] {
            assert!(parse_pcrs(text).is_err(), "{text:?}");
        }
    }

    #[test]
    fn selects_exactly_the_configured_pcrs() {
        let pcrs = [pcr(7, "sha256", "bb"), pcr(2, "sha256", "aa")];
        assert_eq!(
            select(&pcrs, &[2, 7], "sha256").unwrap(),
            vec![(2, "aa".into()), (7, "bb".into())]
        );
        // Missing, extra, wrong bank or duplicated PCRs do not cover the
        // configuration.
        assert!(select(&pcrs, &[2, 4, 7], "sha256").is_err());
        assert!(select(&pcrs, &[7], "sha256").is_err());
        assert!(select(&pcrs, &[2, 7], "sha1").is_err());
        let twice = [pcr(7, "sha256", "bb"), pcr(7, "sha256", "cc")];
        assert!(select(&twice, &[7], "sha256").is_err());
    }

    #[test]
    fn compares_values() {
        let expected = vec![(2, "aa".to_string()), (7, "bb".to_string())];
        assert!(compare(&expected, &expected.clone()).is_ok());
        let (err, diffs) = compare(&expected, &[(2, "aa".into()), (7, "cc".into())]).unwrap_err();
        assert!(err.ends_with(": 7"), "{err}");
        assert_eq!(diffs.len(), 1);
        assert_eq!(diffs[0].expected.as_deref(), Some("bb"));
        assert_eq!(diffs[0].actual.as_deref(), Some("cc"));
        let (err, diffs) = compare(&expected, &[(7, "bb".into())]).unwrap_err();
        assert!(err.ends_with(": 2"), "{err}");
        assert_eq!(diffs[0].actual, None);
    }

    #[test]
    fn renders_what_it_parses() {
        let values = vec![(0, "00".to_string()), (7, "ff".to_string())];
        let text = render(&values, "sha256");
        let parsed = parse_pcrs(&text).unwrap();
        assert_eq!(select(&parsed, &[0, 7], "sha256").unwrap(), values);
    }

    #[test]
    fn collection_is_retried_after_a_while_and_done_once_per_boot() {
        let now = Instant::now();
        let fresh = PcrCollection::default();
        // A new boot refreshes an existing baseline too.
        assert!(fresh.due(true, now) && fresh.due(false, now));
        let failed = PcrCollection {
            retry_at: Some(now + COLLECT_RETRY),
            ..PcrCollection::default()
        };
        assert!(!failed.due(true, now) && !failed.due(false, now));
        assert!(failed.due(true, now + COLLECT_RETRY));
        let done = PcrCollection {
            done: true,
            ..PcrCollection::default()
        };
        assert!(!done.due(true, now));
        assert!(done.due(false, now));
    }

    #[test]
    fn writes_atomically() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pcrs");
        write_atomically(&path, "PCR 7 sha256 aa\n").unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "PCR 7 sha256 aa\n");
        assert!(!dir.path().join(".pcrs.tmp").exists());
    }
}
