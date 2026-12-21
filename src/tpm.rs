//! Measured-boot gate: the TPM PCRs of the running boot must match the
//! baseline collected from the booted host.
//!
//! The initrd checksum measures files, on the system it measures. The PCRs
//! are measured by firmware and kernel while booting, so they cover the
//! boot chain, the kernel and its command line — what the checksum cannot
//! see. They are only known after a real boot, so unlike the checksum
//! baseline they are collected from the booted host (like the fetch of
//! `/etc/initrd-checksum/`) and stamped with the SHA-256 of the checksum
//! baseline they were collected with, so a stale PCR baseline cannot
//! legitimise a new initrd.
//!
//! The gate is opt-in (`INITRD_TPM_PCR_FILE`) and fails closed: a missing,
//! malformed or stale baseline, or a PCR that differs, refuses the unlock.
//! It is not a quote: nothing proves the PCR values came from this machine's
//! TPM, only that the initrd's sysfs reports them. A TPM quote, verified
//! against the TPM's endorsement key, would.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::Result;
use sha2::{Digest, Sha256};

use crate::ctx::Ctx;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TpmResult {
    NotConfigured,
    /// Configured, but not run (status probes).
    Skipped,
    Passed,
    Failed(String),
}

/// One PCR line of a baseline: `PCR <index> <bank> <hex>`.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Pcr {
    index: u32,
    bank: String,
    hex: String,
}

/// A PCR baseline as collected from the booted host.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Baseline {
    stamp: Option<String>,
    pcrs: Vec<Pcr>,
}

/// The `# checksum <hex>` stamp line: the SHA-256 of the checksum baseline
/// this PCR baseline was collected with.
const STAMP_PREFIX: &str = "# checksum ";

fn parse_baseline(text: &str) -> std::result::Result<Baseline, String> {
    let mut stamp = None;
    let mut pcrs = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(hex) = line.strip_prefix(STAMP_PREFIX) {
            if !is_hex(hex, 64) {
                return Err(format!("malformed checksum stamp {hex:?}"));
            }
            stamp = Some(hex.to_ascii_lowercase());
            continue;
        }
        let mut fields = line.split_whitespace();
        let (Some(kind), Some(index), Some(bank), Some(hex), None) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        ) else {
            return Err(format!("malformed PCR line {line:?}"));
        };
        if kind != "PCR" {
            return Err(format!("malformed PCR line {line:?}"));
        }
        let index: u32 = index
            .parse()
            .map_err(|_| format!("PCR index {index:?} is not a number"))?;
        if index > 23 {
            return Err(format!("PCR index {index} is out of range (0-23)"));
        }
        if !is_hex(hex, 0) {
            return Err(format!("PCR {index} value {hex:?} is not hex"));
        }
        pcrs.push(Pcr {
            index,
            bank: bank.to_ascii_lowercase(),
            hex: hex.to_ascii_lowercase(),
        });
    }
    if pcrs.is_empty() {
        return Err("baseline has no PCR lines".into());
    }
    Ok(Baseline { stamp, pcrs })
}

fn is_hex(text: &str, len: usize) -> bool {
    (len == 0 || text.len() == len)
        && !text.is_empty()
        && text.len().is_multiple_of(2)
        && text.bytes().all(|b| b.is_ascii_hexdigit())
}

fn sha256_hex(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .fold(String::with_capacity(64), |mut s, b| {
            use std::fmt::Write as _;
            let _ = write!(s, "{b:02x}");
            s
        })
}

/// The PCR baseline next to the checksum baseline of a fetched host:
/// `<dir>/<hostname>/initrd-checksum/pcrs`.
fn default_pcr_file(dir: &Path, hostname: &str) -> PathBuf {
    dir.join(hostname).join("initrd-checksum").join("pcrs")
}

impl Ctx {
    /// The PCR baseline this check uses: the configured file, else the one
    /// fetched with the checksum baseline. `None` disables the gate.
    fn pcr_baseline_path(&self) -> Option<PathBuf> {
        self.s.initrd.tpm_pcr_file.clone().or_else(|| {
            self.s
                .initrd
                .dir
                .as_ref()
                .map(|d| default_pcr_file(d, &self.s.hostname))
        })
    }

    /// The `--pcr` arguments for the measurer, in the configured order.
    fn pcr_args(&self) -> Vec<String> {
        let mut args = vec!["--bank".to_string(), self.s.initrd.tpm_pcr_bank.clone()];
        for index in &self.s.initrd.tpm_pcrs {
            args.push("--pcr".into());
            args.push(index.to_string());
        }
        args
    }

    /// Read the running PCRs of the target, through the same SSH transport
    /// as the checksum check.
    fn read_remote_pcrs(&self) -> Result<std::result::Result<Vec<Pcr>, String>> {
        let script = &self.s.initrd.script;
        let mut cmd = Command::new(script);
        cmd.arg("pcrs")
            .args(self.checksum_ssh_args())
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
        let parsed =
            parse_baseline(&out.stdout).map_err(|why| format!("unusable PCR output: {why}"));
        Ok(parsed.map(|b| b.pcrs))
    }

    /// Compare the running PCRs with the stored baseline. Err is a reason
    /// to refuse; `Ok(Err)` is a failed check, `Err` an aborted one.
    pub fn check_tpm_pcrs(&self) -> Result<TpmResult> {
        let Some(baseline) = self.pcr_baseline_path() else {
            return Ok(TpmResult::NotConfigured);
        };
        let Ok(text) = fs::read_to_string(&baseline) else {
            return Ok(TpmResult::Failed(format!(
                "PCR baseline {} is not readable (has it been fetched from the booted host yet?)",
                baseline.display()
            )));
        };
        let expected = match parse_baseline(&text) {
            Ok(expected) => expected,
            Err(why) => {
                return Ok(TpmResult::Failed(format!(
                    "PCR baseline {} is malformed: {why}",
                    baseline.display()
                )));
            }
        };
        if expected.pcrs.len() != self.s.initrd.tpm_pcrs.len()
            || expected.pcrs.iter().map(|p| p.index).collect::<Vec<_>>() != self.s.initrd.tpm_pcrs
            || expected
                .pcrs
                .iter()
                .any(|p| p.bank != self.s.initrd.tpm_pcr_bank)
        {
            return Ok(TpmResult::Failed(format!(
                "PCR baseline {} does not cover the configured PCRs ({}) in bank {}",
                baseline.display(),
                self.s
                    .initrd
                    .tpm_pcrs
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(","),
                self.s.initrd.tpm_pcr_bank
            )));
        }

        // A PCR baseline collected with another checksum baseline proves
        // nothing about this one: it may predate the initrd being checked.
        if let Some(stamp) = &expected.stamp
            && let Some(checksum) = &self.s.initrd.file
            && let Ok(data) = fs::read(checksum)
            && sha256_hex(&data) != *stamp
        {
            return Ok(TpmResult::Failed(
                "the PCR baseline was collected with a different checksum baseline".into(),
            ));
        }

        self.log.info(format!(
            "Verifying the TPM PCRs of {} against their baseline",
            self.s.hostname
        ));
        let actual = match self.read_remote_pcrs()? {
            Ok(actual) => actual,
            Err(why) => return Ok(TpmResult::Failed(why)),
        };
        let mut by_index: Vec<(u32, &str)> =
            actual.iter().map(|p| (p.index, p.hex.as_str())).collect();
        by_index.sort_by_key(|(index, _)| *index);
        let mut expected: Vec<(u32, &str)> = expected
            .pcrs
            .iter()
            .map(|p| (p.index, p.hex.as_str()))
            .collect();
        expected.sort_by_key(|(index, _)| *index);
        let differs: Vec<u32> = by_index
            .iter()
            .zip(&expected)
            .filter(|((ai, av), (ei, ev))| ai != ei || av != ev)
            .map(|((ai, _), _)| *ai)
            .collect();
        if !differs.is_empty() || by_index.len() != expected.len() {
            return Ok(TpmResult::Failed(format!(
                "TPM PCRs differ from their baseline: {}",
                differs
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(",")
            )));
        }
        self.log.info(format!(
            "The TPM PCRs of {} match their baseline",
            self.s.hostname
        ));
        Ok(TpmResult::Passed)
    }

    /// Collect the booted host's PCRs into the fetched baseline directory,
    /// stamped with the checksum baseline the fetch just copied. Best
    /// effort: a host without a TPM, or without the sysfs files, keeps the
    /// previous PCR baseline (or none, and the gate stays disabled until
    /// one exists).
    pub fn fetch_tpm_pcrs(&self) -> Result<()> {
        if self.s.initrd.dir.is_none() {
            return Ok(());
        }
        let Some(baseline) = self.pcr_baseline_path() else {
            return Ok(());
        };
        let Some(checksum) = self.s.initrd.file.clone() else {
            return Ok(());
        };
        if let Some(parent) = baseline.parent()
            && let Err(e) = fs::create_dir_all(parent)
        {
            self.log
                .warn(format!("Cannot create {}: {e}", parent.display()));
            return Ok(());
        }
        let actual = match self.read_remote_pcrs()? {
            Ok(actual) => actual,
            Err(why) => {
                self.log.warn(format!(
                    "Cannot collect the TPM PCRs of {}: {why}",
                    self.s.hostname
                ));
                return Ok(());
            }
        };
        let stamp = fs::read(&checksum).ok().map(|data| sha256_hex(&data));
        let mut text = String::new();
        if let Some(stamp) = stamp {
            text.push_str(&format!("{STAMP_PREFIX}{stamp}\n"));
        }
        for pcr in &actual {
            text.push_str(&format!("PCR {} {} {}\n", pcr.index, pcr.bank, pcr.hex));
        }
        // Write next to the target and rename, so a reader never sees a
        // half-written baseline.
        let tmp = baseline.with_extension("pcrs.tmp");
        if let Err(e) = fs::write(&tmp, &text) {
            self.log
                .warn(format!("Cannot write {}: {e}", tmp.display()));
            return Ok(());
        }
        if let Err(e) = fs::rename(&tmp, &baseline) {
            self.log
                .warn(format!("Cannot install {}: {e}", baseline.display()));
            let _ = fs::remove_file(&tmp);
            return Ok(());
        }
        self.log.debug(format!(
            "Collected the TPM PCR baseline of {}",
            self.s.hostname
        ));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_a_baseline_with_stamp() {
        let stamp = "ab".repeat(32);
        let baseline = parse_baseline(&format!(
            "# checksum {stamp}\nPCR 2 sha256 aa\nPCR 7 sha256 bb\n"
        ))
        .unwrap();
        assert_eq!(baseline.stamp.as_deref(), Some(stamp.as_str()));
        assert_eq!(
            baseline.pcrs,
            vec![
                Pcr {
                    index: 2,
                    bank: "sha256".into(),
                    hex: "aa".into()
                },
                Pcr {
                    index: 7,
                    bank: "sha256".into(),
                    hex: "bb".into()
                },
            ]
        );
    }

    #[test]
    fn parses_a_baseline_without_stamp() {
        let baseline = parse_baseline("PCR 2 sha256 AA\n").unwrap();
        assert_eq!(baseline.stamp, None);
        assert_eq!(baseline.pcrs[0].hex, "aa");
    }

    #[test]
    fn rejects_malformed_baselines() {
        for text in [
            "",
            "PCR 2 sha256\n",
            "PCR 2 sha256 aa extra\n",
            "PCR x sha256 aa\n",
            "PCR 24 sha256 aa\n",
            "PCR 2 sha256 zz\n",
            "PCR 2 sha256 abc\n",
            "# checksum xyz\nPCR 2 sha256 aa\n",
            "FOO 2 sha256 aa\n",
        ] {
            assert!(parse_baseline(text).is_err(), "{text:?}");
        }
    }

    #[test]
    fn hex_lengths() {
        assert!(is_hex("aa", 0));
        assert!(is_hex(&"ab".repeat(32), 64));
        assert!(!is_hex("a", 0));
        assert!(!is_hex("aa", 64));
        assert!(!is_hex("", 0));
    }
}
