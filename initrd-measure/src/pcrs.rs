//! TPM 2.0 PCR values from sysfs, for the controller's measured-boot gate.
//!
//! Since Linux 5.12 the TPM driver exposes each PCR's current value as
//! `/sys/class/tpm/tpm0/pcr-<bank>/<index>`, one hex line per file. The
//! kernel's TPM driver (`tpm_crb` or `tpm_tis`) must be loaded, but no
//! `tpm2-tools`: a static binary can read the files, as any user. The values
//! are what firmware and boot loader extended while booting; the controller
//! collects them from the booted host and compares them at the next boot.

use std::fs;
use std::path::Path;

use crate::{Error, Result};

/// The TPM's sysfs class directory.
pub const DEFAULT_DIR: &str = "/sys/class/tpm/tpm0";

/// The highest PCR index a TPM 2.0 has.
pub const MAX_PCR: u32 = 23;

/// The banks a TPM 2.0 can offer, as sysfs names them.
pub const BANKS: &[&str] = &["sha1", "sha256", "sha384", "sha512"];

/// The PCR values of `indices` in `dir`, as `(index, hex)` pairs in the
/// order given. The hex is lower-case.
pub fn read(dir: &Path, indices: &[u32], bank: &str) -> Result<Vec<(u32, String)>> {
    if !BANKS.contains(&bank) {
        return Err(Error::Failed(format!(
            "unknown PCR bank {bank:?} (expected one of {})",
            BANKS.join(", ")
        )));
    }
    let bank_dir = dir.join(format!("pcr-{bank}"));
    if !bank_dir.is_dir() {
        return Err(Error::Failed(format!(
            "{} does not exist: no TPM 2.0, its driver is not loaded, the kernel is older than 5.12, or the TPM has no {bank} bank",
            bank_dir.display()
        )));
    }
    let mut values = Vec::with_capacity(indices.len());
    for &index in indices {
        let path = bank_dir.join(index.to_string());
        let text = fs::read_to_string(&path)
            .map_err(|e| Error::io(&format!("reading PCR {index} at {}", path.display()), e))?;
        let value = parse_value(&text).ok_or_else(|| {
            Error::Failed(format!(
                "PCR {index} at {} is not a hex value",
                path.display()
            ))
        })?;
        values.push((index, value));
    }
    Ok(values)
}

/// The hex value of a sysfs PCR file, lower-case; `None` if malformed.
fn parse_value(text: &str) -> Option<String> {
    let hex = text.trim().to_ascii_lowercase();
    (!hex.is_empty() && hex.len().is_multiple_of(2) && hex.bytes().all(|b| b.is_ascii_hexdigit()))
        .then_some(hex)
}

/// One output line per PCR: `PCR <index> <bank> <hex>`.
pub fn render(values: &[(u32, String)], bank: &str) -> String {
    let mut out = String::new();
    for (index, hex) in values {
        out.push_str(&format!("PCR {index} {bank} {hex}\n"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    /// A fake `/sys/class/tpm/tpm0`: `(bank, index, contents)` files.
    fn dir_with(files: &[(&str, u32, &str)]) -> tempfile::TempDir {
        let dir = tempdir().unwrap();
        for (bank, index, text) in files {
            let bank_dir = dir.path().join(format!("pcr-{bank}"));
            fs::create_dir_all(&bank_dir).unwrap();
            fs::write(bank_dir.join(index.to_string()), text).unwrap();
        }
        dir
    }

    #[test]
    fn reads_the_requested_bank() {
        let dir = dir_with(&[
            ("sha1", 2, "AABB\n"),
            ("sha256", 2, "00112233\n"),
            ("sha256", 7, "DEADbeef\n"),
        ]);
        assert_eq!(
            read(dir.path(), &[7, 2], "sha256").unwrap(),
            vec![(7, "deadbeef".into()), (2, "00112233".into())]
        );
        assert_eq!(
            read(dir.path(), &[2], "sha1").unwrap(),
            vec![(2, "aabb".into())]
        );
    }

    #[test]
    fn missing_pcr_or_bank_fails() {
        let dir = dir_with(&[("sha1", 2, "aabb\n")]);
        assert!(read(dir.path(), &[2], "sha256").is_err());
        assert!(read(dir.path(), &[4], "sha1").is_err());
        assert!(read(dir.path(), &[2], "md5").is_err());
    }

    #[test]
    fn malformed_hex_fails() {
        let dir = dir_with(&[("sha256", 2, "zz11\n")]);
        assert!(read(dir.path(), &[2], "sha256").is_err());
        let dir = dir_with(&[("sha256", 2, "abc\n")]);
        assert!(read(dir.path(), &[2], "sha256").is_err());
        let dir = dir_with(&[("sha256", 2, "\n")]);
        assert!(read(dir.path(), &[2], "sha256").is_err());
    }

    #[test]
    fn renders_lines() {
        assert_eq!(
            render(&[(2, "aa".into()), (7, "bb".into())], "sha256"),
            "PCR 2 sha256 aa\nPCR 7 sha256 bb\n"
        );
    }
}
