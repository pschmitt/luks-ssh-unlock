//! TPM 2.0 PCR values from sysfs, for the controller's measured-boot gate.
//!
//! The kernel exposes each PCR's current value per algorithm bank in
//! `/sys/kernel/security/tpm0/pcr-<n>`, one `bank: hex` line per bank. No TPM
//! driver or `tpm2-tools` is needed: a static binary can read the files.
//! The values are what firmware and the kernel measured while booting, so
//! they cover what the file checksum does not: the boot chain, the kernel
//! and its command line. They are only known after a real boot, so the
//! controller collects them from the booted host and compares them at the
//! next boot.

use std::fs;
use std::path::Path;

use crate::{Error, Result};

/// Where the kernel exposes the PCRs (securityfs).
pub const DEFAULT_DIR: &str = "/sys/kernel/security/tpm0";

/// The highest PCR index a TPM 2.0 has.
pub const MAX_PCR: u32 = 23;

/// The banks a TPM 2.0 can offer, as sysfs names them.
pub const BANKS: &[&str] = &["sha1", "sha256", "sha384", "sha512"];

/// The PCR values of `indices` in `dir`, as `(index, hex)` pairs in index
/// order. The hex is lower-case, as the kernel prints it.
pub fn read(dir: &Path, indices: &[u32], bank: &str) -> Result<Vec<(u32, String)>> {
    if !BANKS.contains(&bank) {
        return Err(Error::Failed(format!(
            "unknown PCR bank {bank:?} (expected one of {})",
            BANKS.join(", ")
        )));
    }
    let mut values = Vec::with_capacity(indices.len());
    for &index in indices {
        let path = dir.join(format!("pcr-{index}"));
        let text = fs::read_to_string(&path)
            .map_err(|e| Error::io(&format!("reading PCR {index} at {}", path.display()), e))?;
        let value = parse_bank(&text, bank).ok_or_else(|| {
            Error::Failed(format!(
                "PCR {index} has no {bank} bank ({} does not list it)",
                path.display()
            ))
        })?;
        values.push((index, value));
    }
    Ok(values)
}

/// The hex value of `bank` in a sysfs PCR file: one `bank: hex` line each.
/// Returns `None` when the bank is absent or its hex is malformed.
fn parse_bank(text: &str, bank: &str) -> Option<String> {
    for line in text.lines() {
        let Some((name, hex)) = line.split_once(':') else {
            continue;
        };
        if name.trim() != bank {
            continue;
        }
        let hex = hex.trim().to_ascii_lowercase();
        if hex.is_empty()
            || !hex.len().is_multiple_of(2)
            || !hex.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return None;
        }
        return Some(hex);
    }
    None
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

    fn dir_with(files: &[(&str, &str)]) -> tempfile::TempDir {
        let dir = tempdir().unwrap();
        for (name, text) in files {
            fs::write(dir.path().join(name), text).unwrap();
        }
        dir
    }

    #[test]
    fn reads_the_requested_bank() {
        let dir = dir_with(&[
            ("pcr-2", "sha1: aabb\nsha256: 00112233\nsha512: ff\n"),
            ("pcr-7", "sha256: DEADbeef\nsha1: 00\n"),
        ]);
        assert_eq!(
            read(dir.path(), &[2, 7], "sha256").unwrap(),
            vec![(2, "00112233".into()), (7, "deadbeef".into())]
        );
        assert_eq!(
            read(dir.path(), &[2], "sha1").unwrap(),
            vec![(2, "aabb".into())]
        );
    }

    #[test]
    fn missing_pcr_or_bank_fails() {
        let dir = dir_with(&[("pcr-2", "sha1: aabb\n")]);
        assert!(read(dir.path(), &[2], "sha256").is_err());
        assert!(read(dir.path(), &[4], "sha1").is_err());
        assert!(read(dir.path(), &[2], "md5").is_err());
    }

    #[test]
    fn malformed_hex_fails() {
        let dir = dir_with(&[("pcr-2", "sha256: zz11\n")]);
        assert!(read(dir.path(), &[2], "sha256").is_err());
        let dir = dir_with(&[("pcr-2", "sha256: abc\n")]);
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
