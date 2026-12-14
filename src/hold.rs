//! Holds: runtime state that stops a target's passphrase from being sent.
//!
//! A hold is a small JSON file, `<target>.json`, in a state directory
//! (`/var/lib/luks-ssh-unlock/holds` by default). It is not configuration:
//! nothing in the Nix module writes or clears it, so a re-activation or a
//! reboot leaves it as it was. Whoever placed a hold (an operator, or a
//! watcher that saw something suspicious about the target) removes it again
//! with `release`.
//!
//! Every path that would send a passphrase asks [`HoldStore::status`] first
//! and refuses unless the answer is [`Status::Free`]. The store fails closed:
//! a hold file that cannot be read, is not a regular file or is not valid
//! JSON counts as a hold ([`Status::Unreadable`]).

use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::helper::request::Target;

/// Where holds live unless `HOLDS_DIR` (or `--holds-dir`) says otherwise.
pub const DEFAULT_DIR: &str = "/var/lib/luks-ssh-unlock/holds";
/// Longest reason, in bytes. A helper request line is 1024 bytes at most.
pub const MAX_REASON: usize = 400;
/// Longest `--by`, in bytes, as a caller may give it.
pub const MAX_BY: usize = 48;
/// Longest `by` that is stored: the caller's plus what the helper appends.
const MAX_STORED_BY: usize = 96;
/// A hold file larger than this is not one of ours.
const MAX_FILE: u64 = 16 * 1024;
/// What a hold without a reason says.
pub const NO_REASON: &str = "no reason given";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hold {
    pub target: String,
    pub reason: String,
    pub by: String,
    /// RFC 3339 time the hold was placed.
    pub since: String,
}

#[derive(Debug, thiserror::Error)]
pub enum HoldError {
    #[error(
        "invalid target name (letters, digits, '.', '_' and '-'; at most 64; no leading '.' or '-')"
    )]
    BadName,
    #[error("{0}")]
    BadText(String),
    #[error("{0}")]
    Io(#[from] io::Error),
}

impl HoldError {
    pub fn permission_denied(&self) -> bool {
        matches!(self, Self::Io(e) if e.kind() == io::ErrorKind::PermissionDenied)
    }
}

/// What the store says about one target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Status {
    Free,
    Held(Hold),
    /// A hold file exists but cannot be trusted. It blocks like a hold.
    Unreadable(String),
}

impl Status {
    pub fn blocks(&self) -> bool {
        !matches!(self, Self::Free)
    }

    /// One line for a log: why the target is not unlocked.
    pub fn describe(&self) -> Option<String> {
        match self {
            Self::Free => None,
            Self::Held(h) => Some(format!(
                "on hold since {} by {}: {}",
                h.since, h.by, h.reason
            )),
            Self::Unreadable(why) => Some(format!(
                "on hold (its hold file cannot be read: {why}; treated as held)"
            )),
        }
    }
}

/// Check a reason or an author: printable, no control characters.
fn text(what: &str, value: &str, max: usize) -> Result<String, HoldError> {
    let value = value.trim();
    if value.len() > max {
        return Err(HoldError::BadText(format!(
            "the {what} is longer than {max} bytes"
        )));
    }
    if value.chars().any(char::is_control) {
        return Err(HoldError::BadText(format!(
            "the {what} must not contain control characters"
        )));
    }
    Ok(value.to_string())
}

/// Validate what a caller may give for a hold.
pub fn check_text(reason: Option<&str>, by: Option<&str>) -> Result<(), HoldError> {
    text("reason", reason.unwrap_or_default(), MAX_REASON)?;
    text("author", by.unwrap_or_default(), MAX_BY)?;
    Ok(())
}

/// Drop what a terminal would interpret from text that came from a file or
/// a peer, and bound its length.
pub fn display_safe(s: &str, max_chars: usize) -> String {
    s.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(max_chars)
        .collect()
}

#[derive(Clone, Debug)]
pub struct HoldStore {
    dir: PathBuf,
}

impl HoldStore {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    pub fn system() -> Self {
        Self::new(DEFAULT_DIR)
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn path(&self, name: &str) -> Result<PathBuf, HoldError> {
        let target = Target::parse(name).map_err(|_| HoldError::BadName)?;
        Ok(self.dir.join(format!("{}.json", target.as_str())))
    }

    /// Is `name` on hold? A name that is not a valid target name cannot have
    /// a hold file, so it is free.
    pub fn status(&self, name: &str) -> Status {
        match self.path(name) {
            Ok(path) => read_hold(&path, name),
            Err(_) => Status::Free,
        }
    }

    /// Place a hold. An existing, valid one stays as it is (its time and
    /// reason are the first ones); `false` is returned then. A corrupt one
    /// is replaced.
    pub fn hold(
        &self,
        name: &str,
        reason: Option<&str>,
        by: Option<&str>,
    ) -> Result<bool, HoldError> {
        let path = self.path(name)?;
        let reason = text("reason", reason.unwrap_or_default(), MAX_REASON)?;
        let by = text("author", by.unwrap_or_default(), MAX_STORED_BY)?;
        if matches!(read_hold(&path, name), Status::Held(_)) {
            return Ok(false);
        }
        let hold = Hold {
            target: name.to_string(),
            reason: if reason.is_empty() {
                NO_REASON.into()
            } else {
                reason
            },
            by: if by.is_empty() { "unknown".into() } else { by },
            since: jiff::Timestamp::now().to_string(),
        };
        self.write(&path, &hold)?;
        Ok(true)
    }

    /// Remove a hold. `false` when there was none.
    pub fn release(&self, name: &str) -> Result<bool, HoldError> {
        let path = self.path(name)?;
        match fs::remove_file(&path) {
            Ok(()) => {
                sync_dir(&self.dir);
                Ok(true)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    /// Every hold, sorted by target. Files that cannot be trusted are listed
    /// too, as holds that say so. A missing directory has no holds.
    pub fn list(&self) -> Result<Vec<Hold>, HoldError> {
        let entries = match fs::read_dir(&self.dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e.into()),
        };
        let mut holds = Vec::new();
        for entry in entries {
            let entry = entry?;
            let file = entry.file_name();
            let Some(name) = file.to_str().and_then(|f| f.strip_suffix(".json")) else {
                continue;
            };
            if name.starts_with('.') || Target::parse(name).is_err() {
                continue;
            }
            holds.push(match read_hold(&entry.path(), name) {
                Status::Held(h) => h,
                Status::Unreadable(why) => Hold {
                    target: name.to_string(),
                    reason: format!("UNREADABLE HOLD FILE ({why}); treated as held"),
                    by: "?".into(),
                    since: "?".into(),
                },
                Status::Free => continue,
            });
        }
        holds.sort_by(|a, b| a.target.cmp(&b.target));
        Ok(holds)
    }

    /// Write atomically: a private temporary file in the same directory,
    /// synced, then renamed over the final name.
    fn write(&self, path: &Path, hold: &Hold) -> Result<(), HoldError> {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create(&self.dir)?;
        let tmp = self.dir.join(format!(
            ".{}.{}.{:x}.tmp",
            hold.target,
            std::process::id(),
            nonce()
        ));
        let mut json = serde_json::to_vec_pretty(hold).map_err(io::Error::other)?;
        json.push(b'\n');
        let result = (|| -> io::Result<()> {
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o644)
                .open(&tmp)?;
            // The umask may have narrowed the mode; the content is not secret
            // and listing it should not need root.
            file.set_permissions(fs::Permissions::from_mode(0o644))?;
            file.write_all(&json)?;
            file.sync_all()?;
            fs::rename(&tmp, path)
        })();
        if result.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        result?;
        sync_dir(&self.dir);
        Ok(())
    }
}

fn sync_dir(dir: &Path) {
    if let Ok(d) = fs::File::open(dir) {
        let _ = d.sync_all();
    }
}

fn nonce() -> u64 {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    let mut h = RandomState::new().build_hasher();
    h.write_u128(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default(),
    );
    h.finish()
}

/// Read one hold file. Missing is free; anything else that is not a valid
/// hold is [`Status::Unreadable`].
fn read_hold(path: &Path, name: &str) -> Status {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Status::Free,
        Err(e) => return Status::Unreadable(e.to_string()),
    };
    if !meta.file_type().is_file() {
        return Status::Unreadable("not a regular file".into());
    }
    if meta.len() > MAX_FILE {
        return Status::Unreadable("file is too large".into());
    }
    let mut data = Vec::new();
    let read = fs::File::open(path).and_then(|f| f.take(MAX_FILE + 1).read_to_end(&mut data));
    if let Err(e) = read {
        return Status::Unreadable(e.to_string());
    }
    match serde_json::from_slice::<Hold>(&data) {
        Ok(mut hold) => {
            // The file name is what the lookup used; it wins over the content.
            hold.target = name.to_string();
            Status::Held(hold)
        }
        Err(_) => Status::Unreadable("not valid hold JSON".into()),
    }
}

/// The holds directory: the flag, else `HOLDS_DIR`, else the default.
pub fn dir_from(flag: Option<&str>, env: Option<String>) -> PathBuf {
    flag.map(str::to_string)
        .or(env)
        .filter(|d| !d.trim().is_empty())
        .map_or_else(|| PathBuf::from(DEFAULT_DIR), PathBuf::from)
}

/// The author recorded when `--by` is not given.
pub fn default_author() -> String {
    ["SUDO_USER", "USER", "LOGNAME"]
        .iter()
        .find_map(|k| std::env::var(k).ok().filter(|v| !v.trim().is_empty()))
        .map(|v| display_safe(&v, MAX_BY))
        .unwrap_or_else(|| "unknown".into())
}

/// The `hold`, `release` and `holds` commands. They write the store
/// directly when they may; without permission to, they ask the privileged
/// helper (which keeps its own, fixed holds directory).
pub mod cli {
    use std::io::Write;

    use anyhow::Result;

    use super::*;
    use crate::ctx::Exit;
    use crate::helper::client::Client;

    fn invalid(e: HoldError) -> anyhow::Error {
        Exit(2, e.to_string()).into()
    }

    fn via_helper(e: &HoldError) {
        eprintln!("luks-ssh-unlock: {e}; asking the privileged helper");
    }

    pub fn hold(
        store: &HoldStore,
        name: &str,
        reason: Option<&str>,
        by: Option<&str>,
    ) -> Result<bool> {
        Target::parse(name).map_err(|_| invalid(HoldError::BadName))?;
        check_text(reason, by).map_err(invalid)?;
        let by = by.map(str::to_string).unwrap_or_else(default_author);
        let placed = match store.hold(name, reason, Some(&by)) {
            Ok(placed) => placed,
            Err(e) if e.permission_denied() => {
                via_helper(&e);
                Client::system()
                    .hold(name, reason, Some(&by))
                    .map_err(|e| Exit(1, e.to_string()))?
            }
            Err(e) => return Err(Exit(1, e.to_string()).into()),
        };
        if placed {
            println!("{name}: held; no passphrase will be sent until it is released");
        } else {
            println!("{name}: already held (the existing hold is kept)");
        }
        Ok(true)
    }

    pub fn release(store: &HoldStore, name: &str) -> Result<bool> {
        Target::parse(name).map_err(|_| invalid(HoldError::BadName))?;
        let released = match store.release(name) {
            Ok(released) => released,
            Err(e) if e.permission_denied() => {
                via_helper(&e);
                Client::system()
                    .release(name)
                    .map_err(|e| Exit(1, e.to_string()))?
            }
            Err(e) => return Err(Exit(1, e.to_string()).into()),
        };
        if released {
            println!("{name}: released");
        } else {
            println!("{name}: was not held");
        }
        Ok(true)
    }

    pub fn list(store: &HoldStore, json: bool) -> Result<bool> {
        let holds = match store.list() {
            Ok(holds) => holds,
            Err(e) if e.permission_denied() => {
                via_helper(&e);
                Client::system()
                    .holds()
                    .map_err(|e| Exit(1, e.to_string()))?
            }
            Err(e) => return Err(Exit(1, e.to_string()).into()),
        };
        let mut out = std::io::stdout().lock();
        if json {
            serde_json::to_writer_pretty(&mut out, &holds)?;
            writeln!(out)?;
        } else if holds.is_empty() {
            writeln!(out, "no holds")?;
        } else {
            for h in &holds {
                writeln!(
                    out,
                    "{}\theld since {} by {}\t{}",
                    h.target,
                    display_safe(&h.since, 40),
                    display_safe(&h.by, 96),
                    display_safe(&h.reason, MAX_REASON)
                )?;
            }
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;

    fn store() -> (tempfile::TempDir, HoldStore) {
        let tmp = tempfile::tempdir().unwrap();
        let store = HoldStore::new(tmp.path().join("holds"));
        (tmp, store)
    }

    #[test]
    fn no_directory_means_no_holds() {
        let (_t, s) = store();
        assert_eq!(s.status("alpha"), Status::Free);
        assert!(s.list().unwrap().is_empty());
        assert!(!s.release("alpha").unwrap());
    }

    #[test]
    fn a_hold_is_written_listed_and_released() {
        let (_t, s) = store();
        assert!(s.hold("alpha", Some("cloned"), Some("maoline")).unwrap());
        let Status::Held(h) = s.status("alpha") else {
            panic!("not held")
        };
        assert_eq!(h.reason, "cloned");
        assert_eq!(h.by, "maoline");
        assert!(h.since.contains('T'));
        assert_eq!(s.status("beta"), Status::Free);
        assert_eq!(s.list().unwrap(), vec![h]);
        assert!(s.release("alpha").unwrap());
        assert_eq!(s.status("alpha"), Status::Free);
        assert!(s.list().unwrap().is_empty());
    }

    #[test]
    fn the_file_is_private_to_write_and_leaves_no_temporary_files() {
        let (_t, s) = store();
        s.hold("alpha", None, None).unwrap();
        let path = s.dir().join("alpha.json");
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o644);
        let names: Vec<_> = fs::read_dir(s.dir())
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(names, ["alpha.json"]);
        let Status::Held(h) = s.status("alpha") else {
            panic!()
        };
        assert_eq!(h.reason, NO_REASON);
        assert_eq!(h.by, "unknown");
    }

    #[test]
    fn holding_twice_keeps_the_first_hold() {
        let (_t, s) = store();
        assert!(s.hold("alpha", Some("first"), Some("a")).unwrap());
        assert!(!s.hold("alpha", Some("second"), Some("b")).unwrap());
        let Status::Held(h) = s.status("alpha") else {
            panic!()
        };
        assert_eq!(h.reason, "first");
    }

    #[test]
    fn names_that_could_leave_the_directory_are_refused() {
        let (_t, s) = store();
        for bad in [
            "",
            ".",
            "..",
            "../x",
            "a/b",
            "/etc/passwd",
            ".hidden",
            "-dash",
            "a..b",
            "a b",
            "a\0b",
            "a:b",
            "x.",
        ] {
            assert!(matches!(s.hold(bad, None, None), Err(HoldError::BadName)));
            assert!(matches!(s.release(bad), Err(HoldError::BadName)));
            assert_eq!(s.status(bad), Status::Free, "{bad:?}");
        }
        assert!(!s.dir().exists(), "nothing was created");
        for ok in ["a", "rofl-10", "host.example.com", "a_b", "A1"] {
            assert!(s.hold(ok, None, None).is_ok(), "{ok}");
        }
    }

    #[test]
    fn text_is_bounded_and_printable() {
        let (_t, s) = store();
        let long = "x".repeat(MAX_REASON + 1);
        assert!(matches!(
            s.hold("a", Some(&long), None),
            Err(HoldError::BadText(_))
        ));
        assert!(matches!(
            s.hold("a", Some("two\nlines"), None),
            Err(HoldError::BadText(_))
        ));
        assert!(matches!(
            s.hold("a", None, Some("\x1b[31mred")),
            Err(HoldError::BadText(_))
        ));
        assert!(check_text(Some("fine"), Some("me")).is_ok());
        assert!(check_text(Some(&"x".repeat(MAX_REASON)), None).is_ok());
        assert!(check_text(None, Some(&"x".repeat(MAX_BY + 1))).is_err());
        assert_eq!(display_safe("a\x1b[2Jb", 10), "a [2Jb");
        assert_eq!(display_safe("abcdef", 3), "abc");
    }

    #[test]
    fn a_corrupt_hold_blocks_and_is_replaced_by_a_new_one() {
        let (_t, s) = store();
        fs::create_dir_all(s.dir()).unwrap();
        fs::write(s.dir().join("alpha.json"), b"{ not json").unwrap();
        assert!(matches!(s.status("alpha"), Status::Unreadable(_)));
        assert!(s.status("alpha").blocks());
        let listed = s.list().unwrap();
        assert_eq!(listed.len(), 1);
        assert!(listed[0].reason.contains("UNREADABLE"));
        assert!(s.hold("alpha", Some("fresh"), None).unwrap());
        assert!(matches!(s.status("alpha"), Status::Held(_)));
    }

    #[test]
    fn an_empty_oversized_or_odd_hold_file_blocks() {
        let (_t, s) = store();
        fs::create_dir_all(s.dir()).unwrap();
        fs::write(s.dir().join("empty.json"), b"").unwrap();
        fs::write(s.dir().join("big.json"), vec![b' '; 20_000]).unwrap();
        fs::create_dir(s.dir().join("dir.json")).unwrap();
        symlink("/etc/hostname", s.dir().join("link.json")).unwrap();
        for name in ["empty", "big", "dir", "link"] {
            assert!(matches!(s.status(name), Status::Unreadable(_)), "{name}");
        }
    }

    #[test]
    fn an_unreadable_hold_file_blocks() {
        if unsafe { libc::geteuid() } == 0 {
            return; // root reads everything
        }
        let (_t, s) = store();
        s.hold("alpha", None, None).unwrap();
        let path = s.dir().join("alpha.json");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
        assert!(matches!(s.status("alpha"), Status::Unreadable(_)));
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    }

    #[test]
    fn listing_skips_temporary_and_foreign_files() {
        let (_t, s) = store();
        s.hold("alpha", Some("r"), None).unwrap();
        fs::write(s.dir().join(".alpha.1.2.tmp"), b"x").unwrap();
        fs::write(s.dir().join("notes.txt"), b"x").unwrap();
        fs::write(s.dir().join("bad name.json"), b"x").unwrap();
        let targets: Vec<_> = s.list().unwrap().into_iter().map(|h| h.target).collect();
        assert_eq!(targets, ["alpha"]);
    }

    #[test]
    fn the_file_name_wins_over_the_content() {
        let (_t, s) = store();
        fs::create_dir_all(s.dir()).unwrap();
        fs::write(
            s.dir().join("alpha.json"),
            br#"{"target":"other","reason":"r","by":"b","since":"s"}"#,
        )
        .unwrap();
        let Status::Held(h) = s.status("alpha") else {
            panic!()
        };
        assert_eq!(h.target, "alpha");
        assert_eq!(s.status("other"), Status::Free);
    }
}
