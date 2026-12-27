//! Approvals: let an operator override one refused unlock.
//!
//! When the initrd differs from its baseline or the TPM PCRs differ from
//! theirs, the unlocker refuses and, with approvals enabled, records the
//! refusal as `<target>.pending.json`. Its id is a hash over what was seen:
//! the differing initrd entries and each differing PCR's expected and actual
//! value. `luks-ssh-unlock approve TARGET ID` only accepts the id that is
//! pending and writes `<target>.approved.json`. The unlocker then checks
//! again, and sends the passphrase only if the new checks produce the same
//! id; it removes the approval as it uses it. Anything else (a different
//! change, an expired approval, a file that cannot be read) refuses as
//! before.
//!
//! What an approval never covers: a broken or missing baseline signature, a
//! check that could not run, a hold, and the SSH host key, which is verified
//! as always.

use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::helper::request::Target;

/// Where approvals live unless `APPROVALS_DIR` says otherwise.
pub const DEFAULT_DIR: &str = "/var/lib/luks-ssh-unlock/approvals";
/// How long a refusal can be approved after it was last seen, and how long
/// an approval stays usable.
pub const DEFAULT_TTL: Duration = Duration::from_secs(15 * 60);
/// At most this many differing initrd entries are kept for display.
pub const MAX_ENTRIES: usize = 20;
/// Longest stored entry or `by`, in characters.
const MAX_TEXT: usize = 200;
/// A file larger than this is not one of ours.
const MAX_FILE: u64 = 64 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InitrdDiff {
    /// Number of differing entries (added and removed lines of the diff).
    pub changed: usize,
    /// The first [`MAX_ENTRIES`] of them, `+path` or `-path` with details.
    pub entries: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PcrDiff {
    pub index: u32,
    /// Baseline value; `None` if the baseline lacks the PCR.
    pub expected: Option<String>,
    /// Value the target reports; `None` if it reported none.
    pub actual: Option<String>,
}

/// A refused unlock that an operator may approve.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Refusal {
    pub target: String,
    pub host: String,
    pub id: String,
    /// Why, as logged.
    pub reason: String,
    pub initrd: Option<InitrdDiff>,
    pub tpm: Option<Vec<PcrDiff>>,
    /// RFC 3339: when this refusal was first seen.
    pub since: String,
    /// RFC 3339: until when it can be approved; renewed while it persists.
    pub expires: String,
}

/// An operator's approval of one refusal.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Approval {
    pub target: String,
    pub id: String,
    pub by: String,
    /// RFC 3339.
    pub at: String,
    /// RFC 3339.
    pub expires: String,
}

/// The full digest over everything the unlock decision depended on; the id
/// shown to people is its first 16 hex digits.
pub fn refusal_id(target: &str, initrd: Option<&[String]>, tpm: Option<&[PcrDiff]>) -> String {
    let mut h = Sha256::new();
    h.update(b"luks-ssh-unlock refusal v1\0");
    h.update(target.as_bytes());
    h.update(b"\0initrd\0");
    if let Some(entries) = initrd {
        let mut sorted: Vec<&String> = entries.iter().collect();
        sorted.sort();
        for e in sorted {
            h.update(e.as_bytes());
            h.update(b"\n");
        }
    }
    h.update(b"\0tpm\0");
    if let Some(pcrs) = tpm {
        let mut sorted: Vec<&PcrDiff> = pcrs.iter().collect();
        sorted.sort_by_key(|p| p.index);
        for p in sorted {
            h.update(
                format!(
                    "{}={}={}\n",
                    p.index,
                    p.expected.as_deref().unwrap_or("-"),
                    p.actual.as_deref().unwrap_or("-")
                )
                .as_bytes(),
            );
        }
    }
    h.finalize()
        .iter()
        .take(8)
        .map(|b| format!("{b:02x}"))
        .collect()
}

impl Refusal {
    /// A refusal over ALL_ENTRIES (every differing initrd line, not only the
    /// shown ones) and the differing PCRs.
    pub fn new(
        target: &str,
        host: &str,
        reason: &str,
        all_entries: Option<&[String]>,
        tpm: Option<Vec<PcrDiff>>,
        now: Timestamp,
        ttl: Duration,
    ) -> Self {
        let id = refusal_id(target, all_entries, tpm.as_deref());
        let initrd = all_entries.map(|e| InitrdDiff {
            changed: e.len(),
            entries: e.iter().take(MAX_ENTRIES).map(|s| clip(s)).collect(),
        });
        Self {
            target: target.to_string(),
            host: host.to_string(),
            id,
            reason: reason.to_string(),
            initrd,
            tpm,
            since: rfc3339(now),
            expires: rfc3339(later(now, ttl)),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ApproveError {
    #[error("invalid target name")]
    BadName,
    #[error("invalid approval id (16 hex digits)")]
    BadId,
    #[error("no refused unlock of {0} is waiting for approval")]
    NothingPending(String),
    #[error("the refusal of {target} has changed (pending id {pending}); not approving {given}")]
    WrongId {
        target: String,
        pending: String,
        given: String,
    },
    #[error("the refusal of {0} has expired; it is no longer waiting in its initrd")]
    Expired(String),
    #[error("{0}")]
    Io(#[from] io::Error),
}

pub struct ApprovalStore {
    dir: PathBuf,
    ttl: Duration,
}

impl ApprovalStore {
    pub fn new(dir: impl Into<PathBuf>, ttl: Duration) -> Self {
        Self {
            dir: dir.into(),
            ttl,
        }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn path(&self, target: &str, kind: &str) -> Result<PathBuf, ApproveError> {
        let t = Target::parse(target).map_err(|_| ApproveError::BadName)?;
        Ok(self.dir.join(format!("{}.{kind}.json", t.as_str())))
    }

    /// Record REFUSAL as pending, keeping when it was first seen if the same
    /// refusal is already pending.
    pub fn record(&self, refusal: &Refusal) -> Result<Refusal, ApproveError> {
        let path = self.path(&refusal.target, "pending")?;
        let mut refusal = refusal.clone();
        if let Ok(Some(old)) = read_json::<Refusal>(&path)
            && old.id == refusal.id
        {
            refusal.since = old.since;
        }
        write_json(&self.dir, &path, &refusal)?;
        Ok(refusal)
    }

    /// The pending refusal of TARGET, if any.
    pub fn pending(&self, target: &str) -> Result<Option<Refusal>, ApproveError> {
        Ok(read_json(&self.path(target, "pending")?)?)
    }

    /// Every pending refusal.
    pub fn list(&self) -> Result<Vec<Refusal>, ApproveError> {
        let entries = match fs::read_dir(&self.dir) {
            Ok(e) => e,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e.into()),
        };
        let mut out = Vec::new();
        for entry in entries {
            let entry = entry?;
            let name = entry.file_name();
            let Some(target) = name.to_str().and_then(|n| n.strip_suffix(".pending.json")) else {
                continue;
            };
            if Target::parse(target).is_err() {
                continue;
            }
            if let Ok(Some(r)) = read_json::<Refusal>(&entry.path()) {
                out.push(r);
            }
        }
        out.sort_by(|a, b| a.target.cmp(&b.target));
        Ok(out)
    }

    /// Approve the pending refusal ID of TARGET.
    pub fn approve(
        &self,
        target: &str,
        id: &str,
        by: &str,
        now: Timestamp,
    ) -> Result<Approval, ApproveError> {
        if id.len() != 16 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(ApproveError::BadId);
        }
        let id = id.to_ascii_lowercase();
        let pending = self
            .pending(target)?
            .ok_or_else(|| ApproveError::NothingPending(target.to_string()))?;
        if pending.id != id {
            return Err(ApproveError::WrongId {
                target: target.to_string(),
                pending: pending.id,
                given: id,
            });
        }
        if expired(&pending.expires, now) {
            return Err(ApproveError::Expired(target.to_string()));
        }
        let approval = Approval {
            target: target.to_string(),
            id,
            by: clip(by),
            at: rfc3339(now),
            expires: rfc3339(later(now, self.ttl)),
        };
        write_json(&self.dir, &self.path(target, "approved")?, &approval)?;
        Ok(approval)
    }

    /// Whether an approval for TARGET is waiting (lets the loop wake early).
    pub fn has_approval(&self, target: &str) -> bool {
        self.path(target, "approved").is_ok_and(|p| p.is_file())
    }

    /// Use the approval of TARGET if it is for ID and still valid: remove it
    /// and the pending refusal, and return it. Anything else returns `None`;
    /// an approval for another id is left for a later check to discard.
    pub fn take(&self, target: &str, id: &str, now: Timestamp) -> Option<Approval> {
        let path = self.path(target, "approved").ok()?;
        let approval = read_json::<Approval>(&path).ok().flatten()?;
        if approval.id != id || approval.target != target {
            return None;
        }
        // Remove first: an approval that cannot be removed is not used twice.
        fs::remove_file(&path).ok()?;
        if expired(&approval.expires, now) {
            return None;
        }
        if let Ok(p) = self.path(target, "pending") {
            let _ = fs::remove_file(p);
        }
        Some(approval)
    }

    /// Forget whatever is pending or approved for TARGET (it unlocked or
    /// booted).
    pub fn clear(&self, target: &str) {
        for kind in ["pending", "approved"] {
            if let Ok(p) = self.path(target, kind) {
                let _ = fs::remove_file(p);
            }
        }
    }
}

fn clip(s: &str) -> String {
    crate::hold::display_safe(s, MAX_TEXT)
}

pub fn rfc3339(t: Timestamp) -> String {
    t.strftime("%Y-%m-%dT%H:%M:%SZ").to_string()
}

fn later(now: Timestamp, ttl: Duration) -> Timestamp {
    now.checked_add(jiff::SignedDuration::try_from(ttl).unwrap_or(jiff::SignedDuration::ZERO))
        .unwrap_or(now)
}

/// Unparsable times count as expired.
fn expired(when: &str, now: Timestamp) -> bool {
    when.parse::<Timestamp>().map_or(true, |t| t <= now)
}

fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> io::Result<Option<T>> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    if !meta.file_type().is_file() || meta.len() > MAX_FILE {
        return Err(io::Error::other(format!(
            "{} is not a regular file of ours",
            path.display()
        )));
    }
    let mut data = Vec::new();
    fs::File::open(path)?
        .take(MAX_FILE + 1)
        .read_to_end(&mut data)?;
    serde_json::from_slice(&data)
        .map(Some)
        .map_err(|e| io::Error::other(format!("{}: {e}", path.display())))
}

/// Write atomically, mode 0640: the directory's group (the approvers, with
/// a set-group-id directory) may read what root writes and the other way.
fn write_json<T: Serialize>(dir: &Path, path: &Path, value: &T) -> io::Result<()> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o750)
        .create(dir)?;
    let tmp = dir.join(format!(
        ".{}.{}.tmp",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("x"),
        std::process::id()
    ));
    let mut json = serde_json::to_vec_pretty(value).map_err(io::Error::other)?;
    json.push(b'\n');
    let result = (|| -> io::Result<()> {
        let _ = fs::remove_file(&tmp);
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o640)
            .open(&tmp)?;
        file.set_permissions(fs::Permissions::from_mode(0o640))?;
        file.write_all(&json)?;
        file.sync_all()?;
        fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// `approve` and `approvals`.
pub mod cli {
    use super::*;
    use crate::ctx::Exit;

    pub fn approve(
        store: &ApprovalStore,
        target: &str,
        id: &str,
        by: &str,
    ) -> anyhow::Result<bool> {
        match store.approve(target, id, by, Timestamp::now()) {
            Ok(a) => {
                println!(
                    "Approved unlocking {} once despite refusal {} (by {}, valid until {}).",
                    a.target, a.id, a.by, a.expires
                );
                Ok(true)
            }
            Err(e @ ApproveError::Io(_)) => Err(Exit(1, format!("Cannot approve: {e}")).into()),
            Err(e) => Err(Exit(3, format!("Not approved: {e}")).into()),
        }
    }

    pub fn list(store: &ApprovalStore, json: bool) -> anyhow::Result<bool> {
        let pending = store.list()?;
        if json {
            println!("{}", serde_json::to_string_pretty(&pending)?);
        } else if pending.is_empty() {
            println!("No refused unlock is waiting for approval.");
        } else {
            for r in &pending {
                println!(
                    "{} ({}): {} [id {}, since {}, until {}]",
                    r.target, r.host, r.reason, r.id, r.since, r.expires
                );
            }
        }
        Ok(true)
    }

    /// The forced command of the approvers' SSH account: the client's
    /// command line is `approve TARGET ID [BY]` or `approvals`; nothing
    /// else runs. Prints one JSON object.
    pub fn ssh(store: &ApprovalStore, line: &str, user: &str) -> anyhow::Result<bool> {
        let words: Vec<&str> = line.split_ascii_whitespace().collect();
        let (ok, value) = match words.as_slice() {
            ["approve", target, id, rest @ ..] if rest.len() <= 1 => {
                let by = rest
                    .first()
                    .map_or_else(|| format!("ssh:{user}"), |b| format!("{b} (ssh:{user})"));
                match store.approve(target, id, &by, Timestamp::now()) {
                    Ok(a) => (true, serde_json::json!({ "ok": true, "approval": a })),
                    Err(e) => (
                        false,
                        serde_json::json!({ "ok": false, "error": e.to_string() }),
                    ),
                }
            }
            ["approvals"] => match store.list() {
                Ok(list) => (true, serde_json::json!({ "ok": true, "pending": list })),
                Err(e) => (
                    false,
                    serde_json::json!({ "ok": false, "error": e.to_string() }),
                ),
            },
            _ => (
                false,
                serde_json::json!({ "ok": false, "error": "usage: approve TARGET ID [BY] | approvals" }),
            ),
        };
        println!("{value}");
        Ok(ok)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn now() -> Timestamp {
        "2026-12-27T17:00:00Z".parse().unwrap()
    }

    fn pcr(i: u32, e: &str, a: &str) -> PcrDiff {
        PcrDiff {
            index: i,
            expected: Some(e.into()),
            actual: Some(a.into()),
        }
    }

    fn refusal(target: &str, actual: &str) -> Refusal {
        Refusal::new(
            target,
            "host.lan",
            "TPM PCRs differ",
            None,
            Some(vec![pcr(7, "aa", actual)]),
            now(),
            DEFAULT_TTL,
        )
    }

    #[test]
    fn id_depends_on_what_was_seen() {
        let a = refusal("ge2", "bb");
        assert_eq!(a.id.len(), 16);
        assert_eq!(a.id, refusal("ge2", "bb").id);
        assert_ne!(a.id, refusal("ge2", "cc").id);
        assert_ne!(a.id, refusal("gk4", "bb").id);
        let e1 = vec!["+/a".to_string(), "-/b".to_string()];
        let e2 = vec!["-/b".to_string(), "+/a".to_string()];
        assert_eq!(
            refusal_id("t", Some(&e1), None),
            refusal_id("t", Some(&e2), None)
        );
        assert_ne!(
            refusal_id("t", Some(&e1), None),
            refusal_id("t", None, None)
        );
    }

    #[test]
    fn approve_then_take_once() {
        let dir = tempfile::tempdir().unwrap();
        let store = ApprovalStore::new(dir.path(), DEFAULT_TTL);
        let r = refusal("ge2", "bb");
        store.record(&r).unwrap();
        assert!(matches!(
            store.approve("ge2", "0123456789abcdef", "me", now()),
            Err(ApproveError::WrongId { .. })
        ));
        assert!(matches!(
            store.approve("ge2", "xyz", "me", now()),
            Err(ApproveError::BadId)
        ));
        assert!(matches!(
            store.approve("gk4", &r.id, "me", now()),
            Err(ApproveError::NothingPending(_))
        ));
        let a = store.approve("ge2", &r.id, "me", now()).unwrap();
        assert_eq!(a.by, "me");
        assert!(store.has_approval("ge2"));
        // Another refusal does not use it.
        assert!(store.take("ge2", &refusal("ge2", "cc").id, now()).is_none());
        assert!(store.take("ge2", &r.id, now()).is_some());
        assert!(store.take("ge2", &r.id, now()).is_none());
        assert!(store.pending("ge2").unwrap().is_none());
    }

    #[test]
    fn expiry() {
        let dir = tempfile::tempdir().unwrap();
        let store = ApprovalStore::new(dir.path(), Duration::from_secs(60));
        let r = Refusal::new("ge2", "h", "x", None, None, now(), Duration::from_secs(60));
        store.record(&r).unwrap();
        let late: Timestamp = "2026-12-27T17:02:00Z".parse().unwrap();
        assert!(matches!(
            store.approve("ge2", &r.id, "me", late),
            Err(ApproveError::Expired(_))
        ));
        store.approve("ge2", &r.id, "me", now()).unwrap();
        assert!(store.take("ge2", &r.id, late).is_none());
        assert!(!store.has_approval("ge2"));
    }

    #[test]
    fn record_keeps_first_seen() {
        let dir = tempfile::tempdir().unwrap();
        let store = ApprovalStore::new(dir.path(), DEFAULT_TTL);
        store.record(&refusal("ge2", "bb")).unwrap();
        let mut again = refusal("ge2", "bb");
        again.since = "2030-01-01T00:00:00Z".into();
        assert_eq!(store.record(&again).unwrap().since, rfc3339(now()));
        let other = refusal("ge2", "cc");
        assert_eq!(store.record(&other).unwrap().since, other.since);
    }

    #[test]
    fn ssh_command_is_narrow() {
        let dir = tempfile::tempdir().unwrap();
        let store = ApprovalStore::new(dir.path(), DEFAULT_TTL);
        assert!(!cli::ssh(&store, "rm -rf /", "u").unwrap());
        assert!(!cli::ssh(&store, "approve ge2", "u").unwrap());
        assert!(cli::ssh(&store, "approvals", "u").unwrap());
        assert!(!cli::ssh(&store, "approve ../x 0123456789abcdef", "u").unwrap());
    }
}
