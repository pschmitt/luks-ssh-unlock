//! The unlock loop: check the target, and unlock it when it waits in its
//! initrd.

use std::time::Duration;

use anyhow::Result;
use serde::Serialize;

use crate::approval::{ApprovalStore, Refusal};
use crate::checksum::ChecksumResult;
use crate::ctx::Ctx;
use crate::log::Level;
use crate::notify::Event;
use crate::probe::InitrdProbe;
use crate::process::is_timeout;
use crate::tpm::{PcrCollection, TpmResult};

/// What a check found. Repeated states are logged once, so a host that stays
/// up (or down) does not fill the journal.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum State {
    /// Booted and unlocked: the healthcheck passed.
    Booted,
    /// The SSH port does not answer.
    Unreachable,
    /// SSH answers, but this is not the initrd (still booting/shutting down).
    NotInitrd,
    /// SSH login failed; cannot tell whether it is the initrd.
    InitrdSshFailed,
    /// Waiting in the initrd for its passphrase.
    Initrd,
    /// The initrd does not match its baseline; not unlocking.
    ChecksumFailed,
    /// The TPM PCRs do not match their baseline; not unlocking.
    TpmFailed,
    /// Sending the passphrase failed.
    UnlockFailed,
    /// The passphrase was accepted.
    Unlocked,
    /// The target is on hold: nothing is sent, whatever it is waiting for.
    Held,
}

impl State {
    /// One-shot exit status: is there nothing (left) to do?
    pub fn ok(self) -> bool {
        matches!(self, Self::Booted | Self::NotInitrd | Self::Unlocked)
    }
}

impl Ctx {
    fn retry_hint(&self) -> String {
        if self.s.once {
            String::new()
        } else {
            format!(" Retrying every {}s.", self.s.interval)
        }
    }

    /// Record STATE and log MESSAGE unless the state did not change (long
    /// running mode only). With EVENT, also notify.
    fn transition(&mut self, state: State, level: Level, event: Option<Event>, message: &str) {
        if self.state == Some(state) && !self.s.once {
            self.log.debug(format!("{message} (unchanged)"));
            return;
        }
        self.state = Some(state);
        match event {
            Some(event) => {
                self.notify_with(event, message, Some(serde_json::json!({ "state": state })))
            }
            None => self.log.log(level, message),
        }
    }

    /// The name approvals use: the instance name, else the host.
    fn approval_name(&self) -> String {
        self.s
            .target_name
            .clone()
            .unwrap_or_else(|| self.s.hostname.clone())
    }

    fn approvals(&self) -> ApprovalStore {
        ApprovalStore::new(&self.s.approvals.dir, self.s.approvals.ttl)
    }

    /// Refuse with STATE. Reported when the state changes, and also when
    /// the refusal is a different one than last time.
    fn refuse(&mut self, state: State, message: &str, refusal: Option<&Refusal>) {
        let id = refusal.map(|r| r.id.clone());
        let new = self.state != Some(state) || self.last_refusal != id || self.s.once;
        self.state = Some(state);
        self.last_refusal = id;
        if !new {
            self.log.debug(format!("{message} (unchanged)"));
            return;
        }
        let mut extra = serde_json::json!({ "state": state });
        if let Some(r) = refusal {
            extra["refusal"] = serde_json::to_value(r).unwrap_or_default();
            extra["approve"] = format!("approve {} {}", r.target, r.id).into();
        }
        self.notify_with(Event::Warning, message, Some(extra));
    }

    /// The initrd and TPM checks: `None` to go ahead and unlock, else the
    /// state the refusal left.
    /// A check that could not run (rather than one that found a difference)
    /// may only mean the host left its initrd meanwhile: another unlocker or
    /// someone at the console was faster. That is not worth a warning; the
    /// next check sees it booted.
    fn left_initrd(&mut self, host: &str) -> bool {
        match self.is_initrd() {
            Ok(InitrdProbe::Yes) => false,
            Ok(_) | Err(_) => {
                self.log.info(format!(
                    "{host} left its initrd while it was being checked (unlocked elsewhere?); checking again"
                ));
                true
            }
        }
    }

    fn verify_or_refuse(&mut self, host: &str) -> Result<Option<State>> {
        let mut reasons: Vec<String> = Vec::new();
        let mut entries: Option<Vec<String>> = None;
        let mut pcrs = None;
        match self.check_initrd_checksum()? {
            ChecksumResult::Failed(reason) => {
                if self.left_initrd(host) {
                    return Ok(Some(State::Initrd));
                }
                let msg = format!("Not unlocking {host}: {reason}.{}", self.retry_hint());
                self.refuse(State::ChecksumFailed, &msg, None);
                return Ok(Some(State::ChecksumFailed));
            }
            ChecksumResult::Differs { reason, entries: e } => {
                reasons.push(reason);
                entries = Some(e);
            }
            ChecksumResult::Passed | ChecksumResult::NotConfigured | ChecksumResult::Skipped => {}
        }
        match self.check_tpm_pcrs()? {
            TpmResult::Failed(reason) => {
                if self.left_initrd(host) {
                    return Ok(Some(State::Initrd));
                }
                reasons.push(reason);
                let state = if entries.is_some() {
                    State::ChecksumFailed
                } else {
                    State::TpmFailed
                };
                let msg = format!(
                    "Not unlocking {host}: {}.{}",
                    reasons.join("; "),
                    self.retry_hint()
                );
                self.refuse(state, &msg, None);
                return Ok(Some(state));
            }
            TpmResult::Differs { reason, pcrs: p } => {
                reasons.push(reason);
                pcrs = Some(p);
            }
            TpmResult::Passed | TpmResult::NotConfigured | TpmResult::Skipped => {}
        }
        if reasons.is_empty() {
            return Ok(None);
        }
        let state = if entries.is_some() {
            State::ChecksumFailed
        } else {
            State::TpmFailed
        };
        let reason = reasons.join("; ");
        if !self.s.approvals.enable {
            let msg = format!("Not unlocking {host}: {reason}.{}", self.retry_hint());
            self.refuse(state, &msg, None);
            return Ok(Some(state));
        }

        let name = self.approval_name();
        let now = jiff::Timestamp::now();
        let refusal = Refusal::new(
            &name,
            host,
            &reason,
            entries.as_deref(),
            pcrs,
            now,
            self.s.approvals.ttl,
        );
        let store = self.approvals();
        if let Some(approval) = store.take(&name, &refusal.id, now) {
            self.last_refusal = None;
            self.used_approval = serde_json::to_value(&approval).ok();
            let msg = format!(
                "Unlocking {host} despite: {reason}. Approved by {} at {} (refusal {}); the SSH host key is still verified",
                approval.by, approval.at, approval.id
            );
            self.notify_with(
                Event::Warning,
                &msg,
                Some(serde_json::json!({ "state": "approved", "approval": approval })),
            );
            return Ok(None);
        }
        let refusal = match store.record(&refusal) {
            Ok(r) => r,
            Err(e) => {
                self.log.warn(format!(
                    "Cannot record the refusal of {host} for approval in {}: {e}",
                    store.dir().display()
                ));
                refusal
            }
        };
        let msg = format!(
            "Not unlocking {host}: {reason}. To unlock it once anyway, approve this refusal: `luks-ssh-unlock approve {name} {}`.{}",
            refusal.id,
            self.retry_hint()
        );
        self.refuse(state, &msg, Some(&refusal));
        Ok(Some(state))
    }

    /// One check of the target, unlocking it if it waits in its initrd. A
    /// failed healthcheck alone never triggers an unlock: the initrd must be
    /// confirmed by `/etc/initrd-release` first.
    pub fn tick(&mut self) -> Result<State> {
        self.start_check();
        self.pin_connect_address()?;
        let host = self.s.hostname.clone();

        let booted = self.healthcheck();
        if !matches!(booted, Ok(true)) {
            // It may be rebooting: the next booted system is a new boot.
            self.pcr_collection = PcrCollection::default();
        }
        if booted? {
            if self.s.approvals.enable {
                self.approvals().clear(&self.approval_name());
            }
            self.last_refusal = None;
            self.fetch_initrd_checksum()?;
            self.fetch_tpm_pcrs()?;
            self.transition(
                State::Booted,
                Level::Info,
                None,
                &format!("{host} is up and unlocked (healthcheck passed); nothing to do"),
            );
            return Ok(State::Booted);
        }

        if !self.s.skip_port_check && !self.check_ssh_port()? {
            let msg = format!(
                "{host} is down: SSH on {} is not reachable.{}",
                self.s.route(),
                self.retry_hint()
            );
            self.transition(State::Unreachable, Level::Warning, None, &msg);
            return Ok(State::Unreachable);
        }

        match self.is_initrd()? {
            InitrdProbe::No => {
                let msg = format!(
                    "{host} answers on SSH but is not in its initrd (no /etc/initrd-release) and the healthcheck failed. Not unlocking; is it still booting or shutting down?"
                );
                self.transition(State::NotInitrd, Level::Warning, None, &msg);
                return Ok(State::NotInitrd);
            }
            InitrdProbe::Unknown(err) => {
                let err = err.trim_end_matches('.');
                let msg = format!(
                    "Cannot tell whether {host} waits for its LUKS passphrase: SSH login to {} failed: {err}. If it is in its initrd, check that this unlocker's key and the initrd host keys are set up for the initrd SSH server.",
                    self.s.route()
                );
                self.transition(
                    State::InitrdSshFailed,
                    Level::Error,
                    Some(Event::Failure),
                    &msg,
                );
                return Ok(State::InitrdSshFailed);
            }
            InitrdProbe::Yes => {}
        }

        // Keep a failure as the current state while we retry, so a host that
        // keeps failing is reported once, not on every check.
        if !matches!(
            self.state,
            Some(State::UnlockFailed | State::ChecksumFailed | State::TpmFailed)
        ) {
            self.transition(
                State::Initrd,
                Level::Info,
                None,
                &format!("{host} is waiting in its initrd for the LUKS passphrase"),
            );
        }

        // A hold is checked before anything else decides to send: not even a
        // forced unlock goes past it.
        if let Some(why) = self.hold_status().describe() {
            let msg = format!(
                "Not unlocking {host}: it is {why}. Release it with `luks-ssh-unlock release NAME`.{}",
                self.retry_hint()
            );
            self.transition(State::Held, Level::Warning, Some(Event::Warning), &msg);
            return Ok(State::Held);
        }

        if self.force {
            self.log.warn(format!(
                "Forced unlock: skipping the initrd checksum/signature, TPM PCR and SSH host-key checks for {host} (client-key authentication still applies)"
            ));
        } else if let Some(state) = self.verify_or_refuse(&host)? {
            return Ok(state);
        }

        self.log.info(format!(
            "Sending the LUKS passphrase to {host} (method: {})",
            self.s.luks_type.as_str()
        ));
        match self.unlock() {
            Ok(()) => {
                if self.s.approvals.enable {
                    self.approvals().clear(&self.approval_name());
                }
                self.last_refusal = None;
                let msg = format!("Unlocked {host}; it should finish booting shortly");
                if let Some(approval) = self.used_approval.take() {
                    // Always reported: the webhook tells the approver it worked.
                    self.state = Some(State::Unlocked);
                    self.notify_with(
                        Event::Success,
                        &msg,
                        Some(serde_json::json!({ "state": State::Unlocked, "approval": approval })),
                    );
                } else {
                    self.transition(State::Unlocked, Level::Info, Some(Event::Success), &msg);
                }
                Ok(State::Unlocked)
            }
            Err(e) if is_timeout(&e) => {
                self.used_approval = None;
                Err(e)
            }
            Err(e) => {
                self.used_approval = None;
                let msg = format!(
                    "Failed to unlock {host} (method: {}): {e:#}.{}",
                    self.s.luks_type.as_str(),
                    self.retry_hint()
                );
                self.transition(
                    State::UnlockFailed,
                    Level::Error,
                    Some(Event::Failure),
                    &msg,
                );
                Ok(State::UnlockFailed)
            }
        }
    }

    /// One check; timeouts and errors become log messages.
    pub fn tick_logged(&mut self) -> Option<State> {
        match self.tick() {
            Ok(state) => Some(state),
            Err(e) if is_timeout(&e) => {
                self.log.warn(format!(
                    "Check of {} took longer than {}s; aborted it",
                    self.s.hostname, self.s.tick_timeout
                ));
                None
            }
            Err(e) => {
                self.log
                    .error(format!("Check of {} failed: {e:#}", self.s.hostname));
                None
            }
        }
    }

    /// `run --once`: one attempt, exit status tells whether it succeeded.
    pub fn run_once(&mut self) -> Result<bool> {
        self.load_passphrase()?;
        self.log.info(format!(
            "Checking {} once ({}, LUKS method: {})",
            self.s.hostname,
            self.s.route(),
            self.s.luks_type.as_str()
        ));
        Ok(self.tick_logged().is_some_and(State::ok))
    }

    /// `run`: watch the target forever.
    pub fn run_forever(&mut self) -> Result<()> {
        self.load_passphrase()?;
        self.log.info(format!(
            "Watching {} ({}, LUKS method: {}), checking every {}s",
            self.s.hostname,
            self.s.route(),
            self.s.luks_type.as_str(),
            self.s.interval
        ));
        loop {
            self.tick_logged();
            self.sleep_interval();
        }
    }

    /// Wait for the next check, or less when an approval arrives: an
    /// operator who just approved should not wait for the interval.
    fn sleep_interval(&self) {
        let until = std::time::Instant::now() + Duration::from_secs(self.s.interval);
        let watch = self.s.approvals.enable
            && matches!(self.state, Some(State::ChecksumFailed | State::TpmFailed));
        let name = self.approval_name();
        let store = self.approvals();
        while std::time::Instant::now() < until {
            if watch && store.has_approval(&name) {
                self.log
                    .debug(format!("Approval for {name} arrived; checking now"));
                return;
            }
            std::thread::sleep(
                Duration::from_secs(1)
                    .min(until.saturating_duration_since(std::time::Instant::now())),
            );
        }
    }
}
