//! Notifications: the events file, Apprise and mail.
//!
//! A failed notification is logged and never stops the unlocker.

use std::fs;
use std::io::Write;
use std::process::Command;
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use crate::ctx::{Ctx, Mode};
use crate::log::Level;
use crate::process;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    Success,
    Warning,
    Failure,
}

impl Event {
    fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Warning => "warning",
            Self::Failure => "failure",
        }
    }

    fn level(self) -> Level {
        match self {
            Self::Success => Level::Info,
            Self::Warning => Level::Warning,
            Self::Failure => Level::Error,
        }
    }
}

impl Ctx {
    /// Expand `#placeholders` in a notification title or subject.
    pub fn template(&self, text: &str, event: Event, message: &str) -> String {
        let s = &self.s;
        let jump = s.jumphost.as_ref();
        let jport = jump.map(|j| j.port.to_string()).unwrap_or_default();
        let sleep = s.interval.to_string();
        let port = s.port.to_string();
        let pairs: [(&str, &str); 16] = [
            ("#self", "luks-ssh-unlock"),
            ("#event_type", event.as_str()),
            ("#event", message),
            ("#sleep_interval", &sleep),
            ("#hostname", &s.hostname),
            ("#username", &s.username),
            ("#port", &port),
            (
                "#jumphost",
                jump.map(|j| j.host.as_str()).unwrap_or_default(),
            ),
            (
                "#jusername",
                jump.map(|j| j.user.as_str()).unwrap_or_default(),
            ),
            ("#jport", &jport),
            ("#luks_type", s.luks_type.as_str()),
            ("#luks_password", "[REDACTED]"),
            (
                "#remote_cmd",
                s.healthcheck.command.as_deref().unwrap_or_default(),
            ),
            (
                "#remote_hostname",
                s.healthcheck.host.as_deref().unwrap_or_default(),
            ),
            (
                "#remote_username",
                s.healthcheck.user.as_deref().unwrap_or_default(),
            ),
            ("{{SSH_HOSTNAME}}", &s.hostname),
        ];
        let mut out = text.to_string();
        for (key, value) in pairs {
            out = out.replace(key, value);
        }
        out
    }

    /// Log MESSAGE and, outside status probes, send it to every configured
    /// notification channel. EXTRA (an object) adds fields for the webhook:
    /// the state, a refusal that may be approved, an approval that was used.
    pub fn notify_with(&self, event: Event, message: &str, extra: Option<serde_json::Value>) {
        self.log.log(event.level(), message);
        if self.mode == Mode::Status {
            return;
        }
        let n = &self.s.notify;

        if let Some(path) = &n.events_file {
            let result = path
                .parent()
                .map_or(Ok(()), fs::create_dir_all)
                .and_then(|_| fs::OpenOptions::new().create(true).append(true).open(path))
                .and_then(|mut f| {
                    writeln!(
                        f,
                        "{} {} {}",
                        crate::timestamp::local(jiff::Timestamp::now())
                            .strftime("%Y-%m-%dT%H:%M:%S%:z"),
                        event.as_str(),
                        message
                    )
                });
            if let Err(e) = result {
                self.log.warn(format!(
                    "Cannot write the events file {}: {e}",
                    path.display()
                ));
            }
        }

        if let Some(url) = &n.apprise_url {
            let mut body = serde_json::json!({ "body": message, "type": event.as_str() });
            if let Some(tag) = &n.apprise_tag {
                body["tag"] = tag.clone().into();
            }
            if let Some(title) = &n.apprise_title {
                body["title"] = self.template(title, event, message).into();
            }
            let agent: ureq::Agent = ureq::Agent::config_builder()
                .timeout_global(Some(std::time::Duration::from_secs(15)))
                .user_agent(concat!("luks-ssh-unlock/", env!("CARGO_PKG_VERSION")))
                .build()
                .into();
            if let Err(e) = agent.post(url).send_json(body) {
                self.log.warn(format!("Apprise notification failed: {e}"));
            }
        }

        if let Some(url) = self.webhook_url() {
            let mut body = serde_json::json!({
                "source": "luks-ssh-unlock",
                "version": 1,
                "controller": controller_name(),
                "target": self.s.target_name.as_deref().unwrap_or(&self.s.hostname),
                "host": self.s.hostname,
                "event": event.as_str(),
                "message": message,
                "time": crate::approval::rfc3339(jiff::Timestamp::now()),
            });
            if let Some(serde_json::Value::Object(extra)) = extra
                && let Some(obj) = body.as_object_mut()
            {
                obj.extend(extra);
            }
            let agent: ureq::Agent = ureq::Agent::config_builder()
                .timeout_global(Some(std::time::Duration::from_secs(15)))
                .user_agent(concat!("luks-ssh-unlock/", env!("CARGO_PKG_VERSION")))
                .build()
                .into();
            // The URL may carry a secret (a Home Assistant webhook id): the
            // error is reported without it.
            if let Err(e) = agent.post(&url).send_json(body) {
                let why = match e {
                    ureq::Error::StatusCode(code) => format!("HTTP {code}"),
                    ureq::Error::Timeout(_) => "timed out".into(),
                    _ => "request failed".into(),
                };
                self.log.warn(format!("Webhook notification failed: {why}"));
            }
        }

        if let Some(recipient) = &n.email_recipient
            && let Err(e) = self.send_mail(recipient, event, message)
        {
            self.log
                .warn(format!("Mail notification to {recipient} failed: {e}"));
        }
    }

    /// The webhook URL: given directly, or read from its file now (so a
    /// rotated secret is picked up without a restart).
    fn webhook_url(&self) -> Option<String> {
        let n = &self.s.notify;
        if let Some(url) = &n.webhook_url {
            return Some(url.clone());
        }
        let path = n.webhook_url_file.as_ref()?;
        match fs::read_to_string(path) {
            Ok(s) if !s.trim().is_empty() => Some(s.trim().to_string()),
            Ok(_) => {
                self.log
                    .warn(format!("Webhook URL file {} is empty", path.display()));
                None
            }
            Err(e) => {
                self.log.warn(format!(
                    "Cannot read the webhook URL file {}: {e}",
                    path.display()
                ));
                None
            }
        }
    }

    fn send_mail(&self, recipient: &str, event: Event, message: &str) -> std::io::Result<()> {
        let n = &self.s.notify;
        let mut mail = String::new();
        if let Some(from) = &n.email_from {
            mail.push_str(&format!("From: {from}\n"));
        }
        mail.push_str(&format!("To: {recipient}\n"));
        let subject = n
            .email_subject
            .as_deref()
            .map(|s| self.template(s, event, message))
            .unwrap_or_else(|| format!("luks-ssh-unlock: {} {}", self.s.hostname, event.as_str()));
        mail.push_str(&format!("Subject: {subject}\n"));
        mail.push_str("Content-Type: text/plain; charset=utf-8\n\n");
        mail.push_str(&format!(
            "Event type: {}\n\n{message}\n",
            event.as_str().to_uppercase()
        ));
        if self.log.debug_enabled() {
            mail.push_str(&format!(
                "\nTarget: {}\nLUKS method: {}\n",
                self.s.route(),
                self.s.luks_type.as_str()
            ));
        }

        let mut cmd = match &n.msmtp_account {
            Some(account) => {
                let mut c = Command::new("msmtp");
                c.args(["-a", account]);
                c
            }
            None => Command::new("sendmail"),
        };
        cmd.arg("--").arg(recipient);
        let deadline = Instant::now() + Duration::from_secs(60);
        let out = process::run(cmd, Some(Zeroizing::new(mail.into_bytes())), deadline)?;
        if out.success() {
            Ok(())
        } else if out.timed_out {
            Err(std::io::Error::other("timed out"))
        } else {
            Err(std::io::Error::other(
                out.error_line()
                    .unwrap_or_else(|| format!("exit code {:?}", out.code)),
            ))
        }
    }
}

/// This controller's host name, for the webhook payload.
fn controller_name() -> String {
    fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}
