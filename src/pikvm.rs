//! The console of a machine behind a PiKVM, through kvmd's own HTTP API: no
//! VNC anywhere.
//!
//! * `/api/ws` is opened first and kept open. It is what keeps kvmd's
//!   streamer running (kvmd stops it ten seconds after its last client), it
//!   reports the GPIO state, and it carries the key presses.
//! * A KVM switch in front of the PiKVM (a TESmart, say) is driven through
//!   kvmd's GPIO scheme: when the port's indicator input is off, its output
//!   is pulsed and the indicator awaited. Should the switch move to another
//!   port while the console is open, the session ends rather than show
//!   another machine's screen under this one's name.
//! * The picture is ustreamer's MJPEG stream, which only sends a frame when
//!   the screen changed; each frame goes to the viewer as a JPEG.
//! * Keys reach kvmd as USB HID keys, that is by position, so they are taken
//!   from the viewer by scancode (the viewer then types characters as the
//!   guest's layout needs them) and named the way kvmd names them, after the
//!   browser's `KeyboardEvent.code`.
//!
//! TLS is required. A PiKVM's certificate is normally self-signed for
//! `localhost`, which no name check can accept, so it can be pinned by its
//! SHA-256 fingerprint instead; otherwise the usual roots (and an optional
//! CA file) verify it. The password goes in request headers only, never in a
//! URL, a message or the log.

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Result;
use futures_util::{SinkExt, StreamExt};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tokio_rustls::rustls::client::danger::{
    HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
};
use tokio_rustls::rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use tokio_rustls::rustls::pki_types::pem::PemObject;
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use tokio_rustls::rustls::{
    self, CertificateError, ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme,
};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::{self, Message};
use zeroize::Zeroizing;

use crate::vnc::api::Screen;
use crate::vnc::{Backend, Input, Key, Rect, Update};

/// How long connecting (TCP and TLS) may take.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// How long kvmd may take to report the GPIO state after the WebSocket opened.
const STATE_TIMEOUT: Duration = Duration::from_secs(10);
/// How long the KVM switch may take to show the port it was asked for.
const SWITCH_TIMEOUT: Duration = Duration::from_secs(15);
/// The streamer starts when the WebSocket opens; until it is up, the stream
/// answers 502 or 503. Tries, and the pause between them.
const STREAM_TRIES: u32 = 30;
const STREAM_RETRY: Duration = Duration::from_millis(500);
/// Upper bounds for what the PiKVM sends.
const MAX_HEAD: usize = 16 * 1024;
const MAX_FRAME: usize = 8 * 1024 * 1024;
const MAX_BUFFER: usize = 2 * MAX_FRAME;
const MAX_WS_MESSAGE: usize = 1024 * 1024;
const MAX_CA_FILE: u64 = 1024 * 1024;

/// Where the PiKVM is and how to talk to it. Holds no secret: the password is
/// read from its file when the session starts and passed to [`connect`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Options {
    /// Host name or IP address of the PiKVM.
    pub host: String,
    pub port: u16,
    /// kvmd user (`admin` by default).
    pub user: String,
    /// SHA-256 of the PiKVM's certificate (DER), instead of a CA.
    pub fingerprint: Option<[u8; 32]>,
    /// Extra CA certificates, PEM.
    pub ca_file: Option<PathBuf>,
    /// The KVM switch port, as kvmd GPIO channels.
    pub switch: Option<Switch>,
}

/// A port of a KVM switch, as kvmd's GPIO scheme exposes it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Switch {
    /// The output to pulse to select the port (`server0_switch`).
    pub output: String,
    /// The input that is on while the port is selected (`server0_led`).
    pub input: String,
}

impl Options {
    fn authority(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == 443 {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }
}

/// Why a PiKVM session could not start or ended. Never carries the password,
/// a header or anything the PiKVM sent beyond a status code.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("cannot reach the PiKVM: {0}")]
    Connect(&'static str),
    #[error("the PiKVM refused the login (check the user and passwordFile)")]
    Auth,
    #[error("the PiKVM answered {0} to {1}")]
    Status(u16, &'static str),
    #[error("unexpected answer from the PiKVM: {0}")]
    Protocol(&'static str),
    #[error("caFile: {0}")]
    CaFile(&'static str),
    #[error("{0}")]
    Switch(String),
}

/// Parse a certificate fingerprint as `openssl x509 -fingerprint -sha256`
/// prints it, with or without a `sha256:` prefix and colons.
pub fn parse_fingerprint(text: &str) -> Option<[u8; 32]> {
    let text = text.trim();
    let text = text
        .strip_prefix("sha256:")
        .or_else(|| text.strip_prefix("SHA256:"))
        .or_else(|| text.strip_prefix("sha256 Fingerprint="))
        .unwrap_or(text);
    let hex: String = text.chars().filter(|c| *c != ':').collect();
    if hex.len() != 64 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

// ----------------------------------------------------------------------- TLS

/// Accepts exactly one certificate, by its SHA-256, and still checks that the
/// server holds its key (the handshake signatures).
#[derive(Debug)]
struct Pinned {
    fingerprint: [u8; 32],
    algorithms: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if Sha256::digest(end_entity.as_ref()).as_slice() == self.fingerprint {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

fn tls_config(opts: &Options) -> Result<ClientConfig, Error> {
    let provider: Arc<CryptoProvider> =
        Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());
    let builder = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|_| Error::Connect("no usable TLS version"))?;
    if let Some(fingerprint) = opts.fingerprint {
        let verifier = Pinned {
            fingerprint,
            algorithms: provider.signature_verification_algorithms,
        };
        return Ok(builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_no_client_auth());
    }
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(path) = &opts.ca_file {
        add_ca_file(&mut roots, path)?;
    }
    Ok(builder.with_root_certificates(roots).with_no_client_auth())
}

fn add_ca_file(roots: &mut RootCertStore, path: &Path) -> Result<(), Error> {
    let meta = std::fs::metadata(path).map_err(|_| Error::CaFile("cannot read it"))?;
    if !meta.is_file() || meta.len() > MAX_CA_FILE {
        return Err(Error::CaFile("not a PEM bundle"));
    }
    let pem = std::fs::read(path).map_err(|_| Error::CaFile("cannot read it"))?;
    let mut added = 0usize;
    for cert in CertificateDer::pem_slice_iter(&pem) {
        let cert = cert.map_err(|_| Error::CaFile("not valid PEM"))?;
        roots
            .add(cert)
            .map_err(|_| Error::CaFile("not a valid certificate"))?;
        added += 1;
    }
    if added == 0 {
        return Err(Error::CaFile("no certificate in it"));
    }
    Ok(())
}

// ---------------------------------------------------------------------- HTTP

type Io = TlsStream<TcpStream>;

/// What every request needs: where to go, who to be, and a TLS client.
#[derive(Clone)]
struct Client {
    opts: Arc<Options>,
    password: Arc<Zeroizing<String>>,
    tls: TlsConnector,
}

impl Client {
    async fn open(&self) -> Result<Io, Error> {
        let connect = async {
            let tcp = TcpStream::connect((self.opts.host.as_str(), self.opts.port))
                .await
                .map_err(|_| Error::Connect("TCP connection failed"))?;
            let _ = tcp.set_nodelay(true);
            let name = ServerName::try_from(self.opts.host.clone())
                .map_err(|_| Error::Connect("the host is not a valid TLS name"))?;
            self.tls
                .connect(name, tcp)
                .await
                .map_err(|_| Error::Connect("TLS handshake or certificate verification failed"))
        };
        tokio::time::timeout(CONNECT_TIMEOUT, connect)
            .await
            .map_err(|_| Error::Connect("timed out"))?
    }

    /// Send a request without a body and read the response head.
    async fn request(&self, method: &str, path: &str) -> Result<Response, Error> {
        let mut io = self.open().await?;
        let request = Zeroizing::new(format!(
            "{method} {path} HTTP/1.1\r\nHost: {}\r\nX-KVMD-User: {}\r\nX-KVMD-Passwd: {}\r\n\
             Accept: */*\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            self.opts.authority(),
            self.opts.user,
            self.password.as_str(),
        ));
        io.write_all(request.as_bytes())
            .await
            .map_err(|_| Error::Connect("connection lost"))?;
        io.flush()
            .await
            .map_err(|_| Error::Connect("connection lost"))?;
        read_response(BufReader::new(io)).await
    }

    async fn websocket(&self) -> Result<WebSocketStream<Io>, Error> {
        let io = self.open().await?;
        let url = format!("wss://{}/api/ws?stream=1", self.opts.authority());
        let mut request = url
            .into_client_request()
            .map_err(|_| Error::Connect("the host is not usable in a URL"))?;
        let user =
            HeaderValue::from_str(&self.opts.user).map_err(|_| Error::Protocol("bad user name"))?;
        let mut password = HeaderValue::from_str(self.password.as_str())
            .map_err(|_| Error::Protocol("the password cannot be sent in a header"))?;
        password.set_sensitive(true);
        request.headers_mut().insert("X-KVMD-User", user);
        request.headers_mut().insert("X-KVMD-Passwd", password);
        let config = WebSocketConfig::default()
            .max_message_size(Some(MAX_WS_MESSAGE))
            .max_frame_size(Some(MAX_WS_MESSAGE));
        match tokio_tungstenite::client_async_with_config(request, io, Some(config)).await {
            Ok((ws, _)) => Ok(ws),
            Err(tungstenite::Error::Http(r)) if matches!(r.status().as_u16(), 401 | 403) => {
                Err(Error::Auth)
            }
            Err(tungstenite::Error::Http(r)) => Err(Error::Status(r.status().as_u16(), "/api/ws")),
            Err(_) => Err(Error::Connect("the WebSocket handshake failed")),
        }
    }
}

struct Response {
    status: u16,
    headers: Vec<(String, String)>,
    body: Body,
}

impl Response {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

async fn read_response(mut io: BufReader<Io>) -> Result<Response, Error> {
    let lost = |_| Error::Connect("connection lost");
    let mut head = Vec::new();
    let mut lines = Vec::new();
    loop {
        let start = head.len();
        let n = (&mut io)
            .take((MAX_HEAD - head.len().min(MAX_HEAD)) as u64 + 1)
            .read_until(b'\n', &mut head)
            .await
            .map_err(lost)?;
        if n == 0 || head.len() > MAX_HEAD {
            return Err(Error::Protocol("the response head is missing or too large"));
        }
        let line = String::from_utf8_lossy(&head[start..])
            .trim_end_matches(['\r', '\n'])
            .to_string();
        if line.is_empty() {
            break;
        }
        lines.push(line);
    }
    let mut lines = lines.into_iter();
    let status_line = lines.next().unwrap_or_default();
    let mut parts = status_line.split(' ');
    let (Some(version), Some(code)) = (parts.next(), parts.next()) else {
        return Err(Error::Protocol("not an HTTP response"));
    };
    if !version.starts_with("HTTP/1.") {
        return Err(Error::Protocol("not an HTTP/1 response"));
    }
    let status = code
        .parse::<u16>()
        .map_err(|_| Error::Protocol("not an HTTP response"))?;
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| {
            l.split_once(':')
                .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        })
        .collect();
    let chunked = headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked")
    });
    let length = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.parse::<usize>().ok());
    let mode = if chunked {
        Mode::Chunked {
            left: 0,
            done: false,
        }
    } else if let Some(n) = length {
        Mode::Length(n)
    } else {
        Mode::Close
    };
    Ok(Response {
        status,
        headers,
        body: Body { io, mode },
    })
}

enum Mode {
    Chunked { left: usize, done: bool },
    Length(usize),
    Close,
}

/// A response body, de-chunked.
struct Body {
    io: BufReader<Io>,
    mode: Mode,
}

impl Body {
    /// Append what arrives next to `out`; 0 at the end of the body.
    async fn read(&mut self, out: &mut Vec<u8>) -> Result<usize, Error> {
        let lost = |_| Error::Connect("connection lost");
        let mut buf = [0u8; 16 * 1024];
        match &mut self.mode {
            Mode::Length(0) => Ok(0),
            Mode::Length(left) => {
                let want = (*left).min(buf.len());
                let n = self.io.read(&mut buf[..want]).await.map_err(lost)?;
                if n == 0 {
                    return Err(Error::Connect("connection lost"));
                }
                *left -= n;
                out.extend_from_slice(&buf[..n]);
                Ok(n)
            }
            Mode::Close => {
                let n = self.io.read(&mut buf).await.map_err(lost)?;
                out.extend_from_slice(&buf[..n]);
                Ok(n)
            }
            Mode::Chunked { done: true, .. } => Ok(0),
            Mode::Chunked { left, done } => {
                if *left == 0 {
                    let mut line = Vec::new();
                    (&mut self.io)
                        .take(1024)
                        .read_until(b'\n', &mut line)
                        .await
                        .map_err(lost)?;
                    let text = std::str::from_utf8(&line)
                        .map_err(|_| Error::Protocol("bad chunk size"))?;
                    let size = text.split(';').next().unwrap_or_default().trim();
                    let size = usize::from_str_radix(size, 16)
                        .map_err(|_| Error::Protocol("bad chunk size"))?;
                    if size == 0 {
                        *done = true;
                        return Ok(0);
                    }
                    *left = size;
                }
                let want = (*left).min(buf.len());
                let n = self.io.read(&mut buf[..want]).await.map_err(lost)?;
                if n == 0 {
                    return Err(Error::Connect("connection lost"));
                }
                *left -= n;
                out.extend_from_slice(&buf[..n]);
                if *left == 0 {
                    let mut crlf = [0u8; 2];
                    self.io.read_exact(&mut crlf).await.map_err(lost)?;
                    if &crlf != b"\r\n" {
                        return Err(Error::Protocol("bad chunk end"));
                    }
                }
                Ok(n)
            }
        }
    }

    /// The whole body, bounded.
    async fn bytes(&mut self, max: usize) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        while self.read(&mut out).await? > 0 {
            if out.len() > max {
                return Err(Error::Protocol("the response is too large"));
            }
        }
        Ok(out)
    }
}

/// The parts of a `multipart/x-mixed-replace` body, one JPEG each.
struct Parts {
    body: Body,
    delimiter: Vec<u8>,
    buf: Vec<u8>,
}

impl Parts {
    fn new(body: Body, content_type: &str) -> Result<Self, Error> {
        let boundary = content_type
            .split(';')
            .filter_map(|p| p.trim().strip_prefix("boundary="))
            .next()
            .map(|b| b.trim_matches('"'))
            .filter(|b| !b.is_empty() && b.len() <= 70)
            .ok_or(Error::Protocol("the video stream has no boundary"))?;
        Ok(Self {
            body,
            delimiter: format!("--{boundary}").into_bytes(),
            buf: Vec::new(),
        })
    }

    async fn next(&mut self) -> Result<Vec<u8>, Error> {
        loop {
            if let Some(frame) = self.take()? {
                return Ok(frame);
            }
            if self.buf.len() > MAX_BUFFER {
                return Err(Error::Protocol("the video stream is not multipart"));
            }
            if self.body.read(&mut self.buf).await? == 0 {
                return Err(Error::Connect("the video stream ended"));
            }
        }
    }

    /// A complete part at the front of the buffer, consumed.
    fn take(&mut self) -> Result<Option<Vec<u8>>, Error> {
        let Some(start) = find(&self.buf, &self.delimiter) else {
            // Keep a tail that may be the start of a delimiter.
            let keep = self.delimiter.len();
            if self.buf.len() > keep {
                self.buf.drain(..self.buf.len() - keep);
            }
            return Ok(None);
        };
        let Some(head_end) = find(&self.buf[start..], b"\r\n\r\n").map(|i| start + i + 4) else {
            return Ok(None);
        };
        let head = String::from_utf8_lossy(&self.buf[start..head_end]).to_string();
        let length = head
            .lines()
            .filter_map(|l| l.split_once(':'))
            .find(|(k, _)| k.trim().eq_ignore_ascii_case("content-length"))
            .and_then(|(_, v)| v.trim().parse::<usize>().ok())
            .ok_or(Error::Protocol("a video frame has no length"))?;
        if length > MAX_FRAME {
            return Err(Error::Protocol("a video frame is too large"));
        }
        if self.buf.len() < head_end + length {
            return Ok(None);
        }
        let frame = self.buf[head_end..head_end + length].to_vec();
        self.buf.drain(..head_end + length);
        Ok(Some(frame))
    }
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

// --------------------------------------------------------------------- kvmd

/// The state of a GPIO input in a kvmd `gpio` event, if the event has it.
fn gpio_input(message: &str, input: &str) -> Option<bool> {
    let v: serde_json::Value = serde_json::from_str(message).ok()?;
    if v.get("event_type")?.as_str()? != "gpio" {
        return None;
    }
    v.get("event")?
        .get("state")?
        .get("inputs")?
        .get(input)?
        .get("state")?
        .as_bool()
}

/// Wait on the WebSocket until `input` is reported as `want`. Any input state
/// at all when `want` is `None`.
async fn await_input(
    ws: &mut WebSocketStream<Io>,
    input: &str,
    want: Option<bool>,
    timeout: Duration,
) -> Result<Option<bool>, Error> {
    let wait = async {
        while let Some(message) = ws.next().await {
            match message {
                Ok(Message::Text(text)) => {
                    if let Some(state) = gpio_input(&text, input)
                        && want.is_none_or(|w| w == state)
                    {
                        return Ok(Some(state));
                    }
                }
                Ok(Message::Close(_)) | Err(_) => break,
                Ok(_) => {}
            }
        }
        Err(Error::Connect("the PiKVM closed the WebSocket"))
    };
    match tokio::time::timeout(timeout, wait).await {
        Ok(r) => r,
        Err(_) => Ok(None),
    }
}

async fn pulse(client: &Client, output: &str) -> Result<(), Error> {
    if !output
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(Error::Switch(format!("invalid GPIO channel {output:?}")));
    }
    let mut response = client
        .request("POST", &format!("/api/gpio/pulse?channel={output}"))
        .await?;
    let _ = response.body.bytes(64 * 1024).await;
    match response.status {
        200 => Ok(()),
        401 | 403 => Err(Error::Auth),
        s => Err(Error::Status(s, "/api/gpio/pulse")),
    }
}

/// Open the MJPEG stream, waiting for the streamer to come up.
async fn open_stream(client: &Client) -> Result<Parts, Error> {
    let mut tries = 0;
    loop {
        let mut response = client.request("GET", "/streamer/stream").await?;
        match response.status {
            200 => {
                let content_type = response
                    .header("content-type")
                    .unwrap_or_default()
                    .to_string();
                if !content_type.to_ascii_lowercase().starts_with("multipart/") {
                    return Err(Error::Protocol("the video stream is not multipart"));
                }
                return Parts::new(response.body, &content_type);
            }
            401 | 403 => return Err(Error::Auth),
            502 | 503 if tries < STREAM_TRIES => {
                let _ = response.body.bytes(64 * 1024).await;
                tries += 1;
                tokio::time::sleep(STREAM_RETRY).await;
            }
            s => return Err(Error::Status(s, "/streamer/stream")),
        }
    }
}

// ------------------------------------------------------------------ backend

type Frame = Option<Arc<Vec<u8>>>;

struct Receivers {
    frames: watch::Receiver<Frame>,
    errors: mpsc::UnboundedReceiver<String>,
}

/// A live PiKVM console, for the viewer.
pub struct PiKvm {
    name: String,
    keys: mpsc::UnboundedSender<String>,
    rx: tokio::sync::Mutex<Receivers>,
    pending: Mutex<VecDeque<Update>>,
    size: Mutex<(u16, u16)>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
}

/// Connect: open the WebSocket, select the KVM switch port, start the video.
/// `status` is told about the steps that take a while.
pub async fn connect(
    opts: &Options,
    password: Zeroizing<String>,
    status: impl Fn(&str),
) -> Result<PiKvm, Error> {
    let client = Client {
        opts: Arc::new(opts.clone()),
        password: Arc::new(password),
        tls: TlsConnector::from(Arc::new(tls_config(opts)?)),
    };
    let mut ws = client.websocket().await?;
    if let Some(switch) = &opts.switch {
        let state = await_input(&mut ws, &switch.input, None, STATE_TIMEOUT).await?;
        match state {
            None => {
                return Err(Error::Switch(format!(
                    "the PiKVM does not report the GPIO input {:?}",
                    switch.input
                )));
            }
            Some(true) => {}
            Some(false) => {
                status("switching the KVM to this machine");
                pulse(&client, &switch.output).await?;
                if await_input(&mut ws, &switch.input, Some(true), SWITCH_TIMEOUT)
                    .await?
                    .is_none()
                {
                    return Err(Error::Switch(
                        "the KVM switch did not change to this machine's port".into(),
                    ));
                }
            }
        }
    }
    status("waiting for the PiKVM's video");
    let parts = open_stream(&client).await?;

    let (keys_tx, keys_rx) = mpsc::unbounded_channel();
    let (errors_tx, errors_rx) = mpsc::unbounded_channel();
    let (frames_tx, frames_rx) = watch::channel(None);
    let watched = opts.switch.as_ref().map(|s| s.input.clone());
    let tasks = vec![
        tokio::spawn(ws_task(ws, keys_rx, errors_tx.clone(), watched)),
        tokio::spawn(video_task(parts, frames_tx, errors_tx)),
    ];
    Ok(PiKvm {
        name: format!("PiKVM {}", opts.host),
        keys: keys_tx,
        rx: tokio::sync::Mutex::new(Receivers {
            frames: frames_rx,
            errors: errors_rx,
        }),
        // Frames come unasked, and keys go by position.
        pending: Mutex::new(VecDeque::from([Update::Pushing(true), Update::Scancodes])),
        size: Mutex::new((0, 0)),
        tasks: Mutex::new(tasks),
    })
}

async fn ws_task(
    ws: WebSocketStream<Io>,
    mut keys: mpsc::UnboundedReceiver<String>,
    errors: mpsc::UnboundedSender<String>,
    watched: Option<String>,
) {
    let (mut sink, mut stream) = ws.split();
    let lost = "the connection to the PiKVM was lost".to_string();
    loop {
        tokio::select! {
            key = keys.recv() => {
                let Some(key) = key else { return };
                if sink.send(Message::Text(key.into())).await.is_err() {
                    let _ = errors.send(lost);
                    return;
                }
            }
            message = stream.next() => match message {
                Some(Ok(Message::Text(text))) => {
                    if let Some(input) = &watched
                        && gpio_input(&text, input) == Some(false)
                    {
                        let _ = errors.send(
                            "the KVM switch moved to another machine".to_string(),
                        );
                        return;
                    }
                }
                Some(Ok(Message::Close(_)) | Err(_)) | None => {
                    let _ = errors.send(lost);
                    return;
                }
                Some(Ok(_)) => {}
            },
        }
    }
}

async fn video_task(
    mut parts: Parts,
    frames: watch::Sender<Frame>,
    errors: mpsc::UnboundedSender<String>,
) {
    loop {
        match parts.next().await {
            Ok(frame) => {
                frames.send_replace(Some(Arc::new(frame)));
            }
            Err(e) => {
                let _ = errors.send(e.to_string());
                return;
            }
        }
    }
}

/// The size of a JPEG, from its start-of-frame marker. The viewer decodes the
/// picture itself (and checks it against this size).
fn jpeg_size(data: &[u8]) -> Option<(u16, u16)> {
    if !data.starts_with(&[0xff, 0xd8]) {
        return None;
    }
    let mut i = 2;
    loop {
        // Markers may be padded with any number of 0xff bytes.
        while *data.get(i)? == 0xff && *data.get(i + 1)? == 0xff {
            i += 1;
        }
        if *data.get(i)? != 0xff {
            return None;
        }
        let marker = *data.get(i + 1)?;
        i += 2;
        match marker {
            // Markers without a segment.
            0x01 | 0xd0..=0xd7 => continue,
            // End of image, or start of scan before any frame header.
            0xd9 | 0xda => return None,
            _ => {}
        }
        let len = usize::from(u16::from_be_bytes([*data.get(i)?, *data.get(i + 1)?]));
        if len < 2 {
            return None;
        }
        // SOF0 to SOF15, except DHT (c4), JPG (c8) and DAC (cc).
        if (0xc0..=0xcf).contains(&marker) && !matches!(marker, 0xc4 | 0xc8 | 0xcc) {
            let height = u16::from_be_bytes([*data.get(i + 3)?, *data.get(i + 4)?]);
            let width = u16::from_be_bytes([*data.get(i + 5)?, *data.get(i + 6)?]);
            return (width > 0 && height > 0).then_some((width, height));
        }
        i += len;
    }
}

impl Backend for PiKvm {
    async fn recv(&self) -> Result<Update> {
        if let Some(update) = self.pending.lock().unwrap().pop_front() {
            return Ok(update);
        }
        let mut rx = self.rx.lock().await;
        let Receivers { frames, errors } = &mut *rx;
        loop {
            // Both are cancel-safe, and nothing is awaited once one of them
            // produced something.
            tokio::select! {
                biased;
                error = errors.recv() => {
                    return Ok(Update::Error(
                        error.unwrap_or_else(|| "the PiKVM session ended".into()),
                    ));
                }
                changed = frames.changed() => {
                    if changed.is_err() {
                        return Ok(Update::Error("the video stream ended".into()));
                    }
                    let Some(frame) = frames.borrow_and_update().clone() else {
                        continue;
                    };
                    // A frame that is not a JPEG is dropped, not a reason to stop.
                    let Some((width, height)) = jpeg_size(&frame) else {
                        continue;
                    };
                    let rect = Rect { x: 0, y: 0, width, height };
                    let mut pending = self.pending.lock().unwrap();
                    let mut size = self.size.lock().unwrap();
                    if *size != (width, height) {
                        *size = (width, height);
                        pending.push_back(Update::Resolution(Screen { width, height }));
                    }
                    pending.push_back(Update::Jpeg(rect, frame.as_ref().clone()));
                    pending.push_back(Update::FrameEnd);
                    return Ok(pending.pop_front().expect("just pushed"));
                }
            }
        }
    }

    async fn send(&self, input: Input) -> Result<()> {
        if let Input::Key(key) = input
            && let Some(code) = key_code(&key)
        {
            let event = serde_json::json!({
                "event_type": "key",
                "event": {"key": code, "state": key.down},
            });
            let _ = self.keys.send(event.to_string());
        }
        // The pointer (the PiKVM's mouse is not used for text consoles),
        // refreshes (frames are pushed), the clipboard and resizing do not
        // apply.
        Ok(())
    }

    async fn resolution(&self) -> (u16, u16) {
        *self.size.lock().unwrap()
    }

    async fn name(&self) -> String {
        self.name.clone()
    }

    async fn close(&self) {
        for task in self.tasks.lock().unwrap().drain(..) {
            task.abort();
        }
    }
}

impl Drop for PiKvm {
    fn drop(&mut self) {
        for task in self.tasks.lock().unwrap().drain(..) {
            task.abort();
        }
    }
}

// --------------------------------------------------------------------- keys

/// kvmd's name of a key: by scancode when the viewer gave one, else for the
/// keys that type no character, by keysym.
fn key_code(key: &Key) -> Option<&'static str> {
    key.scancode
        .and_then(xt_code)
        .or_else(|| keysym_code(key.keysym))
}

/// The key at an XT scancode (QEMU numbering: `0xe0`-prefixed keys have bit 7
/// set), named after `KeyboardEvent.code`.
fn xt_code(scancode: u16) -> Option<&'static str> {
    Some(match scancode {
        0x01 => "Escape",
        0x02 => "Digit1",
        0x03 => "Digit2",
        0x04 => "Digit3",
        0x05 => "Digit4",
        0x06 => "Digit5",
        0x07 => "Digit6",
        0x08 => "Digit7",
        0x09 => "Digit8",
        0x0a => "Digit9",
        0x0b => "Digit0",
        0x0c => "Minus",
        0x0d => "Equal",
        0x0e => "Backspace",
        0x0f => "Tab",
        0x10 => "KeyQ",
        0x11 => "KeyW",
        0x12 => "KeyE",
        0x13 => "KeyR",
        0x14 => "KeyT",
        0x15 => "KeyY",
        0x16 => "KeyU",
        0x17 => "KeyI",
        0x18 => "KeyO",
        0x19 => "KeyP",
        0x1a => "BracketLeft",
        0x1b => "BracketRight",
        0x1c => "Enter",
        0x1d => "ControlLeft",
        0x1e => "KeyA",
        0x1f => "KeyS",
        0x20 => "KeyD",
        0x21 => "KeyF",
        0x22 => "KeyG",
        0x23 => "KeyH",
        0x24 => "KeyJ",
        0x25 => "KeyK",
        0x26 => "KeyL",
        0x27 => "Semicolon",
        0x28 => "Quote",
        0x29 => "Backquote",
        0x2a => "ShiftLeft",
        0x2b => "Backslash",
        0x2c => "KeyZ",
        0x2d => "KeyX",
        0x2e => "KeyC",
        0x2f => "KeyV",
        0x30 => "KeyB",
        0x31 => "KeyN",
        0x32 => "KeyM",
        0x33 => "Comma",
        0x34 => "Period",
        0x35 => "Slash",
        0x36 => "ShiftRight",
        0x38 => "AltLeft",
        0x39 => "Space",
        0x3a => "CapsLock",
        0x3b => "F1",
        0x3c => "F2",
        0x3d => "F3",
        0x3e => "F4",
        0x3f => "F5",
        0x40 => "F6",
        0x41 => "F7",
        0x42 => "F8",
        0x43 => "F9",
        0x44 => "F10",
        0x56 => "IntlBackslash",
        0x57 => "F11",
        0x58 => "F12",
        0x9d => "ControlRight",
        0xb8 => "AltRight",
        0xc7 => "Home",
        0xc8 => "ArrowUp",
        0xc9 => "PageUp",
        0xcb => "ArrowLeft",
        0xcd => "ArrowRight",
        0xcf => "End",
        0xd0 => "ArrowDown",
        0xd1 => "PageDown",
        0xd2 => "Insert",
        0xd3 => "Delete",
        0xdb => "MetaLeft",
        _ => return None,
    })
}

/// Keys that type no character, by keysym.
fn keysym_code(keysym: u32) -> Option<&'static str> {
    Some(match keysym {
        0xff08 => "Backspace",
        0xff09 => "Tab",
        0xff0d => "Enter",
        0xff1b => "Escape",
        0xff50 => "Home",
        0xff51 => "ArrowLeft",
        0xff52 => "ArrowUp",
        0xff53 => "ArrowRight",
        0xff54 => "ArrowDown",
        0xff55 => "PageUp",
        0xff56 => "PageDown",
        0xff57 => "End",
        0xff63 => "Insert",
        0xffff => "Delete",
        0xffbe => "F1",
        0xffbf => "F2",
        0xffc0 => "F3",
        0xffc1 => "F4",
        0xffc2 => "F5",
        0xffc3 => "F6",
        0xffc4 => "F7",
        0xffc5 => "F8",
        0xffc6 => "F9",
        0xffc7 => "F10",
        0xffc8 => "F11",
        0xffc9 => "F12",
        0xffe1 => "ShiftLeft",
        0xffe2 => "ShiftRight",
        0xffe3 => "ControlLeft",
        0xffe4 => "ControlRight",
        0xffe9 => "AltLeft",
        0xffea => "AltRight",
        0xfe03 => "AltRight",
        0xffeb => "MetaLeft",
        0x20 => "Space",
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;
    use tokio_rustls::rustls::ServerConfig;
    use tokio_rustls::rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

    const PASSWORD: &str = "s3cret-pw";

    fn rt() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    }

    /// A tiny JPEG of the given size (headers only matter here).
    fn jpeg(width: u16, height: u16) -> Vec<u8> {
        let mut out = vec![0xff, 0xd8];
        // SOF0: length 11, precision 8, height, width, 1 component.
        out.extend_from_slice(&[0xff, 0xc0, 0x00, 0x0b, 0x08]);
        out.extend_from_slice(&height.to_be_bytes());
        out.extend_from_slice(&width.to_be_bytes());
        out.extend_from_slice(&[0x01, 0x01, 0x11, 0x00]);
        out.extend_from_slice(&[0xff, 0xd9]);
        out
    }

    struct Fixture {
        fingerprint: [u8; 32],
        acceptor: TlsAcceptor,
    }

    fn fixture() -> Fixture {
        let key = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let der = PrivatePkcs8KeyDer::from(key.signing_key.serialize_der());
        let provider = Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());
        let config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![key.cert.der().clone()], PrivateKeyDer::Pkcs8(der))
            .unwrap();
        let mut fingerprint = [0u8; 32];
        fingerprint.copy_from_slice(Sha256::digest(key.cert.der().as_ref()).as_slice());
        Fixture {
            fingerprint,
            acceptor: TlsAcceptor::from(Arc::new(config)),
        }
    }

    /// What the fake kvmd saw.
    #[derive(Default)]
    struct Seen {
        pulses: Vec<String>,
        keys: Vec<String>,
        unauthorized: usize,
    }

    /// A fake kvmd: `/api/ws` (GPIO state, key events), `/api/gpio/pulse`
    /// and `/streamer/stream` (two frames, then the stream stays open).
    /// `selected` is the state of `server0_led`; a pulse sets it.
    async fn kvmd(fx: &Fixture, selected: bool) -> (u16, Arc<Mutex<Seen>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Seen::default()));
        let led = Arc::new(Mutex::new(selected));
        let notify = Arc::new(tokio::sync::Notify::new());
        let acceptor = fx.acceptor.clone();
        let task_seen = seen.clone();
        let stream_calls = Arc::new(AtomicUsize::new(0));
        tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    return;
                };
                let (acceptor, seen, led, notify, calls) = (
                    acceptor.clone(),
                    task_seen.clone(),
                    led.clone(),
                    notify.clone(),
                    stream_calls.clone(),
                );
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    serve(tls, seen, led, notify, calls).await;
                });
            }
        });
        (port, seen)
    }

    async fn serve(
        tls: tokio_rustls::server::TlsStream<TcpStream>,
        seen: Arc<Mutex<Seen>>,
        led: Arc<Mutex<bool>>,
        notify: Arc<tokio::sync::Notify>,
        calls: Arc<AtomicUsize>,
    ) {
        let mut io = BufReader::new(tls);
        let mut head = Vec::new();
        loop {
            let start = head.len();
            if io.read_until(b'\n', &mut head).await.unwrap_or(0) == 0 {
                return;
            }
            if &head[start..] == b"\r\n" {
                break;
            }
        }
        let text = String::from_utf8_lossy(&head).to_string();
        let path = text.split(' ').nth(1).unwrap_or_default().to_string();
        if !text.contains(&format!("X-KVMD-Passwd: {PASSWORD}"))
            && !text.contains(&format!("x-kvmd-passwd: {PASSWORD}"))
        {
            seen.lock().unwrap().unauthorized += 1;
            let _ = io
                .get_mut()
                .write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n")
                .await;
            return;
        }
        let state = |on: bool| {
            format!(
                r#"{{"event_type":"gpio","event":{{"state":{{"inputs":{{"server0_led":{{"online":true,"state":{on}}}}}}}}}}}"#
            )
        };
        if path.starts_with("/api/ws") {
            let key = text
                .lines()
                .find_map(|l| {
                    l.split_once(':')
                        .filter(|(k, _)| k.eq_ignore_ascii_case("sec-websocket-key"))
                })
                .map(|(_, v)| v.trim().to_string())
                .unwrap();
            let accept = tungstenite::handshake::derive_accept_key(key.as_bytes());
            let response = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            io.get_mut().write_all(response.as_bytes()).await.unwrap();
            let ws = WebSocketStream::from_raw_socket(
                io.into_inner(),
                tungstenite::protocol::Role::Server,
                None,
            )
            .await;
            let (mut sink, mut stream) = ws.split();
            let initial = *led.lock().unwrap();
            sink.send(Message::Text(r#"{"event_type":"loop","event":{}}"#.into()))
                .await
                .unwrap();
            sink.send(Message::Text(state(initial).into()))
                .await
                .unwrap();
            loop {
                tokio::select! {
                    m = stream.next() => match m {
                        Some(Ok(Message::Text(t))) => seen.lock().unwrap().keys.push(t.to_string()),
                        Some(Ok(_)) => {}
                        _ => return,
                    },
                    () = notify.notified() => {
                        let on = *led.lock().unwrap();
                        if sink.send(Message::Text(state(on).into())).await.is_err() {
                            return;
                        }
                    }
                }
            }
        } else if path.starts_with("/api/gpio/pulse") {
            seen.lock().unwrap().pulses.push(path.clone());
            *led.lock().unwrap() = true;
            notify.notify_waiters();
            let body = r#"{"ok":true,"result":{}}"#;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            let _ = io.get_mut().write_all(response.as_bytes()).await;
        } else if path.starts_with("/streamer/stream") {
            // The streamer is not up on the first try.
            if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                let _ = io
                    .get_mut()
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                    .await;
                return;
            }
            let out = io.get_mut();
            out.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: multipart/x-mixed-replace;boundary=bd\r\nTransfer-Encoding: chunked\r\n\r\n",
            )
            .await
            .unwrap();
            for frame in [jpeg(640, 480), jpeg(800, 600)] {
                let mut part = format!(
                    "--bd\r\nContent-Type: image/jpeg\r\nContent-Length: {}\r\n\r\n",
                    frame.len()
                )
                .into_bytes();
                part.extend_from_slice(&frame);
                part.extend_from_slice(b"\r\n");
                // Split each part over two chunks.
                let (a, b) = part.split_at(part.len() / 2);
                for chunk in [a, b] {
                    out.write_all(format!("{:x}\r\n", chunk.len()).as_bytes())
                        .await
                        .unwrap();
                    out.write_all(chunk).await.unwrap();
                    out.write_all(b"\r\n").await.unwrap();
                }
                out.flush().await.unwrap();
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            // Keep the stream open, as ustreamer does.
            tokio::time::sleep(Duration::from_secs(30)).await;
        }
    }

    fn options(port: u16, fingerprint: [u8; 32], switch: bool) -> Options {
        Options {
            host: "127.0.0.1".into(),
            port,
            user: "admin".into(),
            fingerprint: Some(fingerprint),
            ca_file: None,
            switch: switch.then(|| Switch {
                output: "server0_switch".into(),
                input: "server0_led".into(),
            }),
        }
    }

    async fn next_jpeg(kvm: &PiKvm) -> (Vec<Update>, Rect) {
        let mut seen = Vec::new();
        loop {
            let update = tokio::time::timeout(Duration::from_secs(5), kvm.recv())
                .await
                .expect("an update")
                .unwrap();
            if let Update::Jpeg(rect, _) = &update {
                let rect = *rect;
                seen.push(update);
                return (seen, rect);
            }
            if let Update::Error(e) = &update {
                panic!("session failed: {e}");
            }
            seen.push(update);
        }
    }

    #[test]
    fn a_console_switches_the_kvm_streams_frames_and_sends_keys() {
        rt().block_on(async {
            let fx = fixture();
            let (port, seen) = kvmd(&fx, false).await;
            let steps = Mutex::new(Vec::<String>::new());
            let kvm = connect(
                &options(port, fx.fingerprint, true),
                Zeroizing::new(PASSWORD.into()),
                |s| steps.lock().unwrap().push(s.to_string()),
            )
            .await
            .unwrap();
            assert_eq!(
                seen.lock().unwrap().pulses,
                ["/api/gpio/pulse?channel=server0_switch"]
            );
            assert!(steps.lock().unwrap()[0].contains("switching"));

            let (first, rect) = next_jpeg(&kvm).await;
            assert!(matches!(first[0], Update::Pushing(true)));
            assert!(matches!(first[1], Update::Scancodes));
            assert!(first.iter().any(|u| matches!(u, Update::Resolution(_))));
            assert_eq!((rect.width, rect.height), (640, 480));
            assert!(matches!(kvm.recv().await.unwrap(), Update::FrameEnd));
            let (second, rect) = next_jpeg(&kvm).await;
            assert!(matches!(
                second[0],
                Update::Resolution(Screen {
                    width: 800,
                    height: 600
                })
            ));
            assert_eq!((rect.width, rect.height), (800, 600));
            assert_eq!(kvm.resolution().await, (800, 600));

            for down in [true, false] {
                kvm.send(Input::Key(Key {
                    keysym: 0x61,
                    down,
                    scancode: Some(0x1e),
                }))
                .await
                .unwrap();
            }
            // A character without a scancode has no position to press.
            kvm.send(Input::Key(Key {
                keysym: 0x20ac,
                down: true,
                scancode: None,
            }))
            .await
            .unwrap();
            tokio::time::timeout(Duration::from_secs(5), async {
                while seen.lock().unwrap().keys.len() < 2 {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .unwrap();
            let keys = seen.lock().unwrap().keys.clone();
            let keys: Vec<serde_json::Value> = keys
                .iter()
                .map(|k| serde_json::from_str(k).unwrap())
                .collect();
            assert_eq!(
                keys,
                [
                    serde_json::json!({"event_type":"key","event":{"key":"KeyA","state":true}}),
                    serde_json::json!({"event_type":"key","event":{"key":"KeyA","state":false}}),
                ]
            );
            kvm.close().await;
        });
    }

    #[test]
    fn a_selected_port_is_not_switched_again() {
        rt().block_on(async {
            let fx = fixture();
            let (port, seen) = kvmd(&fx, true).await;
            let kvm = connect(
                &options(port, fx.fingerprint, true),
                Zeroizing::new(PASSWORD.into()),
                |_| {},
            )
            .await
            .unwrap();
            assert!(seen.lock().unwrap().pulses.is_empty());
            next_jpeg(&kvm).await;
        });
    }

    #[test]
    fn a_wrong_password_or_certificate_is_refused() {
        rt().block_on(async {
            let fx = fixture();
            let (port, seen) = kvmd(&fx, true).await;
            let err = connect(
                &options(port, fx.fingerprint, false),
                Zeroizing::new("wrong".into()),
                |_| {},
            )
            .await
            .err()
            .unwrap();
            assert!(matches!(err, Error::Auth), "{err}");
            assert!(!err.to_string().contains("wrong"));
            assert_eq!(seen.lock().unwrap().unauthorized, 1);

            let mut other = fx.fingerprint;
            other[0] ^= 1;
            let err = connect(
                &options(port, other, false),
                Zeroizing::new(PASSWORD.into()),
                |_| {},
            )
            .await
            .err()
            .unwrap();
            assert!(matches!(err, Error::Connect(_)), "{err}");
            // Without a pin, a self-signed certificate is not trusted either.
            let mut opts = options(port, fx.fingerprint, false);
            opts.fingerprint = None;
            let err = connect(&opts, Zeroizing::new(PASSWORD.into()), |_| {})
                .await
                .err()
                .unwrap();
            assert!(matches!(err, Error::Connect(_)), "{err}");
        });
    }

    /// Against a real PiKVM, read-only: connects without touching a KVM
    /// switch, waits for one frame and sends nothing. Run with
    /// `LSU_PIKVM_HOST`, `LSU_PIKVM_FINGERPRINT` and `LSU_PIKVM_PASSWORD_FILE`
    /// set and `--ignored`.
    #[test]
    #[ignore = "needs a PiKVM"]
    fn a_real_pikvm_shows_a_frame() {
        let var = |k: &str| std::env::var(k).unwrap_or_else(|_| panic!("{k} is not set"));
        let password = std::fs::read_to_string(var("LSU_PIKVM_PASSWORD_FILE")).unwrap();
        let opts = Options {
            host: var("LSU_PIKVM_HOST"),
            port: 443,
            user: "admin".into(),
            fingerprint: Some(parse_fingerprint(&var("LSU_PIKVM_FINGERPRINT")).unwrap()),
            ca_file: None,
            switch: None,
        };
        rt().block_on(async {
            let kvm = connect(&opts, Zeroizing::new(password.trim_end().into()), |_| {})
                .await
                .unwrap();
            let (_, rect) = next_jpeg(&kvm).await;
            eprintln!("first frame: {}x{}", rect.width, rect.height);
            assert!(rect.width > 0 && rect.height > 0);
            kvm.close().await;
        });
    }

    #[test]
    fn fingerprints_parse_as_openssl_prints_them() {
        let colons = "AF:55:29:1D:9A:A4:07:0B:62:ED:50:F5:A9:E0:55:68:8E:2E:0D:BB:7A:B9:4E:D9:78:EF:7E:78:0E:A1:4F:B7";
        let parsed = parse_fingerprint(colons).unwrap();
        assert_eq!(parsed[0], 0xaf);
        assert_eq!(parsed[31], 0xb7);
        assert_eq!(parse_fingerprint(&format!("sha256:{colons}")), Some(parsed));
        assert_eq!(
            parse_fingerprint(&format!("sha256 Fingerprint={colons}")),
            Some(parsed)
        );
        assert_eq!(
            parse_fingerprint(&colons.replace(':', "").to_lowercase()),
            Some(parsed)
        );
        assert_eq!(parse_fingerprint("AF:55"), None);
        assert_eq!(parse_fingerprint(&"zz".repeat(32)), None);
    }

    #[test]
    fn keys_are_named_as_kvmd_names_them() {
        let key = |keysym, scancode| Key {
            keysym,
            down: true,
            scancode,
        };
        assert_eq!(key_code(&key(0x7a, Some(0x15))), Some("KeyY"));
        assert_eq!(key_code(&key(0xff0d, Some(0x1c))), Some("Enter"));
        assert_eq!(key_code(&key(0xff52, Some(0xc8))), Some("ArrowUp"));
        assert_eq!(key_code(&key(0xfe03, Some(0xb8))), Some("AltRight"));
        assert_eq!(key_code(&key(0x3c, Some(0x56))), Some("IntlBackslash"));
        // Named keys without a scancode go by keysym; characters do not.
        assert_eq!(key_code(&key(0xffe3, None)), Some("ControlLeft"));
        assert_eq!(key_code(&key(0x61, None)), None);
    }

    #[test]
    fn gpio_inputs_are_read_from_events() {
        let event = r#"{"event_type":"gpio","event":{"state":{"inputs":{"server0_led":{"online":true,"state":true},"server1_led":{"online":true,"state":false}}}}}"#;
        assert_eq!(gpio_input(event, "server0_led"), Some(true));
        assert_eq!(gpio_input(event, "server1_led"), Some(false));
        assert_eq!(gpio_input(event, "server2_led"), None);
        assert_eq!(
            gpio_input(r#"{"event_type":"hid","event":{}}"#, "server0_led"),
            None
        );
        assert_eq!(gpio_input("not json", "server0_led"), None);
    }
}
