//! A small HTTP/1.1 client for the sync API: plain or TLS, keep-alive,
//! bounded responses, one retry on a stale reused connection, and patience
//! with a proxy that says to slow down.

use std::ffi::{CStr, CString};
use std::io::{self, BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::Duration;

use hd_common::{Error, Result};
use hd_sys::ssl::safe::{Client as TlsClient, Stream as TlsStream};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const READ_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_HEADER: usize = 64 * 1024;
/// The largest response read into memory (JSON, a chunk).
pub const MAX_BODY: usize = 64 * 1024 * 1024;

/// Where the server is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoint {
    pub tls: bool,
    pub host: String,
    pub port: u16,
}

impl Endpoint {
    /// Parses `https://host[:port]` or `http://host[:port]` (a path, if
    /// any, is not allowed: the API lives at the root).
    pub fn parse(url: &str) -> Result<Self> {
        let (tls, rest) = if let Some(r) = url.strip_prefix("https://") {
            (true, r)
        } else if let Some(r) = url.strip_prefix("http://") {
            (false, r)
        } else {
            return Err(Error::new("the server address must start with https:// (or http://)"));
        };
        let rest = rest.trim_end_matches('/');
        if rest.is_empty() || rest.contains(['/', '?', '#', '@']) {
            return Err(Error::new("the server address is just https://host[:port]"));
        }
        let (host, port) = if let Some(after_open) = rest.strip_prefix('[') {
            let Some((h, tail)) = after_open.split_once(']') else {
                return Err(Error::new("bad IPv6 address in the server address"));
            };
            if h.is_empty() {
                return Err(Error::new("bad IPv6 address in the server address"));
            }
            let port = if tail.is_empty() {
                if tls { 443 } else { 80 }
            } else if let Some(p) = tail.strip_prefix(':') {
                p.parse().map_err(|_| Error::new("bad port in the server address"))?
            } else {
                return Err(Error::new("the server address is just https://host[:port]"));
            };
            (format!("[{h}]"), port)
        } else {
            match rest.rsplit_once(':') {
                Some((h, p)) => (
                    h.to_owned(),
                    p.parse().map_err(|_| Error::new("bad port in the server address"))?,
                ),
                None => (rest.to_owned(), if tls { 443 } else { 80 }),
            }
        };
        // Plain HTTP would send the password and the device token in the
        // clear; it is only for a server on this same machine.
        if !tls && !is_loopback(&host) {
            return Err(Error::new(
                "http:// is only allowed for a server on this computer (localhost); use https://",
            ));
        }
        Ok(Self { tls, host, port })
    }
}

fn is_loopback(host: &str) -> bool {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    bare.eq_ignore_ascii_case("localhost")
        || bare.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

enum Conn {
    Plain(TcpStream),
    Tls(Box<TlsStream>),
}

impl Read for Conn {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Conn::Plain(s) => s.read(buf),
            Conn::Tls(s) => s.read(buf),
        }
    }
}

impl Write for Conn {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Conn::Plain(s) => s.write(buf),
            Conn::Tls(s) => s.write(buf),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        match self {
            Conn::Plain(s) => s.flush(),
            Conn::Tls(s) => s.flush(),
        }
    }
}

/// How a response's body is framed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BodyFraming {
    Length(u64),
    Chunked,
    UntilEof,
}

/// A status, headers, body framing, and whether the connection closes afterwards.
type Head = (u16, Vec<(String, String)>, BodyFraming, bool);

/// The waits after each HTTP 429, in seconds. A first sync is thousands of
/// small requests, and rate limits in front of the server are normal, so this
/// is a pause and not a failed file.
const THROTTLE_WAITS: [u64; 6] = [1, 2, 4, 8, 15, 30];
/// The longest a `Retry-After` is obeyed for.
const MAX_RETRY_AFTER: u64 = 60;
const TOO_MANY_REQUESTS: u16 = 429;

/// How long to wait after the reply, by its own word if it gives one.
fn throttle_wait(reply: &Reply, scheduled: u64) -> Duration {
    let asked = reply
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("retry-after"))
        .and_then(|(_, v)| v.trim().parse::<u64>().ok());
    Duration::from_secs(asked.map_or(scheduled, |s| s.min(MAX_RETRY_AFTER)))
}

/// A response with its body in memory.
#[derive(Debug)]
pub struct Reply {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Reply {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }

    /// The `{"error"}` message of a failed call, or the status.
    pub fn error_text(&self) -> String {
        hd_api::parse(&self.body)
            .ok()
            .and_then(|v| v.get("error").and_then(|e| e.as_str().map(str::to_owned)))
            .unwrap_or_else(|| format!("HTTP {}", self.status))
    }
}

/// Moves up to `limit` bytes of the body from `conn` to `out`, returning how
/// many. Whatever the connection's buffer holds goes in one write, where
/// `io::copy` would make it several small ones, a system call for each.
fn pass_on(conn: &mut BufReader<Conn>, limit: u64, out: &mut dyn Write) -> io::Result<u64> {
    let mut copied = 0;
    while copied < limit {
        let held = match conn.fill_buf() {
            Ok(held) => held,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if held.is_empty() {
            break;
        }
        let n = held.len().min(usize::try_from(limit - copied).unwrap_or(usize::MAX));
        out.write_all(&held[..n])?;
        conn.consume(n);
        copied += n as u64;
    }
    Ok(copied)
}

/// The TLS context in use, and which CA file it trusts. A context holds every
/// trusted root in memory and every folder talks to the same server, so
/// they share one. It lives as long as someone uses it.
static TLS_CONTEXT: Mutex<Option<(Option<CString>, Weak<TlsClient>)>> = Mutex::new(None);

fn tls_context(ca: Option<&CStr>) -> io::Result<Arc<TlsClient>> {
    let mut shared = TLS_CONTEXT.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some((held, context)) = &*shared
        && held.as_deref() == ca
        && let Some(context) = context.upgrade()
    {
        return Ok(context);
    }
    let context = Arc::new(TlsClient::new(ca)?);
    *shared = Some((ca.map(CStr::to_owned), Arc::downgrade(&context)));
    Ok(context)
}

pub struct Http {
    endpoint: Endpoint,
    tls: Option<Arc<TlsClient>>,
    authorization: String,
    conn: Option<BufReader<Conn>>,
    /// Whether a 429 is waited out.
    patient: bool,
}

impl std::fmt::Debug for Http {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Http({:?})", self.endpoint)
    }
}

impl Http {
    /// `authorization` is the whole header value ("Bearer ...").
    pub fn new(
        endpoint: Endpoint,
        ca_file: Option<&std::path::Path>,
        authorization: String,
    ) -> Result<Self> {
        let tls = if endpoint.tls {
            if let Some(f) = ca_file.filter(|f| !f.is_file()) {
                return Err(Error::new(format!("the CA file {} does not exist", f.display())));
            }
            let built_in = if ca_file.is_none() { crate::config::default_ca_file()? } else { None };
            let ca = match ca_file.or(built_in.as_deref()) {
                Some(p) => Some(
                    CString::new(p.as_os_str().as_encoded_bytes())
                        .map_err(|_| Error::new("bad CA file path"))?,
                ),
                None => None,
            };
            Some(tls_context(ca.as_deref())?)
        } else {
            None
        };
        Ok(Self { endpoint, tls, authorization, conn: None, patient: true })
    }

    /// Takes a 429 as the answer. For signing in, where it means too many
    /// wrong passwords and trying again would only make that worse.
    pub fn answer_at_once(&mut self) {
        self.patient = false;
    }

    pub fn set_authorization(&mut self, authorization: String) {
        self.authorization = authorization;
    }

    fn bare_host(&self) -> &str {
        self.endpoint.host.trim_start_matches('[').trim_end_matches(']')
    }

    fn host_header(&self) -> String {
        let default_port = if self.endpoint.tls { 443 } else { 80 };
        if self.endpoint.port == default_port {
            self.endpoint.host.clone()
        } else {
            format!("{}:{}", self.endpoint.host, self.endpoint.port)
        }
    }

    fn connect(&self) -> io::Result<BufReader<Conn>> {
        let addrs = (self.bare_host(), self.endpoint.port).to_socket_addrs()?;
        let mut last = io::Error::new(ErrorKind::NotFound, "the server's name did not resolve");
        for addr in addrs {
            match TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT) {
                Ok(s) => {
                    s.set_read_timeout(Some(READ_TIMEOUT))?;
                    s.set_write_timeout(Some(READ_TIMEOUT))?;
                    s.set_nodelay(true)?;
                    let conn = match &self.tls {
                        Some(client) => {
                            let host = CString::new(self.bare_host().as_bytes())
                                .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "bad host"))?;
                            Conn::Tls(Box::new(client.connect(s, &host)?))
                        }
                        None => Conn::Plain(s),
                    };
                    return Ok(BufReader::with_capacity(64 * 1024, conn));
                }
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    /// Closes the connection, and with it what it holds in memory. For a
    /// caller that will not be back for longer than a server keeps it open.
    pub fn hang_up(&mut self) {
        self.conn = None;
    }

    fn send(
        &mut self,
        method: &str,
        target: &str,
        content_type: Option<&str>,
        body: &[&[u8]],
        extra: Option<(&str, &str)>,
    ) -> io::Result<()> {
        let host_header = self.host_header();
        let conn = match &mut self.conn {
            Some(c) => c,
            None => self.conn.insert(self.connect()?),
        };
        let mut head = format!(
            "{method} {target} HTTP/1.1\r\nHost: {host_header}\r\nAuthorization: {}\r\nContent-Length: {}\r\nUser-Agent: homedrive/{}\r\n",
            self.authorization,
            body.iter().map(|part| part.len()).sum::<usize>(),
            hd_common::VERSION
        );
        if let Some(ct) = content_type {
            head.push_str("Content-Type: ");
            head.push_str(ct);
            head.push_str("\r\n");
        }
        if let Some((name, value)) = extra {
            head.push_str(name);
            head.push_str(": ");
            head.push_str(value);
            head.push_str("\r\n");
        }
        head.push_str("\r\n");
        let w = conn.get_mut();
        w.write_all(head.as_bytes())?;
        for part in body {
            w.write_all(part)?;
        }
        w.flush()
    }

    /// Reads the status line and headers, skipping up to 4 interim `100` responses.
    fn read_head(&mut self) -> io::Result<Head> {
        for _ in 0..5 {
            let conn = self.conn.as_mut().ok_or_else(|| io::Error::other("not connected"))?;
            let mut total = 0;
            let mut line = Vec::new();
            let mut lines = Vec::new();
            loop {
                line.clear();
                let n = conn.by_ref().take(MAX_HEADER as u64).read_until(b'\n', &mut line)?;
                if n == 0 {
                    return Err(io::Error::new(
                        ErrorKind::UnexpectedEof,
                        "the server closed the connection",
                    ));
                }
                total += n;
                if total > MAX_HEADER {
                    return Err(io::Error::new(
                        ErrorKind::InvalidData,
                        "response headers too long",
                    ));
                }
                let text = String::from_utf8_lossy(&line).trim_end_matches(['\r', '\n']).to_owned();
                if text.is_empty() {
                    if lines.is_empty() {
                        continue;
                    }
                    break;
                }
                lines.push(text);
            }
            let status_line = lines.first().ok_or_else(|| io::Error::other("no status line"))?;
            let status = status_line
                .split(' ')
                .nth(1)
                .and_then(|s| s.parse().ok())
                .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "bad status line"))?;
            if status == 100 {
                continue;
            }
            let mut headers = Vec::new();
            for l in &lines[1..] {
                if let Some((k, v)) = l.split_once(':') {
                    headers.push((k.trim().to_owned(), v.trim().to_owned()));
                }
            }
            let get = |name: &str| {
                headers
                    .iter()
                    .find(|(k, _): &&(String, String)| k.eq_ignore_ascii_case(name))
                    .map(|(_, v)| v.clone())
            };
            let chunked = get("transfer-encoding").is_some_and(|v| {
                v.rsplit(',').next().is_some_and(|t| t.trim().eq_ignore_ascii_case("chunked"))
            });
            let framing = if status == 204 || status == 304 || (100..200).contains(&status) {
                BodyFraming::Length(0)
            } else if chunked {
                BodyFraming::Chunked
            } else if let Some(n) = get("content-length").and_then(|v| v.parse().ok()) {
                BodyFraming::Length(n)
            } else {
                BodyFraming::UntilEof
            };
            let close = get("connection").is_some_and(|v| v.eq_ignore_ascii_case("close"))
                || framing == BodyFraming::UntilEof;
            return Ok((status, headers, framing, close));
        }
        Err(io::Error::new(ErrorKind::InvalidData, "too many 100 Continue responses"))
    }

    fn exchange(
        &mut self,
        method: &str,
        target: &str,
        content_type: Option<&str>,
        body: &[&[u8]],
        extra: Option<(&str, &str)>,
        sink: Option<&mut dyn Write>,
    ) -> io::Result<Reply> {
        self.send(method, target, content_type, body, extra)?;
        let (status, headers, framing, close) = self.read_head()?;
        let conn = self.conn.as_mut().ok_or_else(|| io::Error::other("not connected"))?;
        let mut reply = Reply { status, headers, body: Vec::new() };
        match sink {
            Some(out) if status == 200 || status == 206 => match framing {
                BodyFraming::Chunked => {
                    read_chunked_body(conn, u64::MAX, out)?;
                }
                BodyFraming::Length(n) => {
                    let copied = pass_on(conn, n, out)?;
                    if copied != n {
                        return Err(io::Error::new(
                            ErrorKind::UnexpectedEof,
                            "the download was cut short",
                        ));
                    }
                }
                BodyFraming::UntilEof => {
                    pass_on(conn, u64::MAX, out)?;
                }
            },
            _ => match framing {
                BodyFraming::Chunked => {
                    read_chunked_body(conn, MAX_BODY as u64, &mut reply.body)?;
                }
                BodyFraming::Length(n) => {
                    if n > MAX_BODY as u64 {
                        return Err(io::Error::new(ErrorKind::InvalidData, "response too large"));
                    }
                    let cap = usize::try_from(n).unwrap_or(MAX_BODY);
                    let _ = reply.body.try_reserve_exact(cap);
                    let copied = pass_on(conn, n, &mut reply.body)?;
                    if copied != n {
                        return Err(io::Error::new(
                            ErrorKind::UnexpectedEof,
                            "the response was cut short",
                        ));
                    }
                }
                BodyFraming::UntilEof => {
                    pass_on(conn, MAX_BODY as u64 + 1, &mut reply.body)?;
                    if reply.body.len() > MAX_BODY {
                        return Err(io::Error::new(ErrorKind::InvalidData, "response too large"));
                    }
                }
            },
        }
        if close {
            self.conn = None;
        }
        Ok(reply)
    }

    /// Sends a request and reads the reply into memory. A request on a
    /// reused connection that fails before any reply is retried once on a
    /// fresh one; the API's calls are all safe to repeat.
    pub fn request(
        &mut self,
        method: &str,
        target: &str,
        content_type: Option<&str>,
        body: &[u8],
    ) -> Result<Reply> {
        self.request_with(method, target, content_type, body, None)
    }

    /// [`Http::request`] with one more header. A reply saying to slow down
    /// is waited out and sent again.
    pub fn request_with(
        &mut self,
        method: &str,
        target: &str,
        content_type: Option<&str>,
        body: &[u8],
        extra: Option<(&str, &str)>,
    ) -> Result<Reply> {
        self.request_parts(method, target, content_type, &[body], extra)
    }

    /// [`Http::request_with`] for a body in several parts, sent in turn.
    pub fn request_parts(
        &mut self,
        method: &str,
        target: &str,
        content_type: Option<&str>,
        body: &[&[u8]],
        extra: Option<(&str, &str)>,
    ) -> Result<Reply> {
        let mut reply = self.request_once(method, target, content_type, body, extra)?;
        if self.patient {
            for wait in THROTTLE_WAITS {
                if reply.status != TOO_MANY_REQUESTS {
                    break;
                }
                std::thread::sleep(throttle_wait(&reply, wait));
                reply = self.request_once(method, target, content_type, body, extra)?;
            }
        }
        Ok(reply)
    }

    fn request_once(
        &mut self,
        method: &str,
        target: &str,
        content_type: Option<&str>,
        body: &[&[u8]],
        extra: Option<(&str, &str)>,
    ) -> Result<Reply> {
        let reused = self.conn.is_some();
        match self.exchange(method, target, content_type, body, extra, None) {
            Ok(r) => Ok(r),
            Err(_) if reused => {
                self.conn = None;
                self.exchange(method, target, content_type, body, extra, None).map_err(|e| {
                    self.conn = None;
                    Error::new(format!("cannot reach the server: {e}"))
                })
            }
            Err(e) => {
                self.conn = None;
                Err(Error::new(format!("cannot reach the server: {e}")))
            }
        }
    }

    /// A GET whose 200 body is streamed into `sink`; other statuses come
    /// back in the reply. Not retried: `sink` may hold part of a body.
    pub fn download(&mut self, target: &str, sink: &mut dyn Write) -> Result<Reply> {
        let mut reply = self.download_once(target, sink)?;
        // Only a 200's body reaches `sink`, so a 429 leaves it empty.
        for wait in THROTTLE_WAITS {
            if reply.status != TOO_MANY_REQUESTS || !self.patient {
                break;
            }
            std::thread::sleep(throttle_wait(&reply, wait));
            reply = self.download_once(target, sink)?;
        }
        Ok(reply)
    }

    fn download_once(&mut self, target: &str, sink: &mut dyn Write) -> Result<Reply> {
        struct Tracked<'w> {
            out: &'w mut dyn Write,
            wrote: u64,
        }
        impl Write for Tracked<'_> {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                let n = self.out.write(buf)?;
                self.wrote += n as u64;
                Ok(n)
            }
            fn flush(&mut self) -> io::Result<()> {
                self.out.flush()
            }
        }
        let reused = self.conn.is_some();
        let mut tracked = Tracked { out: sink, wrote: 0 };
        match self.exchange("GET", target, None, &[], None, Some(&mut tracked)) {
            Ok(r) => Ok(r),
            Err(_) if reused && tracked.wrote == 0 => {
                self.conn = None;
                self.exchange("GET", target, None, &[], None, Some(tracked.out)).map_err(|e| {
                    self.conn = None;
                    Error::new(format!("download failed: {e}"))
                })
            }
            Err(e) => {
                self.conn = None;
                Err(Error::new(format!("download failed: {e}")))
            }
        }
    }
}

/// Decodes an HTTP/1.1 `Transfer-Encoding: chunked` body up to `max` bytes.
fn read_chunked_body(conn: &mut BufReader<Conn>, max: u64, out: &mut dyn Write) -> io::Result<u64> {
    let mut total = 0_u64;
    let mut line = Vec::new();
    loop {
        line.clear();
        let n = conn.by_ref().take(4096).read_until(b'\n', &mut line)?;
        if n == 0 || !line.ends_with(b"\n") {
            return Err(io::Error::new(ErrorKind::UnexpectedEof, "chunked response cut short"));
        }
        let head = std::str::from_utf8(&line)
            .map_err(|_| io::Error::new(ErrorKind::InvalidData, "bad chunk header"))?
            .trim_end_matches(['\r', '\n']);
        let size_text = head.split(';').next().unwrap_or("").trim();
        if size_text.is_empty() || !size_text.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(io::Error::new(ErrorKind::InvalidData, "bad chunk size"));
        }
        let size = u64::from_str_radix(size_text, 16)
            .map_err(|_| io::Error::new(ErrorKind::InvalidData, "bad chunk size"))?;
        if size == 0 {
            // Drain trailer headers up to the terminating empty line.
            let mut trailers = 0;
            loop {
                line.clear();
                let t = conn.by_ref().take(4096).read_until(b'\n', &mut line)?;
                if t == 0 {
                    return Err(io::Error::new(
                        ErrorKind::UnexpectedEof,
                        "chunk trailers cut short",
                    ));
                }
                trailers += t;
                if trailers > MAX_HEADER {
                    return Err(io::Error::new(ErrorKind::InvalidData, "chunk trailers too long"));
                }
                if line == b"\r\n" || line == b"\n" {
                    break;
                }
            }
            return Ok(total);
        }
        if total.saturating_add(size) > max {
            return Err(io::Error::new(ErrorKind::InvalidData, "response too large"));
        }
        let copied = pass_on(conn, size, out)?;
        if copied != size {
            return Err(io::Error::new(ErrorKind::UnexpectedEof, "chunk body cut short"));
        }
        total += copied;
        line.clear();
        let crlf = conn.by_ref().take(4).read_until(b'\n', &mut line)?;
        if crlf == 0 || (line != b"\r\n" && line != b"\n") {
            return Err(io::Error::new(ErrorKind::InvalidData, "bad chunk terminator"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Serves `statuses` in turn, one per connection, and counts requests.
    fn server(statuses: &'static [&'static str]) -> (String, std::thread::JoinHandle<usize>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = format!("http://{}", listener.local_addr().unwrap());
        let thread = std::thread::spawn(move || {
            let mut served = 0;
            for status in statuses {
                let (mut s, _) = listener.accept().unwrap();
                let mut head = [0_u8; 4096];
                let _ = s.read(&mut head).unwrap();
                served += 1;
                write!(s, "HTTP/1.1 {status}\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                    .unwrap();
            }
            served
        });
        (address, thread)
    }

    /// A body is read to its length and no further: on a kept connection
    /// the next reply follows it, and a download's sink must not get that.
    #[test]
    fn bodies_end_at_their_length() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = format!("http://{}", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut head = [0_u8; 4096];
            let _ = s.read(&mut head).unwrap();
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfirstHTTP/1.1 200 OK\r\n")
                .unwrap();
            let _ = s.read(&mut head).unwrap();
            s.write_all(b"Content-Length: 6\r\nConnection: close\r\n\r\nsecond").unwrap();
        });
        let mut http =
            Http::new(Endpoint::parse(&address).unwrap(), None, "Bearer x".into()).unwrap();
        let mut sink = Vec::new();
        assert_eq!(http.download("/", &mut sink).unwrap().status, 200);
        assert_eq!(sink, b"first");
        assert_eq!(http.request("GET", "/", None, b"").unwrap().body, b"second");
        server.join().unwrap();
    }

    #[test]
    fn a_short_body_is_an_error_and_not_a_short_answer() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = format!("http://{}", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut s, _) = listener.accept().unwrap();
                let mut head = [0_u8; 4096];
                let _ = s.read(&mut head).unwrap();
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nshort").unwrap();
            }
        });
        let mut http =
            Http::new(Endpoint::parse(&address).unwrap(), None, "Bearer x".into()).unwrap();
        assert!(http.download("/", &mut Vec::new()).is_err());
        assert!(http.request("GET", "/", None, b"").is_err());
        server.join().unwrap();
    }

    #[test]
    fn folders_share_a_tls_context_while_anyone_holds_it() {
        let first = tls_context(None).unwrap();
        assert!(Arc::ptr_eq(&first, &tls_context(None).unwrap()));
        let held = Arc::downgrade(&first);
        drop(first);
        assert!(held.upgrade().is_none(), "nothing keeps it alive after the last user");
        // Trusting something else is another context, even with one in use.
        let dir = std::env::temp_dir().join(format!("hd-client-ca-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("ca.pem");
        std::fs::write(&path, include_str!("isrg-roots.pem")).unwrap();
        let ca = CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
        let system = tls_context(None).unwrap();
        let chosen = tls_context(Some(&ca)).unwrap();
        assert!(!Arc::ptr_eq(&system, &chosen));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn being_told_to_slow_down_is_waited_out() {
        let (address, served) = server(&[
            "429 Too Many Requests\r\nRetry-After: 0",
            "429 Too Many Requests\r\nRetry-After: 0",
            "200 OK",
        ]);
        let mut http =
            Http::new(Endpoint::parse(&address).unwrap(), None, "Bearer x".into()).unwrap();
        let reply = http.request("GET", "/", None, b"").unwrap();
        assert_eq!(reply.status, 200);
        assert_eq!(served.join().unwrap(), 3);
    }

    #[test]
    fn a_throttled_sign_in_is_not_repeated() {
        let (address, served) = server(&["429 Too Many Requests\r\nRetry-After: 0"]);
        let mut http =
            Http::new(Endpoint::parse(&address).unwrap(), None, "Bearer x".into()).unwrap();
        http.answer_at_once();
        assert_eq!(http.request("GET", "/", None, b"").unwrap().status, 429);
        assert_eq!(served.join().unwrap(), 1);
    }

    #[test]
    fn endpoints() {
        assert_eq!(
            Endpoint::parse("https://drive.example").unwrap(),
            Endpoint { tls: true, host: "drive.example".into(), port: 443 }
        );
        assert_eq!(
            Endpoint::parse("http://127.0.0.1:8080/").unwrap(),
            Endpoint { tls: false, host: "127.0.0.1".into(), port: 8080 }
        );
        assert!(Endpoint::parse("http://localhost:8080").is_ok());
        assert_eq!(
            Endpoint::parse("http://[::1]").unwrap(),
            Endpoint { tls: false, host: "[::1]".into(), port: 80 }
        );
        assert_eq!(
            Endpoint::parse("http://[::1]:8080").unwrap(),
            Endpoint { tls: false, host: "[::1]".into(), port: 8080 }
        );
        // Plain HTTP anywhere else would send credentials in the clear.
        for bad in [
            "drive.example",
            "https://",
            "https://a/b",
            "ftp://x",
            "https://u@x",
            "https://x:port",
            "http://drive.example",
            "http://192.168.1.5:8080",
        ] {
            assert!(Endpoint::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn chunked_responses_are_decoded() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = format!("http://{}", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut head = [0_u8; 4096];
            let _ = s.read(&mut head).unwrap();
            s.write_all(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
                  5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n",
            )
            .unwrap();
        });
        let mut http =
            Http::new(Endpoint::parse(&address).unwrap(), None, "Bearer x".into()).unwrap();
        assert_eq!(http.request("GET", "/", None, b"").unwrap().body, b"hello world");
        server.join().unwrap();
    }
}
