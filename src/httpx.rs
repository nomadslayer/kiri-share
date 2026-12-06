//! Just enough HTTP/1.1 to serve the edge's small JSON API, read a visitor
//! request's head for routing, and answer plain-HTTP redirects. The `kiri`
//! client itself speaks HTTP/1.1 the same way (one request per connection,
//! `Connection: close`), so nothing more is needed.

use std::collections::HashMap;
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const MAX_HEAD: usize = 32 * 1024;
pub const MAX_BODY: usize = 1024 * 1024;

/// Reads from `s` into `buf` until the request head (up to `\r\n\r\n`) is
/// complete. Returns the index just past the head. `buf` may hold body bytes
/// beyond it.
pub async fn read_head<S: AsyncRead + Unpin>(s: &mut S, buf: &mut Vec<u8>) -> io::Result<usize> {
    loop {
        if let Some(i) = find(buf, b"\r\n\r\n") {
            return Ok(i + 4);
        }
        if buf.len() > MAX_HEAD {
            return Err(io::Error::other("request head too large"));
        }
        // Straight into `buf`: a scratch array here would sit in every
        // connection's memory for as long as it lasts.
        buf.reserve(1024);
        if s.read_buf(buf).await? == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "connection closed mid-request"));
        }
    }
}

pub fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

#[derive(Debug)]
pub struct Request {
    pub method: String,
    pub path: String,
    /// Header names lowercased.
    pub headers: HashMap<String, String>,
}

/// Parses a request head (`buf[..head_end]`).
pub fn parse_request(head: &[u8]) -> io::Result<Request> {
    let text = std::str::from_utf8(head).map_err(|_| io::Error::other("request is not UTF-8"))?;
    let mut lines = text.split("\r\n");
    let start = lines.next().unwrap_or("");
    let mut parts = start.split(' ');
    let (method, path) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    if method.is_empty() || !path.starts_with('/') {
        return Err(io::Error::other("malformed request line"));
    }
    let mut headers = HashMap::new();
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    Ok(Request { method: method.to_owned(), path: path.to_owned(), headers })
}

/// The `Host` header without any `:port`, lowercased.
pub fn host_of(req: &Request) -> String {
    let h = req.headers.get("host").map(String::as_str).unwrap_or("");
    h.rsplit_once(':').map_or(h, |(name, port)| if port.chars().all(|c| c.is_ascii_digit()) { name } else { h })
        .to_ascii_lowercase()
}

/// Reads the request body: whatever of it is already in `buf` past
/// `head_end`, plus the rest from the socket, sized by `Content-Length`.
pub async fn read_body<S: AsyncRead + Unpin>(
    s: &mut S,
    req: &Request,
    buf: &[u8],
    head_end: usize,
) -> io::Result<Vec<u8>> {
    let len: usize = req
        .headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    if len > MAX_BODY {
        return Err(io::Error::other("request body too large"));
    }
    let mut body = buf[head_end..].to_vec();
    while body.len() < len {
        let mut chunk = vec![0u8; (len - body.len()).min(16 * 1024)];
        let n = s.read(&mut chunk).await?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "connection closed mid-body"));
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(len);
    Ok(body)
}

/// Writes one complete response and flushes. `content_type` empty means none.
pub async fn respond<S: AsyncWrite + Unpin>(
    s: &mut S,
    status: u16,
    content_type: &str,
    body: &[u8],
) -> io::Result<()> {
    respond_with(s, status, content_type, "", body).await
}

/// `respond` with extra header lines, each ending in `\r\n`.
pub async fn respond_with<S: AsyncWrite + Unpin>(
    s: &mut S,
    status: u16,
    content_type: &str,
    headers: &str,
    body: &[u8],
) -> io::Result<()> {
    let reason = match status {
        200 => "OK",
        301 => "Moved Permanently",
        303 => "See Other",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "",
    };
    let ct = if content_type.is_empty() { String::new() } else { format!("Content-Type: {content_type}\r\n") };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\n{ct}{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    s.write_all(head.as_bytes()).await?;
    s.write_all(body).await?;
    s.flush().await
}

/// Percent-decodes one form or query value (`+` is a space).
pub fn decode(v: &str) -> String {
    let b = v.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' => match b.get(i + 1..i + 3).and_then(|h| std::str::from_utf8(h).ok()).and_then(|h| u8::from_str_radix(h, 16).ok()) {
                Some(x) => {
                    out.push(x);
                    i += 2;
                }
                None => out.push(b'%'),
            },
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// A query string or urlencoded form body; the first value of each key.
pub fn pairs(s: &str) -> HashMap<String, String> {
    let mut m = HashMap::new();
    for kv in s.split('&').filter(|x| !x.is_empty()) {
        let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
        m.entry(decode(k)).or_insert_with(|| decode(v));
    }
    m
}

/// Parses an HTTP/1.1 response: status and body, de-chunking
/// `Transfer-Encoding: chunked` when present. (Used by the tests and the
/// admin `health` check.)
pub fn parse_response(raw: &[u8]) -> io::Result<(u16, Vec<u8>)> {
    let bad = || io::Error::other("malformed HTTP response");
    let split = find(raw, b"\r\n\r\n").ok_or_else(bad)?;
    let head = std::str::from_utf8(&raw[..split]).map_err(|_| bad())?;
    let status: u16 = head
        .split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(bad)?;
    let mut body = raw[split + 4..].to_vec();
    if head.lines().any(|l| l.to_ascii_lowercase().replace(' ', "") == "transfer-encoding:chunked") {
        body = dechunk(&body).ok_or_else(bad)?;
    }
    Ok((status, body))
}

fn dechunk(mut b: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let line_end = find(b, b"\r\n")?;
        let size = usize::from_str_radix(std::str::from_utf8(&b[..line_end]).ok()?.split(';').next()?.trim(), 16).ok()?;
        b = &b[line_end + 2..];
        if size == 0 {
            return Some(out);
        }
        out.extend_from_slice(b.get(..size)?);
        b = b.get(size + 2..)?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_heads_parse() {
        let r = parse_request(b"GET /v1/whoami HTTP/1.1\r\nHost: Tunnel.Example.com:443\r\nAuthorization: Bearer ks_1\r\n\r\n").unwrap();
        assert_eq!((r.method.as_str(), r.path.as_str()), ("GET", "/v1/whoami"));
        assert_eq!(host_of(&r), "tunnel.example.com");
        assert_eq!(r.headers["authorization"], "Bearer ks_1");
    }

    #[test]
    fn forms_decode() {
        let m = pairs("email=a%40b.com&name=my+app&bad=%zz&email=second");
        assert_eq!((m["email"].as_str(), m["name"].as_str(), m["bad"].as_str()), ("a@b.com", "my app", "%zz"));
    }

    #[test]
    fn chunked_responses_dechunk() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
        let (status, body) = parse_response(raw).unwrap();
        assert_eq!((status, body.as_slice()), (200, &b"hello"[..]));
    }
}
