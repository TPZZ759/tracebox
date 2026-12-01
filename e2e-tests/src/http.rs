use std::collections::BTreeMap;
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

use serde::de::DeserializeOwned;
use serde::Serialize;

/// Raw HTTP/1.1 response decoded by [`HttpClient`].
#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    /// Decodes the response body as UTF-8 text.
    pub fn text(&self) -> Result<String, String> {
        String::from_utf8(self.body.clone())
            .map_err(|e| format!("response body is not valid UTF-8: {e}"))
    }

    /// Deserializes the response body as JSON.
    pub fn json<T: DeserializeOwned>(&self) -> Result<T, String> {
        serde_json::from_slice(&self.body)
            .map_err(|e| format!("failed to parse JSON response body (status {}): {e}", self.status))
    }

    /// Looks up a header value case-insensitively.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(&name.to_ascii_lowercase()).map(String::as_str)
    }
}

/// Minimal pure-Rust HTTP/1.1 client built directly on `std::net::TcpStream`.
#[derive(Debug, Clone)]
pub struct HttpClient {
    base_url: String,
    timeout: Duration,
}

impl HttpClient {
    pub fn new(base_url: impl Into<String>) -> Self {
        Self::with_timeout(base_url, Duration::from_secs(15))
    }

    pub fn with_timeout(base_url: impl Into<String>, timeout: Duration) -> Self {
        let base_url = base_url.into().trim_end_matches('/').to_string();
        Self { base_url, timeout }
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub fn get(&self, path: &str) -> Result<HttpResponse, String> {
        self.request("GET", path, &[], None)
    }

    pub fn post_json<T: Serialize>(&self, path: &str, body: &T) -> Result<HttpResponse, String> {
        let payload = serde_json::to_vec(body)
            .map_err(|e| format!("failed to serialize JSON request body: {e}"))?;
        self.post_raw(path, "application/json", &payload)
    }

    pub fn post_raw(
        &self,
        path: &str,
        content_type: &str,
        body: &[u8],
    ) -> Result<HttpResponse, String> {
        self.request("POST", path, &[("Content-Type", content_type)], Some(body))
    }

    pub fn request(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: Option<&[u8]>,
    ) -> Result<HttpResponse, String> {
        let (authority, base_path) = parse_http_url(&self.base_url)?;
        let target = join_request_path(&base_path, path);

        let mut stream = connect_with_timeout(&authority, self.timeout)?;
        stream
            .set_read_timeout(Some(self.timeout))
            .map_err(|e| format!("failed to set read timeout: {e}"))?;
        stream
            .set_write_timeout(Some(self.timeout))
            .map_err(|e| format!("failed to set write timeout: {e}"))?;

        let mut req = String::new();
        req.push_str(&format!("{method} {target} HTTP/1.1\r\n"));

        let has_host = headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("host"));
        if !has_host {
            req.push_str(&format!("Host: {authority}\r\n"));
        }

        let has_conn = headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("connection"));
        if !has_conn {
            req.push_str("Connection: close\r\n");
        }

        let has_cl = headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("content-length"));
        if let Some(payload) = body {
            if !has_cl {
                req.push_str(&format!("Content-Length: {}\r\n", payload.len()));
            }
        }

        for (name, val) in headers {
            req.push_str(&format!("{name}: {val}\r\n"));
        }
        req.push_str("\r\n");

        stream
            .write_all(req.as_bytes())
            .map_err(|e| format!("failed to write HTTP request headers: {e}"))?;
        if let Some(payload) = body {
            stream
                .write_all(payload)
                .map_err(|e| format!("failed to write HTTP request body: {e}"))?;
        }
        stream
            .flush()
            .map_err(|e| format!("failed to flush HTTP request: {e}"))?;

        read_http_response(&mut stream, method)
    }
}

pub(crate) fn connect_with_timeout(authority: &str, timeout: Duration) -> Result<TcpStream, String> {
    let addrs: Vec<_> = authority
        .to_socket_addrs()
        .map_err(|e| format!("failed to resolve '{authority}': {e}"))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("no socket addresses resolved for '{authority}'"));
    }

    let mut last_err = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(stream) => return Ok(stream),
            Err(err) => last_err = Some(err),
        }
    }
    Err(format!(
        "failed to connect to '{authority}': {}",
        last_err.map(|e| e.to_string()).unwrap_or_else(|| "unknown error".to_string())
    ))
}

pub(crate) fn normalize_authority_with_default_port(
    authority_part: &str,
    default_port: u16,
    full_url: &str,
) -> Result<String, String> {
    if authority_part.starts_with('[') {
        if let Some((bracketed_host, port_str)) = authority_part.rsplit_once("]:") {
            let inner = &bracketed_host[1..];
            if inner.is_empty() || inner.contains('[') || inner.contains(']') {
                return Err(format!(
                    "invalid bracketed IPv6 authority '{authority_part}' in URL: {full_url}"
                ));
            }
            if port_str.parse::<u16>().is_err() {
                return Err(format!(
                    "invalid port '{port_str}' in IPv6 URL: {full_url}"
                ));
            }
            return Ok(authority_part.to_string());
        }
        if authority_part.ends_with(']') {
            let inner = &authority_part[1..authority_part.len() - 1];
            if inner.is_empty() || inner.contains('[') || inner.contains(']') {
                return Err(format!(
                    "invalid bracketed IPv6 authority '{authority_part}' in URL: {full_url}"
                ));
            }
            return Ok(format!("{authority_part}:{default_port}"));
        }
        return Err(format!(
            "invalid bracketed IPv6 authority '{authority_part}' in URL: {full_url}"
        ));
    }

    if authority_part.contains('[') || authority_part.contains(']') {
        return Err(format!(
            "malformed bracket in authority '{authority_part}' in URL: {full_url}"
        ));
    }

    if let Some((host, port_str)) = authority_part.split_once(':') {
        if host.is_empty() || port_str.parse::<u16>().is_err() {
            return Err(format!(
                "invalid host/port '{authority_part}' in URL: {full_url}"
            ));
        }
        Ok(authority_part.to_string())
    } else {
        Ok(format!("{authority_part}:{default_port}"))
    }
}

pub(crate) fn parse_http_url(base_url: &str) -> Result<(String, String), String> {
    let rest = base_url
        .strip_prefix("http://")
        .ok_or_else(|| format!("unsupported URL scheme (expected http://): {base_url}"))?;
    let (authority_part, path_part) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    if authority_part.is_empty() {
        return Err(format!("missing host in URL: {base_url}"));
    }
    let authority = normalize_authority_with_default_port(authority_part, 80, base_url)?;
    Ok((authority, path_part.trim_end_matches('/').to_string()))
}

fn join_request_path(base_path: &str, path: &str) -> String {
    let suffix = if path.is_empty() {
        "/".to_string()
    } else if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    };
    if base_path.is_empty() {
        suffix
    } else {
        format!("{base_path}{suffix}")
    }
}

pub(crate) fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

pub(crate) fn parse_status_and_headers(head: &[u8]) -> Result<(u16, BTreeMap<String, String>), String> {
    let head_str = std::str::from_utf8(head)
        .map_err(|e| format!("HTTP response headers are not valid UTF-8: {e}"))?;
    let mut lines = head_str.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| "empty HTTP response".to_string())?;
    let mut parts = status_line.split_whitespace();
    let version = parts
        .next()
        .ok_or_else(|| format!("malformed HTTP status line: {status_line}"))?;
    if !version.starts_with("HTTP/1.") {
        return Err(format!("unexpected HTTP version in status line: {status_line}"));
    }
    let code_str = parts
        .next()
        .ok_or_else(|| format!("missing status code in status line: {status_line}"))?;
    let status: u16 = code_str
        .parse()
        .map_err(|e| format!("invalid HTTP status code '{code_str}': {e}"))?;

    let mut headers = BTreeMap::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| format!("malformed HTTP header line: {line}"))?;
        let key = name.trim().to_ascii_lowercase();
        let val = value.trim().to_string();
        headers
            .entry(key)
            .and_modify(|existing: &mut String| {
                existing.push_str(", ");
                existing.push_str(&val);
            })
            .or_insert(val);
    }

    Ok((status, headers))
}

fn read_more(stream: &mut TcpStream, buf: &mut Vec<u8>) -> Result<usize, String> {
    let mut tmp = [0u8; 8192];
    loop {
        match stream.read(&mut tmp) {
            Ok(n) => {
                if n > 0 {
                    buf.extend_from_slice(&tmp[..n]);
                }
                return Ok(n);
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("TCP read error: {e}")),
        }
    }
}

fn read_http_response(stream: &mut TcpStream, method: &str) -> Result<HttpResponse, String> {
    let mut buf = Vec::with_capacity(4096);
    let header_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        let n = read_more(stream, &mut buf)?;
        if n == 0 {
            return Err("unexpected EOF while reading HTTP response headers".to_string());
        }
    };

    let (status, headers) = parse_status_and_headers(&buf[..header_end])?;
    let leftover = buf[header_end + 4..].to_vec();

    let empty_body = method.eq_ignore_ascii_case("HEAD")
        || status == 204
        || status == 304
        || (100..200).contains(&status);

    let body = if empty_body {
        Vec::new()
    } else if headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        decode_chunked_body(stream, leftover)?
    } else if let Some(cl_val) = headers.get("content-length") {
        let len: usize = cl_val
            .trim()
            .parse()
            .map_err(|e| format!("invalid Content-Length '{cl_val}': {e}"))?;
        let mut body = leftover;
        while body.len() < len {
            let n = read_more(stream, &mut body)?;
            if n == 0 {
                return Err(format!(
                    "unexpected EOF reading Content-Length body (expected {len}, got {})",
                    body.len()
                ));
            }
        }
        body.truncate(len);
        body
    } else {
        let mut body = leftover;
        loop {
            let n = read_more(stream, &mut body)?;
            if n == 0 {
                break;
            }
        }
        body
    };

    Ok(HttpResponse {
        status,
        headers,
        body,
    })
}

fn decode_chunked_body(stream: &mut TcpStream, mut buf: Vec<u8>) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut cursor = 0usize;

    loop {
        let line_end = loop {
            if let Some(rel) = buf[cursor..].windows(2).position(|w| w == b"\r\n") {
                break cursor + rel;
            }
            let n = read_more(stream, &mut buf)?;
            if n == 0 {
                return Err("unexpected EOF while reading chunk size line".to_string());
            }
        };

        let size_line = std::str::from_utf8(&buf[cursor..line_end])
            .map_err(|e| format!("chunk size line is not valid UTF-8: {e}"))?;
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_part, 16)
            .map_err(|e| format!("invalid chunk size '{hex_part}': {e}"))?;
        cursor = line_end + 2;

        if chunk_len == 0 {
            loop {
                if cursor
                    .checked_add(2)
                    .is_some_and(|end| buf.len() >= end && &buf[cursor..end] == b"\r\n")
                {
                    return Ok(out);
                }
                if let Some(rel) = buf[cursor..].windows(4).position(|w| w == b"\r\n\r\n") {
                    let _ = rel;
                    return Ok(out);
                }
                let n = read_more(stream, &mut buf)?;
                if n == 0 {
                    return Ok(out);
                }
            }
        }

        const MAX_CHUNK_BYTES: usize = 128 * 1024 * 1024;
        let payload_end = cursor
            .checked_add(chunk_len)
            .ok_or_else(|| format!("HTTP chunk size overflow: {chunk_len}"))?;
        let needed = payload_end
            .checked_add(2)
            .ok_or_else(|| format!("HTTP chunk size overflow: {chunk_len}"))?;
        if chunk_len > MAX_CHUNK_BYTES {
            return Err(format!("HTTP chunk size {chunk_len} exceeds limit"));
        }
        while buf.len() < needed {
            let n = read_more(stream, &mut buf)?;
            if n == 0 {
                return Err("unexpected EOF inside HTTP chunk payload".to_string());
            }
        }

        out.extend_from_slice(&buf[cursor..payload_end]);
        if &buf[payload_end..needed] != b"\r\n" {
            return Err("missing CRLF after HTTP chunk payload".to_string());
        }
        cursor = needed;

        if cursor > 65536 {
            buf.drain(..cursor);
            cursor = 0;
        }
    }
}
