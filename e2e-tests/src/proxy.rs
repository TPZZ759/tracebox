use std::collections::BTreeMap;
use std::io::{ErrorKind, Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use crate::http::{connect_with_timeout, find_header_end, parse_status_and_headers};

/// Reply returned by [`HttpConnectProbe`].
#[derive(Debug, Clone)]
pub struct HttpConnectReply {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
}

/// Pure-Rust RFC 1928 SOCKS5 probe client for verifying split-proxy behavior.
pub struct Socks5Probe;

impl Socks5Probe {
    /// Performs the RFC 1928 version/method greeting (`NO AUTHENTICATION REQUIRED`).
    pub fn connect_greeting(proxy_addr: &str, timeout: Duration) -> Result<TcpStream, String> {
        let authority = proxy_addr.strip_prefix("socks5://").unwrap_or(proxy_addr);
        let mut stream = connect_with_timeout(authority, timeout)?;
        stream
            .set_read_timeout(Some(timeout))
            .map_err(|e| format!("failed to set SOCKS5 read timeout: {e}"))?;
        stream
            .set_write_timeout(Some(timeout))
            .map_err(|e| format!("failed to set SOCKS5 write timeout: {e}"))?;

        stream
            .write_all(&[0x05, 0x01, 0x00])
            .map_err(|e| format!("failed to send SOCKS5 greeting: {e}"))?;
        stream
            .flush()
            .map_err(|e| format!("failed to flush SOCKS5 greeting: {e}"))?;

        let mut resp = [0u8; 2];
        read_exact(&mut stream, &mut resp)?;
        if resp[0] != 0x05 {
            return Err(format!("unexpected SOCKS version in greeting reply: 0x{:02x}", resp[0]));
        }
        if resp[1] != 0x00 {
            return Err(format!("SOCKS5 greeting rejected NO-AUTH (method=0x{:02x})", resp[1]));
        }
        Ok(stream)
    }

    /// Sends a SOCKS5 IPv4 `CONNECT` request and returns the RFC 1928 `REP` byte.
    pub fn probe_connect_ipv4(
        proxy_addr: &str,
        target_ip: [u8; 4],
        port: u16,
        timeout: Duration,
    ) -> Result<u8, String> {
        let mut stream = Self::connect_greeting(proxy_addr, timeout)?;
        let port_be = port.to_be_bytes();
        let req = [
            0x05,
            0x01,
            0x00,
            0x01,
            target_ip[0],
            target_ip[1],
            target_ip[2],
            target_ip[3],
            port_be[0],
            port_be[1],
        ];
        Self::send_connect_and_read_rep(&mut stream, &req)
    }

    /// Sends a SOCKS5 domain-name `CONNECT` request and returns the RFC 1928 `REP` byte.
    pub fn probe_connect_domain(
        proxy_addr: &str,
        domain: &str,
        port: u16,
        timeout: Duration,
    ) -> Result<u8, String> {
        if domain.is_empty() || domain.len() > 255 {
            return Err(format!("invalid SOCKS5 domain length: {}", domain.len()));
        }
        let mut stream = Self::connect_greeting(proxy_addr, timeout)?;
        let mut req = Vec::with_capacity(7 + domain.len());
        req.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, domain.len() as u8]);
        req.extend_from_slice(domain.as_bytes());
        req.extend_from_slice(&port.to_be_bytes());
        Self::send_connect_and_read_rep(&mut stream, &req)
    }

    /// Sends a SOCKS5 IPv6 `CONNECT` request and returns the RFC 1928 `REP` byte.
    pub fn probe_connect_ipv6(
        proxy_addr: &str,
        target_ip: [u8; 16],
        port: u16,
        timeout: Duration,
    ) -> Result<u8, String> {
        let mut stream = Self::connect_greeting(proxy_addr, timeout)?;
        let mut req = Vec::with_capacity(22);
        req.extend_from_slice(&[0x05, 0x01, 0x00, 0x04]);
        req.extend_from_slice(&target_ip);
        req.extend_from_slice(&port.to_be_bytes());
        Self::send_connect_and_read_rep(&mut stream, &req)
    }

    fn send_connect_and_read_rep(stream: &mut TcpStream, req: &[u8]) -> Result<u8, String> {
        stream
            .write_all(req)
            .map_err(|e| format!("failed to send SOCKS5 CONNECT request: {e}"))?;
        stream
            .flush()
            .map_err(|e| format!("failed to flush SOCKS5 CONNECT request: {e}"))?;

        let mut hdr = [0u8; 4];
        read_exact(stream, &mut hdr)?;
        if hdr[0] != 0x05 {
            return Err(format!("unexpected SOCKS version in CONNECT reply: 0x{:02x}", hdr[0]));
        }
        let rep = hdr[1];
        let atyp = hdr[3];

        match atyp {
            0x01 => {
                let mut rest = [0u8; 6];
                read_exact(stream, &mut rest)?;
            }
            0x03 => {
                let mut len_b = [0u8; 1];
                read_exact(stream, &mut len_b)?;
                let mut rest = vec![0u8; (len_b[0] as usize) + 2];
                read_exact(stream, &mut rest)?;
            }
            0x04 => {
                let mut rest = [0u8; 18];
                read_exact(stream, &mut rest)?;
            }
            other => {
                return Err(format!("unsupported SOCKS5 ATYP in reply: 0x{other:02x}"));
            }
        }

        Ok(rep)
    }
}

/// Pure-Rust HTTP `CONNECT` proxy probe client.
pub struct HttpConnectProbe;

impl HttpConnectProbe {
    /// Sends `CONNECT <target_authority> HTTP/1.1` and returns status code + parsed headers.
    pub fn probe_connect_reply(
        proxy_addr: &str,
        target_authority: &str,
        timeout: Duration,
    ) -> Result<HttpConnectReply, String> {
        let authority = proxy_addr.strip_prefix("http://").unwrap_or(proxy_addr);
        let mut stream = connect_with_timeout(authority, timeout)?;
        stream
            .set_read_timeout(Some(timeout))
            .map_err(|e| format!("failed to set HTTP CONNECT read timeout: {e}"))?;
        stream
            .set_write_timeout(Some(timeout))
            .map_err(|e| format!("failed to set HTTP CONNECT write timeout: {e}"))?;

        let req = format!(
            "CONNECT {target_authority} HTTP/1.1\r\nHost: {target_authority}\r\nProxy-Connection: close\r\n\r\n"
        );
        stream
            .write_all(req.as_bytes())
            .map_err(|e| format!("failed to write HTTP CONNECT request: {e}"))?;
        stream
            .flush()
            .map_err(|e| format!("failed to flush HTTP CONNECT request: {e}"))?;

        let mut buf = Vec::with_capacity(1024);
        let header_end = loop {
            if let Some(pos) = find_header_end(&buf) {
                break pos;
            }
            let mut tmp = [0u8; 1024];
            match stream.read(&mut tmp) {
                Ok(0) => return Err("unexpected EOF reading HTTP CONNECT response".to_string()),
                Ok(n) => buf.extend_from_slice(&tmp[..n]),
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(format!("HTTP CONNECT read error: {e}")),
            }
        };

        let (status, headers) = parse_status_and_headers(&buf[..header_end])?;
        Ok(HttpConnectReply { status, headers })
    }

    /// Sends `CONNECT <target_authority> HTTP/1.1` and returns the HTTP status code.
    pub fn probe_connect(
        proxy_addr: &str,
        target_authority: &str,
        timeout: Duration,
    ) -> Result<u16, String> {
        Self::probe_connect_reply(proxy_addr, target_authority, timeout).map(|r| r.status)
    }
}

fn read_exact(stream: &mut TcpStream, buf: &mut [u8]) -> Result<(), String> {
    let mut offset = 0usize;
    while offset < buf.len() {
        match stream.read(&mut buf[offset..]) {
            Ok(0) => {
                return Err(format!(
                    "unexpected EOF reading proxy response (got {offset} of {} bytes)",
                    buf.len()
                ))
            }
            Ok(n) => offset += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("proxy TCP read error: {e}")),
        }
    }
    Ok(())
}
