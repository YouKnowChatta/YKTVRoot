use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

#[derive(Clone, Debug)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: String,
    pub body: String,
}

pub fn http_get(
    host: &str,
    port: u16,
    path: &str,
    timeout_ms: u64,
) -> Result<HttpResponse, String> {
    http_request(host, port, "GET", path, None, timeout_ms)
}

pub fn http_request(
    host: &str,
    port: u16,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
    timeout_ms: u64,
) -> Result<HttpResponse, String> {
    let timeout = Duration::from_millis(timeout_ms.max(200));
    let addrs: Vec<_> = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("resolve {host}:{port}: {e}"))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("resolve {host}:{port}: no addresses"));
    }
    let mut last_err = String::new();
    let mut stream = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(s) => {
                stream = Some(s);
                break;
            }
            Err(e) => last_err = format!("connect {addr}: {e}"),
        }
    }
    let mut stream = stream.ok_or_else(|| {
        if last_err.is_empty() {
            format!("connect {host}:{port}: failed")
        } else {
            last_err
        }
    })?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let payload = body.unwrap_or(&[]);
    let mut request = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}:{port}\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\nUser-Agent: yktvroot/0.1.0\r\nContent-Length: {}\r\n",
        payload.len()
    );
    if !payload.is_empty() {
        request.push_str("Content-Type: text/plain; charset=utf-8\r\n");
    }
    request.push_str("\r\n");
    stream
        .write_all(request.as_bytes())
        .map_err(|e| format!("write {host}:{port}: {e}"))?;
    if !payload.is_empty() {
        stream
            .write_all(payload)
            .map_err(|e| format!("write body {host}:{port}: {e}"))?;
    }

    let mut raw = Vec::new();
    stream
        .read_to_end(&mut raw)
        .map_err(|e| format!("read {host}:{port}: {e}"))?;
    parse_response(&raw, host, port)
}

fn parse_response(raw: &[u8], host: &str, port: u16) -> Result<HttpResponse, String> {
    let text = String::from_utf8_lossy(raw).to_string();
    let (head, raw_body) = text
        .split_once("\r\n\r\n")
        .or_else(|| text.split_once("\n\n"))
        .ok_or_else(|| format!("malformed HTTP response from {host}:{port}"))?;
    let status_line = head.lines().next().unwrap_or_default();
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| format!("bad HTTP status line: {status_line}"))?;
    let headers_lower = head.to_ascii_lowercase();
    let body = if headers_lower.contains("transfer-encoding: chunked") {
        decode_chunked(raw_body)
    } else if let Some(len) = content_length(head) {
        raw_body
            .as_bytes()
            .iter()
            .take(len)
            .copied()
            .collect::<Vec<u8>>()
    } else {
        raw_body.as_bytes().to_vec()
    };
    Ok(HttpResponse {
        status,
        headers: head.to_string(),
        body: String::from_utf8_lossy(&body).to_string(),
    })
}

fn content_length(head: &str) -> Option<usize> {
    for line in head.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                return v.trim().parse().ok();
            }
        }
    }
    None
}

fn decode_chunked(body: &str) -> Vec<u8> {
    let bytes = body.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        let Some(rel_end) = find_crlf(&bytes[i..]) else {
            break;
        };
        let size_line = String::from_utf8_lossy(&bytes[i..i + rel_end]);
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let Ok(size) = usize::from_str_radix(size_hex, 16) else {
            break;
        };
        i += rel_end + 2;
        if size == 0 {
            break;
        }
        if i + size > bytes.len() {
            out.extend_from_slice(&bytes[i..]);
            break;
        }
        out.extend_from_slice(&bytes[i..i + size]);
        i += size;
        if bytes.get(i) == Some(&b'\r') && bytes.get(i + 1) == Some(&b'\n') {
            i += 2;
        } else if bytes.get(i) == Some(&b'\n') {
            i += 1;
        }
    }
    out
}

fn find_crlf(bytes: &[u8]) -> Option<usize> {
    bytes.windows(2).position(|w| w == b"\r\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunked_decoder_works() {
        let decoded = decode_chunked("4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n");
        assert_eq!(String::from_utf8(decoded).unwrap(), "Wikipedia");
    }

    #[test]
    fn parses_simple_response() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK";
        let r = parse_response(raw, "127.0.0.1", 8001).unwrap();
        assert_eq!(r.status, 200);
        assert_eq!(r.body, "OK");
    }

    #[test]
    fn content_length_parse() {
        let head = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 12\r\n";
        assert_eq!(content_length(head), Some(12));
    }
}
