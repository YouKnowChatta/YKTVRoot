use socket2::{Domain, Protocol, Socket, Type};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

pub const CALLBACK_PORT: u16 = 22000;

pub struct SaveSink {
    addr: SocketAddr,
    received: Arc<Mutex<Option<String>>>,
    events: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl SaveSink {
    pub fn start(host_ip: &str, port: u16) -> Result<Self, String> {
        let ip: Ipv4Addr = host_ip
            .parse()
            .map_err(|_| format!("callback host '{host_ip}' is not an IPv4 address"))?;
        let addr = SocketAddr::from((ip, port));
        let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))
            .map_err(|e| format!("create callback socket: {e}"))?;
        socket
            .set_reuse_address(true)
            .map_err(|e| format!("SO_REUSEADDR: {e}"))?;
        #[cfg(unix)]
        socket
            .set_reuse_port(true)
            .map_err(|e| format!("SO_REUSEPORT: {e}"))?;
        socket
            .bind(&addr.into())
            .map_err(|e| format!("bind callback sink {addr}: {e}"))?;
        socket
            .listen(16)
            .map_err(|e| format!("listen callback sink {addr}: {e}"))?;
        socket
            .set_nonblocking(true)
            .map_err(|e| format!("nonblocking callback sink: {e}"))?;
        let listener: TcpListener = socket.into();
        let actual_addr = listener
            .local_addr()
            .map_err(|e| format!("callback sink local_addr: {e}"))?;

        let received = Arc::new(Mutex::new(None));
        let events = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let received_thread = received.clone();
        let events_thread = events.clone();
        let stop_thread = stop.clone();
        let handle = thread::spawn(move || {
            while !stop_thread.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, peer)) => {
                        let event = format!("callback connection from {peer}");
                        push_event(&events_thread, event);
                        handle_connection(stream, &received_thread, &events_thread);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(40));
                    }
                    Err(_) => thread::sleep(Duration::from_millis(80)),
                }
            }
        });

        Ok(Self {
            addr: actual_addr,
            received,
            events,
            stop,
            handle: Some(handle),
        })
    }

    pub fn url(&self) -> String {
        format!("http://{}/save", self.addr)
    }

    pub fn take(&self) -> Option<String> {
        self.received.lock().ok().and_then(|mut guard| guard.take())
    }

    pub fn drain_events(&self) -> Vec<String> {
        self.events
            .lock()
            .map(|mut guard| std::mem::take(&mut *guard))
            .unwrap_or_default()
    }

    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for SaveSink {
    fn drop(&mut self) {
        self.stop();
    }
}

fn push_event(events: &Arc<Mutex<Vec<String>>>, event: String) {
    if let Ok(mut guard) = events.lock() {
        if guard.len() < 64 {
            guard.push(event);
        }
    }
}

fn handle_connection(
    mut stream: TcpStream,
    received: &Arc<Mutex<Option<String>>>,
    events: &Arc<Mutex<Vec<String>>>,
) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(4)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(4)));
    let mut buf = Vec::with_capacity(8192);
    let mut chunk = [0u8; 4096];
    let header_end;
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => return,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if let Some(pos) = find_header_end(&buf) {
                    header_end = pos;
                    break;
                }
                if buf.len() > 256 * 1024 {
                    return;
                }
            }
            Err(_) => return,
        }
    }
    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let request_line = head.lines().next().unwrap_or("").to_string();
    let header_text = head.to_ascii_lowercase();
    let content_length = header_text
        .lines()
        .find_map(|line| line.strip_prefix("content-length:"))
        .and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or(0);
    let body_start = header_end + 4;
    let mut body = buf
        .get(body_start..)
        .map(|b| b.to_vec())
        .unwrap_or_default();
    if body.len() < content_length {
        while body.len() < content_length {
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => body.extend_from_slice(&chunk[..n]),
                Err(_) => break,
            }
        }
    }
    body.truncate(content_length.max(body.len()).min(2 * 1024 * 1024));
    push_event(
        events,
        format!("HTTP {request_line} body={} bytes", body.len()),
    );
    if !body.is_empty() {
        if let Ok(mut slot) = received.lock() {
            *slot = Some(String::from_utf8_lossy(&body).to_string());
        }
    }
    let response = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK";
    let _ = stream.write_all(response);
    let _ = stream.flush();
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpStream;

    #[test]
    fn sink_receives_post_body() {
        let sink = SaveSink::start("127.0.0.1", 0).unwrap();
        let addr = sink.addr;
        assert_ne!(addr.port(), 0);
        let mut stream = TcpStream::connect(addr).unwrap();
        let body = "hello-root";
        let req = format!(
            "POST /save HTTP/1.1\r\nHost: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            addr,
            body.len(),
            body
        );
        stream.write_all(req.as_bytes()).unwrap();
        let mut resp = String::new();
        stream.read_to_string(&mut resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 200 OK"));
        let mut got = None;
        for _ in 0..40 {
            if let Some(v) = sink.take() {
                got = Some(v);
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        assert_eq!(got.as_deref(), Some(body));
    }
}
