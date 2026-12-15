//! Tiny HTTP/1.1 server: `GET /` (status page), `GET /api/clients` (Server-Sent Events),
//! `GET /api/status` (JSON counters) and `GET /metrics` (Prometheus text).
//! Hand-rolled on purpose: four routes don't justify a web framework's memory and binary size.

use crate::registry::Registry;
use crate::stats::Stats;
use crate::{debug, warn};
use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

const INDEX_HTML: &str = include_str!("../static/index.html");
const MAX_CONNECTIONS: usize = 64;
const HEAD_TIMEOUT: Duration = Duration::from_secs(5);

/// What the HTTP handlers read.
pub struct State {
    pub registry: Arc<Mutex<Registry>>,
    pub stats: Arc<Mutex<Stats>>,
    pub sse_interval: Duration,
    pub max_clients: usize,
}

pub async fn serve(listener: TcpListener, state: Arc<State>) -> io::Result<()> {
    let permits = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                warn!("http accept error: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let Ok(permit) = permits.clone().try_acquire_owned() else {
            debug!("http: too many connections, dropping {peer}");
            continue;
        };
        let state = state.clone();
        tokio::spawn(async move {
            let _permit = permit;
            if let Err(e) = handle(stream, &state).await {
                debug!("http {peer}: {e}");
            }
        });
    }
}

async fn handle(mut stream: TcpStream, state: &State) -> io::Result<()> {
    let mut buf = [0u8; 2048];
    let len = tokio::time::timeout(HEAD_TIMEOUT, read_head(&mut stream, &mut buf))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "request head timeout"))??;

    let head = std::str::from_utf8(&buf[..len]).unwrap_or("");
    let mut request_line = head.lines().next().unwrap_or("").split(' ');
    let method = request_line.next().unwrap_or("");
    let path = request_line
        .next()
        .unwrap_or("")
        .split('?')
        .next()
        .unwrap_or("");

    match (method, path) {
        ("GET", "/" | "/index.html") => {
            respond(
                &mut stream,
                "200 OK",
                "text/html; charset=utf-8",
                INDEX_HTML,
            )
            .await
        }
        ("GET", "/api/clients") => sse(stream, &state.registry, state.sse_interval).await,
        ("GET", "/api/status") => {
            let body = snapshot(state, Stats::to_json);
            respond(&mut stream, "200 OK", "application/json", &body).await
        }
        ("GET", "/metrics") => {
            let body = snapshot(state, Stats::to_prometheus);
            respond(
                &mut stream,
                "200 OK",
                "text/plain; version=0.0.4; charset=utf-8",
                &body,
            )
            .await
        }
        ("GET", _) => respond(&mut stream, "404 Not Found", "text/plain", "Not Found\n").await,
        _ => {
            respond(
                &mut stream,
                "405 Method Not Allowed",
                "text/plain",
                "Method Not Allowed\n",
            )
            .await
        }
    }
}

/// Renders the counters. The registry lock is released before the stats lock is taken.
fn snapshot(state: &State, render: fn(&Stats, Duration, usize, usize) -> String) -> String {
    let clients = state.registry.lock().unwrap().len();
    let now = crate::time::now();
    render(
        &state.stats.lock().unwrap(),
        now,
        clients,
        state.max_clients,
    )
}

async fn read_head(stream: &mut TcpStream, buf: &mut [u8]) -> io::Result<usize> {
    let mut len = 0;
    loop {
        let n = stream.read(&mut buf[len..]).await?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        len += n;
        if buf[..len].windows(4).any(|w| w == b"\r\n\r\n") {
            return Ok(len);
        }
        if len == buf.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "request head too large",
            ));
        }
    }
}

async fn respond(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &str,
) -> io::Result<()> {
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body.as_bytes()).await?;
    stream.shutdown().await
}

/// Streams the client list every `interval` until the browser disconnects.
/// (The Scala version sent a single event and closed, relying on EventSource auto-reconnect.)
async fn sse(
    mut stream: TcpStream,
    registry: &Mutex<Registry>,
    interval: Duration,
) -> io::Result<()> {
    stream
        .write_all(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\n\
              Connection: keep-alive\r\nX-Accel-Buffering: no\r\n\r\nretry: 3000\n\n",
        )
        .await?;
    let mut ticker = tokio::time::interval(interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut event = String::new();
    loop {
        ticker.tick().await;
        let json = registry.lock().unwrap().to_json();
        event.clear();
        event.push_str("data: ");
        event.push_str(&json);
        event.push_str("\n\n");
        stream.write_all(event.as_bytes()).await?;
    }
}
