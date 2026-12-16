//! Radioware relay server.
//!
//! * Listeners send an AES-256-GCM encrypted ping (`secret|uuid|epochSeconds`, see `crypto.rs`)
//!   to `CLIENTS_PORT` (UDP). A replayed nonce is ignored.
//! * Each valid ping that registers or refreshes the sender gets `PING_ACK` back.
//! * Valid pings register the sender's address for `CLIENT_TTL` seconds.
//! * Every datagram received on `AUDIO_PORT` (UDP) is forwarded to all registered listeners,
//!   sent from the `CLIENTS_PORT` socket so it traverses the NAT mapping the ping opened.
//! * `GET /` shows a status page, `GET /api/clients` streams the client list as Server-Sent Events,
//!   `GET /api/status` (JSON) and `GET /metrics` (Prometheus) report traffic counters, see `stats.rs`.

mod allowlist;
mod config;
mod crypto;
mod http;
mod log;
mod ping;
mod registry;
mod replay;
mod stats;
mod time;

use allowlist::Allowlist;
use config::Config;
use crypto::Crypto;
use ping::Ping;
use registry::{Registration, Registry};
use replay::ReplayCache;
use stats::{Kind, Stats};
use std::io;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::{TcpListener, UdpSocket};

/// Reply to a valid ping that registered or refreshed the sender. `FF 00` is not valid Opus and
/// marks non-audio datagrams (`FF 00 01` is the channel label). Invalid or refused pings get nothing.
const PING_ACK: [u8; 3] = [0xFF, 0x00, 0x02];

fn main() -> ExitCode {
    let cfg = match Config::from_env() {
        Ok(cfg) => cfg,
        Err(e) => {
            eprintln!("configuration error: {e}");
            return ExitCode::from(2);
        }
    };
    log::set_level(cfg.log_level);
    info!(
        "starting relay-server {} ({})",
        env!("CARGO_PKG_VERSION"),
        cfg.summary()
    );
    if cfg.audio_allowed_sources.is_empty() {
        warn!("AUDIO_ALLOWED_SOURCES is not set: audio from ANY address will be relayed to all listeners");
    }

    // Single-threaded runtime: the workload is I/O bound and this keeps memory minimal.
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            error!("cannot start runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(run(cfg)) {
        Ok(()) => {
            info!("shutting down");
            ExitCode::SUCCESS
        }
        Err(e) => {
            error!("fatal: {e}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cfg: Config) -> io::Result<()> {
    let crypto = Crypto::new(&cfg.encryption_key, &cfg.encryption_salt);

    let clients_socket = bind_udp(&cfg.udp_bind, cfg.clients_port).await?;
    let audio_socket = bind_udp(&cfg.audio_bind, cfg.audio_port).await?;
    let listener = TcpListener::bind((cfg.web_url.as_str(), cfg.web_port))
        .await
        .map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("binding HTTP {}:{}: {e}", cfg.web_url, cfg.web_port),
            )
        })?;
    info!(
        "listening: clients udp/{} audio udp/{} http {}",
        cfg.clients_port,
        cfg.audio_port,
        listener.local_addr()?
    );

    let registry = Arc::new(Mutex::new(Registry::new(cfg.client_ttl, cfg.max_clients)));
    let stats = Arc::new(Mutex::new(Stats::new(time::now())));
    let state = http::State {
        registry: registry.clone(),
        stats: stats.clone(),
        sse_interval: cfg.sse_interval,
        max_clients: cfg.max_clients,
    };

    tokio::select! {
        r = registration_loop(&clients_socket, &crypto, &registry, &stats, &cfg) => r,
        r = expiry_loop(&registry, cfg.client_expiration_check) => r,
        r = forward_loop(&audio_socket, &clients_socket, &registry, &stats, &cfg.audio_allowed_sources, cfg.udp_packet_size) => r,
        r = http::serve(listener, Arc::new(state)) => r,
        _ = shutdown_signal() => Ok(()),
    }
}

async fn bind_udp(host: &str, port: u16) -> io::Result<UdpSocket> {
    UdpSocket::bind((host, port))
        .await
        .map_err(|e| io::Error::new(e.kind(), format!("binding UDP {host}:{port}: {e}")))
}

/// Receives pings and registers valid clients.
async fn registration_loop(
    socket: &UdpSocket,
    crypto: &Crypto,
    registry: &Mutex<Registry>,
    stats: &Mutex<Stats>,
    cfg: &Config,
) -> io::Result<()> {
    // Room for one extra byte so oversize pings are detected rather than silently truncated.
    let mut buf = vec![0u8; cfg.udp_packet_size + 1];
    let mut replays = ReplayCache::new(cfg.ping_max_skew_secs);
    let mut last_prune = time::now();
    loop {
        if time::now().saturating_sub(last_prune) >= cfg.client_ttl {
            last_prune = time::now();
            replays.prune(last_prune.as_secs() as i64);
        }
        let (n, src) = match socket.recv_from(&mut buf).await {
            Ok(v) => v,
            Err(e) => {
                recv_error("clients", e).await;
                continue;
            }
        };
        let now = time::now();
        let checked: Result<Ping, &str> = 'check: {
            if n > cfg.udp_packet_size {
                break 'check Err("packet too large");
            }
            let Some((plain, nonce)) = crypto.decrypt(&mut buf[..n]) else {
                break 'check Err("cannot decrypt");
            };
            let Some(ping) = Ping::parse(plain) else {
                break 'check Err("malformed");
            };
            if !ping.is_valid(
                &cfg.ping_secret,
                now.as_secs() as i64,
                cfg.ping_max_skew_secs,
            ) {
                break 'check Err("wrong secret or timestamp out of window");
            }
            if !replays.check_and_insert(nonce, now.as_secs() as i64) {
                break 'check Err("replayed nonce");
            }
            Ok(ping)
        };
        let ping = match checked {
            Ok(ping) => ping,
            Err(why) => {
                debug!("ping from {src}: {why}, ignored");
                stats.lock().unwrap().ping_rejected();
                continue;
            }
        };
        stats.lock().unwrap().ping_accepted();
        match registry.lock().unwrap().register(src, ping.identifier, now) {
            Registration::New => info!("client {src} registered"),
            Registration::Refreshed => debug!("client {src} refreshed"),
            Registration::Full => {
                stats.lock().unwrap().client_refused();
                warn!(
                    "client {src} refused: MAX_CLIENTS ({}) listeners already registered",
                    cfg.max_clients
                );
                continue;
            }
        }
        if let Err(e) = socket.send_to(&PING_ACK, src).await {
            debug!("ack to {src} failed: {e}");
        }
    }
}

/// Periodically drops clients that stopped pinging.
async fn expiry_loop(registry: &Mutex<Registry>, every: Duration) -> io::Result<()> {
    let mut ticker = tokio::time::interval(every);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticker.tick().await;
        let mut reg = registry.lock().unwrap();
        reg.expire(time::now(), |addr| info!("client {addr} expired"));
        debug!("active clients: {}", reg.len());
    }
}

/// Forwards every audio datagram to all registered clients.
async fn forward_loop(
    audio: &UdpSocket,
    clients: &UdpSocket,
    registry: &Mutex<Registry>,
    stats: &Mutex<Stats>,
    allowed: &Allowlist,
    packet_size: usize,
) -> io::Result<()> {
    let mut buf = vec![0u8; packet_size + 1];
    let mut destinations = Vec::new();
    let mut rejected = Rejections::default();
    loop {
        let (n, src) = match audio.recv_from(&mut buf).await {
            Ok(v) => v,
            Err(e) => {
                recv_error("audio", e).await;
                continue;
            }
        };
        if !allowed.allows(src.ip()) {
            stats.lock().unwrap().dropped_not_allowed();
            rejected.record(src);
            continue;
        }
        if n > packet_size {
            stats.lock().unwrap().dropped_too_large();
            warn!("audio packet from {src} larger than UDP_PACKET_SIZE ({packet_size}), dropped");
            continue;
        }
        let kind = stats.lock().unwrap().record_in(src, &buf[..n], time::now());
        registry.lock().unwrap().destinations(&mut destinations);
        let (mut sent, mut failed) = (0, 0);
        for dest in &destinations {
            // A failing destination must not stop the relay for everyone else.
            match clients.send_to(&buf[..n], dest).await {
                Ok(_) => sent += 1,
                Err(e) => {
                    failed += 1;
                    debug!("forward to {dest} failed: {e}");
                }
            }
        }
        stats.lock().unwrap().record_forward(sent, failed);
        debug!(
            "forwarded {n} bytes ({}) from {src} to {} clients",
            if kind == Kind::Label {
                "label"
            } else {
                "audio"
            },
            destinations.len()
        );
    }
}

/// Counts audio packets from addresses outside AUDIO_ALLOWED_SOURCES and warns at most every 10 s,
/// so a misconfigured allowlist is visible without flooding the log during an attack.
#[derive(Default)]
struct Rejections {
    count: u64,
    last_warn: Option<std::time::Instant>,
}

impl Rejections {
    fn record(&mut self, src: std::net::SocketAddr) {
        self.count += 1;
        debug!("audio packet from {src} not in AUDIO_ALLOWED_SOURCES, dropped");
        let now = std::time::Instant::now();
        let due = match self.last_warn {
            None => true,
            Some(t) => now.duration_since(t) >= Duration::from_secs(10),
        };
        if due {
            warn!("dropped {} audio packet(s) from addresses not in AUDIO_ALLOWED_SOURCES (latest: {src})", self.count);
            self.count = 0;
            self.last_warn = Some(now);
        }
    }
}

/// UDP receive errors are per-datagram (e.g. ICMP port-unreachable surfacing as
/// ConnectionReset on Windows) and must not stop the server.
async fn recv_error(socket: &str, e: io::Error) {
    debug!("{socket} socket receive error: {e}");
    if e.kind() != io::ErrorKind::ConnectionReset {
        // Avoid a hot loop if the error is persistent.
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut term = signal(SignalKind::terminate()).expect("install SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {},
            _ = term.recv() => {},
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
