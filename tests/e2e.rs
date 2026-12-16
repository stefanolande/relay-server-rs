//! End-to-end: start the real binary, register listeners over UDP, relay audio, read the SSE feed.

use std::io::{Read, Write};
use std::net::{TcpStream, UdpSocket};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const KEY: &str = "43g5szJ8";
const SALT: &str = "2GHh5T3v";
const SECRET: &str = "ping-secret";
const CLIENTS_PORT: u16 = 46123;
const AUDIO_PORT: u16 = 46124;
const WEB_PORT: u16 = 46125;

struct Server(Child);
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start() -> Server {
    start_with(CLIENTS_PORT, AUDIO_PORT, WEB_PORT, &[])
}

fn start_with(clients_port: u16, audio_port: u16, web_port: u16, extra: &[(&str, &str)]) -> Server {
    let child = Command::new(env!("CARGO_BIN_EXE_relay-server"))
        .env("ENCRYPTION_KEY", KEY)
        .env("ENCRYPTION_SALT", SALT)
        .env("PING_SECRET", SECRET)
        .env("CLIENTS_PORT", clients_port.to_string())
        .env("AUDIO_PORT", audio_port.to_string())
        .env("WEB_URL", "127.0.0.1")
        .env("WEB_PORT", web_port.to_string())
        .env("UDP_BIND", "127.0.0.1")
        .env("LOG_LEVEL", "debug")
        .envs(extra.iter().copied())
        .stdout(Stdio::null())
        .spawn()
        .expect("spawn relay-server");
    let server = Server(child);
    let deadline = Instant::now() + Duration::from_secs(20);
    while TcpStream::connect(("127.0.0.1", web_port)).is_err() {
        assert!(Instant::now() < deadline, "server did not start");
        std::thread::sleep(Duration::from_millis(50));
    }
    server
}

/// v2 ping: `0x02 | nonce | AES-256-GCM(ciphertext) | tag`, see src/crypto.rs.
fn encrypt_v2(plain: &str, nonce: [u8; 12]) -> Vec<u8> {
    encrypt_v2_with_key(KEY, plain, nonce)
}

fn encrypt_v2_with_key(enc_key: &str, plain: &str, nonce: [u8; 12]) -> Vec<u8> {
    use aes_gcm::aead::{AeadInPlace, KeyInit};
    use hmac::Mac;
    let mut master = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<sha2::Sha256>(enc_key.as_bytes(), SALT.as_bytes(), 65_536, &mut master);
    let mut mac = <hmac::Hmac<sha2::Sha256> as Mac>::new_from_slice(&master).unwrap();
    mac.update(b"radioware-ping-v2 aes-gcm key");
    let key: [u8; 32] = mac.finalize().into_bytes().into();
    let mut body = plain.as_bytes().to_vec();
    let tag = aes_gcm::Aes256Gcm::new(&key.into())
        .encrypt_in_place_detached(
            aes_gcm::Nonce::from_slice(&nonce),
            b"radioware-ping-v2",
            &mut body,
        )
        .unwrap();
    let mut wire = vec![0x02];
    wire.extend_from_slice(&nonce);
    wire.extend_from_slice(&body);
    wire.extend_from_slice(&tag);
    wire
}

/// Distinct per call within a test run (no RNG dependency needed).
fn rand_nonce() -> [u8; 12] {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(1);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let t = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .subsec_nanos();
    let mut out = [0u8; 12];
    out[..8].copy_from_slice(&n.to_le_bytes());
    out[8..].copy_from_slice(&t.to_le_bytes());
    out
}

/// A valid ping in the old zero-IV AES-CBC format, which the relay must refuse.
fn encrypt_legacy(plain: &str) -> Vec<u8> {
    use aes::cipher::{block_padding::Pkcs7, BlockEncryptMut, KeyIvInit};
    let mut key = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<sha2::Sha256>(KEY.as_bytes(), SALT.as_bytes(), 65_536, &mut key);
    cbc::Encryptor::<aes::Aes256>::new(&key.into(), &[0u8; 16].into())
        .encrypt_padded_vec_mut::<Pkcs7>(plain.as_bytes())
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn listener() -> UdpSocket {
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    s.set_read_timeout(Some(Duration::from_millis(700)))
        .unwrap();
    s
}

fn ping(sock: &UdpSocket, secret: &str, ts: i64) {
    ping_to(sock, secret, ts, CLIENTS_PORT);
}

fn ping_to(sock: &UdpSocket, secret: &str, ts: i64, clients_port: u16) {
    let msg = encrypt_v2(
        &format!("{secret}|51ba91bf-6b44-470f-9639-afb6687e34a5|{ts}"),
        rand_nonce(),
    );
    sock.send_to(&msg, ("127.0.0.1", clients_port)).unwrap();
}

const ACK: [u8; 3] = [0xFF, 0x00, 0x02];

/// Asserts the next datagram on `sock` is the ping ack, sent from the clients port.
fn expect_ack(sock: &UdpSocket, clients_port: u16) {
    let mut buf = [0u8; 64];
    let (n, from) = sock.recv_from(&mut buf).expect("ping ack");
    assert_eq!(&buf[..n], &ACK);
    assert_eq!(
        from.port(),
        clients_port,
        "ack must come from the clients port"
    );
}

fn expect_silence(sock: &UdpSocket, what: &str) {
    let mut buf = [0u8; 64];
    if let Ok((n, _)) = sock.recv_from(&mut buf) {
        panic!("{what}: unexpected reply {:02x?}", &buf[..n]);
    }
}

fn sse_first_event() -> String {
    let mut s = TcpStream::connect(("127.0.0.1", WEB_PORT)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    s.write_all(b"GET /api/clients HTTP/1.1\r\nHost: x\r\n\r\n")
        .unwrap();
    let mut acc = Vec::new();
    let mut buf = [0u8; 1024];
    loop {
        let n = s.read(&mut buf).unwrap();
        assert!(n > 0, "sse closed early");
        acc.extend_from_slice(&buf[..n]);
        let text = String::from_utf8_lossy(&acc);
        if let Some(i) = text.find("data: ") {
            if let Some(j) = text[i..].find("\n\n") {
                assert!(text.starts_with("HTTP/1.1 200 OK"));
                assert!(text.contains("text/event-stream"));
                return text[i + 6..i + j].to_string();
            }
        }
    }
}

#[test]
fn relays_audio_only_to_validly_registered_clients() {
    let _server = start();

    let good = listener();
    let stale = listener(); // replayed old ping: must be rejected (bug #1 in the Scala version)
    let wrong = listener(); // wrong secret
    let garbage = listener(); // not even encrypted

    ping(&good, SECRET, now_secs());
    ping(&stale, SECRET, now_secs() - 3600);
    ping(&wrong, "nope", now_secs());
    garbage
        .send_to(b"hello", ("127.0.0.1", CLIENTS_PORT))
        .unwrap();
    expect_ack(&good, CLIENTS_PORT);

    let source = UdpSocket::bind("127.0.0.1:0").unwrap();
    let audio: Vec<u8> = (0..1200u32).map(|i| (i * 7) as u8).collect();
    source.send_to(&audio, ("127.0.0.1", AUDIO_PORT)).unwrap();

    let mut buf = [0u8; 9000];
    let (n, from) = good
        .recv_from(&mut buf)
        .expect("registered client receives audio");
    assert_eq!(&buf[..n], &audio[..]);
    assert_eq!(
        from.port(),
        CLIENTS_PORT,
        "audio must come from the clients port (NAT traversal)"
    );

    for (name, s) in [
        ("stale", &stale),
        ("wrong secret", &wrong),
        ("garbage", &garbage),
    ] {
        assert!(
            s.recv_from(&mut buf).is_err(),
            "{name} client must not receive audio"
        );
    }

    let json = sse_first_event();
    let good_port = good.local_addr().unwrap().port();
    assert!(
        json.starts_with(r#"{"clients":[{"ip":"127.0.0.1","port":"#),
        "{json}"
    );
    assert!(json.contains(&format!("\"port\":{good_port},")), "{json}");
    assert_eq!(json.matches("\"ip\"").count(), 1, "{json}");

    let mut s = TcpStream::connect(("127.0.0.1", WEB_PORT)).unwrap();
    s.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
    let mut page = String::new();
    s.read_to_string(&mut page).unwrap();
    assert!(page.starts_with("HTTP/1.1 200 OK") && page.contains("Active radio clients"));
}

#[test]
fn drops_audio_from_sources_outside_the_allowlist() {
    let (clients_port, audio_port, web_port) = (46133, 46134, 46135);
    let _server = start_with(
        clients_port,
        audio_port,
        web_port,
        &[("AUDIO_ALLOWED_SOURCES", "10.9.9.9, 127.0.0.1")],
    );

    let client = listener();
    ping_to(&client, SECRET, now_secs(), clients_port);
    expect_ack(&client, clients_port);
    let mut buf = [0u8; 2048];

    // 127.0.0.2 is loopback too, but not in the list.
    let intruder = UdpSocket::bind("127.0.0.2:0").expect("bind 127.0.0.2");
    intruder
        .send_to(b"injected", ("127.0.0.1", audio_port))
        .unwrap();
    assert!(
        client.recv_from(&mut buf).is_err(),
        "audio from a non-allowed source must be dropped"
    );

    let source = UdpSocket::bind("127.0.0.1:0").unwrap();
    source
        .send_to(b"legit audio", ("127.0.0.1", audio_port))
        .unwrap();
    let (n, _) = client
        .recv_from(&mut buf)
        .expect("audio from an allowed source is relayed");
    assert_eq!(&buf[..n], b"legit audio");
}

#[test]
fn v2_pings_register_and_cannot_be_replayed() {
    let (clients_port, audio_port, web_port) = (46143, 46144, 46145);
    let _server = start_with(clients_port, audio_port, web_port, &[]);

    let plain = format!(
        "{SECRET}|51ba91bf-6b44-470f-9639-afb6687e34a5|{}",
        now_secs()
    );
    let captured = encrypt_v2(&plain, [42; 12]);

    let client = listener();
    client
        .send_to(&captured, ("127.0.0.1", clients_port))
        .unwrap();
    expect_ack(&client, clients_port);
    let attacker = listener(); // replays the exact bytes from another address
    std::thread::sleep(Duration::from_millis(200));
    attacker
        .send_to(&captured, ("127.0.0.1", clients_port))
        .unwrap();
    let legacy = listener(); // old app: zero-IV CBC ping
    legacy
        .send_to(
            &encrypt_legacy(&format!(
                "{SECRET}|51ba91bf-6b44-470f-9639-afb6687e34a5|{}",
                now_secs()
            )),
            ("127.0.0.1", clients_port),
        )
        .unwrap();
    std::thread::sleep(Duration::from_millis(300));

    let source = UdpSocket::bind("127.0.0.1:0").unwrap();
    source.send_to(b"audio", ("127.0.0.1", audio_port)).unwrap();
    let mut buf = [0u8; 64];
    let (n, _) = client
        .recv_from(&mut buf)
        .expect("v2 client receives audio");
    assert_eq!(&buf[..n], b"audio");
    assert!(
        attacker.recv_from(&mut buf).is_err(),
        "replayed v2 ping must not register"
    );
    assert!(
        legacy.recv_from(&mut buf).is_err(),
        "legacy zero-IV pings are no longer accepted"
    );
}

fn http_get(web_port: u16, path: &str) -> String {
    let mut s = TcpStream::connect(("127.0.0.1", web_port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    s.write_all(format!("GET {path} HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes())
        .unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    out
}

#[test]
fn reports_status_and_metrics() {
    let (clients_port, audio_port, web_port) = (46153, 46154, 46155);
    let _server = start_with(
        clients_port,
        audio_port,
        web_port,
        &[("AUDIO_ALLOWED_SOURCES", "127.0.0.1")],
    );

    let status = http_get(web_port, "/api/status");
    assert!(status.starts_with("HTTP/1.1 200 OK"), "{status}");
    assert!(
        status.contains("Content-Type: application/json"),
        "{status}"
    );
    assert!(
        status.contains(r#""clients":0,"maxClients":100,"lastAudio":null,"label":null"#),
        "{status}"
    );

    let client = listener();
    ping_to(&client, SECRET, now_secs(), clients_port);
    expect_ack(&client, clients_port);
    ping_to(&client, "nope", now_secs(), clients_port);
    std::thread::sleep(Duration::from_millis(300));

    let source = UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut label = vec![0xFF, 0x00, 0x01];
    label.extend_from_slice("Deci Tower".as_bytes());
    source.send_to(&label, ("127.0.0.1", audio_port)).unwrap();
    source
        .send_to(&[0x78; 40], ("127.0.0.1", audio_port))
        .unwrap();
    source
        .send_to(&[0x78; 40], ("127.0.0.1", audio_port))
        .unwrap();
    let mut buf = [0u8; 2048];
    for _ in 0..3 {
        client.recv_from(&mut buf).expect("relayed");
    }
    let intruder = UdpSocket::bind("127.0.0.2:0").expect("bind 127.0.0.2");
    intruder.send_to(b"x", ("127.0.0.1", audio_port)).unwrap();
    std::thread::sleep(Duration::from_millis(100));

    let status = http_get(web_port, "/api/status");
    let source_port = source.local_addr().unwrap().port();
    for want in [
        r#""clients":1,"#.to_string(),
        r#""label":{"text":"Deci Tower","changed":{"at":"#.to_string(),
        r#""packets":{"in":3,"forwarded":3,"forwardErrors":0,"droppedNotAllowed":1,"droppedTooLarge":0}"#.to_string(),
        r#""pings":{"accepted":1,"rejected":1,"clientsRefused":0}"#.to_string(),
        format!(r#""sources":[{{"ip":"127.0.0.1","port":{source_port},"audioPackets":2,"labelPackets":1,"lastAudio":{{"at":"#),
    ] {
        assert!(status.contains(&want), "missing {want} in {status}");
    }
    assert!(!status.contains(r#""lastAudio":null"#), "{status}");

    let metrics = http_get(web_port, "/metrics");
    assert!(metrics.starts_with("HTTP/1.1 200 OK"), "{metrics}");
    assert!(metrics.contains("Content-Type: text/plain; version=0.0.4"));
    for line in [
        "relay_clients 1",
        r#"relay_source_packets_total{source="127.0.0.1",kind="audio"} 2"#,
        r#"relay_source_packets_total{source="127.0.0.1",kind="label"} 1"#,
        "relay_packets_forwarded_total 3",
        r#"relay_packets_dropped_total{reason="not_allowed"} 1"#,
        r#"relay_label_info{label="Deci Tower"} 1"#,
    ] {
        assert!(
            metrics.lines().any(|l| l == line),
            "missing {line:?} in {metrics}"
        );
    }
    assert!(metrics.lines().any(|l| l.starts_with(
        r#"relay_source_last_packet_timestamp_seconds{source="127.0.0.1",kind="audio"} "#
    )));
}

#[test]
fn only_valid_registering_pings_get_an_ack() {
    let (clients_port, audio_port, web_port) = (46163, 46164, 46165);
    let _server = start_with(clients_port, audio_port, web_port, &[("MAX_CLIENTS", "1")]);

    let client = listener();
    let plain = format!(
        "{SECRET}|51ba91bf-6b44-470f-9639-afb6687e34a5|{}",
        now_secs()
    );
    let captured = encrypt_v2(&plain, [7; 12]);
    client
        .send_to(&captured, ("127.0.0.1", clients_port))
        .unwrap();
    expect_ack(&client, clients_port);
    expect_silence(&client, "one ping, one ack");

    // Refresh from the same address: acked again.
    ping_to(&client, SECRET, now_secs(), clients_port);
    expect_ack(&client, clients_port);

    // Replayed bytes, from the same and from another address.
    client
        .send_to(&captured, ("127.0.0.1", clients_port))
        .unwrap();
    expect_silence(&client, "replayed ping");
    let attacker = listener();
    attacker
        .send_to(&captured, ("127.0.0.1", clients_port))
        .unwrap();
    expect_silence(&attacker, "replayed ping from another address");

    // Wrong key: cannot decrypt.
    let wrong_key = listener();
    wrong_key
        .send_to(
            &encrypt_v2_with_key("not-the-key", &plain, [9; 12]),
            ("127.0.0.1", clients_port),
        )
        .unwrap();
    expect_silence(&wrong_key, "undecryptable ping");

    // Valid ping, but the registry is full.
    let refused = listener();
    ping_to(&refused, SECRET, now_secs(), clients_port);
    expect_silence(&refused, "refused client");
}
