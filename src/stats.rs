//! Relay counters, served as `GET /metrics` (Prometheus text) and `GET /api/status` (JSON).
//!
//! Updated inline on the audio path: a few integer bumps under an uncontended mutex. Nothing is queued
//! and nothing is allocated per packet; only a new scan label allocates (once per channel change).
//! Memory is bounded: at most `MAX_SOURCES` source entries and one label of `MAX_LABEL_BYTES`.

use std::fmt::Write;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

/// Scan-label datagrams from radioware-source: `FF 00 01 <UTF-8 label>`. Anything else is audio (Opus).
const LABEL_PREFIX: &[u8] = &[0xFF, 0x00, 0x01];
/// Source addresses tracked; beyond this the least recently seen entry is replaced.
const MAX_SOURCES: usize = 8;
/// Longer labels are truncated in the stats (the datagram itself is forwarded untouched).
const MAX_LABEL_BYTES: usize = 256;

/// What a datagram on the audio port carries.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Audio,
    Label,
}

impl Kind {
    pub fn of(datagram: &[u8]) -> Kind {
        if datagram.starts_with(LABEL_PREFIX) {
            Kind::Label
        } else {
            Kind::Audio
        }
    }
}

#[derive(Default, Clone, Copy)]
struct Counter {
    packets: u64,
    bytes: u64,
    /// Wall-clock time (since the Unix epoch) of the last datagram.
    last: Option<Duration>,
}

impl Counter {
    fn record(&mut self, bytes: usize, now: Duration) {
        self.packets += 1;
        self.bytes += bytes as u64;
        self.last = Some(now);
    }
}

struct Source {
    ip: IpAddr,
    port: u16,
    audio: Counter,
    label: Counter,
}

impl Source {
    fn last(&self) -> Duration {
        self.audio.last.max(self.label.last).unwrap_or_default()
    }
}

struct Label {
    text: String,
    changed: Duration,
}

pub struct Stats {
    started: Duration,
    sources: Vec<Source>,
    forwarded: u64,
    forward_errors: u64,
    dropped_not_allowed: u64,
    dropped_too_large: u64,
    pings_accepted: u64,
    pings_rejected: u64,
    clients_refused: u64,
    label: Option<Label>,
}

impl Stats {
    pub fn new(started: Duration) -> Self {
        Stats {
            started,
            sources: Vec::with_capacity(MAX_SOURCES),
            forwarded: 0,
            forward_errors: 0,
            dropped_not_allowed: 0,
            dropped_too_large: 0,
            pings_accepted: 0,
            pings_rejected: 0,
            clients_refused: 0,
            label: None,
        }
    }

    /// Records an accepted datagram from the audio source; returns what it carried.
    pub fn record_in(&mut self, src: SocketAddr, datagram: &[u8], now: Duration) -> Kind {
        let kind = Kind::of(datagram);
        let source = self.source(src);
        match kind {
            Kind::Audio => source.audio.record(datagram.len(), now),
            Kind::Label => source.label.record(datagram.len(), now),
        }
        if kind == Kind::Label {
            let raw = &datagram[LABEL_PREFIX.len()..];
            let text = String::from_utf8_lossy(&raw[..raw.len().min(MAX_LABEL_BYTES)]);
            if self.label.as_ref().map(|l| l.text.as_str()) != Some(&*text) {
                self.label = Some(Label {
                    text: text.into_owned(),
                    changed: now,
                });
            }
        }
        kind
    }

    fn source(&mut self, src: SocketAddr) -> &mut Source {
        let ip = src.ip().to_canonical();
        let i = match self.sources.iter().position(|s| s.ip == ip) {
            Some(i) => i,
            None => {
                let fresh = Source {
                    ip,
                    port: src.port(),
                    audio: Counter::default(),
                    label: Counter::default(),
                };
                if self.sources.len() < MAX_SOURCES {
                    self.sources.push(fresh);
                    self.sources.len() - 1
                } else {
                    let oldest = self
                        .sources
                        .iter()
                        .enumerate()
                        .min_by_key(|(_, s)| s.last())
                        .map_or(0, |(i, _)| i);
                    self.sources[oldest] = fresh;
                    oldest
                }
            }
        };
        let source = &mut self.sources[i];
        source.port = src.port();
        source
    }

    pub fn record_forward(&mut self, sent: u64, failed: u64) {
        self.forwarded += sent;
        self.forward_errors += failed;
    }

    pub fn dropped_not_allowed(&mut self) {
        self.dropped_not_allowed += 1;
    }

    pub fn dropped_too_large(&mut self) {
        self.dropped_too_large += 1;
    }

    pub fn ping_accepted(&mut self) {
        self.pings_accepted += 1;
    }

    pub fn ping_rejected(&mut self) {
        self.pings_rejected += 1;
    }

    pub fn client_refused(&mut self) {
        self.clients_refused += 1;
    }

    fn packets_in(&self) -> u64 {
        self.sources
            .iter()
            .map(|s| s.audio.packets + s.label.packets)
            .sum()
    }

    /// `GET /api/status`: a quick look with `curl`. Times are ISO-8601 UTC, ages are seconds.
    pub fn to_json(&self, now: Duration, clients: usize, max_clients: usize) -> String {
        let mut s = String::with_capacity(512 + self.sources.len() * 320);
        let _ = write!(
            s,
            "{{\"version\":\"{}\",\"startedAt\":\"{}\",\"uptimeSeconds\":{},\
             \"clients\":{clients},\"maxClients\":{max_clients},",
            env!("CARGO_PKG_VERSION"),
            crate::time::iso8601(self.started),
            age(now, self.started).as_secs(),
        );
        s.push_str("\"lastAudio\":");
        let last_audio = self.sources.iter().filter_map(|s| s.audio.last).max();
        push_time(&mut s, now, last_audio);
        s.push_str(",\"label\":");
        match &self.label {
            None => s.push_str("null"),
            Some(l) => {
                s.push_str("{\"text\":");
                push_json_str(&mut s, &l.text);
                s.push_str(",\"changed\":");
                push_time(&mut s, now, Some(l.changed));
                s.push('}');
            }
        }
        let _ = write!(
            s,
            ",\"packets\":{{\"in\":{},\"forwarded\":{},\"forwardErrors\":{},\
             \"droppedNotAllowed\":{},\"droppedTooLarge\":{}}},\
             \"pings\":{{\"accepted\":{},\"rejected\":{},\"clientsRefused\":{}}},\"sources\":[",
            self.packets_in(),
            self.forwarded,
            self.forward_errors,
            self.dropped_not_allowed,
            self.dropped_too_large,
            self.pings_accepted,
            self.pings_rejected,
            self.clients_refused,
        );
        for (i, src) in self.sorted_sources().into_iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            let _ = write!(
                s,
                "{{\"ip\":\"{}\",\"port\":{},\"audioPackets\":{},\"labelPackets\":{},\"lastAudio\":",
                src.ip, src.port, src.audio.packets, src.label.packets
            );
            push_time(&mut s, now, src.audio.last);
            s.push_str(",\"lastLabel\":");
            push_time(&mut s, now, src.label.last);
            s.push('}');
        }
        s.push_str("]}");
        s
    }

    /// `GET /metrics`: Prometheus text exposition format 0.0.4.
    pub fn to_prometheus(&self, now: Duration, clients: usize, max_clients: usize) -> String {
        let mut s = String::with_capacity(2048 + self.sources.len() * 512);
        let secs = |d: Duration| d.as_secs_f64();
        gauge(
            &mut s,
            "relay_start_time_seconds",
            "Start time of the relay since the Unix epoch.",
        );
        let _ = writeln!(s, "relay_start_time_seconds {:.3}", secs(self.started));
        gauge(
            &mut s,
            "relay_uptime_seconds",
            "Seconds since the relay started.",
        );
        let _ = writeln!(
            s,
            "relay_uptime_seconds {:.3}",
            secs(age(now, self.started))
        );
        gauge(&mut s, "relay_clients", "Registered listeners.");
        let _ = writeln!(s, "relay_clients {clients}");
        gauge(&mut s, "relay_max_clients", "MAX_CLIENTS.");
        let _ = writeln!(s, "relay_max_clients {max_clients}");

        let sources = self.sorted_sources();
        counter(
            &mut s,
            "relay_source_packets_total",
            "Datagrams received on the audio port from an allowed source, by kind (audio = Opus, label = scan label).",
        );
        for src in &sources {
            for (kind, c) in [("audio", &src.audio), ("label", &src.label)] {
                let _ = writeln!(
                    s,
                    "relay_source_packets_total{{source=\"{}\",kind=\"{kind}\"}} {}",
                    src.ip, c.packets
                );
            }
        }
        counter(
            &mut s,
            "relay_source_bytes_total",
            "Bytes received on the audio port from an allowed source, by kind.",
        );
        for src in &sources {
            for (kind, c) in [("audio", &src.audio), ("label", &src.label)] {
                let _ = writeln!(
                    s,
                    "relay_source_bytes_total{{source=\"{}\",kind=\"{kind}\"}} {}",
                    src.ip, c.bytes
                );
            }
        }
        gauge(
            &mut s,
            "relay_source_last_packet_timestamp_seconds",
            "Time of the last datagram from the source, by kind, since the Unix epoch (absent until one arrives).",
        );
        for src in &sources {
            for (kind, c) in [("audio", &src.audio), ("label", &src.label)] {
                if let Some(t) = c.last {
                    let _ = writeln!(
                        s,
                        "relay_source_last_packet_timestamp_seconds{{source=\"{}\",kind=\"{kind}\"}} {:.3}",
                        src.ip,
                        secs(t)
                    );
                }
            }
        }

        counter(
            &mut s,
            "relay_packets_forwarded_total",
            "Datagrams sent to listeners (one per listener per datagram in).",
        );
        let _ = writeln!(s, "relay_packets_forwarded_total {}", self.forwarded);
        counter(
            &mut s,
            "relay_forward_errors_total",
            "Sends to a listener that failed.",
        );
        let _ = writeln!(s, "relay_forward_errors_total {}", self.forward_errors);
        counter(
            &mut s,
            "relay_packets_dropped_total",
            "Datagrams on the audio port that were not relayed, by reason.",
        );
        let _ = writeln!(
            s,
            "relay_packets_dropped_total{{reason=\"not_allowed\"}} {}",
            self.dropped_not_allowed
        );
        let _ = writeln!(
            s,
            "relay_packets_dropped_total{{reason=\"too_large\"}} {}",
            self.dropped_too_large
        );
        counter(&mut s, "relay_pings_total", "Listener pings, by result.");
        let _ = writeln!(
            s,
            "relay_pings_total{{result=\"accepted\"}} {}",
            self.pings_accepted
        );
        let _ = writeln!(
            s,
            "relay_pings_total{{result=\"rejected\"}} {}",
            self.pings_rejected
        );
        counter(
            &mut s,
            "relay_clients_refused_total",
            "Valid pings from new listeners refused because MAX_CLIENTS was reached.",
        );
        let _ = writeln!(s, "relay_clients_refused_total {}", self.clients_refused);

        if let Some(l) = &self.label {
            gauge(
                &mut s,
                "relay_label_info",
                "Current scan label (last active channel), always 1.",
            );
            s.push_str("relay_label_info{label=\"");
            push_prom_label(&mut s, &l.text);
            s.push_str("\"} 1\n");
            gauge(
                &mut s,
                "relay_label_last_change_timestamp_seconds",
                "When the scan label last changed (or was first seen since start), since the Unix epoch.",
            );
            let _ = writeln!(
                s,
                "relay_label_last_change_timestamp_seconds {:.3}",
                secs(l.changed)
            );
        }
        s
    }

    fn sorted_sources(&self) -> Vec<&Source> {
        let mut v: Vec<&Source> = self.sources.iter().collect();
        v.sort_unstable_by_key(|s| s.ip);
        v
    }
}

fn age(now: Duration, then: Duration) -> Duration {
    now.saturating_sub(then)
}

/// `null`, or `{"at":"<ISO-8601>","secondsAgo":1.2}`.
fn push_time(s: &mut String, now: Duration, t: Option<Duration>) {
    match t {
        None => s.push_str("null"),
        Some(t) => {
            let _ = write!(
                s,
                "{{\"at\":\"{}\",\"secondsAgo\":{:.1}}}",
                crate::time::iso8601(t),
                age(now, t).as_secs_f64()
            );
        }
    }
}

fn push_json_str(s: &mut String, v: &str) {
    s.push('"');
    for c in v.chars() {
        match c {
            '"' => s.push_str("\\\""),
            '\\' => s.push_str("\\\\"),
            '\n' => s.push_str("\\n"),
            '\r' => s.push_str("\\r"),
            '\t' => s.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(s, "\\u{:04x}", c as u32);
            }
            c => s.push(c),
        }
    }
    s.push('"');
}

/// Prometheus label values escape only `\`, `"` and newline.
fn push_prom_label(s: &mut String, v: &str) {
    for c in v.chars() {
        match c {
            '"' => s.push_str("\\\""),
            '\\' => s.push_str("\\\\"),
            '\n' => s.push_str("\\n"),
            c => s.push(c),
        }
    }
}

fn gauge(s: &mut String, name: &str, help: &str) {
    let _ = writeln!(s, "# HELP {name} {help}\n# TYPE {name} gauge");
}

fn counter(s: &mut String, name: &str, help: &str) {
    let _ = writeln!(s, "# HELP {name} {help}\n# TYPE {name} counter");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }
    fn t(secs: u64) -> Duration {
        Duration::from_secs(secs)
    }
    fn label(text: &str) -> Vec<u8> {
        let mut v = LABEL_PREFIX.to_vec();
        v.extend_from_slice(text.as_bytes());
        v
    }

    #[test]
    fn kinds() {
        assert_eq!(Kind::of(b"\xFF\x00\x01APP U"), Kind::Label);
        assert_eq!(Kind::of(b"\xFF\x00\x01"), Kind::Label);
        assert_eq!(Kind::of(b"\xFF\x00"), Kind::Audio);
        assert_eq!(Kind::of(b"\x78\x01\x02"), Kind::Audio);
        assert_eq!(Kind::of(b""), Kind::Audio);
    }

    #[test]
    fn empty_status() {
        let s = Stats::new(t(1_000));
        assert_eq!(
            s.to_json(t(1_010), 0, 100),
            format!(
                r#"{{"version":"{}","startedAt":"1970-01-01T00:16:40.000Z","uptimeSeconds":10,"clients":0,"maxClients":100,"lastAudio":null,"label":null,"packets":{{"in":0,"forwarded":0,"forwardErrors":0,"droppedNotAllowed":0,"droppedTooLarge":0}},"pings":{{"accepted":0,"rejected":0,"clientsRefused":0}},"sources":[]}}"#,
                env!("CARGO_PKG_VERSION")
            )
        );
        let m = s.to_prometheus(t(1_010), 0, 100);
        assert!(m.contains("\nrelay_uptime_seconds 10.000\n"), "{m}");
        assert!(m.contains("\nrelay_clients 0\n"), "{m}");
        assert!(!m.contains("relay_label_info"), "{m}");
        assert!(
            !m.contains("relay_source_last_packet_timestamp_seconds{"),
            "{m}"
        );
    }

    #[test]
    fn tracks_audio_and_labels_per_source() {
        let mut s = Stats::new(t(1_000));
        let pi = addr("100.111.73.30:5555");
        assert_eq!(s.record_in(pi, &label("APP U"), t(1_001)), Kind::Label);
        assert_eq!(s.record_in(pi, &[0x78; 40], t(1_002)), Kind::Audio);
        assert_eq!(s.record_in(pi, &[0x78; 40], t(1_003)), Kind::Audio);
        s.record_forward(4, 0);
        // Same label again: not a change.
        s.record_in(pi, &label("APP U"), t(1_006));
        // New port after a source restart: still one source.
        s.record_in(addr("100.111.73.30:6000"), &[0x78; 10], t(1_007));
        s.record_forward(1, 1);
        s.dropped_not_allowed();
        s.dropped_too_large();
        s.ping_accepted();
        s.ping_rejected();
        s.ping_rejected();
        s.client_refused();

        let json = s.to_json(t(1_010), 2, 100);
        assert!(
            json.contains(r#""lastAudio":{"at":"1970-01-01T00:16:47.000Z","secondsAgo":3.0},"label":{"text":"APP U","changed":{"at":"1970-01-01T00:16:41.000Z","secondsAgo":9.0}}"#),
            "{json}"
        );
        assert!(
            json.contains(r#""packets":{"in":5,"forwarded":5,"forwardErrors":1,"droppedNotAllowed":1,"droppedTooLarge":1},"pings":{"accepted":1,"rejected":2,"clientsRefused":1}"#),
            "{json}"
        );
        assert!(
            json.ends_with(r#""sources":[{"ip":"100.111.73.30","port":6000,"audioPackets":3,"labelPackets":2,"lastAudio":{"at":"1970-01-01T00:16:47.000Z","secondsAgo":3.0},"lastLabel":{"at":"1970-01-01T00:16:46.000Z","secondsAgo":4.0}}]}"#),
            "{json}"
        );

        let m = s.to_prometheus(t(1_010), 2, 100);
        for line in [
            "relay_clients 2",
            r#"relay_source_packets_total{source="100.111.73.30",kind="audio"} 3"#,
            r#"relay_source_packets_total{source="100.111.73.30",kind="label"} 2"#,
            r#"relay_source_bytes_total{source="100.111.73.30",kind="audio"} 90"#,
            r#"relay_source_last_packet_timestamp_seconds{source="100.111.73.30",kind="audio"} 1007.000"#,
            r#"relay_source_last_packet_timestamp_seconds{source="100.111.73.30",kind="label"} 1006.000"#,
            "relay_packets_forwarded_total 5",
            "relay_forward_errors_total 1",
            r#"relay_packets_dropped_total{reason="not_allowed"} 1"#,
            r#"relay_pings_total{result="rejected"} 2"#,
            "relay_clients_refused_total 1",
            r#"relay_label_info{label="APP U"} 1"#,
            "relay_label_last_change_timestamp_seconds 1001.000",
        ] {
            assert!(m.lines().any(|l| l == line), "missing {line:?} in\n{m}");
        }
        // Every sample has HELP and TYPE.
        for name in m
            .lines()
            .filter(|l| !l.starts_with('#'))
            .map(|l| l.split(['{', ' ']).next().unwrap())
        {
            assert!(m.contains(&format!("# TYPE {name} ")), "{name}");
        }
    }

    #[test]
    fn label_changes_and_escaping() {
        let mut s = Stats::new(t(0));
        let pi = addr("100.111.73.30:5555");
        s.record_in(pi, &label("Deci Tower"), t(10));
        s.record_in(pi, &label("Deci Tower"), t(15));
        s.record_in(pi, &label("Say \"hi\"\\\n"), t(20));
        let json = s.to_json(t(21), 0, 1);
        assert!(
            json.contains(
                r#""label":{"text":"Say \"hi\"\\\n","changed":{"at":"1970-01-01T00:00:20.000Z""#
            ),
            "{json}"
        );
        let m = s.to_prometheus(t(21), 0, 1);
        assert!(
            m.contains("relay_label_info{label=\"Say \\\"hi\\\"\\\\\\n\"} 1\n"),
            "{m}"
        );
        assert!(m.contains("relay_label_last_change_timestamp_seconds 20.000\n"));

        // Overlong and non-UTF-8 labels are bounded and never panic.
        let mut long = LABEL_PREFIX.to_vec();
        long.resize(LABEL_PREFIX.len() + 1000, 0xE2);
        s.record_in(pi, &long, t(30));
        assert!(s.label.as_ref().unwrap().text.len() <= MAX_LABEL_BYTES * 3);
    }

    #[test]
    fn source_table_is_bounded() {
        let mut s = Stats::new(t(0));
        for i in 0..MAX_SOURCES as u64 + 3 {
            s.record_in(addr(&format!("10.0.0.{i}:1")), b"x", t(i + 1));
        }
        assert_eq!(s.sources.len(), MAX_SOURCES);
        assert!(
            !s.sources.iter().any(|x| x.ip == addr("10.0.0.0:1").ip()),
            "oldest evicted"
        );
        assert!(s
            .sources
            .iter()
            .any(|x| x.ip == addr(&format!("10.0.0.{}:1", MAX_SOURCES + 2)).ip()));
    }
}
