# Functional review: relay-server (Scala, v0.7.0, commit 5602167)

## What it does

1. Listeners send an AES-encrypted "ping" (`secret|uuid|epochSeconds`) to UDP **64123**.
2. A valid ping registers the sender's `ip:port` for `client-ttl` (10 s); a sweeper drops stale entries every second.
3. Every datagram that arrives on UDP **40000** (the audio source) is copied to every registered listener.
   The copy is sent **from the 64123 socket**, so it reaches the same NAT mapping the ping opened. That's a good design choice.
4. HTTP: `/` serves `static/` and `/api/clients` is an SSE endpoint with the client list as JSON.

The core design is sound. The issues below are ordered by impact.

---

## High

### 1. Old pings are accepted forever, so any captured ping can be replayed
`ClientRegistrationService.scala:72-74`

```scala
val timeDifference = ChronoUnit.SECONDS.between(nowInstant, newClient.timestamp)   // = timestamp - now
... && timeDifference < PingExpirationSeconds
```

`between(now, ts)` is `ts - now`. For any timestamp in the past it is **negative**, so it is always `< 15`.
The check only rejects pings dated more than 15 s in the **future**, which is the opposite of what's intended.
If someone captures one ping packet (it's plain UDP), they can replay it from their own address at any later time.
The source IP/port comes from the datagram and isn't covered by the encryption, so the replayed ping registers them as a listener.
**Fix:** `abs(now - ts) < 15`.

### 2. PBKDF2 with 65,536 iterations runs on every incoming ping
`CryptoService.scala:12-15`

The key is derived again inside `decrypt`, so every UDP packet to port 64123 costs about 130k HMAC-SHA256 operations before anything is validated.
The key comes from static config and should be derived **once** at startup.
As it stands, anyone can saturate the CPU by sending junk datagrams to the ping port (each datagram is a trivial-cost DoS amplifier).
It also makes legitimate registration slower than it needs to be.

### 3. Secrets are written to the log at startup
`Relay.scala:50`: `config.asJson` serialises `security.encryptionKey`, `encryptionSalt` and `pingSecret` into the INFO log.
Anyone with access to container logs or a log aggregator gets everything needed to forge pings.

### 4. Anyone can inject audio
The audio port (40000) accepts datagrams from any source and relays them to every listener.
There's no source check, no shared secret, and no allowlist.
If the audio source has a stable address, an allowlist (or simply "first sender wins / configured source IP") would close this.

---

## Medium

### 5. One failure stops the whole relay, and the process exits with code 0
`Relay.scala:68`: the three loops are `parTupled`, then `handleErrorWith { log }`.
- Any exception in any loop (for example a `send` failing for one client address, or a `receive` error) cancels **all** loops.
  `RelayService.forwardPackets` sends to clients sequentially with no per-client error handling (`RelayService.scala:23`), so one bad destination takes down relaying for everyone.
- After logging, the program completes **successfully** (exit code 0).
  A Docker or Kubernetes `restart: on-failure` policy won't restart it, and the container just stops.

### 6. Ping authentication is weak by construction
- **AES-CBC with a fixed zero IV and no MAC** (`CryptoService.scala:10`).
  Identical plaintexts produce identical ciphertexts.
  CBC without authentication is malleable: an attacker can flip bits in block *n* by garbling block *n-1*.
  The validation that depends on it is "secret matches + timestamp in window", which a padding-oracle style attack can't easily reach because the server never answers.
  Still, AES-GCM or an HMAC over the message would be the correct primitive.
- The secret comparison (`==`) isn't constant-time. This is minor because it happens after decryption.

### 7. Duplicate listeners after a NAT rebind
Dedup is keyed on `(ip, port, uuid)` (`RadioClient.scala:11`).
If a listener's NAT mapping changes (mobile networks, router reboots), the same UUID gets a second entry.
It then receives every audio packet **twice**, to the old and the new address, until the old entry expires (up to 10 s).
Keying on `uuid` alone (latest address wins) is probably what you want. Check that UUIDs are unique per device.

### 8. Listener IP addresses are public
`/api/clients` and the page at `/` have no authentication and list every listener's IP and port.
That's a privacy leak if the web port is reachable from the internet.

### 9. The SSE endpoint isn't really a stream
`Routes.scala:17-23` emits **one** event, then the stream ends.
It "works" only because the browser's `EventSource` reconnects automatically after about 3 s.
The result is polling with extra latency, plus an error event on every cycle.

---

## Low / hygiene

- `web.url = "localhost"` default: inside Docker this binds only to loopback, so the page is unreachable unless `WEB_URL` is set.
- `new String(bytes)` (`CryptoService.scala:18`) and `salt.getBytes` use the **platform default charset**. Use `UTF_8` explicitly.
- Datagrams larger than `udp-packet-size` (8192) are **silently truncated** and then relayed truncated.
- `Dockerfile` uses `openjdk:11`, which is deprecated and unmaintained. It also has no `EXPOSE`, runs as root, and hard-codes the jar path `scala-3.2.0`.
  CI builds on JDK 17 but runs on JDK 11.
- Dead code: `Port`/`AudioData` value classes add little, and `ClientUpdateTime` stores a `LocalDateTime` in UTC with no zone. Use `Instant`.
- `index.html` has `lang="fr"` and no `<!DOCTYPE html>`. It prints raw JSON.
- `CHANGELOG.md` stops at 0.6.0 while `build.sbt` says 0.7.0. The changelog also mentions a "Control WebSocket" that no longer exists.
- Tests cover only `CryptoService`. Nothing tests the ping validation (which is how bug #1 survived) or the relay path.

---

## How the Rust port handles these

| # | Rust port |
|---|-----------|
| 1 | Fixed: `|now - ts| < PING_MAX_SKEW` (default 15 s), covered by unit tests |
| 2 | Fixed: key derived once at startup |
| 3 | Fixed: startup log shows ports/TTLs only |
| 4 | Fixed (opt-in): `AUDIO_ALLOWED_SOURCES` allowlist of IPs/CIDRs; startup warning when unset |
| 5 | Fixed: per-packet/per-client errors are logged and skipped; fatal errors exit non-zero; SIGTERM handled |
| 6 | Not changed: protocol kept wire-compatible with existing clients; comparison made constant-time |
| 7 | Not changed: same `(ip, port, uuid)` semantics as today |
| 8 | Not changed |
| 9 | Fixed: SSE pushes an update every `SSE_INTERVAL` seconds on one connection |
