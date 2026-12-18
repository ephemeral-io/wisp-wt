# Wisp-WT: WebTransport (HTTP/3) Transport Binding for Wisp

**Version:** 0.1 (aligned with Wisp v2.1)  
**Status:** Draft / Reference Implementation  
**Context:** Browser Linux networking (`unkernel`, `trynix.dev`), browser agents, and interactive systems labs.

---

## 1. Motivation

Wisp (`MercuryWorkshop/wisp-protocol`) multiplexes guest TCP and UDP connections over a single WebSocket (`wss://`). Because WebSocket runs over a single TCP connection, packet loss on any flow stalls delivery of *all* other multiplexed flows (TCP-over-TCP head-of-line blocking) and forces manual per-stream `CONTINUE` credit packets.

WebTransport (HTTP/3 over QUIC) reached cross-browser Baseline in Safari 26.4 (2026), joining Chrome/Edge and Firefox:
- Each guest TCP `CONNECT` maps to an **independent QUIC bidirectional stream**, eliminating cross-stream HoL blocking and using QUIC's native per-stream flow control (`MAX_STREAM_DATA`) instead of `CONTINUE` packets.
- Each guest UDP flow maps to **unreliable QUIC datagrams** (`transport.datagrams`) with a compact QUIC varint flow-ID prefix.
- When UDP/443 is blocked or `WebTransport` is unavailable, clients fall back automatically to Wisp-over-WebSocket (`wss://`).

---

## 2. Wire Protocol Specification

All multi-byte integers are **little-endian** (matching Wisp v1/v2), except the QUIC RFC 9000 variable-length integer used as the UDP datagram flow-ID prefix. Strings are UTF-8 without null termination.

### 2.1 Session Endpoint & Authentication

- Endpoint URL: `https://<host>:<port>/<prefix>/` (trailing slash per Wisp convention).
- Authentication tokens may be supplied via:
  1. `Authorization: Bearer <token>` HTTP/3 header (non-browser clients),
  2. `?token=<token>` query parameter, or
  3. Control Stream `INFO` extension `0x10` (Bearer Token) or `0x02` (Wisp v2 Password Auth).

### 2.2 Client-Initiated Bidirectional Stream Kind Tag

The first byte of every client-initiated QUIC bidirectional stream identifies its role:

| Kind | Meaning | Count per Session |
| :--- | :--- | :--- |
| `0x00` | **Control Stream** | Exactly 1 (opened first by client) |
| `0x01` | **Guest TCP Stream** | 1 per guest TCP connection |
| `0x02` | **`HTTP_PROXY` Stream** | 1 per capability-gated HTTP proxy request |
| `0xf2` | **Relay probe** | At most one outstanding client probe |

### 2.3 Control Stream (`0x00`) Framing

After the leading `0x00` kind byte, messages on the Control Stream are framed as:

```text
+---------------+-------------------+-----------------------------+
| msg_type (u8) | payload_len (u32) | payload (payload_len bytes) |
+---------------+-------------------+-----------------------------+
```

#### Control Message Types

- **`0x05` `INFO`** (client → server, then server → client):
  ```text
  [major: u8 = 2][minor: u8 = 1][extensions...]
  ```
  Each extension entry uses the Wisp v2 format:
  `[ext_id: u8][ext_len: u32 LE][ext_data: ext_len bytes]`.

  Supported extension IDs:
  - `0x01` — UDP Datagrams (empty payload)
  - `0x02` — Password Auth (Wisp v2)
  - `0x03` — Public/Private Key Auth (Wisp v2)
  - `0x04` — Server MOTD (`char[]` UTF-8)
  - `0x05` — Stream Open Confirmation (empty payload)
  - `0x11` — `AUTH_PROXY` (JSON list of advertised routes & virtual hosts)
  - `0x10` — Bearer Token Auth (`char[]` UTF-8 token)

- **`0x03` `READY`** (server → client; reuses Wisp `CONTINUE` opcode):
  ```text
  [max_concurrent_streams: u32 LE][max_datagram_payload: u16 LE]
  ```

- **`0x04` `CLOSE`** (either direction):
  ```text
  [reason: u8]
  ```
  Uses standard Wisp v2 close codes (`0x01` unspecified, `0x02` voluntary, `0x03` network error, `0x04` incompatible extensions, `0x41`–`0x49` server errors, `0x81` client error, `0xc0`–`0xc2` auth errors).

- **`0x10` `UDP_BIND`** (client → server):
  ```text
  [flow_id: u32 LE][port: u16 LE][host_len: u16 LE][host: UTF-8]
  ```

- **`0x11` `UDP_BOUND`** (server → client):
  ```text
  [flow_id: u32 LE][status: u8]
  ```
  `status == 0x00` indicates success; non-zero is a Wisp close reason.

- **`0x12` `UDP_CLOSE`** (either direction):
  ```text
  [flow_id: u32 LE][reason: u8]
  ```

### 2.4 Guest TCP Stream (`0x01`)

1. **Client → Server Handshake Header** (sent once at stream open):
   ```text
   [kind: u8 = 0x01][flags: u8][port: u16 LE][host_len: u16 LE][host: UTF-8]
   ```
   `flags` bit `0x01` requests connect confirmation (the server always sends the 2-byte response header before forwarding raw TCP bytes).

2. **Server → Client Handshake Response** (sent once after target TCP connect):
   ```text
   [status: u8][flags: u8]
   ```
   - `status == 0x00`: Target TCP socket connected; raw TCP payload follows immediately.
   - `status != 0x00`: Wisp close reason (`0x41`–`0x49`), followed by stream close/reset.

3. **Hot Path**: Zero framing after the handshake header. Raw guest TCP bytes flow directly over `stream.writable` / `stream.readable` using QUIC's native per-stream flow control.

4. **Lifecycle Mapping**:
   - Guest half-close (`end()`) → `stream.writable.close()` (QUIC FIN) → relay calls `TcpStream::shutdown()`.
   - Remote TCP FIN → relay calls `send_stream.finish()` → client `readable` ends → `onEnd()`.
   - Guest abort (`destroy()`) → `writable.abort(0x02)` + `readable.cancel(0x02)` → relay drops `TcpStream`.
   - Remote TCP RST / error → relay resets QUIC stream (`send_stream.reset(reason)`) → client fires `onClose(err)`.

### 2.5 Guest UDP Datagrams

After `UDP_BIND` / `UDP_BOUND` succeeds on the Control Stream, UDP packets are sent/received on `transport.datagrams` as:

```text
[flow_id: QUIC RFC 9000 varint (1, 2, or 4 bytes)][raw UDP payload]
```

- Flow IDs `1..63` use 1 byte; `64..16383` use 2 bytes.
- Clients enforce `maxDatagramSize - varintLen(flowId)` before sending.
- When both INFO messages include the empty extension `0x13`, larger UDP payloads (up to 65507 bytes) use a control frame `UDP_DATA` (`0x13`) with `[flow_id: u32 LE][payload]`. These packets use reliable delivery and may arrive out of order with respect to native datagrams.

### 2.6 DNS and ICMP echo

The relay advertises empty extensions `0xf0` (DNS) and `0xf1` (IP echo) when enabled for the session. Each request opens one bidirectional stream with `[kind: extension ID][length: u16 LE][data]` and FIN. The response starts with the two-byte TCP status header, followed by the answer and FIN. DNS exchanges complete DNS messages. Echo takes a UTF-8 host and succeeds with an empty answer. A timeout returns `0x43`.

On WebSocket the same IDs are CONNECT types with port zero. Wisp v2 advertises these in INFO. For legacy unkernel v1 clients the relay appends `kw` and a flags byte (bit 0 DNS, bit 1 echo) to the initial CONTINUE when either service is enabled. DNS uses an empty host followed by one DATA query. Echo uses the target host. Success sends one DATA answer and voluntary CLOSE.

### 2.7 WebSocket flow control

When both peers advertise empty INFO extension `0x12`, the stream-zero CONTINUE still supplies a u32 initial window in packets. Each subsequent TCP or HTTP proxy CONTINUE carries a **u64 little-endian exclusive DATA packet limit**. It equals packets written to the target plus the initial window. The sender counts every DATA packet sent since CONNECT, including packets still in flight, and sends while that count is below the greatest limit received. Duplicate or stale updates grant no extra credit. A DATA payload is at most 65536 bytes. Unextended peers keep the original four-byte packet budget.

---

## 3. Fallback & Resilience

With `streamProbeMs` enabled, a stream still awaiting a status after this
interval triggers a single shared probe on a new bidirectional stream.
The client sends `0xf2` and FIN. The relay returns `[0, 0]` and FIN without
opening an upstream socket. The usual stream limits apply. Any complete
status, including an older relay's INVALID_INFO, proves the path is alive.
If no status or payload arrives for another interval, the client closes
that session and uses the UDP backoff for the next automatic connection.
Idle sessions and established streams waiting for application data do
not initiate probes.

1. **`auto` (Happy Eyeballs, default)**:
   - If `typeof WebTransport === "undefined"`, immediately connect via Wisp-over-WebSocket (`wss://`).
   - Otherwise, start WebTransport (`https://`) with a head-start timer (`fallbackDelayMs = 1500 ms`).
   - If WebTransport fails immediately (e.g., UDP/443 blocked or handshake error) or does not reach `READY` before `fallbackDelayMs`, start WebSocket (`wss://`) in parallel; whichever completes handshake first wins and cancels the other.
   - If WebTransport loses to WebSocket, cache `udpBlockedUntil = now + udpBlockedCacheMs` (default `60_000 ms`) so subsequent reconnects skip the head-start delay.
2. **`race`**: Start both WebTransport and WebSocket immediately; fastest handshake wins.
3. **`webtransport-only` / `websocket-only`**: Force a single transport (useful for testing and diagnostics).

---

## 4. Relay Implementation Evaluation

| Option | QUIC / HTTP/3 Stack | Strengths | Trade-offs | Verdict |
| :--- | :--- | :--- | :--- | :--- |
| **Rust (`wtransport` 0.7)** | Tokio + Quinn + rustls | Zero GC pauses, predictable tail latency under datagram/stream churn, single static binary for dual-stack WT + WS (`tokio-tungstenite`), aligns with `epoxy-server` | Higher initial Rust compile time | **Selected** |
| **Go (`webtransport-go`)** | `quic-go` + `net/http` | Fast prototyping, familiar `net/http` integration | GC pressure under high-frequency datagram/stream churn | Viable alternative |
| **Node / Bun HTTP/3** | Experimental / incomplete | Same language as TS client | HTTP/3 & WebTransport server APIs not production-ready in Node 22 / Bun 1.4 | Not ready |

---

## 5. Open Questions

1. **Upstream Wisp v2 spec PR vs. standalone `wisp-wt` package?**  
   Ship standalone `wisp-wt` first to validate cross-browser behavior (Chrome, Firefox, Safari 26.4) and `tc netem` benchmarks, then propose an upstream `transport-webtransport.md` PR to `MercuryWorkshop/wisp-protocol` reusing Wisp v2's `INFO`, extension, and close-code registries.
2. **How does `unkernel`'s `vm.connect()` / network driver interface expose pluggable transports?**  
   In `pithings/unkernel`, `vm.connect(port)` is for *inbound* host-to-guest `AF_VSOCK` streams. *Outbound* guest networking is cleanly pluggable via `createKernel({ net: NetBackend })` (`js/core/net.ts`), where `NetBackend` requires `connect({ host, port }, events): NetConnection`, `lookup(name): Promise<string[]>`, and `close?(): void`. `wisp-wt/unkernel` implements `NetBackend` directly with zero changes to `unkernel`, upgrading `end()` (real TCP half-close) and `pause()`/`resume()` (real per-stream QUIC backpressure).

---

## 6. Secretless / Capability-Gated HTTP Auth Proxy (`0x02` / `0x03` / `0x11`)

When `--auth-proxy-config <path.json>` is enabled on the `wisp-wt` relay, the relay can act as a capability-gated HTTP/1.1 reverse proxy that injects server-side credentials (such as `${ENV_VAR}` API keys) without ever exposing them to the browser client.

- **Wisp v2 `INFO` Extension (`0x11` `AUTH_PROXY`)**:
  - UTF-8 JSON payload advertising the routes permitted for the authenticated session:
    ```json
    {"routes":[{"id":"openai","virtualHost":"api.openai.local"}]}
    ```
    (`virtualHost` is omitted if not configured for the route.)
- **WebTransport Data Stream (`stream_kind = 0x02` `HTTP_PROXY`)**:
  - Client opens a QUIC bidirectional stream and writes:
    `[0x02][flags: u8][route_len: u16 LE][route_id: UTF-8]`
  - Server responds with `[status: u8][flags: u8]` (`0x00` = ok, `0x48` = `BLOCKED`, `0xc2` = `AUTH_REQUIRED`).
  - On `0x00`, the remainder of the stream carries plain HTTP/1.1 requests and responses.
- **WebSocket Fallback (`ws_stream_type = 0x03` `HTTP_PROXY`)**:
  - Client sends a Wisp `CONNECT` packet with `stream_type = 0x03`, `port = 0`, and `hostname = route_id`.
  - `DATA` packets on that stream carry plain HTTP/1.1 requests and responses.
- **Security Invariants**:
  - Strict HTTP/1.1 parsing (`hyper` 1.x), `CONNECT` and `Upgrade` rejected with `403`.
  - Method and path glob/prefix allow-lists enforced per route (`403` on mismatch).
  - Configured `strip_request_headers` and hop-by-hop headers are stripped before `inject_headers` are applied; `Host` is overwritten with the pinned upstream host.
  - Upstream dialing is SSRF-checked via `resolve_and_check_target`; `3xx` redirects are returned raw without following.
  - `--disable-raw-tcp` disables raw TCP, UDP, DNS and ICMP when operating as an auth-proxy-only relay.

## Managed reverse streams (extension 0x14)

A v2 client opts in with a REVERSE extension and a local
`onIncomingConnection(tunnelId, signal, peer?)` handler. Extension data
`01` advertises IPv4 source-aware OPEN. `01 02` supports both IPv4 and IPv6. Empty data selects legacy ID-only OPEN.
The relay requires a source-aware client for a connect with a peer. A managed relay requires
both the extension and an INFO bearer ticket. The supervisor sends separate
SHA-256 ticket digests for WT and WS to the one relay that owns the lease.
Tickets are single-use, valid for 40 seconds and never sent in URLs.
A reconnect calls the client's `endpoints` provider for fresh credentials.

The relay initiates a WT bidirectional stream with byte 0x14, one byte of
payload length (1..83), then the OPEN payload. Both transports use the same
payload. A legacy OPEN contains an ASCII tunnel ID ([A-Za-z0-9_-], 1..64).
For a source-aware OPEN the ID is prefixed with byte 4 and four IPv4 octets or byte 6 and sixteen IPv6 octets,
and the two-byte source port in network order (zero means unavailable).
The peer identifies the remote source only. It never specifies a destination.
The relay waits for one byte
from the client, 0 on accept, 1 on rejection. Accepted streams carry raw TCP
in both directions with independent FIN. A reset terminates the stream.
Only client-side configuration maps an ID to a guest port.

On Wisp v2 WebSocket fallback the normal little-endian packet header uses
type 0x14, a server-allocated nonzero ID in its own space and an operation
byte. OPEN (0) carries the OPEN payload, ACCEPT (1) confirms a successful dial,
DATA (2) carries 1..32768 bytes, FIN (3) closes the sending half, RESET (4)
aborts both directions and CREDIT (5) permits the next DATA packet. ACCEPT
allows one DATA in each direction. Retire one DATA only after completing
the corresponding write. FIN follows the last credit. No reverse UDP is
defined.

### Supervisor socket

Set WISP_CONTROL_SECRET (at least 32 random characters) and pass
`--control-bind 127.0.0.1:PORT`. In an isolated container with `--stdio`,
bind inside its namespace and publish the control port on loopback only.
A scheduler can use `--managed-container` instead to run without a parent
pipe. Limit its control and WebSocket ports to the gateway security group.
Never route this cleartext socket to public networks. Use an exact allowed
origin, TLS or a trusted WSS terminator, and keep private address blocking
on. The separate supervisor protocol is one JSON line (at most 8192 bytes)
per connection with `secret`, lease `id`, and one of these operations.

| op | extra fields | action |
| --- | --- | --- |
| grant | wt, ws, tunnels, optional vm | Install both digests and routes, replacing any grant for the same machine |
| renew | tunnels | Replace IDs and extend the lease to 90 s |
| routes | tunnels | Replace IDs without renewal |
| status | | Read active transport |
| revoke | | Close the lease and streams |
| connect | tunnel, optional peer (IPv4:port or [IPv6]:port) | Open an authorized stream |

The first five operations reply with a JSON line containing `ok`,
`pin` (base64 SHA-256 of the WebTransport certificate) and `transport`
(null when offline). For connect, wait for a single zero byte
before sending any TCP payload. EOF without an acknowledgement means failure.
Removing a route closes its streams. The managed listener exits after 90 s
without any leases so an abandoned supervisor cannot leave a relay running.
