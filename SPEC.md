# H2U Wire & Protocol Specification (v0.3)

H2U (*HTTP/2-to-UDP*) separates session bootstrap from bulk data transfer:

1. **Bootstrap (TCP/443, TLS 1.3 + HTTP/2):** A single `POST /h2u/v1/session` request behind a standard web server (`nginx`) authenticates the client and returns an ephemeral 32-byte key, `session_id` (initial RTP `SSRC`), dynamic RTP `PayloadType` (`0x60..0x7f`), and a randomly allocated server UDP port. Once UDP is verified, the HTTP/2 connection is closed and remains silent for the lifetime of the session.
2. **Data plane (UDP, RFC 5764/5761 mux):** A single UDP 5-tuple carries three multiplexed packet classes—RFC 5389/5245 ICE STUN Binding (initial port check and hops), RFC 3550/3711 SRTCP Sender/Receiver Reports (`PT=200/201`), and RTP v2-framed `ChaCha20-Poly1305` datagrams carrying KCP+smux (TCP streams), raw UDP datagrams (`FrameUDP`), and in-band control frames (`FrameHopReq`, `FrameHopResp`, `FrameClose`).
3. **Fallback (TCP/443, HTTP/2):** If UDP fails initial probing or stalls mid-session, the client opens a full-duplex `POST /h2u/v1/stream` HTTP/2 body carrying `smux` directly and retries UDP with exponential backoff (`30s -> 5m`).

---

## 1. Control Plane (HTTP/2 over TLS 1.3)

All control endpoints require the header `X-H2U-Token: <token>`, verified in constant time against configured users (or legacy `psk`). Any unauthenticated request or unknown path returns `404 Not Found`.

| Endpoint | Purpose |
| --- | --- |
| `POST /h2u/v1/session` | Allocates a UDP port, generates a 32-byte session key, random `session_id` (`uint32 != 0`), and random `pt` (`0x60..0x7f`). Server sets a 15-second accept deadline on KCP to prevent socket leaks if the client never completes UDP setup. |
| `POST /h2u/v1/hop` | Legacy/fallback hop endpoint used only if an in-band UDP hop times out. Returns `410 Gone` if the server no longer holds the session. |
| `POST /h2u/v1/close` | Fallback teardown endpoint (normal teardown uses in-band `FrameClose` over UDP). |
| `POST /h2u/v1/stream` | Full-duplex HTTP/2 streaming fallback (`smux v2` directly over request/response bodies). |

---

## 2. UDP Demultiplexing (RFC 5764 / RFC 5761)

Incoming UDP packets on an active or pending server/client slot are demultiplexed by their leading bytes:

| Leading bytes | Class | Action |
| --- | --- | --- |
| `(b[0] & 0xC0) == 0x00` and `b[4:8] == 0x2112A442` | STUN (RFC 5389) | Verify `FINGERPRINT` (CRC-32 XOR `0x5354554E`) and `MESSAGE-INTEGRITY` (HMAC-SHA1 with the 32-byte session key). Drop silently on failure. |
| `(b[0] & 0xC0) == 0x80` and `b[1] in {200, 201}` | SRTCP (RFC 5761/3711) | Verify header, `SSRC`, `E`-bit, AEAD tag, and 2048-packet replay window. Drop silently on failure. |
| `b[0] == 0x80` and `(b[1] & 0x7F) == pt` | RTP-framed H2U | Estimate 48-bit index via RFC 3711 ROC, decrypt `ChaCha20-Poly1305` in-place, check 2048-packet replay window. Drop silently on failure. |
| Anything else | Unknown / scanner | Drop silently (zero response). |

---

## 3. ICE STUN Probing (RFC 5389 / RFC 5245)

Every new UDP port (initial connect and every hop) is verified with a STUN Binding exchange before RTP traffic switches over:

- **Client -> Server (`0x0001` Binding Request):**
  - Attributes: `USERNAME` (`0x0006`, key-derived `xxxx:yyyy`), `PRIORITY` (`0x0024`), `ICE-CONTROLLING` (`0x802A`, 8-byte tie-breaker), `MESSAGE-INTEGRITY` (`0x0008`, HMAC-SHA1 over header+attrs using the 32-byte epoch key), `FINGERPRINT` (`0x8028`, CRC-32 XOR `0x5354554E`).
- **Server -> Client (`0x0101` Binding Success Response):**
  - Attributes: `XOR-MAPPED-ADDRESS` (`0x0020`, client's observed NAT IP:port), `MESSAGE-INTEGRITY` (`0x0008`), `FINGERPRINT` (`0x8028`).
- On the server, the first authenticated STUN/RTP packet on a pending hop slot promotes that slot to `active` and schedules the previous slot for closure after `HopGracePeriod` (6s).

---

## 4. RTP-Framed Data Packets

### Wire Layout

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|V=2|P|X|  CC=0 |M|     PT      |       wireSeq (16-bit)        |  <- AAD (12 bytes)
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                  wireTS (90 kHz, 30fps quantized)             |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                        wireSSRC (32-bit)                      |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                 Encrypted [FrameType (1B) || Payload]         |
|                              ...                              |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                    Poly1305 Auth Tag (16 bytes)               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

- **Domain-separated subkeys:** `SHA-256("h2u-aead-v3" || key)` derives the `ChaCha20-Poly1305` key, `SHA-256("h2u-stun-v3" || key)` derives the STUN `MESSAGE-INTEGRITY` key, and `SHA-256("h2u-mask-v3" || key)` derives distinct per-direction `ssrcS2C`, `seqBase`, `tsBase`, and `rtcpBase`.
- **Distinct per-direction SSRCs:** Client->Server packets carry `wireSSRC`; Server->Client packets carry the derived `ssrcS2C`.
- **Timestamp & Marker bit:** `wireTS = tsBase + floor(elapsed_ms / 33) * 3000` (30fps video cadence). `M=1` (`b[1] |= 0x80`) is set on sub-MTU packets (`len(payload) < 1100`).
- **Sequence & ROC (RFC 3711 Appendix A):** `wireSeq = seqBase + uint16(seq)`. Receivers maintain a 32-bit Rollover Counter (`rxROC`) and highest seen 16-bit sequence (`rxMaxSeq`) to reconstruct the full 48-bit packet index before AEAD decryption, updating `rxROC`/`rxMaxSeq` only after authentication succeeds.
- **AEAD Nonce (12 bytes):** `[dir (1B)][epoch[16..0] (3B)][seq (8B BE)]` where `dir = 0x01` (C->S) or `0x02` (S->C).
- **Frame Types (plaintext byte 0):**
  - `0x01` `FrameKCP` — KCP segment carrying `smux v2` TCP streams.
  - `0x02` `FrameUDP` — raw UDP datagram `[4B flowID][SOCKS5 ATYP+ADDR+PORT][data]` (bypasses KCP).
  - `0x03` `FrameKeepalive` — optional padded keepalive.
  - `0x05` `FrameHopReq` — client->server in-band hop request `[4B currentEpoch]`.
  - `0x06` `FrameHopResp` — server->client JSON `HopResponse` (new port, 32B key, `wire_ssrc`, `pt`, `epoch`, `grace_sec`).
  - `0x07` `FrameClose` — client->server in-band session teardown `[4B sessionID]`.

---

## 5. SRTCP Mux (RFC 3550 / RFC 3711)

Client and server transmit SRTCP reports on independent jittered timers (client RR every 3–6s, server SR every 4–8s; no synchronous 1-RTT echo):

- **Client -> Server (Receiver Report, 52 bytes total):** 32B RFC 3550 RR (`b[0]=0x81`, `b[1]=201`, `length=7`, `ssrcC2S`, 24B encrypted report block) + 4B SRTCP index with `E`-bit (`0x80000000`) + 16B Poly1305 tag.
- **Server -> Client (Sender Report, 72 bytes total):** 52B RFC 3550 SR (`b[0]=0x81`, `b[1]=200`, `length=12`, `ssrcS2C`, 44B encrypted sender info + report block) + 4B SRTCP index with `E`-bit + 16B Poly1305 tag.
- Separate nonce directions (`0x03` C->S, `0x04` S->C) and a separate 2048-packet replay window ensure zero nonce overlap with RTP.

---

## 6. Make-Before-Break In-Band Port Hopping

1. Triggered when either:
   - payload volume reaches `hop_mb` (±20% jitter, default 500 MiB), or
   - scheduled timer (`hop_min_sec..hop_max_sec`, default 30–60 min) fires **and** at least 64 KiB moved since the last hop (idle tunnels do not churn ports).
2. Client sends `FrameHopReq(epoch)` on the active UDP slot (retrying every 350ms up to 2.5s).
3. Server allocates a new UDP port, fresh 32-byte key, fresh `wire_ssrc`, fresh `pt`, attaches it as `pending`, and replies `FrameHopResp` on the still-active old slot. Retries for the same `epoch` are idempotent and reuse the cached response.
4. Client opens a new local UDP socket targeting the new port and completes ICE STUN Binding.
5. On STUN success, both sides promote the new slot to `active` and keep the old slot draining for `6s` (`HopGracePeriod`), preserving all KCP/smux streams without interruption.

---

## 7. Connection URI Format

```text
h2u://<token>@<host>[:<port>][?udp_ip=<ip>&sni=<sni>&fp=<profile>&wnd=<pkts>&hop_min=<sec>&hop_max=<sec>&hop_mb=<mib>][#<name>]
```

---

## 8. Threat Model & Known Limitations

**What H2U defends against:**
- Passive signature-based DPI targeting QUIC, WireGuard, OpenVPN, or raw KCP.
- Active HTTP/2 probing (returns `404` behind `nginx`) and active UDP probing (complete silence on unauthenticated STUN/RTP/RTCP).
- Per-flow UDP throttling/counting (5-tuple, key, SSRC, and PT rotate without dropping connections).
- Complete UDP blocks (automatic switch to full-duplex HTTP/2 fallback and periodic UDP recovery).

**Known limitations (honest trade-offs):**
- **No DTLS between STUN and RTP:** matches SDES-SRTP (keying via HTTPS signaling) rather than DTLS-SRTP. A stateful WebRTC DPI specifically requiring a DTLS handshake before RTP could flag the flow.
- **Single KCP+smux tunnel (head-of-line blocking):** all proxied TCP streams share one KCP stream. Packet loss stalls all streams during retransmission (unlike multi-stream QUIC).
- **Bulk traffic shape:** sustained 50–90 Mbit/s downloads produce MTU-sized packets; volume-based port hopping resets per-flow counters but does not disguise total bandwidth.
- **IP/AS-level blocks:** if an ISP blocks the VPS IP or entire hosting ASN, transport obfuscation cannot bypass IP filtering.
