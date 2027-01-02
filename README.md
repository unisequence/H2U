# H2U

**English** | [Русский](README.ru.md) | [Protocol Spec](SPEC.md)

H2U (*HTTP/2-to-UDP*, a.k.a. *Uranium Hydride*) is an experimental proxy transport written in Go. It splits control signaling and data delivery: initial session setup and key exchange happen once over ordinary HTTP/2 behind `nginx` on `:443`, after which the TCP connection goes idle and bulk traffic—including port rotation and teardown—runs over UDP masked as WebRTC/SDES-SRTP (`STUN Binding` + `RTP/RTCP mux` + `ChaCha20-Poly1305`). When UDP is blocked or throttled, traffic falls back to the same HTTP/2 endpoint.

This is a working prototype built to run on Linux servers, desktops, and OpenWrt routers (`aarch64` and `mipsel_24kc`), exposing a local SOCKS5 listener (`TCP CONNECT` + `UDP ASSOCIATE`) so it plugs into `mihomo` or any SOCKS5 client without patching them.

## How it works

```
client (SOCKS5 :10808)
  ├── TCP/443 (TLS 1.3 + HTTP/2 behind nginx, idle once UDP is up)
  │     ├── POST /h2u/v1/session   -> ephemeral key, SSRC, PT, random UDP port
  │     ├── POST /h2u/v1/hop       -> fallback hop endpoint if in-band UDP hop times out
  │     └── POST /h2u/v1/stream    -> full-duplex HTTP/2 fallback when UDP is unavailable
  └── UDP (dynamic server port pool, RFC 5764/5761 mux)
        ├── RFC 5389/5245 ICE STUN -> authenticated port probe (USERNAME, PRIORITY, MESSAGE-INTEGRITY, FINGERPRINT)
        ├── RFC 5761/3711 SRTCP    -> independent asymmetric reports (52B RR / 72B SR, RC=1, distinct SSRC)
        └── 12B RTP v2 header (90 kHz 30fps ts, M-bit, 16-bit seq + ROC) + ChaCha20-Poly1305
              ├── KCP + smux       -> TCP streams
              ├── raw FrameUDP     -> UDP datagrams (bypasses KCP)
              └── in-band control  -> make-before-break port/key hops & session close
```

Key design details:
- **SDES-SRTP / WebRTC-like UDP wire format.** Session keys, dynamic RTP payload type (`0x60..0x7f`), SSRC, and UDP port are negotiated once inside TLS 1.3 (with domain-separated subkeys for AEAD, STUN, and masks). Each UDP port starts with a WebRTC ICE STUN Binding Request/Response (`USERNAME`, `PRIORITY`, `ICE-CONTROLLING`, HMAC-SHA1 `MESSAGE-INTEGRITY`, CRC-32 `FINGERPRINT`), carries independent asymmetric SRTCP Sender/Receiver Reports (`72B SR` / `52B RR`, `RC=1`, RFC 3550 length excluding SRTCP trailer) on the same port, and uses distinct per-direction SSRCs, a 30fps-quantized 90 kHz RTP clock with Marker bit, and RFC 3711 16-bit sequence rollover (`ROC`).
- **In-band make-before-break port hopping.** By volume (`hop_mb`, default 500 MiB ±20%) or on schedule (default 30–60 min, skipped when idle), the client negotiates a new UDP port, key, SSRC, and payload type directly inside the active UDP stream—so `:443` stays completely silent during the session. The old slot remains alive for a 6-second grace window while the client completes STUN Binding on the new port, keeping active TCP streams intact.
- **Anti-probing & replay protection.** Unauthenticated HTTP requests return `404 Not Found`. Unauthenticated STUN/RTCP/RTP or replayed UDP packets (2048-packet sliding window) are dropped silently.
- **Non-Chrome uTLS.** Default `"fingerprint": "auto"` uses Firefox uTLS and falls back through `firefox -> safari -> ios -> native` (compact classical `X25519` ClientHello without PQ fragmentation) only if a handshake fails.
- **Automatic fallback and recovery.** If UDP does not answer within 2.5 s or dies mid-session, the client switches to a full-duplex `smux` stream over `POST /h2u/v1/stream` and probes UDP periodically with exponential backoff (`30s -> 5m`).

## Build

Requires Go 1.26+ (or let the Go toolchain auto-download it via `go.mod`).

```sh
make build          # linux/amd64 -> bin/h2u
make build-arm64    # OpenWrt aarch64 (Filogic, etc.) -> bin/h2u-linux-arm64
make build-mipsel   # OpenWrt mipsel_24kc (MT7621, etc.) -> bin/h2u-linux-mipsel
make build-windows  # windows/amd64 -> bin/h2u-windows-amd64.exe
make release        # build all platforms + bin/SHA256SUMS
make test           # unit + e2e tests with -race
```

## Server setup (behind nginx)

Copy [examples/server.example.json](examples/server.example.json) to `/etc/h2u/server.json`, set a strong random `psk`, and open your chosen UDP port range (`udp_port_min`–`udp_port_max`) in the firewall.

Add a location block inside your existing `:443` `nginx` server with `http2 on;`:

```nginx
location /h2u/ {
    proxy_pass http://127.0.0.1:18443;
    proxy_http_version 1.1;
    proxy_buffering off;
    proxy_request_buffering off;
    proxy_read_timeout 3600s;
    proxy_send_timeout 3600s;
}
```

Run the server (supports multi-user `users` / `users_file` with `kill -HUP` hot-reload and per-user `max_sessions`):

```sh
./bin/h2u gen-token                                      # generate random token
./bin/h2u server -c /etc/h2u/server.json                 # run server
./bin/h2u share -c /etc/h2u/server.json -host example.com -user router-home
```

Direct TLS 1.3 mode (without `nginx`) is also supported by setting `"h2c": false` along with `cert_file` and `key_file`.

## Client setup

Start directly from a `h2u://` URI (no config file needed):

```sh
./bin/h2u client -u "h2u://<token>@example.com:443?udp_ip=1.2.3.4#home" -l 127.0.0.1:10808
```

Or copy [examples/client.example.json](examples/client.example.json) to `client.json` and run:

```sh
./bin/h2u client -c client.json
```

Test through curl:

```sh
curl --socks5-hostname 127.0.0.1:10808 https://api.ipify.org
```

To use H2U as an outbound in `mihomo`:

```yaml
proxies:
  - name: "H2U"
    type: socks5
    server: 127.0.0.1
    port: 10808
    udp: true
```

## Tuning notes

- `kcp_wnd`: default `1024` packets (with `ACKNoDelay` enabled) balances throughput and low retransmit overhead at 80–120 ms RTT. On memory-constrained MIPS routers (128 MB RAM), lowering it to `512` keeps memory usage small.
- `data_shards` / `parity_shards`: optional Reed-Solomon FEC (default `0`/`0`, disabled). Must match on both client and server; try `10`/`3` on lossy mobile links.
- `fingerprint`: `"auto"` (default), `"firefox"`, `"safari"`, `"ios"`, or `"native"`.

## License

[Mozilla Public License 2.0](LICENSE)
