# H2U

**English** | [Русский](README.ru.md)

H2U (*HTTP/2-to-UDP*, a.k.a. *Uranium Hydride*) is an experimental proxy transport written in Go. It splits control signaling and data delivery: session setup, key exchange, and port rotation run over ordinary HTTP/2 behind `nginx` on `:443`, while bulk traffic goes over zero-handshake UDP packets masked as RTP/SRTP. When UDP is blocked or throttled, traffic falls back to the same HTTP/2 connection.

This is a working prototype built to run on Linux servers, desktops, and OpenWrt routers (`aarch64` and `mipsel_24kc`), exposing a local SOCKS5 listener (`TCP CONNECT` + `UDP ASSOCIATE`) so it plugs into `mihomo` or any SOCKS5 client without patching them.

## How it works

```
client (SOCKS5 :10808)
  ├── TCP/443 (TLS 1.3 + HTTP/2 behind nginx)
  │     ├── POST /h2u/v1/session   -> ephemeral key, SSRC, PT, random UDP port
  │     ├── POST /h2u/v1/hop       -> new UDP port, key, SSRC, PT (make-before-break)
  │     ├── POST /h2u/v1/close     -> teardown
  │     └── POST /h2u/v1/stream    -> full-duplex HTTP/2 fallback when UDP is unavailable
  └── UDP (dynamic server port pool)
        └── 12B RTP-like header (AAD) + ChaCha20-Poly1305
              ├── KCP + smux       -> TCP streams
              └── raw FrameUDP     -> UDP datagrams (bypasses KCP)
```

Key design details:
- **No UDP handshake.** Session keys, dynamic RTP payload type (`0x60..0x7f`), SSRC, and UDP port are negotiated inside TLS 1.3. The client sends an authenticated probe packet first to open NAT, and data flows immediately.
- **Make-before-break port hopping.** On schedule (default 10–20 min with jitter), the server opens a new UDP port with a fresh key, SSRC, payload type, and randomized RTP sequence/timestamp bases. The old slot stays alive for a 6-second grace window while the client verifies the new port, so active TCP streams do not drop.
- **Zero-padding / anti-probing.** Unauthenticated HTTP requests return `404 Not Found`. Unauthenticated or replayed UDP packets (2048-packet sliding window) are dropped silently. Probes and keepalives carry random 20–120 byte padding and jittered intervals.
- **Non-Chrome uTLS.** Default `"fingerprint": "auto"` uses Firefox uTLS and falls back through `firefox -> safari -> ios -> native` (compact classical `X25519` ClientHello without PQ fragmentation) only if a handshake fails.
- **Automatic fallback and recovery.** If UDP does not answer within 2.5 s or dies mid-session, the client switches to a full-duplex `smux` stream over `POST /h2u/v1/stream` and probes UDP periodically with exponential backoff (`30s -> 5m`).

## Build

Requires Go 1.26+ (or let the Go toolchain auto-download it via `go.mod`).

```sh
make build          # linux/amd64 -> bin/h2u
make build-arm64    # OpenWrt aarch64 (Filogic, etc.) -> bin/h2u-linux-arm64
make build-mipsel   # OpenWrt mipsel_24kc (MT7621, etc.) -> bin/h2u-linux-mipsel
make test           # unit + e2e tests (UDP, mid-stream port hop, raw UDP, H2 fallback)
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

Run the server:

```sh
./bin/h2u server -c /etc/h2u/server.json
```

Direct TLS 1.3 mode (without `nginx`) is also supported by setting `"h2c": false` along with `cert_file` and `key_file`.

## Client setup

Copy [examples/client.example.json](examples/client.example.json) to `client.json`, fill in `server_url`, `server_udp_ip`, and the matching `psk`, then run:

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

- `kcp_wnd`: default `2048` packets works well on desktops/VPS at 80–120 ms RTT. On memory-constrained MIPS routers (128–256 MB RAM), lowering it to `512`–`1024` keeps memory footprint small.
- `data_shards` / `parity_shards`: optional Reed-Solomon FEC (default `0`/`0`, disabled). Must match on both client and server; try `10`/`3` on lossy mobile links.
- `fingerprint`: `"auto"` (default), `"firefox"`, `"safari"`, `"ios"`, or `"native"`.

## License

[Mozilla Public License 2.0](LICENSE)
