# H2U

[English](README.md) | **Русский** | [Спецификация (EN)](SPEC.md)

H2U (*HTTP/2-to-UDP*, кодовое имя *Uranium Hydride*) — экспериментальный прокси-транспорт на Go. Протокол разделяет управляющий канал и передачу данных: первичная установка сессии и обмен ключами проходят один раз по обычному HTTP/2 за `nginx` на `:443`, после чего TCP-соединение закрывается, а весь дальнейший трафик (включая смену портов и завершение сессии) идёт по UDP с маскировкой под WebRTC/SDES-SRTP (`STUN Binding` + `RTP/RTCP mux` + `ChaCha20-Poly1305`). Если UDP заблокирован или отвалился, трафик автоматически переезжает в HTTP/2-поток на том же эндпоинте.

Подходит для Linux-серверов, ПК и роутеров на OpenWrt (`aarch64` и `mipsel_24kc`). На клиенте поднимает локальный SOCKS5 (`TCP CONNECT` + `UDP ASSOCIATE`), так что подключается к `mihomo` или любому другому клиенту без патчей ядра.

## Как устроено

```
клиент (SOCKS5 :10808)
  ├── TCP/443 (TLS 1.3 + HTTP/2 за nginx, молчит после старта UDP)
  │     ├── POST /h2u/v1/session   -> одноразовый ключ, SSRC, PT, случайный UDP-порт
  │     ├── POST /h2u/v1/hop       -> резервный хоп по HTTP/2, если in-band не ответил
  │     └── POST /h2u/v1/stream    -> full-duplex HTTP/2-фолбек при отсутствии UDP
  └── UDP (динамический пул портов сервера, RFC 5764/5761 mux)
        ├── RFC 5389/5245 ICE STUN -> аутентифицированная проба порта (USERNAME, PRIORITY, MESSAGE-INTEGRITY, FINGERPRINT)
        ├── RFC 5761/3711 SRTCP    -> независимые асимметричные отчёты (52Б RR / 72Б SR, RC=1, раздельные SSRC)
        └── 12-байтный RTP v2 заголовок (90 kHz 30fps ts, M-бит, 16-бит seq + ROC) + ChaCha20-Poly1305
              ├── KCP + smux       -> TCP-потоки
              ├── сырой FrameUDP   -> UDP-датаграммы (в обход KCP)
              └── in-band control  -> бесшовная смена порта/ключа и закрытие сессии
```

Основные особенности:
- **UDP-трафик в формате SDES-SRTP / WebRTC.** Ключи, динамический RTP Payload Type (`0x60..0x7f`), SSRC и стартовый UDP-порт выдаются один раз внутри TLS 1.3 (подключи для AEAD, STUN и масок разделены через SHA-256). Каждый UDP-порт начинается с WebRTC ICE STUN Binding Request/Response (`USERNAME`, `PRIORITY`, `ICE-CONTROLLING`, HMAC-SHA1 `MESSAGE-INTEGRITY`, CRC-32 `FINGERPRINT`), по тому же порту на независимых таймерах ходят асимметричные SRTCP-отчёты (`72Б SR` / `52Б RR`, `RC=1`, длина RFC 3550 без хвоста индекса/тега), а RTP использует раздельные SSRC по направлениям, 90 kHz клок с шагом 30fps, `M`-бит и 16-битный `seq` с Rollover Counter по RFC 3711.
- **In-band port hopping (make-before-break).** По объёму (`hop_mb`, по умолчанию 500 МБ ±20%) или по расписанию (по умолчанию раз в 30–60 минут, в простое пропускается) новый порт, ключ, SSRC и PT согласуются прямо внутри активного UDP-потока — `:443` во время жизни сессии вообще не трогается. Старый сокет живёт ещё 6 секунд, пока клиент проходит STUN Binding на новом порту, поэтому активные TCP-соединения не рвутся.
- **Защита от активного пробинга.** Неавторизованные HTTP-запросы получают `404 Not Found`. Невалидные STUN/RTCP/RTP и повторные UDP-пакеты (окно анти-реплея на 2048 пакетов) отбрасываются молча.
- **uTLS без Chrome.** Режим `"fingerprint": "auto"` по умолчанию стартует с Firefox uTLS и переключается по цепочке `firefox -> safari -> ios -> native` (компактный `X25519` без PQ-фрагментации) только при сбое хендшейка.
- **Автофолбек и самовосстановление.** Если UDP не ответил за 2.5 с или умер в процессе работы, клиент переходит на `smux` поверх `POST /h2u/v1/stream` и периодически пробует вернуться на UDP с экспоненциальным бэкоффом (`30s -> 5m`).

## Сборка

Нужен Go 1.26+ (либо тулчейн подтянется автоматически по `go.mod`).

```sh
make build          # linux/amd64 -> bin/h2u
make build-arm64    # OpenWrt aarch64 (Filogic и т.д.) -> bin/h2u-linux-arm64
make build-mipsel   # OpenWrt mipsel_24kc (MT7621 и т.д.) -> bin/h2u-linux-mipsel
make build-windows  # windows/amd64 -> bin/h2u-windows-amd64.exe
make release        # сборка под все платформы + bin/SHA256SUMS
make test           # unit + e2e тесты с -race
```

## Настройка сервера (за nginx)

Скопируйте [examples/server.example.json](examples/server.example.json) в `/etc/h2u/server.json`, задайте случайный `psk` и откройте выбранный диапазон UDP-портов (`udp_port_min`–`udp_port_max`) в фаерволе.

В существующий `server` блок `nginx` на `:443` (с `http2 on;`) добавьте:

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

Запуск сервера (поддерживает мульти-юзерный `users` / `users_file` с перечитыванием по `kill -HUP` без рестарта и лимитом `max_sessions`):

```sh
./bin/h2u gen-token                                      # сгенерировать случайный токен
./bin/h2u server -c /etc/h2u/server.json                 # запустить сервер
./bin/h2u share -c /etc/h2u/server.json -host example.com -user router-home
```

Можно работать и без `nginx` напрямую по TLS 1.3 — для этого укажите `"h2c": false`, `cert_file` и `key_file`.

## Настройка клиента

Запуск напрямую по ссылке `h2u://` (без JSON-файла):

```sh
./bin/h2u client -u "h2u://<token>@example.com:443?udp_ip=1.2.3.4#home" -l 127.0.0.1:10808
```

Либо скопируйте [examples/client.example.json](examples/client.example.json) в `client.json` и запустите:

```sh
./bin/h2u client -c client.json
```

Проверка через `curl`:

```sh
curl --socks5-hostname 127.0.0.1:10808 https://api.ipify.org
```

Подключение к `mihomo`:

```yaml
proxies:
  - name: "H2U"
    type: socks5
    server: 127.0.0.1
    port: 10808
    udp: true
```

## Параметры тюнинга

- `kcp_wnd`: по умолчанию `1024` пакетов (с `ACKNoDelay`) — баланс между скоростью и минимумом ретрансмитов на RTT 80–120 мс. Для роутеров со 128 МБ RAM можно снизить до `512`.
- `data_shards` / `parity_shards`: опциональный Reed-Solomon FEC (по умолчанию `0`/`0`, выключен). Значения должны совпадать на клиенте и сервере; на мобильных сетях с потерями можно попробовать `10`/`3`.
- `fingerprint`: `"auto"` (по умолчанию), `"firefox"`, `"safari"`, `"ios"` или `"native"`.

## Лицензия

[Mozilla Public License 2.0](LICENSE)
