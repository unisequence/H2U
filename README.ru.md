# H2U

[English](README.md) | **Русский**

H2U (*HTTP/2-to-UDP*, кодовое имя *Uranium Hydride*) — экспериментальный прокси-транспорт на Go. Протокол разделяет управляющий канал и передачу данных: создание сессии, обмен ключами и смена портов идут по обычному HTTP/2 за `nginx` на `:443`, а основной трафик — по UDP без хендшейка с обёрткой под RTP/SRTP. Если UDP заблокирован или отвалился, трафик автоматически переезжает в тот же HTTP/2-канал.

Подходит для Linux-серверов, ПК и роутеров на OpenWrt (`aarch64` и `mipsel_24kc`). На клиенте поднимает локальный SOCKS5 (`TCP CONNECT` + `UDP ASSOCIATE`), так что подключается к `mihomo` или любому другому клиенту без патчей ядра.

## Как устроено

```
клиент (SOCKS5 :10808)
  ├── TCP/443 (TLS 1.3 + HTTP/2 за nginx)
  │     ├── POST /h2u/v1/session   -> одноразовый ключ, SSRC, PT, случайный UDP-порт
  │     ├── POST /h2u/v1/hop       -> новый UDP-порт, ключ, SSRC, PT (make-before-break)
  │     ├── POST /h2u/v1/close     -> закрытие сессии
  │     └── POST /h2u/v1/stream    -> full-duplex HTTP/2-фолбек при отсутствии UDP
  └── UDP (динамический пул портов сервера)
        └── 12-байтный RTP-заголовок (AAD) + ChaCha20-Poly1305
              ├── KCP + smux       -> TCP-потоки
              └── сырой FrameUDP   -> UDP-датаграммы (в обход KCP)
```

Основные особенности:
- **Без UDP-хендшейка.** Ключи `ChaCha20-Poly1305`, динамический RTP Payload Type (`0x60..0x7f`), SSRC и UDP-порт согласуются внутри TLS 1.3. Клиент первым отправляет аутентифицированный пробный пакет для пробивки NAT, после чего сразу идёт трафик.
- **Бесшовный port hopping (make-before-break).** По расписанию (по умолчанию раз в 10–20 минут с джиттером) сервер открывает новый UDP-порт с новым ключом, SSRC, PT и случайными базами RTP `seq`/`timestamp`. Старый порт держится ещё 6 секунд, пока клиент проверяет новый — открытые TCP-соединения не рвутся.
- **Защита от активного пробинга.** Неавторизованные HTTP-запросы получают `404 Not Found`. Невалидные или повторные UDP-пакеты (окно анти-реплея на 2048 пакетов) отбрасываются молча. Пробы и keepalive добиваются случайным паддингом 20–120 байт и шлются с джиттером.
- **uTLS без Chrome.** Режим `"fingerprint": "auto"` по умолчанию стартует с Firefox uTLS и переключается по цепочке `firefox -> safari -> ios -> native` (компактный `X25519` без PQ-фрагментации) только при сбое хендшейка.
- **Автофолбек и самовосстановление.** Если UDP не ответил за 2.5 с или умер в процессе работы, клиент переходит на `smux` поверх `POST /h2u/v1/stream` и периодически пробует вернуться на UDP с экспоненциальным бэкоффом (`30s -> 5m`).

## Сборка

Нужен Go 1.26+ (либо тулчейн подтянется автоматически по `go.mod`).

```sh
make build          # linux/amd64 -> bin/h2u
make build-arm64    # OpenWrt aarch64 (Filogic и т.д.) -> bin/h2u-linux-arm64
make build-mipsel   # OpenWrt mipsel_24kc (MT7621 и т.д.) -> bin/h2u-linux-mipsel
make test           # unit + e2e тесты (UDP, прыжок порта на лету, raw UDP, H2-фолбек)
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

Запуск:

```sh
./bin/h2u server -c /etc/h2u/server.json
```

Можно работать и без `nginx` напрямую по TLS 1.3 — для этого укажите `"h2c": false`, `cert_file` и `key_file`.

## Настройка клиента

Скопируйте [examples/client.example.json](examples/client.example.json) в `client.json`, впишите `server_url`, `server_udp_ip` и тот же `psk`, затем запустите:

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

- `kcp_wnd`: по умолчанию `2048` пакетов (хорошо для ПК/VPS при RTT 80–120 мс). Для роутеров с 128–256 МБ RAM лучше снизить до `512`–`1024`.
- `data_shards` / `parity_shards`: опциональный Reed-Solomon FEC (по умолчанию `0`/`0`, выключен). Значения должны совпадать на клиенте и сервере; на мобильных сетях с потерями можно попробовать `10`/`3`.
- `fingerprint`: `"auto"` (по умолчанию), `"firefox"`, `"safari"`, `"ios"` или `"native"`.

## Лицензия

[Mozilla Public License 2.0](LICENSE)
