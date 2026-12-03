<h1 align="center">🏃‍♂️ Oh My Hikyaku</h1>
<p align="center"><sup>(飛脚, ひきゃく, <em>courier</em> in Japanese)</sup></p>
<p align="center">A high-performance multiplexing proxy that stays lightning fast and highly reliable everywhere,<br />from fiber broadband to lossy in-flight Wi-Fi.</p>

**Oh My Hikyaku** is a fork of [`SukkaW/hikyaku`](https://github.com/SukkaW/hikyaku), retaining the `github.com/SukkaW/hikyaku` Go module path and MIT license. It adds:

- **Outer carriers:** `raw` (default, compatible with upstream v0), `tls` (TLS 1.3 over TCP), and `ws` (WebSocket over TLS 1.3, or loopback behind Nginx/Caddy).
- **Decoupled TLS identity:** independent `-server` dial target, wire `server_name` (`-tls-sni`), and `verify_name`, with optional `ca`, SPKI `pin: sha256/...`, or explicit `insecure: true`. AnyTLS-style `auto_cert: true` persists a server identity and prints its SPKI pin on startup.
- **Strict YAML and reload:** `-config` uses defaults < YAML < CLI overrides; `SIGHUP` reloads settings while old client carriers drain.
- **Explicit state machines:** `WSConnFSM`, `AEADReadFSM`/`AEADWriteFSM`, `CarrierFSM`/`preludeState`, `ReplayStreamFSM`, and `ServerLifecycleFSM` decouple ownership across carrier, replay, and shutdown lifecycles.
- **Embeddable packages:** `client/` and `mobile/`, plus an iOS `with_low_memory` profile with 8 MiB per-carrier / 1 MiB per-stream smux windows, two pre-opened carriers, and a 48 MiB Go soft memory limit.
- **Native iOS local proxy:** the zero-extension SwiftUI app provides SOCKS5 and HTTP proxies, silent-audio background keep-alive, and live SNI reload for use with Shadowrocket or the iOS Wi-Fi HTTP proxy.

Upstream features include:

- With **0-RTT**, every new connection saves a full round trip, especially noticeable on high-latency links like the 600 ms on satellite in-flight Wi-Fi.
- With **dynamic record sizing**, responses start arriving sooner, especially on lossy links, while large downloads still run at full speed.
- A **warm connection pool** has connections ready before you need them and reuses them across requests.
- Every request takes the fastest, least busy connection, powered by **latency-aware load balancing**.
- **Adaptive keepalives and healthchecks** keeps congestion windows open, continuously monitored for responsiveness and reliability, without consuming unnecessary resources.
- Connections stuck on a slow route or QoS throttling are replaced automatically by **slow-path escape**.
- During flapping connections, **transparent failover** moves TLS handshakes still in flight to a healthy one, so apps barely notice.
- **Outage tolerance** keeps open connections alive through outages under 30 seconds.
- **Graceful server restarts** give in-flight requests time to finish while new ones go to the new server.
- **Encrypted DNS support for server-side** because why not.
- **Smart and intelligent DNS** with progressive parallelization, concurrent dialing, aggressive versions of happy eyeball v2 with simultaneous racing, optimistic caching, and more.

> [!NOTE]
> hikyaku is designed for network acceleration and reliability improvements. Circumventing censorship was not, is not, and will never be, part of hikyaku's design goals.

## Protocol Specification

[PROTOCOL.md](PROTOCOL.md)

## Install

Build this fork from its checkout to use the additions above:

```sh
go install ./cmd/hikyaku-server ./cmd/hikyaku-client
```

The following installation methods fetch **upstream**, not this fork.

**Homebrew**

```sh
brew install sukkaw/tap/hikyaku
```

**GitHub Releases**

Prebuilt binaries for macOS, Linux and Windows (x86-64 and ARM64) and FreeBSD (x86-64) are available on [GitHub Releases](https://github.com/SukkaW/hikyaku/releases/latest). Each archive contains both `hikyaku-server` and `hikyaku-client`.

**Go**

Requires Go 1.27.3 or later.

```sh
go install github.com/SukkaW/hikyaku/cmd/hikyaku-server@latest
go install github.com/SukkaW/hikyaku/cmd/hikyaku-client@latest
```

## Usage

**Server**

Run the server on a host the client can reach over TCP. Any nonempty string works as the pre-shared key.

```sh
# minimal server example
hikyaku-server -psk 'your-psk'
# full configuration example
hikyaku-server -listen ':8444' -psk 'your-psk' -dns 'https://dns.example.net/dns-query' -dns 'tls://203.0.113.10' -dns 'h3://dns.example.net/dns-query'
```

| Flag | Default | Description |
| --- | --- | --- |
| `-config` | empty | YAML configuration file |
| `-listen` | `:8444` | Address to listen on for clients |
| `-psk` | (required) | Pre-shared key; the client must use the same one |
| `-dns` | the system resolver | DNS server for destinations; repeat it to use several. An IP, or a `udp://`, `tcp://`, `tls://`, `https://`, `quic://`, `h3://` or `sdns://` address. The server's hosts file is still checked first |
| `-transport` | `raw` | Carrier transport: `raw`, `tls`, or `ws` |
| `-tls-cert` | empty | TLS certificate chain PEM file |
| `-tls-key` | empty | TLS private key PEM file |
| `-tls-auto-cert` | `false` | Use a persistent, locally generated self-signed certificate instead of a certificate/key pair |
| `-ws-path` | `/ws/` | WebSocket upgrade path |

On Linux, the server uses BBR congestion control when the kernel has BBR and either the server runs as root, or `bbr` is the system default or listed in `net.ipv4.tcp_allowed_congestion_control`. Otherwise it logs a warning for each client connection and uses the system default.

**Client**

The client exposes a local SOCKS5 proxy, supporting both TCP (`CONNECT`) and UDP (`UDP ASSOCIATE`).

```sh
# minimal client example
hikyaku-client -server 203.0.113.10:8444 -psk 'your-psk'
# full client example with custom listen port
hikyaku-client -listen 127.0.0.1:11080 -server 203.0.113.10:8444 -psk 'your-psk' -carriers 8

# test the SOCKS5 proxy through the client
curl --socks5-hostname 127.0.0.1:11080 https://example.com
```

| Flag | Default | Description |
| --- | --- | --- |
| `-config` | empty | YAML configuration file |
| `-listen` | `127.0.0.1:1080` | SOCKS5 listen address |
| `-server` | (required) | Server address, `host:port` |
| `-psk` | (required) | Pre-shared key, the same as the server's |
| `-carriers` | `4` (`2` with `with_low_memory`) | Maximum number of active connections to the server (at least 1) |
| `-transport` | `raw` | Carrier transport: `raw`, `tls`, or `ws` |
| `-tls-sni` | empty | Outer TLS SNI; defaults to the server host if it is a DNS name |
| `-tls-verify-name` | empty | Certificate verification name; defaults to the server host |
| `-tls-ca` | empty | CA PEM file for outer TLS; otherwise use system roots |
| `-tls-pin` | empty | Verify the leaf certificate's SPKI pin instead of PKI |
| `-tls-insecure` | `false` | Disable outer TLS certificate verification |
| `-ws-path` | `/ws/` | WebSocket request path |
| `-ws-host` | empty | WebSocket Host header override; defaults to the server address |
| `-ws-early-data` | `true` | Send the first Hikyaku bytes in the WebSocket upgrade request |

## TLS / WebSocket & YAML Configuration

Carrier transport defaults to `raw`. The client and server can instead use TLS 1.3 or WebSocket over TLS 1.3. YAML decoding is strict and accepts one document. Configuration precedence is **defaults < YAML `-config` < explicit CLI flags**; for example, with `transport: tls` or `ws` in the YAML, use `hikyaku-client -config client.yaml -tls-sni alias.example.net`. Explicit CLI flags remain in effect on reload. Explicit TLS flags require `tls` or `ws` (except server `-tls-auto-cert=false`), and WebSocket flags require `ws`. When the client transport is `raw`, inactive YAML TLS and WebSocket settings are discarded. CLI `-dns` flags replace the YAML `dns` list. Relative certificate, key, and CA paths in YAML are relative to the YAML file; CLI paths are relative to the working directory.

**Option A: TLS with a persistent self-signed identity**

`server.yaml`:
```yaml
listen: ':8444'
psk: 'your-psk'
transport: tls
tls:
  auto_cert: true
```

Run `hikyaku-server -config server.yaml` and copy the logged `TLS pin` to `client.yaml` through a trusted channel:

```yaml
server: '203.0.113.10:8444'
psk: 'your-psk'
transport: tls
tls:
  pin: 'sha256/<base64-SPKI-digest-from-server-log>'
```

Run `hikyaku-client -config client.yaml`. AutoCert is locally generated, not ACME: the combined certificate and private key persist at `<config-path>.auto.pem`, or under `hikyaku/server.auto.pem` in the user's configuration directory without `-config`. Protect this file and retain it across restarts. Pin verification checks the leaf certificate's validity and SHA-256 SPKI digest instead of the PKI chain and hostname; changing the key changes the pin.

Alternatively, configure `tls: {cert: server.crt, key: server.key}` on the server (without `auto_cert`). For a certificate valid for `relay.example.net`, the client can independently choose its wire SNI and verified identity:

```yaml
server: '203.0.113.10:8444'
psk: 'your-psk'
transport: tls
tls:
  server_name: alias.example.net
  verify_name: relay.example.net
  # ca: ca.pem  # optional; replaces the system root pool
```

`pin` and `insecure` are mutually exclusive, and neither can be combined with PKI-specific options (`verify_name` or `ca`). `verify_name` and `ca` can be used together, and `server_name` can be used with any trust mode. `-tls-insecure` or `tls.insecure: true` leaves the outer TLS server identity unverified; the inner Hikyaku PSK authentication and AEAD encryption still run.

**Option B: WebSocket**

Set `transport: ws` on both sides and, optionally, `ws: {path: /ws/}` on each. For direct TLS, configure the server's certificate/key or `auto_cert` and the client's trust as above. The client always connects using TLS. Alternatively, a TLS-terminating reverse proxy can forward WebSocket upgrades to a server with no TLS certificate configured and `listen: '127.0.0.1:8444'`; plaintext WebSocket is allowed only on loopback. The proxy must forward the configured path. The client may set `ws: {host: relay.example.net}` to override the HTTP Host header independently of TLS SNI. By default the client sends the first Hikyaku bytes in the upgrade request to save a round trip. Disable this with `-ws-early-data=false` or `ws: {early_data: false}` if an intermediary rejects the offer. Older servers that ignore the offer work without changing this setting. A reverse proxy in front of the server must pass `Sec-WebSocket-Protocol` through in both directions (nginx and Caddy do by default).

On Unix, when started with `-config`, both programs reload on `SIGHUP` without stopping their listeners. The server applies validated settings to newly accepted carriers; existing carriers keep their old settings. The client validates a replacement carrier before switching, then drains old carriers so existing streams can finish. Failed reloads leave the active configuration unchanged. Changing server `listen` or `transport`, or client `listen`, `carriers`, or `transport`, requires a restart. Coordinate PSK and transport-related changes on both sides.

## iOS App (`OhMyHikyaku.ipa`) & Shadowrocket

On macOS, install Xcode command-line tools, Go, and gomobile/gobind, then build the iOS 15+ arm64 app:

```sh
go install github.com/sagernet/gomobile/cmd/{gomobile,gobind}@v0.1.13
./ios/build_ipa.sh
# Optional bundle identifier:
BUNDLE_ID=com.example.ohmyhikyaku ./ios/build_ipa.sh
```

The script packages `ios/build/OhMyHikyaku.ipa` without signing it; sign and sideload it with your preferred tool.

1. Enter the server `host:port` and matching PSK in Oh My Hikyaku. The app defaults to `tls`, while the server defaults to `raw`: select matching transports. For `auto_cert`, copy the logged SPKI pin through a trusted channel. Enable **Background Keep-Alive (Silent Audio)** and start the tunnel. Silent audio does not guarantee iOS will never suspend the app.
2. In Shadowrocket, add a `Socks5` node at `127.0.0.1` port `1080` (or the app’s configured SOCKS5 port).
3. At the top of Shadowrocket Rules, add `DOMAIN` and/or `IP-CIDR` `DIRECT` rules for the relay dial hostname and its IP addresses to prevent a routing loop, for example `DOMAIN,relay.example.net,DIRECT` and `IP-CIDR,203.0.113.10/32,DIRECT`. Replace these with your actual relay endpoints. Set Global Routing to `Config` and select the SOCKS5 node.

Alternatively, configure the iOS Wi-Fi network’s Manual HTTP Proxy as `127.0.0.1` port `8080` (or the configured HTTP port). The local listeners are unauthenticated and loopback-only; this app is not a system VPN. **Apply SNI** reloads carrier settings without rebinding listeners; restart the tunnel after changing local ports. Clear conflicting TLS fields before switching trust modes or to raw.

**Surge for Mac**

Installing the hikyaku client with [Homebrew](#homebrew) is recommended. Surge can then start hikyaku client as an [External Proxy Program](https://manual.nssurge.com/policies/external.html):

```ini
[Proxy]
hikyaku = external, exec = "/opt/homebrew/bin/hikyaku-client", args = "-listen", args = "127.0.0.1:11080", args = "-server", args = "203.0.113.10:8444", args = "-psk", args = "your-psk", local-port = 11080, addresses = 203.0.113.10, udp-relay = true
```

- `exec` is the full path to `hikyaku-client`. With Homebrew it is `/opt/homebrew/bin/hikyaku-client` on Apple silicon Macs (and `/usr/local/bin/hikyaku-client` on Intel Macs).
- `local-port` must match the port of the client's `-listen`.
- `addresses` takes the server's IP address, not a hostname.
- `udp-relay = true` allows hikyaku to relay Surge's UDP traffic as well.

## Benchmark

- hikyaku v0.1.0, [TUIC](https://github.com/Itsusinn/tuic) v2.0.0-dev10, [satmux](https://github.com/Th0rgal/satmux) `2922ebb`, and a direct connection without a proxy.
- Congestion control is cubic for all four, since the test kernel has no BBR; TUIC, which defaults to BBR, is set to cubic on both ends. hikyaku runs with `-carriers 4` and satmux with `--carriers 12`, their defaults.
- Links emulated with [`tools/netsim`](tools/netsim) on one Linux machine (6 vCPUs, kernel 6.18). Every request is a new `curl` process, through each proxy's SOCKS5 port or, for direct, straight to the test site.
- Medians of 10 runs.

| Profile            | Link                                                                                       |
| ------------------ | ------------------------------------------------------------------------------------------ |
| `10ms`             | 10 ms, 0% loss, 500 Mbit/s                                                                 |
| `50ms`             | 50 ms, 0% loss, 500 Mbit/s                                                                 |
| `200ms`            | 200 ms, 5% loss, 100 Mbit/s                                                                |
| `620ms`            | Harsh stress: 620 ms, 10% uniform loss, 5 Mbit/s                                           |
| `geo-healthy`      | Healthy GEO: 700 ms, 0.05% loss each way, 50/4 Mbit/s                                      |
| `geo-congested`    | Congested GEO: 620 ms, queue drops only, 5.9/3.9 Mbit/s                                    |
| `geo-impaired`     | Impaired GEO: 750 ms, 0.1% loss each way, ~10 s blackouts every ~90 s, 5/1 Mbit/s          |
| `starlink`         | Starlink continental: 30 ms, 0.02% loss each way, 125/15 Mbit/s, cabin spikes, 15 s pauses |
| `starlink-oceanic` | Starlink oceanic: 65 ms, 0.02% loss each way, ~1 s blackout every ~10 min, 65/24 Mbit/s    |

**First request after the client starts (ms)**

![First request after the client starts](docs/benchmark/cold_s.svg)

| Profile            |  hikyaku |    TUIC | satmux |  direct |
| ------------------ | -------: | ------: | -----: | ------: |
| `10ms`             |      100 |     210 |    295 |  **70** |
| `50ms`             |  **180** |     275 |    420 |     230 |
| `200ms`            |     1045 | **895** |   1220 |    1065 |
| `620ms`            | **1900** |    2110 |   3370 |    2520 |
| `geo-healthy`      | **2130** |    2330 |   3685 |    2830 |
| `geo-congested`    | **1895** |    2100 |   3300 |    2520 |
| `geo-impaired`     | **2340** |    2520 |   3990 |    3050 |
| `starlink`         |      160 |     250 |    420 | **150** |
| `starlink-oceanic` |  **220** |     325 |    545 |     290 |

**Slowest of 6 parallel small HTTPS requests (ms)**

![Slowest of 6 parallel small HTTPS requests](docs/benchmark/burst_max_s.svg)

| Profile            |  hikyaku |     TUIC |   satmux | direct |
| ------------------ | -------: | -------: | -------: | -----: |
| `10ms`             |       77 |       78 |       77 | **53** |
| `50ms`             |      156 |      187 |  **117** |    214 |
| `200ms`            |      886 |      863 |  **682** |   1389 |
| `620ms`            |     3131 | **2735** |     3478 |   4494 |
| `geo-healthy`      |     1474 |     1917 | **1471** |   2828 |
| `geo-congested`    | **1306** |     1698 |     1308 |   2514 |
| `geo-impaired`     |     1647 |     2041 | **1642** |   3098 |
| `starlink`         |  **120** |      137 |  **120** |    136 |
| `starlink-oceanic` |  **187** |      227 |      190 |    275 |

**Small HTTPS request during a download (ms)**

![Small HTTPS request during a download](docs/benchmark/loaded_median_s.svg)

| Profile            |  hikyaku | TUIC |   satmux | direct |
| ------------------ | -------: | ---: | -------: | -----: |
| `10ms`             |       74 |   76 |       74 | **53** |
| `50ms`             |      114 |  121 |  **113** |    213 |
| `200ms`            |      611 |  866 |  **414** |    814 |
| `620ms`            | **2106** | 3805 |     2130 |   2502 |
| `geo-healthy`      |     1419 | 1577 | **1418** |   2816 |
| `geo-congested`    | **1268** | 1707 |     1451 |   2939 |
| `geo-impaired`     | **1579** | 1715 |     1588 |   3304 |
| `starlink`         |  **116** |  117 |  **116** |    134 |
| `starlink-oceanic` |  **145** |  212 |      187 |    304 |

**100 KB HTTPS response after 5 s idle, time to first byte (ms)**

![100 KB HTTPS response after 5 s idle, time to first byte](docs/benchmark/after_idle_ttfb_s.svg)

| Profile            |  hikyaku |   TUIC |  satmux | direct |
| ------------------ | -------: | -----: | ------: | -----: |
| `10ms`             |       33 | **32** |      43 |     42 |
| `50ms`             |  **113** |    119 |     114 |    162 |
| `200ms`            |      632 |    750 | **415** |    611 |
| `620ms`            | **1878** |   2484 |    2045 |   1880 |
| `geo-healthy`      | **1416** |   1523 |    1417 |   2115 |
| `geo-congested`    | **1259** |   1408 |    1279 |   1880 |
| `geo-impaired`     | **1532** |   1734 |    1541 |   2282 |
| `starlink`         |   **75** | **75** |     107 |    104 |
| `starlink-oceanic` |      143 |    160 | **142** |    208 |

**100 KB HTTPS response after 5 s idle, total (ms)**

![100 KB HTTPS response after 5 s idle, total](docs/benchmark/after_idle_s.svg)

| Profile            |  hikyaku |     TUIC | satmux |   direct |
| ------------------ | -------: | -------: | -----: | -------: |
| `10ms`             |       77 |       76 |     76 |   **75** |
| `50ms`             |      266 |  **163** |    267 |      315 |
| `200ms`            |     2835 |     4862 |   2147 | **1824** |
| `620ms`            |     6927 |    21942 |   8204 | **5336** |
| `geo-healthy`      | **1433** |     1620 |   3523 |     4220 |
| `geo-congested`    | **1401** |     1514 |   3389 |     3754 |
| `geo-impaired`     |     2133 | **2055** |   3810 |     4548 |
| `starlink`         |      169 |  **122** |    171 |      199 |
| `starlink-oceanic` |      342 |  **202** |    342 |      407 |

**Download (Mbit/s)**

![Download](docs/benchmark/bulk_mbps.svg)

Median of 3 downloads per run, each sized to 8 s at the link's download cap, between 1 MB and 10 MB.

| Profile            | hikyaku |     TUIC | satmux |    direct |
| ------------------ | ------: | -------: | -----: | --------: |
| `10ms`             | **433** |      359 |    327 |       331 |
| `50ms`             |     136 |  **304** |    135 |       119 |
| `200ms`            |   0.410 |    0.205 |  0.450 | **0.540** |
| `620ms`            |   0.130 |   0.0650 |  0.130 | **0.160** |
| `geo-healthy`      |    8.02 | **18.0** |   5.23 |      6.49 |
| `geo-congested`    |    4.14 | **5.21** |   4.12 |      3.91 |
| `geo-impaired`     |    2.61 | **2.62** |   1.85 |      2.23 |
| `starlink`         |    95.8 |  **113** |   96.0 |      92.0 |
| `starlink-oceanic` |    48.6 | **57.3** |   49.1 |      47.1 |

**Failed requests**

Out of 110 per system and profile: 10 first requests, 60 parallel requests, 30 requests during a download, 10 responses after idle.

| Profile            | hikyaku | TUIC | satmux | direct |
| ------------------ | ------: | ---: | -----: | -----: |
| `10ms`             |       0 |    0 |      0 |      0 |
| `50ms`             |       0 |    0 |      0 |      0 |
| `200ms`            |       0 |    0 |      0 |      0 |
| `620ms`            |       0 |    0 |      9 |      0 |
| `geo-healthy`      |       0 |    0 |      0 |      0 |
| `geo-congested`    |       0 |    0 |      0 |      0 |
| `geo-impaired`     |       0 |   11 |      2 |      1 |
| `starlink`         |       0 |    0 |      0 |      0 |
| `starlink-oceanic` |       0 |    0 |      0 |      0 |

## License

[MIT](LICENSE)

----

Upstream **hikyaku** © [Sukka](https://github.com/SukkaW) and [contributors](https://github.com/SukkaW/hikyaku/graphs/contributors).
