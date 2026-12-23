# i2p-rust

A clean-room Rust implementation of an I2P router targeting **FreeBSD**, **Linux**, and **Windows**.

> Status: experimental prototype under active development. Interoperable with the I2P network for NTCP2, SSU2, tunnels, NetDB/floodfill, streaming, datagrams, and client proxies/bridges, with occasional breaking changes expected.

## Features

- **Transports**:
  - **NTCP2** (TCP): spec-compliant `Noise_XK` with optional post-quantum hybrid (`ML-KEM`, `pq=3|4|5`).
  - **SSU2** (UDP): `Noise_XKchaobfse` handshake (Retry/token anti-DoS, fragmented `SessionConfirmed`), optional PQ hybrid, block-based data phase, prompt ACKs, RTO retransmission, path MTU probing, introducers, relay/hole-punching, and PeerTest (msgs 1–7).
- **External IP & NAT traversal**:
  - **UPnP IGD** automatic port mapping and external IPv4 discovery (when enabled).
  - **Global IPv6** detection from the outbound local interface (no NAT).
  - **Peer-reported external IPv4/IPv6** learned automatically from authenticated SSU2 `SessionCreated` `Address` blocks using a quorum of distinct outgoing peers (with rotation support and no clearnet "what is my IP" probes).
- **Tunnels & NetDB**: exploratory, client, and transit tunnels; floodfill DHT; `ECIES-X25519-AEAD-Ratchet`; standard LS2, Encrypted LS2 (`b33`), and Meta-LS2.
- **Client proxies & bridges** (local-only, bridges off by default):
  - **HTTP proxy** (`4444`) and **SOCKS4a/5 proxy** (`4447`, including `UDP ASSOCIATE`).
  - **SAM v3** (`7656`): `STREAM`, `DATAGRAM` (`1`/`2`/`3`), `RAW`, persistent named destinations, and full `.b32.i2p` `NAMING LOOKUP` resolution.
  - **BOB** (`2827`): tunnel management, `ping`, and full `.b32.i2p` `lookup`/`lookuplocal` resolution.
  - **I2CP** (`7654`): binary client protocol, client-identity hosting, Meta-LS2 uploads.
  - **Address book**: `.i2p` and `.b32.i2p` resolution with subscriptions.
- **Embedded Web Console** (`http://127.0.0.1:7650`): compiled into release binaries via `rust-embed`, with status, tunnels, peers, destinations, bridges, logs, on-demand diagnostics, live settings editor, and a progressive-enhancement layout that works without JavaScript.

## Installation (Prebuilt Releases)

GitHub Actions builds release artifacts on every `v*` tag (see [`.github/workflows/release.yml`](.github/workflows/release.yml)):

| Platform | Artifacts | Service / Notes |
|---|---|---|
| **Linux** (`x86_64`, `aarch64`) | `.tar.gz`, `.deb`, `.rpm` | Built on Ubuntu 22.04 (`glibc 2.35`, OpenSSL 3); packages install `i2p-router.service` (`systemd`) under user `i2p-rs`. |
| **Windows** (`x86_64`) | `.msi`, `.zip` | Static CRT build (no VC++ Redistributable required); `.msi` adds Start Menu shortcut and `PATH` entry. |
| **FreeBSD 14** (`amd64`) | `.pkg`, `.tar.gz` | Native `pkg(8)` package installs `/usr/local/etc/rc.d/i2p_router` under user `_i2prs` (`service i2p_router enable && service i2p_router start`). |

Verify downloads against the accompanying `SHA256SUMS` file before installing.

## Building from Source

Requires Rust stable (`1.100+` recommended; `Cargo.toml` uses edition 2021).

### Linux / FreeBSD

Install OpenSSL headers and `pkg-config` (`libssl-dev pkg-config` on Debian/Ubuntu, `pkgconf` on FreeBSD), then build:

```sh
cargo build --release -p i2p-router
# Or maximum optimization (fat LTO, panic=abort, stripped symbols):
cargo build --profile release-max -p i2p-router
```

### Windows

Install Rust stable and Visual Studio Build Tools ("Desktop development with C++"). Use the provided wrapper script to load the MSVC environment automatically:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File tools\cargo-vs.ps1 -Task build -Package i2p-router -Extra "--release"
```

For a portable build with no VC++ Redistributable dependency:

```powershell
$env:RUSTFLAGS = "-C target-feature=+crt-static"
cargo build --profile release-max -p i2p-router
```

To build the release packages locally (Linux `.tar.gz`/`.deb`/`.rpm`, Windows
`.zip`/`.msi`, FreeBSD `.tar.gz`/`.pkg`) without GitHub Actions, run the
per-OS scripts under [`packaging/`](packaging/README.md); they mirror the
release workflow and write the artifacts to `dist/`.

### Runtime files

Keep `certs/reseed/*.crt` and `certs/family/*.crt` (from `crates/i2p-router/certs/`) next to the working directory when running the binary standalone. Release packages and installers place them automatically in the service working directory.

## Default Ports & Data Directories

| Service | Default Bind | Default Port | Config Toggle |
|---|---|---|---|
| Web Console | `127.0.0.1` | `7650` | `web_console_enabled` (`true`) |
| NTCP2 (TCP) | `::` | `2048` | always on |
| SSU2 (UDP) | `0.0.0.0` | `2082` | always on |
| HTTP proxy | `127.0.0.1` | `4444` | `http_proxy_enabled` |
| SOCKS4a/5 proxy | `127.0.0.1` | `4447` | `socks_proxy_enabled` |
| I2CP bridge | `127.0.0.1` | `7654` | `i2cp_enabled` (`false`) |
| SAM v3 bridge | `127.0.0.1` | `7656` | `sam_enabled` (`false`) |
| BOB bridge | `127.0.0.1` | `2827` | `bob_enabled` (`false`) |

Expose TCP `2048` (NTCP2) and UDP `2082` (SSU2) only if direct reachability is desired; keep the console, proxies, and bridges bound to localhost.

Default data directory (stores `config.json`, keys, NetDB, address book, `sam.keys`):

- **Linux**: `$XDG_DATA_HOME/i2p-rs` → `$HOME/.local/share/i2p-rs` → `/var/lib/i2p-rs`
- **FreeBSD**: `$XDG_DATA_HOME/i2p-rs` → `$HOME/.local/share/i2p-rs` → `/var/db/i2p-rs`
- **Windows**: `%LOCALAPPDATA%\i2p-rs` → `%APPDATA%\i2p-rs` → `%USERPROFILE%\AppData\Local\i2p-rs` → `C:\ProgramData\i2p-rs`

## Configuration & Logging

`config.json` is created on first run inside the data directory. Every option is defined in `crates/i2p-config/src/lib.rs` (defaults in `crates/i2p-config/src/defaults.rs`) and can be edited in the Web Console **Settings** tab (which marks which fields apply live vs require a restart).

Key options:

- `upnp_enabled` (`true`): attempt UPnP IGD discovery and port mapping at startup and every 20 minutes.
- `advertise_direct` (`false`): publish directly dialable NTCP2/SSU2 addresses once external IPv4/IPv6 is known (enable after forwarding ports `2048/tcp` and `2082/udp`, or on a public host).
- `external_ip` / `external_ip6` (`null`): optional static public address override (never probed via clearnet). Bind host options (`ntcp2_bind_host`, `ssu2_bind_host`) must always be **local** interface addresses.
- `is_floodfill` (`false`): enable NetDB floodfill mode (`f` capability).
- `bandwidth_in_kbps` / `bandwidth_out_kbps` (`300` / `60`, `0` = unlimited) and `max_transit_tunnels` (`2000`).
- `log_filter`: live-adjustable log filter (`off`, `error`, `warn`, `info`, `debug`, `trace`, or `RUST_LOG`-style directives such as `info,i2p_router::hooks=off`).
- `sam_enabled` / `i2cp_enabled` / `bob_enabled` (`false`): opt-in local bridges; each has `<name>_bind` and `<name>_port`.
- `ssu2_idle_timeout_secs` (`165`), `ssu2_half_open_limit` (`64`), `ssu2_token_max_age_secs` (`3120`), `ssu2_mtu4` / `ssu2_mtu6` (`null` = auto).

## Workspace Crates

| Crate | Purpose |
|---|---|
| `i2p-core` | Core identities, `RouterInfo`, LS2 / ELS2 / Meta-LS2, Base64/Base32, net helpers |
| `i2p-crypto` | `Noise_XK`, ECIES-X25519-AEAD-Ratchet, tunnel crypto, signatures, ML-KEM |
| `i2p-config` | Shared JSON configuration, defaults, and platform data paths |
| `i2p-metrics` | Counters, timers, and on-demand profiling primitives |
| `i2p-transport-ntcp2` | NTCP2 TCP transport (`Noise_XK` + PQ hybrid) |
| `i2p-transport-ssu2` | SSU2 UDP transport (data phase, relay, PeerTest, MTU probing, golden vectors) |
| `i2p-i2np` | I2NP wire messages, tunnel build records, garlic |
| `i2p-netdb` | NetDB storage, RouterInfos, LeaseSets, floodfill DHT |
| `i2p-streaming` | I2P streaming protocol and congestion/RTO scheduler |
| `i2p-client` | SAM v3, BOB, I2CP, HTTP proxy, SOCKS4a/5 proxy, datagrams, destination context |
| `i2p-router` | Router binary, transports wiring, tunnels, reseed, web console |

## Development & Testing

CI gates (see [`.github/workflows/ci.yml`](.github/workflows/ci.yml)):

```sh
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --locked
RUSTDOCFLAGS=-Dwarnings cargo doc --workspace --no-deps
```

Live end-to-end bridge tests against running routers:

```sh
python3 tools/test_bridges_e2e.py --local-console http://127.0.0.1:7650 --remote-console http://127.0.0.1:8888
cargo run -p i2p-client --example i2cp_live_e2e
```

## Documentation

- [`docs/README.md`](docs/README.md) — Documentation index
- [`docs/PROTOCOL_SUPPORT.md`](docs/PROTOCOL_SUPPORT.md) — Supported / unsupported protocols, features, and I2P Proposals
- [`docs/ROADMAP.md`](docs/ROADMAP.md) — Status, milestones, and verification gate
- [`docs/TRANSPORT_STATUS.md`](docs/TRANSPORT_STATUS.md) — NTCP2 / SSU2 conformance and MTU details
- [`docs/SPECS.md`](docs/SPECS.md) — Implemented I2P specifications and proposals
- [`docs/ON_DEMAND_METRICS.md`](docs/ON_DEMAND_METRICS.md) — Diagnostics subsystem and HTTP API
- [`crates/i2p-transport-ssu2/docs/SSU2.md`](crates/i2p-transport-ssu2/docs/SSU2.md) — SSU2 internals and golden vectors
- [`tools/README.md`](tools/README.md) — Helper scripts and generators
- [`CHANGELOG.md`](CHANGELOG.md) — Change history
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — Build, test, and style conventions

## License

BSD-3-Clause — see [`LICENSE`](LICENSE).
