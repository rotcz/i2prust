# Protocol, Feature, and Proposal Support Matrix

A consolidated overview of which I2P specifications, cryptographic algorithms, network features, client protocols, and I2P Proposals `i2p-rust` supports today.

**Status legend**:
- **Supported** — implemented and used in the active router pipeline.
- **Partial** — implemented for compatibility or specific flows, with documented gaps.
- **Not supported** — omitted, deprecated upstream, or not yet wired into the running router.

> For normative references see [`SPECS.md`](SPECS.md); for transport conformance details see [`TRANSPORT_STATUS.md`](TRANSPORT_STATUS.md); for release history see [`../CHANGELOG.md`](../CHANGELOG.md).

---

## 1. Transports & NAT Traversal

| Protocol / Feature | Status | Notes |
|---|---|---|
| **NTCP2** (TCP, `Noise_XK`) | Supported | Classic (`v=2`) and PQ-hybrid (`pq=3\|4\|5` ML-KEM); SipHash-2-4 length obfuscation; wire-interoperable with C++ and Java references. |
| **SSU2** (UDP, `Noise_XKchaobfse`) | Supported | Retry/stateless token anti-DoS, fragmented `SessionConfirmed`, block-based data phase, prompt ACKs, RTO retransmission, PQ-hybrid (ver `3`/`4`). |
| **Dual-stack IPv4 / IPv6** | Supported | Separate per-family bind gating, dial candidate selection, and MTU handling. |
| **SSU2 Path MTU Probing** | Supported | Per-family dynamic path MTU discovery and uplink consensus. |
| **SSU2 Introducers, Relay & Hole Punch** | Supported | Introducer (`RelayRequest` → `RelayIntro`), firewalled target (`RelayResponse` + hole punch), and connector roles. |
| **SSU2 PeerTest (msgs 1–7)** | Supported | Alice, Bob, and Charlie roles; proven reachable endpoint (`msg 5`) promoted to published address. |
| **UPnP IGD** | Supported | SSDP discovery, `GetExternalIPAddress`, TCP/UDP `AddPortMapping` / cleanup; rejects CGNAT/private WAN addresses. |
| **External IP auto-detection (no UPnP)** | Supported | Global IPv6 from outbound interface; IPv4/IPv6 learned from authenticated SSU2 `SessionCreated` `Address` blocks via outgoing peer quorum (no clearnet "what is my IP" probes). |
| **NTCP1** (legacy TCP) | Not supported | Deprecated upstream; intentionally omitted. |
| **SSU1** (legacy UDP) | Not supported | Deprecated upstream; foreign SSU1 addresses are preserved verbatim in `RouterInfo::wire_bytes()`. |

---

## 2. Core Network, Tunnels, NetDB & Garlic

| Protocol / Feature | Status | Notes |
|---|---|---|
| **I2NP** | Supported | 9-byte and 16-byte headers, fragmentation, expiration handling. |
| **Tunnel data plane** | Supported | AES-256-CBC layered encryption, duplicate-IV filter, exploratory, client, and transit hops. |
| **Short Tunnel Build (STBM, msgs 25/26)** | Supported | 218-byte ECIES build records, creator and transit roles. |
| **ECIES Variable Tunnel Build (msgs 23/24)** | Supported | 528-byte ECIES build records. |
| **Legacy ElGamal Tunnel Build (msgs 21/22)** | Not supported | Superseded by ECIES build records. |
| **Floodfill DHT** | Supported | Store, lookup, republish, `DatabaseSearchReply`, adaptive NetDB refresh & GC, byte-preserving `RouterInfo::wire_bytes()`. |
| **LeaseSet1** (store type 1) | Supported | Parse & verify for compatibility with legacy destinations. |
| **Standard LeaseSet2** (store type 3) | Supported | Publish, parse, verify, and cache (including Proposal 167 `properties`). |
| **Encrypted LeaseSet2 (ELS2, store type 5)** | Partial | Blinding, `.b32.i2p` `b33` resolution, DH & PSK client auth, router-hosted publication supported; **I2CP type-5 upload is not yet implemented**. |
| **MetaLeaseSet2** (store type 7) | Supported | Publication (including via I2CP) and resolution/following. |
| **Offline signatures** | Supported | Transient signing keys in LS2 and streaming verification. |
| **Router Families** | Supported | X.509 family certificate loading/verification (`certs/family/*.crt`), hop diversity enforcement. |
| **Sybil detection & IP blocklist** | Supported | Periodic cluster scan and file-backed blocklist (`blocklist.txt`). |
| **Congestion caps (`D`/`E`/`G`) & bandwidth classes (`K`–`X`)** | Supported | Published in `RouterInfo` `caps` and updated dynamically from load. |
| **Reseed client (SU3)** | Supported | HTTPS SU3 fetch and RSA signer verification against `certs/reseed/*.crt`. |
| **Hidden mode (`H` cap)** | Not supported | Strict country-based hidden mode not implemented; firewalled/unpublished mode works with `advertise_direct = false`. |
| **ChaCha20 tunnel layer encryption** | Not supported | Only AES-256-CBC tunnel layers are implemented. |

---

## 3. Cryptography & Key Types

| Type / Primitive | ID | Status | Notes |
|---|---|---|---|
| **EdDSA-SHA512-Ed25519** | sig `7` | Supported | Sign & verify (default for routers and destinations). |
| **RedDSA-SHA512-Ed25519** | sig `11` | Supported | Key blinding, sign & verify for ELS2. |
| **ECDSA-SHA256/384/512 (P-256/P-384/P-521)** | sig `1`–`3` | Supported | Verification for legacy destination interoperability. |
| **DSA-SHA1** | sig `0` | Supported | Verification for legacy destination interoperability. |
| **RSA-SHA256/384/512** | sig `4`–`6` | Supported | Verification for SU3 reseed signers and X.509 certificates. |
| **EdDSA-SHA512-Ed25519ph** | sig `8` | Not supported | Key length constants present; no signing/verification. |
| **GOSTR3410 (256 / 512)** | sig `9`–`10` | Not supported | Key length constants present; no signing/verification. |
| **ECIES-X25519-AEAD-Ratchet** | crypto `4` | Supported | Default destination encryption (`NS`, `NSR`, `ES`, DH ratchet, ACK blocks). |
| **ECIES-X25519 + ML-KEM-512/768/1024** | crypto `5`–`7` | Supported | Post-quantum hybrid ratchet handshakes (Proposal 169). |
| **ElGamal-2048 / ElGamal+AES-SessionTag** | crypto `0` | Partial | Compatibility for legacy garlic/destinations and I2CP ElGamal identities; new local destinations default to ECIES-X25519. |
| **ECIES-P256** | crypto `1` | Not supported | Constant present; no implementation. |

---

## 4. Client Protocols, Proxies & Management

| Protocol / Interface | Default Port | Status | Notes |
|---|---|---|---|
| **I2P Streaming Protocol** | — | Supported | SYN/SYN-ACK/NACK/RTO/window scheduler, out-of-band remote identity seeding (when peers omit `FROM`). |
| **Datagrams (V1, V2, V3, Raw)** | — | Supported | Repliable `DATAGRAM1`/`2`/`3` and `RAW` envelopes (up to 31 KiB client payload via SAM). |
| **SAM v3.0–3.3** | `7656` | Partial | Supported: `HELLO` (`3.0`–`3.3`), `SESSION CREATE` (`STREAM`, `DATAGRAM`/`1`/`2`/`3`, `RAW`), `STREAM CONNECT`/`ACCEPT`/`FORWARD`, `DATAGRAM`/`RAW SEND`, `NAMING LOOKUP` (incl. full `.b32.i2p` resolution & `OPTIONS=true`), `DEST GENERATE`, `PING`, persistent `sam.keys`. Not supported: `PRIMARY` / `SUBSESSION` (`SESSION ADD`/`REMOVE`), UDP-forwarded datagram port (`PORT=`/`HOST=`). |
| **BOB v00.00.10** | `2827` | Supported | `setnick`, `getnick`, `newkeys`, `getkeys`, `setkeys`, `getdest`, `inhost`/`inport`, `outhost`/`outport`, `quiet`, `option`, `start`/`stop`/`clear`, `list`, `status`, `ping`, `lookup`/`lookuplocal` (incl. full `.b32.i2p` resolution), `quit`, `zap`. |
| **I2CP** | `7654` | Partial | Supported: `GetDate`, `CreateSession`, `ReconfigureSession`, `DestroySession`, `GetBandwidthLimits`, `CreateLeaseSet2` (types 1/3/7), `SendMessage`/`SendMessageExpires` (incl. Prop 171 flags), `HostLookup` (types 0–4). Not supported: `CreateLeaseSet2` type 5 (ELS2 upload) and `BlindingInfoMessage`. |
| **HTTP Proxy** | `4444` | Supported | `.i2p`/`.b32.i2p`, outproxy support, `addresshelper` jump links, Proposal 166 per-host isolation. |
| **SOCKS4a / SOCKS5 Proxy** | `4447` | Supported | TCP `CONNECT` and SOCKS5 `UDP ASSOCIATE` (V3 datagrams), Proposal 166 per-host isolation. `BIND` intentionally returns `REP=0x07` (unsupported). |
| **Address Book** | — | Supported | `.i2p` subscriptions, local overrides, `.b32.i2p` / `b33` resolution. |
| **Embedded Web Console** | `7650` | Supported | Compiled into release binaries (`rust-embed`), live JSON API, hot-applied settings, on-demand diagnostics, progressive-enhancement HTML/CSS layout usable without JS. |
| **Health Endpoint** | `7657` | Supported | Local health check endpoint. |
| **I2PControl (JSON-RPC)** | `7651` | Not supported | Implemented in `crates/i2p-router/src/i2pcontrol.rs`, disabled at runtime because `i2p-config` has no auth-token field yet. |

---

## 5. I2P Proposals Matrix

| Proposal | Topic | Status | Notes |
|---|---|---|---|
| **111** | NTCP2 | Supported | `Noise_XK` TCP transport with SipHash obfuscation. |
| **120** | Meta-LS2 | Supported | Publication and following of store type 7. |
| **123** | New NetDB Entries (LS2 / ELS2 / Meta-LS2) | Supported | Store types 3, 5, 7 (I2CP upload for type 5 pending). |
| **144** | ECIES-X25519-AEAD-Ratchet | Supported | Default destination crypto stack (`NS`/`NSR`/`ES`). |
| **145** | ECIES-P256 | Not supported | Not implemented; destinations must not emit Proposal 145 native certs. |
| **149** | `b33` Base32 Addresses for Encrypted LS2 | Supported | Encoding, decoding, and lookup via b33 resolver. |
| **152** | ECIES Tunnels | Supported | ECIES-encrypted Variable Tunnel Build records (msgs 23/24). |
| **153** | ChaCha20 Tunnel Layer Encryption | Not supported | Tunnels use AES-256-CBC. |
| **154** | ECIES-X25519 Lookup Replies | Supported | Tunnel-routed lookups and ECIES reply delivery. |
| **156** | ECIES-X25519 Routers | Supported | Default router encryption key type is X25519. |
| **157** | Short Tunnel Build Messages (STBM) | Supported | 218-byte records (`msgs 25/26`), creator and transit hops. |
| **158** | IPv6 Transport Enhancements | Supported | Dual-stack NTCP2/SSU2 with per-family bind/dial gating. |
| **159** | SSU2 | Supported | Full spec UDP transport, relay, introducers, PeerTest, MTU probing. |
| **160** | UDP Trackers / Datagram2 & Datagram3 | Partial | Datagram2 (`V2`) and Datagram3 (`V3`) wire formats & SAM/SOCKS5 support implemented; no built-in BitTorrent tracker. |
| **161** | Compressible Destination Padding | Supported | Fresh router/destination identities use repeated 32-byte random compressible padding. |
| **162** | Congestion Caps & Thresholds | Supported | Publishes `D`/`E`/`G` congestion caps in `RouterInfo`. |
| **163** | Datagram2 | Supported | `DATAGRAM2` session style in SAM and `i2p-client::datagram`. |
| **164** | Datagram3 | Supported | `DATAGRAM3` session style in SAM and SOCKS5 `UDP ASSOCIATE`. |
| **165** | SAM v3.3 Primary / Subsessions | Not supported | `PRIMARY`, `SESSION ADD`, and `SESSION REMOVE` are not implemented. |
| **166** | Identity-Aware Proxies | Supported | Optional per-host destination isolation in HTTP & SOCKS proxies (`proxy_host_isolation`). |
| **167** | Service Records in LS2 | Supported | LS2 `properties` options, SAM `NAMING LOOKUP ... OPTIONS=true`, and I2CP `HostLookup` types 2–4. |
| **168** | Tunnel Bandwidth Parameters | Supported | Encoding, parsing, and validation of `m`, `r`, `l`, and `b` options on build records. |
| **169** | Post-Quantum Hybrid Crypto (ML-KEM) | Supported | ML-KEM-512/768/1024 hybrid for NTCP2 (`pq=3\|4\|5`), SSU2 (ver `3`/`4`), and destination ratchets (crypto types `5`–`7`). |
| **171** | I2CP `SendMessageExpires` Flags (bit 15) | Supported | Parses `I2CP_FLAG_SWITCH_OUTBOUND_TUNNEL` on `SendMessageExpiresMessage`. |

---

## 6. Platform & Hardening Support

| Platform / Feature | Status | Notes |
|---|---|---|
| **Linux** (`x86_64`, `aarch64`) | Supported | `mimalloc` allocator, `systemd` service (`i2p-router.service`), `.deb` / `.rpm` / `.tar.gz` release packages. |
| **Windows** (`x86_64`) | Supported | Static-CRT portable `.zip` and WiX v5 `.msi` installer. |
| **FreeBSD 14** (`amd64`) | Supported | Native `jemalloc`, `rc.d` service (`i2p_router`), `.pkg` / `.tar.gz` release packages. |
| **FreeBSD Capsicum / Privilege Separation** | Not supported | Planned (Milestone 7 in [`ROADMAP.md`](ROADMAP.md)). |
