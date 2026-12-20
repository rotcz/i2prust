#!/usr/bin/env python3
"""Standalone zero-dependency E2E & protocol conformance test suite for:
  - SAM v3 (3.0 - 3.3): HELLO, PING, DEST GENERATE, NAMING LOOKUP,
    SESSION lifecycle, DUPLICATED_ID, console visibility, STREAM CONNECT/ACCEPT,
    STREAM FORWARD + SSRF guard, DATAGRAM (v1/v2/v3) & RAW, remote peer stream.
  - BOB (00.00.10): banner/help/errors, lifecycle/keys/list/status/setkeys,
    lookup (local/remote/negative), ping (local & remote primary), IN/OUT
    streams (quiet and non-quiet peer destination line).
  - SOCKS5 / SOCKS4a / UDP ASSOCIATE: auth methods, error codes, literal IP
    rejection, BIND rejection, CONNECT to SAM & BOB echo services, SOCKS4a
    CONNECT, CONNECT to remote router primary destination, UDP ASSOCIATE echo.
  - Cross-bridge Interop: SAM -> BOB and BOB -> SAM streaming echo.

Uses Python 3 standard library only (works on Windows and Linux without pip).
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import secrets
import socket
import struct
import sys
import threading
import time
import traceback
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Callable, Optional


# ---------------------------------------------------------------------------
# Low-level helpers (NO sock.makefile() before binary handoff!)
# ---------------------------------------------------------------------------

def parse_host_port(spec: str) -> tuple[str, int]:
    host, port_str = spec.rsplit(":", 1)
    return host.strip("[]"), int(port_str)


def i2p_b64_decode(s: str) -> bytes:
    std = s.strip().replace("-", "+").replace("~", "/")
    pad = (-len(std)) % 4
    return base64.b64decode(std + ("=" * pad))


def i2p_b64_encode(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii").replace("+", "-").replace("/", "~")


def i2p_b64_to_b32(pub_b64: str) -> str:
    raw = i2p_b64_decode(pub_b64)
    digest = hashlib.sha256(raw).digest()
    return base64.b32encode(digest).decode("ascii").rstrip("=").lower() + ".b32.i2p"


def recv_exact(sock: socket.socket, n: int, timeout: float = 30.0) -> bytes:
    sock.settimeout(timeout)
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError(f"EOF after {len(buf)}/{n} bytes")
        buf.extend(chunk)
    return bytes(buf)


def recv_line(sock: socket.socket, timeout: float = 30.0, max_len: int = 16384) -> str:
    """Read one \\n-terminated ASCII line byte-by-byte without read-ahead."""
    sock.settimeout(timeout)
    buf = bytearray()
    while True:
        ch = sock.recv(1)
        if not ch:
            if not buf:
                raise ConnectionError("EOF before newline")
            break
        if ch == b"\n":
            break
        buf.extend(ch)
        if len(buf) > max_len:
            raise ValueError(f"Line exceeded {max_len} bytes")
    return buf.decode("utf-8", errors="replace").rstrip("\r")


def parse_kv(line: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for tok in line.split():
        if "=" in tok:
            k, v = tok.split("=", 1)
            out[k] = v
    return out


def api_get(base_url: str, path: str, timeout: float = 8.0) -> dict:
    url = base_url.rstrip("/") + path
    req = urllib.request.Request(url, headers={"Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def find_dest(console_url: str, b32_addr: str) -> Optional[dict]:
    data = api_get(console_url, "/api/destinations")
    target = b32_addr.lower()
    for d in data.get("destinations", []):
        if (d.get("address") or "").lower() == target:
            return d
    return None


def wait_dest_ready(
    console_url: str,
    b32_addr: str,
    timeout: float,
    require_published: bool = True,
) -> tuple[dict, float]:
    start = time.monotonic()
    last: Optional[dict] = None
    while time.monotonic() - start < timeout:
        try:
            d = find_dest(console_url, b32_addr)
            if d is not None:
                last = d
                leases = int(d.get("lease_count") or 0)
                published = bool(d.get("published"))
                if leases > 0 and (published or not require_published):
                    return d, time.monotonic() - start
        except Exception:
            pass
        time.sleep(1.0)
    raise TimeoutError(
        f"Destination {b32_addr} not ready within {timeout:.0f}s "
        f"(require_published={require_published}, last={last})"
    )


def pick_free_tcp_port(host: str = "127.0.0.1") -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((host, 0))
        return s.getsockname()[1]


def start_local_echo_server(
    strip_first_line: bool = False,
) -> tuple[int, list[str], Callable[[], None]]:
    """Start an ephemeral TCP echo server on 127.0.0.1:0."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(16)
    srv.settimeout(0.5)
    port = srv.getsockname()[1]
    stop_event = threading.Event()
    captured_lines: list[str] = []
    cap_lock = threading.Lock()

    def handle_conn(conn: socket.socket) -> None:
        try:
            conn.settimeout(30.0)
            if strip_first_line:
                first = recv_line(conn, timeout=15.0)
                with cap_lock:
                    captured_lines.append(first)
            while not stop_event.is_set():
                try:
                    data = conn.recv(16384)
                except socket.timeout:
                    continue
                if not data:
                    break
                conn.sendall(data)
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def serve() -> None:
        while not stop_event.is_set():
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=handle_conn, args=(conn,), daemon=True).start()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()

    def stop() -> None:
        stop_event.set()
        try:
            srv.close()
        except Exception:
            pass
        thread.join(timeout=2.0)

    return port, captured_lines, stop


def tcp_echo_verify(sock: socket.socket, payload_size: int, timeout: float = 30.0) -> float:
    payload = os.urandom(payload_size)
    expected_sha = hashlib.sha256(payload).hexdigest()
    t0 = time.monotonic()
    sock.settimeout(timeout)
    sock.sendall(payload)
    echoed = recv_exact(sock, len(payload), timeout=timeout)
    elapsed = time.monotonic() - t0
    got_sha = hashlib.sha256(echoed).hexdigest()
    if got_sha != expected_sha:
        raise AssertionError(
            f"Echo SHA-256 mismatch ({len(echoed)} bytes): expected {expected_sha}, got {got_sha}"
        )
    return elapsed


def unique_id(prefix: str) -> str:
    return f"{prefix}-{secrets.token_hex(4)}"


# ---------------------------------------------------------------------------
# SAM v3 client helper
# ---------------------------------------------------------------------------

def sam_connect(addr: tuple[str, int], min_v: str = "3.0", max_v: str = "3.3") -> tuple[socket.socket, str]:
    s = socket.create_connection(addr, timeout=10.0)
    s.sendall(f"HELLO VERSION MIN={min_v} MAX={max_v}\n".encode("ascii"))
    reply = recv_line(s, timeout=10.0)
    return s, reply


def sam_create_session(
    addr: tuple[str, int],
    session_id: str,
    style: str = "STREAM",
    destination: str = "TRANSIENT",
    extra: str = "inbound.quantity=2 outbound.quantity=2",
    timeout: float = 30.0,
) -> tuple[socket.socket, str, str]:
    """Create a SAM session. Returns (control_sock, priv_b64, pub_b64)."""
    s, hello = sam_connect(addr)
    if "RESULT=OK" not in hello:
        s.close()
        raise AssertionError(f"SAM HELLO failed: {hello}")
    cmd = f"SESSION CREATE STYLE={style} ID={session_id} DESTINATION={destination}"
    if extra:
        cmd += f" {extra}"
    s.sendall((cmd + "\n").encode("ascii"))
    reply = recv_line(s, timeout=timeout)
    kv = parse_kv(reply)
    if kv.get("RESULT") != "OK":
        s.close()
        raise AssertionError(f"SAM SESSION CREATE failed: {reply}")
    priv_b64 = kv.get("DESTINATION", "")
    # Always resolve ME to get public destination (SESSION CREATE returns private keys).
    s.sendall(b"NAMING LOOKUP NAME=ME\n")
    me_reply = recv_line(s, timeout=10.0)
    me_kv = parse_kv(me_reply)
    if me_kv.get("RESULT") != "OK" or not me_kv.get("VALUE"):
        s.close()
        raise AssertionError(f"SAM NAMING LOOKUP NAME=ME failed: {me_reply}")
    return s, priv_b64, me_kv["VALUE"]


def sam_naming_lookup(sock: socket.socket, name: str, timeout: float = 30.0) -> tuple[str, dict[str, str]]:
    sock.sendall(f"NAMING LOOKUP NAME={name}\n".encode("ascii"))
    reply = recv_line(sock, timeout=timeout)
    return reply, parse_kv(reply)


def sam_stream_connect(
    addr: tuple[str, int],
    session_id: str,
    dest_b64_or_b32: str,
    silent: bool = False,
    timeout: float = 40.0,
) -> tuple[socket.socket, str]:
    s, hello = sam_connect(addr)
    if "RESULT=OK" not in hello:
        s.close()
        raise AssertionError(f"SAM HELLO failed: {hello}")
    silent_s = "true" if silent else "false"
    s.sendall(
        f"STREAM CONNECT ID={session_id} DESTINATION={dest_b64_or_b32} SILENT={silent_s}\n".encode("ascii")
    )
    if silent:
        # Per SAM v3 spec, SILENT=true suppresses `STREAM STATUS RESULT=OK` and
        # switches the socket straight to raw stream mode.
        return s, "SILENT"
    reply = recv_line(s, timeout=timeout)
    return s, reply


def sam_stream_accept(
    addr: tuple[str, int],
    session_id: str,
    silent: bool = False,
    timeout: float = 40.0,
) -> tuple[socket.socket, str]:
    s, hello = sam_connect(addr)
    if "RESULT=OK" not in hello:
        s.close()
        raise AssertionError(f"SAM HELLO failed: {hello}")
    silent_s = "true" if silent else "false"
    s.sendall(f"STREAM ACCEPT ID={session_id} SILENT={silent_s}\n".encode("ascii"))
    reply = recv_line(s, timeout=timeout)
    return s, reply


# ---------------------------------------------------------------------------
# BOB client helper
# ---------------------------------------------------------------------------

def bob_connect(addr: tuple[str, int]) -> socket.socket:
    s = socket.create_connection(addr, timeout=10.0)
    b1 = recv_line(s, timeout=10.0)
    b2 = recv_line(s, timeout=10.0)
    if b1 != "BOB 00.00.10" or b2 != "OK":
        s.close()
        raise AssertionError(f"Unexpected BOB banner: {b1!r} / {b2!r}")
    return s


def bob_cmd(sock: socket.socket, cmd: str, timeout: float = 15.0) -> str:
    sock.sendall((cmd + "\n").encode("ascii"))
    return recv_line(sock, timeout=timeout)


def bob_list(sock: socket.socket, timeout: float = 10.0) -> tuple[list[str], str]:
    sock.sendall(b"list\n")
    lines: list[str] = []
    while True:
        line = recv_line(sock, timeout=timeout)
        if line.startswith("DATA"):
            lines.append(line)
        else:
            return lines, line


def bob_close_tunnel(sock: Optional[socket.socket]) -> None:
    if sock is None:
        return
    try:
        bob_cmd(sock, "stop", timeout=3.0)
    except Exception:
        pass
    try:
        bob_cmd(sock, "clear", timeout=3.0)
    except Exception:
        pass
    try:
        bob_cmd(sock, "quit", timeout=3.0)
    except Exception:
        pass
    try:
        sock.close()
    except Exception:
        pass


# ---------------------------------------------------------------------------
# SOCKS5 / SOCKS4a client helpers
# ---------------------------------------------------------------------------

def socks5_handshake(
    addr: tuple[str, int],
    methods: bytes = b"\x00",
    user_pass: Optional[tuple[str, str]] = None,
) -> tuple[socket.socket, int]:
    s = socket.create_connection(addr, timeout=10.0)
    s.sendall(bytes([0x05, len(methods)]) + methods)
    resp = recv_exact(s, 2, timeout=10.0)
    if resp[0] != 0x05:
        s.close()
        raise AssertionError(f"Bad SOCKS5 version byte: {resp!r}")
    chosen = resp[1]
    if chosen == 0x02 and user_pass is not None:
        u, p = user_pass[0].encode("utf-8"), user_pass[1].encode("utf-8")
        s.sendall(bytes([0x01, len(u)]) + u + bytes([len(p)]) + p)
        aresp = recv_exact(s, 2, timeout=10.0)
        if aresp != b"\x01\x00":
            s.close()
            raise AssertionError(f"SOCKS5 user/pass auth failed: {aresp!r}")
    return s, chosen


def socks5_read_reply(sock: socket.socket, timeout: float = 40.0) -> tuple[int, str, int]:
    hdr = recv_exact(sock, 4, timeout=timeout)
    ver, rep, _rsv, atyp = hdr
    if ver != 0x05:
        raise AssertionError(f"Bad SOCKS5 reply version: {hdr!r}")
    if atyp == 0x01:
        bnd_addr = socket.inet_ntop(socket.AF_INET, recv_exact(sock, 4, timeout=timeout))
    elif atyp == 0x04:
        bnd_addr = socket.inet_ntop(socket.AF_INET6, recv_exact(sock, 16, timeout=timeout))
    elif atyp == 0x03:
        ln = recv_exact(sock, 1, timeout=timeout)[0]
        bnd_addr = recv_exact(sock, ln, timeout=timeout).decode("ascii", errors="replace")
    else:
        raise AssertionError(f"Unknown SOCKS5 reply ATYP={atyp}")
    bnd_port = struct.unpack("!H", recv_exact(sock, 2, timeout=timeout))[0]
    return rep, bnd_addr, bnd_port


def socks5_request_domain(
    sock: socket.socket,
    cmd: int,
    domain: str,
    port: int,
    timeout: float = 40.0,
) -> tuple[int, str, int]:
    db = domain.encode("ascii")
    req = bytes([0x05, cmd, 0x00, 0x03, len(db)]) + db + struct.pack("!H", port)
    sock.sendall(req)
    return socks5_read_reply(sock, timeout=timeout)


def socks5_request_ipv4(
    sock: socket.socket,
    cmd: int,
    ip: str,
    port: int,
    timeout: float = 15.0,
) -> tuple[int, str, int]:
    req = bytes([0x05, cmd, 0x00, 0x01]) + socket.inet_aton(ip) + struct.pack("!H", port)
    sock.sendall(req)
    return socks5_read_reply(sock, timeout=timeout)


def socks5_request_ipv6(
    sock: socket.socket,
    cmd: int,
    ip: str,
    port: int,
    timeout: float = 15.0,
) -> tuple[int, str, int]:
    req = bytes([0x05, cmd, 0x00, 0x04]) + socket.inet_pton(socket.AF_INET6, ip) + struct.pack("!H", port)
    sock.sendall(req)
    return socks5_read_reply(sock, timeout=timeout)


# ---------------------------------------------------------------------------
# Test runner
# ---------------------------------------------------------------------------

@dataclass
class TestResult:
    group: str
    name: str
    status: str  # PASS, FAIL, SKIP
    elapsed: float
    detail: str


class Context:
    def __init__(self, args: argparse.Namespace) -> None:
        self.args = args
        self.sam_addr = parse_host_port(args.sam)
        self.bob_addr = parse_host_port(args.bob)
        self.socks_addr = parse_host_port(args.socks)
        self.local_console = args.local_console.rstrip("/")
        self.remote_console = args.remote_console.rstrip("/") if args.remote_console else ""
        self.timeout = float(args.timeout)
        self.local_primary_b32: Optional[str] = None
        self.remote_primary_b32: Optional[str] = None
        self.results: list[TestResult] = []

    def discover(self) -> None:
        ld = api_get(self.local_console, "/api/destinations")
        for d in ld.get("destinations", []):
            if d.get("name") == "primary":
                self.local_primary_b32 = d.get("address")
                break
        if self.remote_console:
            try:
                rd = api_get(self.remote_console, "/api/destinations")
                for d in rd.get("destinations", []):
                    if d.get("name") == "primary":
                        self.remote_primary_b32 = d.get("address")
                        break
            except Exception as e:
                print(f"[WARN] Remote console {self.remote_console} unreachable: {e}")
                self.remote_primary_b32 = None

    def run_test(self, group: str, name: str, fn: Callable[[], str]) -> None:
        t0 = time.monotonic()
        try:
            detail = fn()
            dt = time.monotonic() - t0
            self.results.append(TestResult(group, name, "PASS", dt, detail))
            print(f"[PASS] {group}/{name} ({dt:.2f}s) - {detail}", flush=True)
        except SkipTest as sk:
            dt = time.monotonic() - t0
            self.results.append(TestResult(group, name, "SKIP", dt, str(sk)))
            print(f"[SKIP] {group}/{name} ({dt:.2f}s) - {sk}", flush=True)
        except Exception as e:
            dt = time.monotonic() - t0
            detail = f"{type(e).__name__}: {e}"
            self.results.append(TestResult(group, name, "FAIL", dt, detail))
            print(f"[FAIL] {group}/{name} ({dt:.2f}s) - {detail}", flush=True)
            if self.args.verbose:
                traceback.print_exc()


class SkipTest(Exception):
    pass


# ---------------------------------------------------------------------------
# Group 1: SAM v3
# ---------------------------------------------------------------------------

def run_sam_suite(ctx: Context) -> None:
    def test_hello_versions() -> str:
        s1, r1 = sam_connect(ctx.sam_addr, "3.0", "3.3")
        s1.close()
        assert r1 == "HELLO REPLY RESULT=OK VERSION=3.3", f"got {r1!r}"

        s2, r2 = sam_connect(ctx.sam_addr, "3.0", "3.0")
        s2.close()
        assert r2 == "HELLO REPLY RESULT=OK VERSION=3.0", f"got {r2!r}"

        s3, r3 = sam_connect(ctx.sam_addr, "9.0", "9.9")
        s3.close()
        assert "RESULT=NOVERSION" in r3, f"expected NOVERSION, got {r3!r}"
        return "3.3 ok, exact 3.0 ok, 9.0-9.9 NOVERSION"

    def test_ping_pong() -> str:
        s, r = sam_connect(ctx.sam_addr)
        try:
            assert "RESULT=OK" in r, f"HELLO failed: {r}"
            s.sendall(b"PING test-token-42\n")
            pong = recv_line(s, timeout=5.0)
            assert pong == "PONG test-token-42", f"got {pong!r}"
            return f"reply={pong!r}"
        finally:
            s.close()

    def test_dest_generate_and_naming() -> str:
        s, r = sam_connect(ctx.sam_addr)
        try:
            assert "RESULT=OK" in r
            s.sendall(b"DEST GENERATE SIGNATURE_TYPE=7\n")
            dg = recv_line(s, timeout=10.0)
            kv = parse_kv(dg)
            assert kv.get("PUB") and kv.get("PRIV"), f"bad DEST GENERATE: {dg}"
            gen_b32 = i2p_b64_to_b32(kv["PUB"])

            neg_raw, neg_kv = sam_naming_lookup(s, "does-not-exist-test-xyz.i2p", timeout=15.0)
            assert neg_kv.get("RESULT") == "KEY_NOT_FOUND", f"expected KEY_NOT_FOUND: {neg_raw}"

            remote_info = "remote skipped"
            if ctx.remote_primary_b32:
                rem_raw, rem_kv = sam_naming_lookup(s, ctx.remote_primary_b32, timeout=ctx.timeout)
                assert rem_kv.get("RESULT") == "OK" and rem_kv.get("VALUE"), (
                    f"remote lookup failed for {ctx.remote_primary_b32}: {rem_raw}"
                )
                val_bytes = i2p_b64_decode(rem_kv["VALUE"])
                assert len(val_bytes) >= 387, (
                    f"expected full destination (>=387B) for {ctx.remote_primary_b32}, "
                    f"got {len(val_bytes)}B"
                )
                resolved_b32 = i2p_b64_to_b32(rem_kv["VALUE"])
                assert resolved_b32 == ctx.remote_primary_b32, (
                    f"b32 mismatch: expected {ctx.remote_primary_b32}, got {resolved_b32}"
                )
                remote_info = f"remote {ctx.remote_primary_b32[:12]}... OK (full dest {len(val_bytes)}B)"
            return f"gen={gen_b32[:12]}..., neg=KEY_NOT_FOUND, {remote_info}"
        finally:
            s.close()

    def test_session_lifecycle_and_console() -> str:
        sid = unique_id("sam-life")
        s1 = s2 = s_persist = None
        try:
            s1, priv1, pub1 = sam_create_session(ctx.sam_addr, sid)
            b32_1 = i2p_b64_to_b32(pub1)

            # Verify visibility in /api/bridges.
            bridges = api_get(ctx.local_console, "/api/bridges")
            sam_sessions = bridges.get("bridges", {}).get("sam", {}).get("sessions", [])
            ids = [x.get("id") for x in sam_sessions]
            assert sid in ids, f"{sid} not found in /api/bridges SAM sessions: {ids}"

            # Duplicate ID check.
            s2, h2 = sam_connect(ctx.sam_addr)
            assert "RESULT=OK" in h2
            s2.sendall(
                f"SESSION CREATE STYLE=STREAM ID={sid} DESTINATION=TRANSIENT\n".encode("ascii")
            )
            dup = recv_line(s2, timeout=10.0)
            assert "RESULT=DUPLICATED_ID" in dup, f"expected DUPLICATED_ID, got {dup!r}"
            s2.close()
            s2 = None

            # Persistent session reusing generated PrivateKeys.
            s_tmp, _ = sam_connect(ctx.sam_addr)
            s_tmp.sendall(b"DEST GENERATE SIGNATURE_TYPE=7\n")
            dg_kv = parse_kv(recv_line(s_tmp, timeout=10.0))
            s_tmp.close()
            sid_p = unique_id("sam-pers")
            s_persist, _ppriv, p_pub = sam_create_session(
                ctx.sam_addr, sid_p, destination=dg_kv["PRIV"]
            )
            assert p_pub == dg_kv["PUB"], "persistent session PUB did not match DEST GENERATE PUB"

            # Close sessions and confirm disappearance from /api/bridges.
            s1.close(); s1 = None
            s_persist.close(); s_persist = None
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                br = api_get(ctx.local_console, "/api/bridges")
                ids_after = [x.get("id") for x in br.get("bridges", {}).get("sam", {}).get("sessions", [])]
                if sid not in ids_after and sid_p not in ids_after:
                    break
                time.sleep(0.3)
            else:
                raise AssertionError(f"sessions still listed after close: {ids_after}")
            return f"b32={b32_1[:12]}..., visible=ok, DUP=ok, persist=ok, cleanup=ok"
        finally:
            for sock in (s1, s2, s_persist):
                if sock:
                    try:
                        sock.close()
                    except Exception:
                        pass

    def test_stream_connect_accept_e2e() -> str:
        srv_id = unique_id("sam-srv")
        cli_id = unique_id("sam-cli")
        srv_ctl = cli_ctl = acc_sock = con_sock = None
        try:
            srv_ctl, _, srv_pub = sam_create_session(ctx.sam_addr, srv_id)
            srv_b32 = i2p_b64_to_b32(srv_pub)
            cli_ctl, _, cli_pub = sam_create_session(
                ctx.sam_addr,
                cli_id,
                extra="inbound.quantity=2 outbound.quantity=2 i2cp.dontPublishLeaseSet=true",
            )
            cli_b32 = i2p_b64_to_b32(cli_pub)

            _, pub_t = wait_dest_ready(ctx.local_console, srv_b32, ctx.timeout, require_published=True)
            wait_dest_ready(ctx.local_console, cli_b32, ctx.timeout, require_published=False)

            acc_result: dict = {}

            def accept_worker() -> None:
                try:
                    sock, rep = sam_stream_accept(ctx.sam_addr, srv_id, silent=False, timeout=ctx.timeout)
                    acc_result["sock"] = sock
                    acc_result["reply"] = rep
                    if "RESULT=OK" not in rep:
                        return
                    peer_line = recv_line(sock, timeout=ctx.timeout)
                    acc_result["peer_line"] = peer_line
                    # Echo 32 KiB
                    data = recv_exact(sock, 32768, timeout=30.0)
                    sock.sendall(data)
                except Exception as e:
                    acc_result["error"] = e

            th = threading.Thread(target=accept_worker, daemon=True)
            th.start()
            time.sleep(0.4)

            con_sock, con_rep = sam_stream_connect(
                ctx.sam_addr, cli_id, srv_pub, silent=False, timeout=ctx.timeout
            )
            assert "RESULT=OK" in con_rep, f"STREAM CONNECT failed: {con_rep}"
            echo_dt = tcp_echo_verify(con_sock, 32768, timeout=30.0)
            th.join(timeout=15.0)
            acc_sock = acc_result.get("sock")
            if "error" in acc_result:
                raise acc_result["error"]
            assert "RESULT=OK" in acc_result.get("reply", ""), f"ACCEPT failed: {acc_result.get('reply')}"
            peer_line = acc_result.get("peer_line", "")
            peer_b32 = i2p_b64_to_b32(peer_line.split()[0])
            assert peer_b32 == cli_b32, f"peer b32 mismatch: expected {cli_b32}, got {peer_b32}"
            return f"pub={pub_t:.1f}s, peer_hdr=ok, 32KiB echo={echo_dt:.2f}s"
        finally:
            for sock in (con_sock, acc_sock, cli_ctl, srv_ctl):
                if sock:
                    try:
                        sock.close()
                    except Exception:
                        pass

    def test_stream_forward_and_ssrf_guard() -> str:
        srv_id = unique_id("sam-fwd")
        cli_id = unique_id("sam-fcli")
        srv_ctl = cli_ctl = fwd_sock = ssrf_sock = con_sock = None
        echo_port, _, stop_echo = start_local_echo_server(strip_first_line=False)
        try:
            srv_ctl, _, srv_pub = sam_create_session(ctx.sam_addr, srv_id)
            srv_b32 = i2p_b64_to_b32(srv_pub)

            # SSRF guard: forwarding to router web console port 7650 must be rejected.
            ssrf_sock, h = sam_connect(ctx.sam_addr)
            assert "RESULT=OK" in h
            ssrf_sock.sendall(
                f"STREAM FORWARD ID={srv_id} PORT=7650 HOST=127.0.0.1 SILENT=true\n".encode("ascii")
            )
            ssrf_rep = recv_line(ssrf_sock, timeout=10.0)
            assert "RESULT=OK" not in ssrf_rep, f"SSRF guard allowed port 7650! reply={ssrf_rep}"
            ssrf_sock.close(); ssrf_sock = None

            # Legitimate forward to ephemeral echo server.
            fwd_sock, hf = sam_connect(ctx.sam_addr)
            assert "RESULT=OK" in hf
            fwd_sock.sendall(
                f"STREAM FORWARD ID={srv_id} PORT={echo_port} HOST=127.0.0.1 SILENT=true\n".encode("ascii")
            )
            fwd_rep = recv_line(fwd_sock, timeout=10.0)
            assert "RESULT=OK" in fwd_rep, f"STREAM FORWARD failed: {fwd_rep}"

            cli_ctl, _, cli_pub = sam_create_session(
                ctx.sam_addr,
                cli_id,
                extra="inbound.quantity=2 outbound.quantity=2 i2cp.dontPublishLeaseSet=true",
            )
            cli_b32 = i2p_b64_to_b32(cli_pub)
            wait_dest_ready(ctx.local_console, srv_b32, ctx.timeout, require_published=True)
            wait_dest_ready(ctx.local_console, cli_b32, ctx.timeout, require_published=False)

            con_sock, con_rep = sam_stream_connect(
                ctx.sam_addr, cli_id, srv_pub, silent=False, timeout=ctx.timeout
            )
            assert "RESULT=OK" in con_rep, f"STREAM CONNECT failed: {con_rep}"
            echo_dt = tcp_echo_verify(con_sock, 16384, timeout=30.0)
            return f"SSRF_7650=rejected ({ssrf_rep}), 16KiB fwd echo={echo_dt:.2f}s"
        finally:
            stop_echo()
            for sock in (con_sock, fwd_sock, ssrf_sock, cli_ctl, srv_ctl):
                if sock:
                    try:
                        sock.close()
                    except Exception:
                        pass

    def _run_datagram_roundtrip(style: str, is_raw: bool, expect_hash_dest: bool = False) -> str:
        id_a = unique_id(f"dg-{style.lower()}-a")
        id_b = unique_id(f"dg-{style.lower()}-b")
        sock_a = sock_b = None
        try:
            sock_a, _, pub_a = sam_create_session(ctx.sam_addr, id_a, style=style)
            sock_b, _, pub_b = sam_create_session(ctx.sam_addr, id_b, style=style)
            b32_a = i2p_b64_to_b32(pub_a)
            b32_b = i2p_b64_to_b32(pub_b)
            wait_dest_ready(ctx.local_console, b32_a, ctx.timeout, require_published=True)
            wait_dest_ready(ctx.local_console, b32_b, ctx.timeout, require_published=True)

            payload = f"hello-{style}-".encode("ascii") + os.urandom(256)
            for attempt in range(1, 5):
                if is_raw:
                    hdr = f"RAW SEND DESTINATION={pub_b} SIZE={len(payload)}\n"
                else:
                    hdr = (
                        f"DATAGRAM SEND DESTINATION={pub_b} SIZE={len(payload)} "
                        f"FROM_PORT=1234 TO_PORT=5678\n"
                    )
                sock_a.sendall(hdr.encode("ascii") + payload)
                try:
                    line = recv_line(sock_b, timeout=8.0)
                    kv = parse_kv(line)
                    sz = int(kv.get("SIZE", "0"))
                    got = recv_exact(sock_b, sz, timeout=8.0)
                    if is_raw:
                        assert line.startswith("RAW RECEIVED "), f"unexpected line: {line}"
                    else:
                        assert line.startswith("DATAGRAM RECEIVED "), f"unexpected line: {line}"
                        assert kv.get("FROM_PORT") == "1234" and kv.get("TO_PORT") == "5678", (
                            f"port mismatch in {line}"
                        )
                        dest_val = kv.get("DESTINATION", "")
                        if expect_hash_dest:
                            assert len(i2p_b64_decode(dest_val)) == 32, (
                                f"DATAGRAM3 expected 32B hash, got {len(i2p_b64_decode(dest_val))}B"
                            )
                        else:
                            assert i2p_b64_to_b32(dest_val) == b32_a, (
                                f"sender mismatch: expected {b32_a}, got {i2p_b64_to_b32(dest_val)}"
                            )
                    assert got == payload, "payload mismatch"
                    return f"ok on attempt {attempt} ({len(got)}B)"
                except (socket.timeout, TimeoutError, ConnectionError):
                    if attempt == 4:
                        raise
                    time.sleep(1.5)
            raise RuntimeError("unreachable")
        finally:
            for sock in (sock_a, sock_b):
                if sock:
                    try:
                        sock.close()
                    except Exception:
                        pass

    def test_datagram_v1() -> str:
        return _run_datagram_roundtrip("DATAGRAM", is_raw=False, expect_hash_dest=False)

    def test_datagram_v2() -> str:
        return _run_datagram_roundtrip("DATAGRAM2", is_raw=False, expect_hash_dest=False)

    def test_datagram_v3() -> str:
        return _run_datagram_roundtrip("DATAGRAM3", is_raw=False, expect_hash_dest=True)

    def test_raw_datagram() -> str:
        return _run_datagram_roundtrip("RAW", is_raw=True, expect_hash_dest=False)

    def test_stream_connect_remote_instance() -> str:
        if not ctx.remote_primary_b32:
            raise SkipTest("remote console unreachable / no primary destination")
        cli_id = unique_id("sam-rem")
        cli_ctl = con_sock = None
        try:
            cli_ctl, _, cli_pub = sam_create_session(
                ctx.sam_addr,
                cli_id,
                extra="inbound.quantity=2 outbound.quantity=2 i2cp.dontPublishLeaseSet=true",
            )
            cli_b32 = i2p_b64_to_b32(cli_pub)
            wait_dest_ready(ctx.local_console, cli_b32, ctx.timeout, require_published=False)

            _, lkv = sam_naming_lookup(cli_ctl, ctx.remote_primary_b32, timeout=ctx.timeout)
            assert lkv.get("RESULT") == "OK" and lkv.get("VALUE"), f"lookup failed: {lkv}"

            t0 = time.monotonic()
            con_sock, rep = sam_stream_connect(
                ctx.sam_addr, cli_id, lkv["VALUE"], silent=False, timeout=ctx.timeout
            )
            dt = time.monotonic() - t0
            assert "RESULT=OK" in rep, f"remote STREAM CONNECT failed: {rep}"
            return f"connected to remote {ctx.remote_primary_b32[:12]}... in {dt:.2f}s ({rep})"
        finally:
            for sock in (con_sock, cli_ctl):
                if sock:
                    try:
                        sock.close()
                    except Exception:
                        pass

    ctx.run_test("sam", "hello_versions", test_hello_versions)
    ctx.run_test("sam", "ping_pong", test_ping_pong)
    ctx.run_test("sam", "dest_generate_and_naming", test_dest_generate_and_naming)
    ctx.run_test("sam", "session_lifecycle_and_console", test_session_lifecycle_and_console)
    ctx.run_test("sam", "stream_connect_accept_e2e", test_stream_connect_accept_e2e)
    ctx.run_test("sam", "stream_forward_and_ssrf_guard", test_stream_forward_and_ssrf_guard)
    ctx.run_test("sam", "datagram_v1", test_datagram_v1)
    ctx.run_test("sam", "datagram_v2", test_datagram_v2)
    ctx.run_test("sam", "datagram_v3", test_datagram_v3)
    ctx.run_test("sam", "raw_datagram", test_raw_datagram)
    ctx.run_test("sam", "stream_connect_remote_instance", test_stream_connect_remote_instance)


# ---------------------------------------------------------------------------
# Group 2: BOB
# ---------------------------------------------------------------------------

def run_bob_suite(ctx: Context) -> None:
    def test_banner_help_errors() -> str:
        s = bob_connect(ctx.bob_addr)
        try:
            r_help = bob_cmd(s, "help")
            assert r_help.startswith("OK"), f"help failed: {r_help}"
            r_hping = bob_cmd(s, "help ping")
            assert r_hping.startswith("OK"), f"help ping failed: {r_hping}"
            r_bad = bob_cmd(s, "notarealcmd")
            assert r_bad.startswith("ERROR"), f"expected ERROR for bad cmd, got {r_bad}"
            r_quit = bob_cmd(s, "quit")
            assert r_quit == "OK Bye!", f"unexpected quit reply: {r_quit!r}"
            return "banner=BOB 00.00.10, help=ok, error=ok, quit=ok"
        finally:
            s.close()

    def test_lifecycle_keys_list_status() -> str:
        nick = unique_id("bob-life")
        in_port = pick_free_tcp_port()
        s = bob_connect(ctx.bob_addr)
        s2 = None
        try:
            assert bob_cmd(s, f"setnick {nick}").startswith("OK")
            gn = bob_cmd(s, "getnick")
            assert gn.startswith("OK") and nick in gn, f"getnick mismatch: {gn!r}"
            assert bob_cmd(s, "newkeys").startswith("OK")
            rk = bob_cmd(s, "getkeys")
            assert rk.startswith("OK "), f"getkeys failed: {rk}"
            saved_keys = rk[3:].strip()
            rd = bob_cmd(s, "getdest")
            assert rd.startswith("OK "), f"getdest failed: {rd}"
            saved_dest = rd[3:].strip()

            assert bob_cmd(s, "option inbound.quantity=2").startswith("OK")
            assert bob_cmd(s, "option outbound.quantity=2").startswith("OK")
            assert bob_cmd(s, "settunneltype socks").startswith("OK")
            assert bob_cmd(s, "quiet").startswith("OK")
            assert bob_cmd(s, "inhost 127.0.0.1").startswith("OK")
            assert bob_cmd(s, f"inport {in_port}").startswith("OK")
            rs = bob_cmd(s, "start", timeout=20.0)
            assert rs.startswith("OK"), f"start failed: {rs}"

            st = bob_cmd(s, f"status {nick}")
            assert st.startswith("OK"), f"status failed: {st}"
            data_lines, end_line = bob_list(s)
            assert end_line == "OK Listing done", f"list end mismatch: {end_line!r}"
            assert any(nick in ln for ln in data_lines), f"{nick} not in list: {data_lines}"

            br = api_get(ctx.local_console, "/api/bridges")
            bob_sessions = br.get("bridges", {}).get("bob", {}).get("sessions", [])
            assert any(x.get("id") == nick for x in bob_sessions), (
                f"{nick} missing from /api/bridges BOB sessions: {bob_sessions}"
            )

            assert bob_cmd(s, "stop").startswith("OK")
            assert bob_cmd(s, "clear").startswith("OK")

            # Verify setkeys reproduces the exact same destination.
            s2 = bob_connect(ctx.bob_addr)
            nick2 = unique_id("bob-rest")
            assert bob_cmd(s2, f"setnick {nick2}").startswith("OK")
            assert bob_cmd(s2, f"setkeys {saved_keys}").startswith("OK")
            rd2 = bob_cmd(s2, "getdest")
            assert rd2 == f"OK {saved_dest}", "setkeys did not reproduce exact getdest!"
            return f"nick={nick}, list/status/bridges=ok, setkeys roundtrip=ok"
        finally:
            bob_close_tunnel(s)
            bob_close_tunnel(s2)

    def test_lookup_local_and_remote() -> str:
        s = bob_connect(ctx.bob_addr)
        try:
            neg = bob_cmd(s, "lookup nonexistent-test-xyz.i2p", timeout=15.0)
            assert neg.startswith("ERROR"), f"expected ERROR for missing host, got {neg}"

            loc_info = "local skipped"
            if ctx.local_primary_b32:
                rl = bob_cmd(s, f"lookup {ctx.local_primary_b32}", timeout=20.0)
                assert rl.startswith("OK "), f"local lookup failed: {rl}"
                assert i2p_b64_to_b32(rl[3:].strip()) == ctx.local_primary_b32
                rll = bob_cmd(s, f"lookuplocal {ctx.local_primary_b32}", timeout=10.0)
                assert rll.startswith("OK "), f"local lookuplocal failed: {rll}"
                assert i2p_b64_to_b32(rll[3:].strip()) == ctx.local_primary_b32
                loc_info = "local+lookuplocal=ok"

            rem_info = "remote skipped"
            if ctx.remote_primary_b32:
                rr = bob_cmd(s, f"lookup {ctx.remote_primary_b32}", timeout=ctx.timeout)
                assert rr.startswith("OK "), f"remote lookup failed: {rr}"
                assert i2p_b64_to_b32(rr[3:].strip()) == ctx.remote_primary_b32
                rem_info = "remote=ok"
            return f"neg=ERROR, {loc_info}, {rem_info}"
        finally:
            s.close()

    def test_ping_local_and_remote() -> str:
        nick = unique_id("bob-ping")
        in_port = pick_free_tcp_port()
        s = bob_connect(ctx.bob_addr)
        try:
            assert bob_cmd(s, f"setnick {nick}").startswith("OK")
            assert bob_cmd(s, "newkeys").startswith("OK")
            dest_b64 = bob_cmd(s, "getdest")[3:].strip()
            b32 = i2p_b64_to_b32(dest_b64)
            assert bob_cmd(s, "option inbound.quantity=2").startswith("OK")
            assert bob_cmd(s, "option outbound.quantity=2").startswith("OK")
            assert bob_cmd(s, "inhost 127.0.0.1").startswith("OK")
            assert bob_cmd(s, f"inport {in_port}").startswith("OK")
            rs = bob_cmd(s, "start", timeout=20.0)
            assert rs.startswith("OK"), f"start failed: {rs}"
            wait_dest_ready(ctx.local_console, b32, ctx.timeout, require_published=True)

            parts = []
            if ctx.local_primary_b32:
                last = ""
                for _ in range(3):
                    last = bob_cmd(s, f"ping {ctx.local_primary_b32}", timeout=15.0)
                    if last.startswith("OK pong"):
                        break
                    time.sleep(1.0)
                assert last.startswith("OK pong"), f"local ping failed: {last}"
                parts.append(f"local=({last})")

            if ctx.remote_primary_b32:
                last = ""
                for _ in range(3):
                    last = bob_cmd(s, f"ping {ctx.remote_primary_b32}", timeout=15.0)
                    if last.startswith("OK pong"):
                        break
                    time.sleep(1.0)
                assert last.startswith("OK pong"), f"remote ping failed: {last}"
                parts.append(f"remote=({last})")
            return "; ".join(parts)
        finally:
            bob_close_tunnel(s)

    def test_in_out_e2e_stream() -> str:
        e1_port, _, stop_e1 = start_local_echo_server(strip_first_line=False)
        e2_port, e2_lines, stop_e2 = start_local_echo_server(strip_first_line=True)
        in_port = pick_free_tcp_port()
        srv_q = srv_nq = cli = None
        try:
            # Quiet server tunnel
            srv_q = bob_connect(ctx.bob_addr)
            assert bob_cmd(srv_q, f"setnick {unique_id('bob-sq')}").startswith("OK")
            assert bob_cmd(srv_q, "newkeys").startswith("OK")
            sq_b32 = i2p_b64_to_b32(bob_cmd(srv_q, "getdest")[3:].strip())
            assert bob_cmd(srv_q, "quiet").startswith("OK")
            assert bob_cmd(srv_q, "outhost 127.0.0.1").startswith("OK")
            assert bob_cmd(srv_q, f"outport {e1_port}").startswith("OK")
            assert bob_cmd(srv_q, "start", timeout=20.0).startswith("OK")

            # Non-quiet server tunnel
            srv_nq = bob_connect(ctx.bob_addr)
            assert bob_cmd(srv_nq, f"setnick {unique_id('bob-snq')}").startswith("OK")
            assert bob_cmd(srv_nq, "newkeys").startswith("OK")
            snq_b32 = i2p_b64_to_b32(bob_cmd(srv_nq, "getdest")[3:].strip())
            assert bob_cmd(srv_nq, "outhost 127.0.0.1").startswith("OK")
            assert bob_cmd(srv_nq, f"outport {e2_port}").startswith("OK")
            assert bob_cmd(srv_nq, "start", timeout=20.0).startswith("OK")

            # Client IN tunnel
            cli = bob_connect(ctx.bob_addr)
            assert bob_cmd(cli, f"setnick {unique_id('bob-in')}").startswith("OK")
            assert bob_cmd(cli, "newkeys").startswith("OK")
            cli_b32 = i2p_b64_to_b32(bob_cmd(cli, "getdest")[3:].strip())
            assert bob_cmd(cli, "inhost 127.0.0.1").startswith("OK")
            assert bob_cmd(cli, f"inport {in_port}").startswith("OK")
            assert bob_cmd(cli, "start", timeout=20.0).startswith("OK")

            wait_dest_ready(ctx.local_console, sq_b32, ctx.timeout, require_published=True)
            wait_dest_ready(ctx.local_console, snq_b32, ctx.timeout, require_published=True)
            wait_dest_ready(ctx.local_console, cli_b32, ctx.timeout, require_published=True)

            # Quiet test
            with socket.create_connection(("127.0.0.1", in_port), timeout=10.0) as tcp:
                tcp.sendall((sq_b32 + "\n").encode("ascii"))
                dt_q = tcp_echo_verify(tcp, 16384, timeout=30.0)

            # Non-quiet test
            with socket.create_connection(("127.0.0.1", in_port), timeout=10.0) as tcp:
                tcp.sendall((snq_b32 + "\n").encode("ascii"))
                dt_nq = tcp_echo_verify(tcp, 8192, timeout=30.0)
            time.sleep(0.3)
            assert e2_lines, "non-quiet BOB OUT did not send peer identity line!"
            got_peer_b32 = i2p_b64_to_b32(e2_lines[0].strip())
            assert got_peer_b32 == cli_b32, f"non-quiet peer mismatch: {got_peer_b32} != {cli_b32}"
            return f"quiet 16KiB={dt_q:.2f}s, non-quiet 8KiB={dt_nq:.2f}s (peer line verified)"
        finally:
            stop_e1()
            stop_e2()
            bob_close_tunnel(cli)
            bob_close_tunnel(srv_nq)
            bob_close_tunnel(srv_q)

    ctx.run_test("bob", "banner_help_errors", test_banner_help_errors)
    ctx.run_test("bob", "lifecycle_keys_list_status", test_lifecycle_keys_list_status)
    ctx.run_test("bob", "lookup_local_and_remote", test_lookup_local_and_remote)
    ctx.run_test("bob", "ping_local_and_remote", test_ping_local_and_remote)
    ctx.run_test("bob", "in_out_e2e_stream", test_in_out_e2e_stream)


# ---------------------------------------------------------------------------
# Group 3: SOCKS5 / SOCKS4a / UDP ASSOCIATE
# ---------------------------------------------------------------------------

def run_socks_suite(ctx: Context) -> None:
    def test_auth_and_error_codes() -> str:
        s, m = socks5_handshake(ctx.socks_addr, b"\x00")
        assert m == 0x00
        s.close()

        s, m = socks5_handshake(ctx.socks_addr, b"\x02", user_pass=("user", "pass"))
        assert m == 0x02
        s.close()

        s, m = socks5_handshake(ctx.socks_addr, b"\x03")
        assert m == 0xFF
        s.close()

        s, m = socks5_handshake(ctx.socks_addr, b"\x00")
        rep, _, _ = socks5_request_ipv4(s, 0x01, "1.2.3.4", 80)
        s.close()
        assert rep == 0x08, f"expected ADDR_UNSUP (8) for IPv4, got {rep}"

        s, m = socks5_handshake(ctx.socks_addr, b"\x00")
        rep, _, _ = socks5_request_ipv6(s, 0x01, "::1", 80)
        s.close()
        assert rep == 0x08, f"expected ADDR_UNSUP (8) for IPv6, got {rep}"

        s, m = socks5_handshake(ctx.socks_addr, b"\x00")
        rep, _, _ = socks5_request_domain(s, 0x02, "example.i2p", 80)
        s.close()
        assert rep == 0x07, f"expected CMD_UNSUP (7) for BIND, got {rep}"

        s, m = socks5_handshake(ctx.socks_addr, b"\x00")
        rep, _, _ = socks5_request_domain(s, 0x01, "nonexistent-socks-xyz.i2p", 80, timeout=20.0)
        s.close()
        assert rep != 0x00, f"expected error for nonexistent host, got REP=0"
        return f"auth(00/02/FF)=ok, ipv4=8, ipv6=8, BIND=7, unknown={rep}"

    def test_connect_sam_bob_and_socks4a() -> str:
        e_sam_port, _, stop_e_sam = start_local_echo_server()
        e_bob_port, _, stop_e_bob = start_local_echo_server()
        sam_ctl = fwd_sock = bob_srv = None
        try:
            # SAM FORWARD echo service
            sam_id = unique_id("s5-sam")
            sam_ctl, _, sam_pub = sam_create_session(ctx.sam_addr, sam_id)
            sam_b32 = i2p_b64_to_b32(sam_pub)
            fwd_sock, hf = sam_connect(ctx.sam_addr)
            assert "RESULT=OK" in hf
            fwd_sock.sendall(
                f"STREAM FORWARD ID={sam_id} PORT={e_sam_port} HOST=127.0.0.1 SILENT=true\n".encode("ascii")
            )
            assert "RESULT=OK" in recv_line(fwd_sock, timeout=10.0)

            # BOB quiet OUT echo service
            bob_srv = bob_connect(ctx.bob_addr)
            assert bob_cmd(bob_srv, f"setnick {unique_id('s5-bob')}").startswith("OK")
            assert bob_cmd(bob_srv, "newkeys").startswith("OK")
            bob_b32 = i2p_b64_to_b32(bob_cmd(bob_srv, "getdest")[3:].strip())
            assert bob_cmd(bob_srv, "quiet").startswith("OK")
            assert bob_cmd(bob_srv, "outhost 127.0.0.1").startswith("OK")
            assert bob_cmd(bob_srv, f"outport {e_bob_port}").startswith("OK")
            assert bob_cmd(bob_srv, "start", timeout=20.0).startswith("OK")

            wait_dest_ready(ctx.local_console, sam_b32, ctx.timeout, require_published=True)
            wait_dest_ready(ctx.local_console, bob_b32, ctx.timeout, require_published=True)

            # SOCKS5 -> SAM (32 KiB)
            s1, _ = socks5_handshake(ctx.socks_addr, b"\x00")
            try:
                rep, bnd_ip, bnd_port = socks5_request_domain(s1, 0x01, sam_b32, 80, timeout=ctx.timeout)
                assert rep == 0x00, f"SOCKS5->SAM failed: REP={rep}"
                assert (bnd_ip, bnd_port) == ("0.0.0.0", 0), (
                    f"expected six-zero BND addr, got {bnd_ip}:{bnd_port}"
                )
                dt_sam = tcp_echo_verify(s1, 32768, timeout=30.0)
            finally:
                s1.close()

            # SOCKS5 -> BOB (16 KiB)
            s2, _ = socks5_handshake(ctx.socks_addr, b"\x00")
            try:
                rep, bnd_ip, bnd_port = socks5_request_domain(s2, 0x01, bob_b32, 80, timeout=ctx.timeout)
                assert rep == 0x00, f"SOCKS5->BOB failed: REP={rep}"
                dt_bob = tcp_echo_verify(s2, 16384, timeout=30.0)
            finally:
                s2.close()

            # SOCKS4a -> SAM (8 KiB)
            with socket.create_connection(ctx.socks_addr, timeout=10.0) as s4:
                req4 = (
                    b"\x04\x01"
                    + struct.pack("!H", 80)
                    + b"\x00\x00\x00\x01"
                    + b"\x00"
                    + sam_b32.encode("ascii")
                    + b"\x00"
                )
                s4.sendall(req4)
                r4 = recv_exact(s4, 8, timeout=ctx.timeout)
                assert r4[1] == 90, f"SOCKS4a rejected: {r4!r}"
                dt_4a = tcp_echo_verify(s4, 8192, timeout=30.0)

            return f"s5->sam 32KiB={dt_sam:.2f}s (BND=0.0.0.0:0), s5->bob 16KiB={dt_bob:.2f}s, s4a 8KiB={dt_4a:.2f}s"
        finally:
            stop_e_sam()
            stop_e_bob()
            bob_close_tunnel(bob_srv)
            for sock in (fwd_sock, sam_ctl):
                if sock:
                    try:
                        sock.close()
                    except Exception:
                        pass

    def test_connect_remote_instance() -> str:
        if not ctx.remote_primary_b32:
            raise SkipTest("remote console unreachable / no primary destination")
        s, _ = socks5_handshake(ctx.socks_addr, b"\x00")
        try:
            t0 = time.monotonic()
            rep, bnd_ip, bnd_port = socks5_request_domain(
                s, 0x01, ctx.remote_primary_b32, 80, timeout=ctx.timeout
            )
            dt = time.monotonic() - t0
            assert rep == 0x00, f"SOCKS5->remote failed: REP={rep}"
            return f"connected to remote {ctx.remote_primary_b32[:12]}... in {dt:.2f}s (BND={bnd_ip}:{bnd_port})"
        finally:
            s.close()

    def test_udp_associate_e2e() -> str:
        dg_id = unique_id("s5-udp-srv")
        dg_sock = ctl_sock = udp_sock = None
        stop_ev = threading.Event()
        try:
            dg_sock, _, dg_pub = sam_create_session(ctx.sam_addr, dg_id, style="DATAGRAM")
            dg_b32 = i2p_b64_to_b32(dg_pub)
            wait_dest_ready(ctx.local_console, dg_b32, ctx.timeout, require_published=True)

            # Echo responder on SAM DATAGRAM
            responder_err: list[Exception] = []
            received_count = [0]
            received_senders: list[str] = []

            def responder() -> None:
                while not stop_ev.is_set():
                    try:
                        line = recv_line(dg_sock, timeout=1.0)
                    except (socket.timeout, TimeoutError):
                        continue
                    except Exception as e:
                        if not stop_ev.is_set():
                            responder_err.append(e)
                        break
                    if not line.startswith("DATAGRAM RECEIVED "):
                        continue
                    try:
                        kv = parse_kv(line)
                        sz = int(kv.get("SIZE", "0"))
                        data = recv_exact(dg_sock, sz, timeout=5.0)
                        sender = kv["DESTINATION"]
                        received_count[0] += 1
                        received_senders.append(f"len={len(i2p_b64_decode(sender))}B")
                        fp = int(kv.get("FROM_PORT", "0"))
                        tp = int(kv.get("TO_PORT", "0"))
                        reply = (
                            f"DATAGRAM SEND DESTINATION={sender} SIZE={len(data)} "
                            f"FROM_PORT={tp} TO_PORT={fp}\n"
                        ).encode("ascii") + data
                        dg_sock.sendall(reply)
                    except Exception as e:
                        responder_err.append(e)
                        break

            th = threading.Thread(target=responder, daemon=True)
            th.start()

            ctl_sock, _ = socks5_handshake(ctx.socks_addr, b"\x00")
            rep, bnd_ip, bnd_port = socks5_request_ipv4(ctl_sock, 0x03, "0.0.0.0", 0, timeout=15.0)
            assert rep == 0x00 and bnd_port > 0, f"UDP ASSOCIATE failed: REP={rep} {bnd_ip}:{bnd_port}"
            relay_ip = "127.0.0.1" if bnd_ip in ("0.0.0.0", "") else bnd_ip

            udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            udp_sock.bind(("127.0.0.1", 0))
            udp_sock.settimeout(8.0)

            dst_b = dg_b32.encode("ascii")
            dst_port = 9999
            payload = b"socks5-udp-ping-" + os.urandom(64)
            pkt = bytes([0x00, 0x00, 0x00, 0x03, len(dst_b)]) + dst_b + struct.pack("!H", dst_port) + payload

            for attempt in range(1, 5):
                udp_sock.sendto(pkt, (relay_ip, bnd_port))
                try:
                    resp, _ = udp_sock.recvfrom(65535)
                    assert resp[:4] == b"\x00\x00\x00\x03", f"bad UDP reply header: {resp[:10]!r}"
                    ln = resp[4]
                    r_host = resp[5 : 5 + ln].decode("ascii", errors="replace")
                    r_port = struct.unpack("!H", resp[5 + ln : 7 + ln])[0]
                    r_data = resp[7 + ln :]
                    assert r_host == dg_b32, f"reply host mismatch: {r_host} != {dg_b32}"
                    assert r_port == dst_port, f"reply port mismatch: {r_port} != {dst_port}"
                    assert r_data == payload, "UDP echo payload mismatch"
                    return f"relay={relay_ip}:{bnd_port}, ok on attempt {attempt} ({len(r_data)}B)"
                except socket.timeout:
                    if attempt == 4:
                        raise TimeoutError(
                            f"No UDP reply after 4 attempts (relay={relay_ip}:{bnd_port}, "
                            f"srv_rx={received_count[0]}, senders={received_senders}, resp_err={responder_err})"
                        )
                    time.sleep(1.5)
            raise RuntimeError("unreachable")
        finally:
            stop_ev.set()
            for sock in (udp_sock, ctl_sock, dg_sock):
                if sock:
                    try:
                        sock.close()
                    except Exception:
                        pass

    def test_udp_associate_remote() -> str:
        if not ctx.remote_primary_b32:
            raise SkipTest("remote console unreachable / no primary destination")

        def dest_remote_clients(console: str, name: str) -> Optional[int]:
            data = api_get(console, "/api/destinations")
            for d in data.get("destinations", []):
                if d.get("name") == name:
                    return int(d.get("remote_clients", 0))
            return None

        local_before = dest_remote_clients(ctx.local_console, "socks-proxy")
        remote_before = dest_remote_clients(ctx.remote_console, "primary")
        local_logs_before = api_get(ctx.local_console, "/api/logs").get("total_recorded", 0)
        remote_logs_before = api_get(ctx.remote_console, "/api/logs").get("total_recorded", 0)

        ctl_sock = udp_sock = None
        try:
            ctl_sock, _ = socks5_handshake(ctx.socks_addr, b"\x00")
            rep, bnd_ip, bnd_port = socks5_request_ipv4(ctl_sock, 0x03, "0.0.0.0", 0, timeout=15.0)
            assert rep == 0x00 and bnd_port > 0, (
                f"UDP ASSOCIATE failed: REP={rep} {bnd_ip}:{bnd_port}"
            )
            relay_ip = "127.0.0.1" if bnd_ip in ("0.0.0.0", "") else bnd_ip

            udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            udp_sock.bind(("127.0.0.1", 0))
            dst_b = ctx.remote_primary_b32.encode("ascii")
            for seq in range(3):
                payload = f"socks5-udp-remote-{seq}-".encode("ascii") + os.urandom(32)
                pkt = (
                    bytes([0x00, 0x00, 0x00, 0x03, len(dst_b)])
                    + dst_b
                    + struct.pack("!H", 9999)
                    + payload
                )
                udp_sock.sendto(pkt, (relay_ip, bnd_port))
                time.sleep(1.5)

            local_after = local_before
            remote_after = remote_before
            deadline = time.monotonic() + 20.0
            while time.monotonic() < deadline:
                local_after = dest_remote_clients(ctx.local_console, "socks-proxy")
                remote_after = dest_remote_clients(ctx.remote_console, "primary")
                if (
                    local_before is not None
                    and local_after is not None
                    and local_after > local_before
                    and remote_before is not None
                    and remote_after is not None
                    and remote_after > remote_before
                ):
                    break
                time.sleep(1.0)

            local_logs_after = api_get(ctx.local_console, "/api/logs")
            remote_logs_after = api_get(ctx.remote_console, "/api/logs")
            l_new = local_logs_after.get("total_recorded", 0) - local_logs_before
            r_new = remote_logs_after.get("total_recorded", 0) - remote_logs_before
            return (
                f"sent 3 V3 datagrams via {relay_ip}:{bnd_port} to {ctx.remote_primary_b32[:12]}...; "
                f"socks-proxy remote_clients {local_before}->{local_after}, "
                f"remote primary remote_clients {remote_before}->{remote_after}, "
                f"new_logs local={l_new} remote={r_new}"
            )
        finally:
            for sock in (udp_sock, ctl_sock):
                if sock:
                    try:
                        sock.close()
                    except Exception:
                        pass

    ctx.run_test("socks", "auth_and_error_codes", test_auth_and_error_codes)
    ctx.run_test("socks", "connect_sam_bob_and_socks4a", test_connect_sam_bob_and_socks4a)
    ctx.run_test("socks", "connect_remote_instance", test_connect_remote_instance)
    ctx.run_test("socks", "udp_associate_e2e", test_udp_associate_e2e)
    ctx.run_test("socks", "udp_associate_remote", test_udp_associate_remote)


# ---------------------------------------------------------------------------
# Group 4: Cross-Bridge Interop (SAM <-> BOB)
# ---------------------------------------------------------------------------

def run_interop_suite(ctx: Context) -> None:
    def test_sam_to_bob() -> str:
        echo_port, _, stop_echo = start_local_echo_server()
        bob_srv = sam_cli = con_sock = None
        try:
            bob_srv = bob_connect(ctx.bob_addr)
            assert bob_cmd(bob_srv, f"setnick {unique_id('ix-bob-s')}").startswith("OK")
            assert bob_cmd(bob_srv, "newkeys").startswith("OK")
            bob_b32 = i2p_b64_to_b32(bob_cmd(bob_srv, "getdest")[3:].strip())
            assert bob_cmd(bob_srv, "quiet").startswith("OK")
            assert bob_cmd(bob_srv, "outhost 127.0.0.1").startswith("OK")
            assert bob_cmd(bob_srv, f"outport {echo_port}").startswith("OK")
            assert bob_cmd(bob_srv, "start", timeout=20.0).startswith("OK")

            sam_id = unique_id("ix-sam-c")
            sam_cli, _, sam_pub = sam_create_session(
                ctx.sam_addr,
                sam_id,
                extra="inbound.quantity=2 outbound.quantity=2 i2cp.dontPublishLeaseSet=true",
            )
            sam_b32 = i2p_b64_to_b32(sam_pub)

            wait_dest_ready(ctx.local_console, bob_b32, ctx.timeout, require_published=True)
            wait_dest_ready(ctx.local_console, sam_b32, ctx.timeout, require_published=False)

            con_sock, rep = sam_stream_connect(ctx.sam_addr, sam_id, bob_b32, silent=False, timeout=ctx.timeout)
            assert "RESULT=OK" in rep, f"SAM->BOB CONNECT failed: {rep}"
            dt = tcp_echo_verify(con_sock, 16384, timeout=30.0)
            return f"SAM->BOB 16KiB echo={dt:.2f}s"
        finally:
            stop_echo()
            bob_close_tunnel(bob_srv)
            for sock in (con_sock, sam_cli):
                if sock:
                    try:
                        sock.close()
                    except Exception:
                        pass

    def test_bob_to_sam() -> str:
        in_port = pick_free_tcp_port()
        sam_srv = bob_cli = acc_sock = None
        try:
            sam_id = unique_id("ix-sam-s")
            sam_srv, _, sam_pub = sam_create_session(ctx.sam_addr, sam_id)
            sam_b32 = i2p_b64_to_b32(sam_pub)

            bob_cli = bob_connect(ctx.bob_addr)
            assert bob_cmd(bob_cli, f"setnick {unique_id('ix-bob-c')}").startswith("OK")
            assert bob_cmd(bob_cli, "newkeys").startswith("OK")
            bob_b32 = i2p_b64_to_b32(bob_cmd(bob_cli, "getdest")[3:].strip())
            assert bob_cmd(bob_cli, "inhost 127.0.0.1").startswith("OK")
            assert bob_cmd(bob_cli, f"inport {in_port}").startswith("OK")
            assert bob_cmd(bob_cli, "start", timeout=20.0).startswith("OK")

            wait_dest_ready(ctx.local_console, sam_b32, ctx.timeout, require_published=True)
            wait_dest_ready(ctx.local_console, bob_b32, ctx.timeout, require_published=True)

            acc_res: dict = {}

            def accept_echo() -> None:
                try:
                    sock, rep = sam_stream_accept(ctx.sam_addr, sam_id, silent=False, timeout=ctx.timeout)
                    acc_res["sock"] = sock
                    acc_res["reply"] = rep
                    if "RESULT=OK" not in rep:
                        return
                    peer_line = recv_line(sock, timeout=ctx.timeout)
                    acc_res["peer_line"] = peer_line
                    data = recv_exact(sock, 16384, timeout=30.0)
                    sock.sendall(data)
                except Exception as e:
                    acc_res["error"] = e

            th = threading.Thread(target=accept_echo, daemon=True)
            th.start()
            time.sleep(0.4)

            with socket.create_connection(("127.0.0.1", in_port), timeout=10.0) as tcp:
                tcp.sendall((sam_b32 + "\n").encode("ascii"))
                dt = tcp_echo_verify(tcp, 16384, timeout=30.0)
            th.join(timeout=15.0)
            acc_sock = acc_res.get("sock")
            if "error" in acc_res:
                raise acc_res["error"]
            assert "RESULT=OK" in acc_res.get("reply", ""), f"SAM ACCEPT failed: {acc_res.get('reply')}"
            return f"BOB->SAM 16KiB echo={dt:.2f}s"
        finally:
            bob_close_tunnel(bob_cli)
            for sock in (acc_sock, sam_srv):
                if sock:
                    try:
                        sock.close()
                    except Exception:
                        pass

    ctx.run_test("interop", "sam_to_bob", test_sam_to_bob)
    ctx.run_test("interop", "bob_to_sam", test_bob_to_sam)


def main() -> int:
    ap = argparse.ArgumentParser(description="Live E2E tests for SAM v3, BOB, and SOCKS5")
    ap.add_argument("--local-console", default="http://127.0.0.1:7650")
    ap.add_argument("--remote-console", default="http://127.0.0.1:8888")
    ap.add_argument("--sam", default="127.0.0.1:7656")
    ap.add_argument("--bob", default="127.0.0.1:2827")
    ap.add_argument("--socks", default="127.0.0.1:4447")
    ap.add_argument("--only", default="sam,bob,socks,interop")
    ap.add_argument("--timeout", type=float, default=45.0)
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args()

    selected = {x.strip().lower() for x in args.only.split(",") if x.strip()}
    ctx = Context(args)
    ctx.discover()
    print(f"Local primary : {ctx.local_primary_b32}")
    print(f"Remote primary: {ctx.remote_primary_b32}")
    print(f"Running suites: {sorted(selected)}\n", flush=True)

    if "sam" in selected:
        run_sam_suite(ctx)
    if "bob" in selected:
        run_bob_suite(ctx)
    if "socks" in selected:
        run_socks_suite(ctx)
    if "interop" in selected:
        run_interop_suite(ctx)

    passed = sum(1 for r in ctx.results if r.status == "PASS")
    failed = sum(1 for r in ctx.results if r.status == "FAIL")
    skipped = sum(1 for r in ctx.results if r.status == "SKIP")
    print(f"\n=== SUMMARY: {passed} PASS, {failed} FAIL, {skipped} SKIP ===")
    if failed:
        for r in ctx.results:
            if r.status == "FAIL":
                print(f"  FAIL {r.group}/{r.name}: {r.detail}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
