#!/usr/bin/env python3
"""Read-only SSH prober: which key-exchange algorithms does a server offer?

Opens a TCP connection, exchanges version banners, reads the server's
SSH_MSG_KEXINIT (sent in the clear before any key exchange) and disconnects.
No authentication is attempted and no key exchange is completed, so it needs no
credentials and works no matter how old the local ssh client is.

What it reports per host:
  * the server banner (software version)
  * post-quantum hybrid KEX offered (mlkem768x25519-sha256,
    sntrup761x25519-sha512[@openssh.com], mlkem*nistp*)
  * whether a PQ hybrid is the server's FIRST preference (OpenSSH picks the
    first CLIENT algorithm the server also supports, so this is informative,
    not decisive)
  * host-key / signature algorithms (all classical today; noted, not failed)

Usage:
  probe_ssh.py github.com bastion.example.com:2222
  probe_ssh.py --file ssh_hosts.txt --json

This reports what the server OFFERS to an unauthenticated client; it does not
prove what a particular client negotiates (that depends on the client's own
KexAlgorithms - check with `ssh -G host | grep kexalgorithms`).

Exit codes: 0 = every host offers a PQ hybrid KEX, 1 = at least one does not
            (or errored / invalid target), 2 = no targets, bad args, unreadable --file.
"""

from __future__ import annotations

import argparse
import json
import socket
import struct
import sys
import time
from pathlib import Path

PQ_KEX = {
    "mlkem768x25519-sha256": "ML-KEM-768 + X25519 (OpenSSH 9.9+, default in 10.0+)",
    "mlkem768nistp256-sha256": "ML-KEM-768 + P-256",
    "mlkem1024nistp384-sha384": "ML-KEM-1024 + P-384 (CNSA-leaning)",
    "sntrup761x25519-sha512@openssh.com": "Streamlined NTRU Prime + X25519 (OpenSSH 8.5+, default 9.0-9.9)",
    "sntrup761x25519-sha512": "Streamlined NTRU Prime + X25519 (RFC name)",
}
NAME_LISTS = ["kex", "hostkey", "enc_c2s", "enc_s2c", "mac_c2s", "mac_s2c",
              "comp_c2s", "comp_s2c", "lang_c2s", "lang_s2c"]
CLIENT_BANNER = b"SSH-2.0-pqc-probe_1.0\r\n"


class Deadline:
    """One monotonic deadline per host so a slow peer cannot stretch the scan."""

    def __init__(self, seconds: float):
        self.end = time.monotonic() + seconds

    def arm(self, sock: socket.socket) -> None:
        left = self.end - time.monotonic()
        if left <= 0:
            raise TimeoutError("overall deadline exceeded")
        sock.settimeout(left)


def recv_exact(sock: socket.socket, n: int, dl: "Deadline") -> bytes:
    buf = b""
    while len(buf) < n:
        dl.arm(sock)
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connection closed by server")
        buf += chunk
    return buf


def read_banner(sock: socket.socket, dl: "Deadline") -> str:
    # RFC 4253 s4.2: server may send other lines before the "SSH-" line.
    line = b""
    for _ in range(50):
        line = b""
        while not line.endswith(b"\n"):
            dl.arm(sock)
            c = sock.recv(1)
            if not c:
                raise ConnectionError("connection closed before banner")
            line += c
            if len(line) > 1024:
                raise ValueError("banner line too long")
        if line.startswith(b"SSH-"):
            banner = line.decode("utf-8", "replace").strip()
            if not banner.startswith(("SSH-2.0-", "SSH-1.99-")):
                raise ValueError(f"unsupported SSH protocol version in banner {banner[:40]!r}")
            return banner
    raise ValueError("no SSH banner received")


def read_kexinit(sock: socket.socket, dl: "Deadline") -> dict[str, list[str]]:
    for _ in range(5):  # skip SSH_MSG_IGNORE/DEBUG etc. if any precede KEXINIT
        packet_len, pad_len = struct.unpack(">IB", recv_exact(sock, 5, dl))
        # RFC 4253 s6: total length multiple of 8 (cleartext), padding 4..255, sane size
        if not 16 <= packet_len <= 35000 or (packet_len + 4) % 8 != 0:
            raise ValueError(f"malformed packet length {packet_len}")
        if not 4 <= pad_len < packet_len - 1:
            raise ValueError(f"malformed padding length {pad_len}")
        body = recv_exact(sock, packet_len - 1, dl)
        payload = body[: packet_len - 1 - pad_len]
        if payload and payload[0] == 20:  # SSH_MSG_KEXINIT
            break
    else:
        raise ValueError("no KEXINIT received")
    off = 1 + 16  # msg type + cookie
    lists: dict[str, list[str]] = {}
    for name in NAME_LISTS:
        if off + 4 > len(payload):
            raise ValueError("truncated KEXINIT")
        (ln,) = struct.unpack(">I", payload[off: off + 4])
        off += 4
        if off + ln > len(payload):
            raise ValueError(f"KEXINIT name-list {name} overruns packet")
        try:
            raw = payload[off: off + ln].decode("ascii")
        except UnicodeDecodeError:
            raise ValueError(f"KEXINIT name-list {name} is not ASCII")
        off += ln
        names = raw.split(",") if raw else []
        if any(not n or any(c <= " " or c > "~" for c in n) for n in names):
            raise ValueError(f"KEXINIT name-list {name} is malformed")
        lists[name] = names
    if off + 5 != len(payload):  # exactly first_kex_packet_follows (1) + reserved uint32 (4) remain
        raise ValueError("KEXINIT trailer missing or unexpected trailing data")
    if not lists["kex"] or not lists["hostkey"]:
        raise ValueError("KEXINIT has empty kex or host-key list")
    return lists


def parse_target(raw: str) -> tuple[str, int]:
    raw = raw.strip()
    if raw.startswith("ssh://"):
        raw = raw[len("ssh://"):]
    raw = raw.split("/")[0]
    if "@" in raw:
        raw = raw.rsplit("@", 1)[1]  # drop user (and anything credential-like)
    port_s = None
    if raw.startswith("["):
        host, _, rest = raw[1:].partition("]")
        if rest and not rest.startswith(":"):
            raise ValueError(f"unexpected text after ]: {rest!r}")
        port_s = rest[1:] if rest else None
    elif raw.count(":") == 1:
        host, port_s = raw.split(":")
    else:
        host = raw
    if not host or not all(c.isalnum() or c in ".-_:%" for c in host):
        raise ValueError(f"invalid host {host!r}")
    if port_s is None:
        return host, 22
    if not (port_s.isascii() and port_s.isdigit()) or not 0 < int(port_s) < 65536:
        raise ValueError(f"invalid port {port_s!r}")
    return host, int(port_s)


def probe(host: str, port: int, timeout: float) -> dict:
    res: dict = {"host": host, "port": port}
    dl = Deadline(timeout)
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            dl.arm(s)
            s.sendall(CLIENT_BANNER)
            res["banner"] = read_banner(s, dl)
            lists = read_kexinit(s, dl)
    except Exception as exc:
        res["error"] = f"{type(exc).__name__}: {exc}"
        res["pq_offered"] = []
        res["pq_pass"] = False
        return res
    kex = [k for k in lists["kex"] if not k.startswith(("ext-info-", "kex-strict-"))]
    res["kex"] = kex
    res["hostkey"] = lists["hostkey"]
    res["ciphers"] = lists["enc_s2c"]
    res["pq_offered"] = [k for k in kex if k in PQ_KEX]
    res["pq_preferred"] = bool(kex) and kex[0] in PQ_KEX
    res["pq_pass"] = bool(res["pq_offered"])
    res["strict_kex"] = "kex-strict-s-v00@openssh.com" in lists["kex"]  # server-side Terrapin mitigation marker
    return res


def main() -> int:
    ap = argparse.ArgumentParser(description="Probe SSH servers for post-quantum hybrid key exchange.")
    ap.add_argument("targets", nargs="*", help="host | host:port | user@host | [ipv6]:port")
    ap.add_argument("--file", help="newline-delimited targets; '#' comments allowed")
    ap.add_argument("--timeout", type=float, default=8.0, help="overall seconds per host (default 8)")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    if args.timeout <= 0:
        print("ERROR: --timeout must be positive", file=sys.stderr)
        return 2
    targets = list(args.targets)
    if args.file:
        try:
            lines = Path(args.file).read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeDecodeError) as exc:
            print(f"ERROR: cannot read --file: {exc}", file=sys.stderr)
            return 2
        targets += [l.split("#", 1)[0].strip() for l in lines]
        targets = [t for t in targets if t]
    if not targets:
        ap.print_help()
        return 2

    results = []
    for t in targets:
        try:
            host, port = parse_target(t)
        except ValueError as exc:
            results.append({"host": "<invalid>", "port": "-", "error": str(exc), "pq_offered": [], "pq_pass": False})
            continue
        results.append(probe(host, port, args.timeout))
    if args.json:
        print(json.dumps(results, indent=2))
    else:
        print("| Host | Server banner | PQ hybrid KEX offered | PQ first? | Host-key algs | Notes |")
        print("|---|---|---|---|---|---|")
        for r in results:
            if "error" in r:
                print(f"| `{r['host']}:{r['port']}` | - | **ERROR** | - | - | {r['error']} |")
                continue
            pq = ", ".join(f"`{k}`" for k in r["pq_offered"]) or "**none**"
            notes = []
            if not r["pq_pass"]:
                notes.append("classical KEX only - recorded sessions are HNDL-exposed")
            if not r["strict_kex"]:
                notes.append("no OpenSSH strict-KEX marker (Terrapin, CVE-2023-48795); unrelated to PQ, worth checking")
            hk = ", ".join(r["hostkey"][:4]) + (" ..." if len(r["hostkey"]) > 4 else "")
            print(f"| `{r['host']}:{r['port']}` | {r['banner']} | {pq} | "
                  f"{'yes' if r['pq_preferred'] else 'no'} | {hk} | {'; '.join(notes) or '-'} |")
        print("\nNote: host keys/signatures are classical in every mainstream SSH server today; "
              "that is a forgery-at-the-time risk, not a harvest-now-decrypt-later risk.")
    return 0 if all(r["pq_pass"] for r in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
