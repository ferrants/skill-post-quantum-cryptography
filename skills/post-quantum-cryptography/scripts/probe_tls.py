#!/usr/bin/env python3
"""Read-only TLS prober: does an endpoint negotiate post-quantum key exchange?

For every target it runs two handshakes with `openssl s_client` (OpenSSL 3.5+):

  1. DEFAULT  - the client offers OpenSSL's default groups. Shows what one
                modern client negotiates with this server today.
  2. FORCED   - the client offers ONLY the PQ group(s) under test (default
                X25519MLKEM768). PASS requires a completed TLS 1.3 handshake
                whose negotiated group is one of the requested PQ groups. A
                TLS 1.2 fallback (which can still succeed with RSA key
                transport) is a FAIL, not a PASS.

`--groups` only accepts post-quantum groups, so a classical group can never
produce a PASS. Pre-standard Kyber groups are rejected (they are migration
targets, not passes).

It also reports authentication, which PQ key exchange does not change:
  * cert sig   - the signature algorithm on the server's leaf certificate
  * cert key   - the leaf certificate's public-key algorithm
  * handshake  - the signature scheme used in the handshake (CertificateVerify)
  * verify     - OpenSSL's chain verification result (informational; this tool
                 is about key exchange, not trust)

A PASS is a key-exchange GROUP check only. It is not a CNSA 2.0 / FIPS
compliance result: those profiles also constrain cipher suites, signatures,
certificates and validated modules.

Nothing is sent after the handshake. No credentials are used.

Usage:
  probe_tls.py example.com api.example.com:8443 db.example.com:5432:postgres
  probe_tls.py --file hosts.txt --json
  probe_tls.py --groups MLKEM1024 vpn.example.mil            # group check only
  probe_tls.py --openssl /opt/homebrew/opt/openssl@3/bin/openssl example.com

Target forms: host | host:port | host:port:starttls | [ipv6]:port | https://host/path
STARTTLS protocols are whatever your openssl supports (postgres, smtp, imap,
pop3, ftp, xmpp, ldap, mysql, ...). Port 5432 defaults to postgres, 25/587 to
smtp, 143 to imap, 110 to pop3, 21 to ftp.

Exit codes: 0 = every target PASSED forced PQ, 1 = at least one FAIL/ERROR/
            invalid target, 2 = setup problem (no OpenSSL >= 3.5, no targets,
            unreadable --file, non-PQ --groups).

Derived from probe_tls.py in github.com/0xburn/post-quantum-pqc-audit-skill
(MIT License, Copyright (c) 2026 0xburn). Changes: TLS 1.2 fallback is a FAIL,
negotiated group must be a requested PQ group, STARTTLS/IPv6/SNI handling,
certificate and handshake signature reporting, target sanitising, JSON output.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

DEFAULT_STARTTLS = {5432: "postgres", 25: "smtp", 587: "smtp", 143: "imap", 110: "pop3", 21: "ftp"}
# Standardized (FIPS 203-based) TLS groups that count as post-quantum.
PQ_GROUPS = {"x25519mlkem768", "secp256r1mlkem768", "secp384r1mlkem1024",
             "mlkem512", "mlkem768", "mlkem1024"}
PRESTANDARD = re.compile(r"kyber", re.IGNORECASE)


class TargetError(ValueError):
    pass


def openssl_version(binary: str) -> tuple[int, int, int, str] | None:
    try:
        out = subprocess.check_output([binary, "version"], text=True, stderr=subprocess.STDOUT, timeout=10).strip()
    except Exception:
        return None
    m = re.search(r"OpenSSL\s+(\d+)\.(\d+)\.(\d+)", out)
    if not m:
        return None  # LibreSSL / BoringSSL bssl etc. are not supported by this parser
    return int(m.group(1)), int(m.group(2)), int(m.group(3)), out


def find_modern_openssl(explicit: str | None) -> tuple[str, str]:
    candidates = [
        explicit,
        os.environ.get("PQC_OPENSSL"),
        shutil.which("openssl"),
        "/opt/homebrew/opt/openssl@3/bin/openssl",
        "/opt/homebrew/bin/openssl",
        "/usr/local/opt/openssl@3/bin/openssl",
        "/usr/local/bin/openssl",
        "/usr/local/ssl/bin/openssl",
        "/opt/openssl/bin/openssl",
    ]
    seen: list[str] = []
    for cand in candidates:
        if not cand or cand in seen or not Path(cand).exists():
            continue
        seen.append(cand)
        v = openssl_version(cand)
        if v and (v[0], v[1]) >= (3, 5):
            return cand, v[3]
    found = ", ".join(f"{c} ({(openssl_version(c) or (0, 0, 0, '?'))[3]})" for c in seen) or "none"
    here = Path(__file__).resolve().parent
    raise RuntimeError(
        "No OpenSSL >= 3.5.0 binary found (found: " + found + ").\n"
        "  macOS:  brew install openssl@3   then pass --openssl $(brew --prefix openssl@3)/bin/openssl\n"
        "  Linux:  use a distro with OpenSSL 3.5+ (Debian 13, Ubuntu 26.04, Fedora, Alpine) or Docker:\n"
        f"          docker run --rm -v \"{here}\":/w:ro alpine:latest sh -c "
        "'apk add -q openssl python3 && python3 /w/probe_tls.py example.com'"
    )


def parse_target(raw: str) -> tuple[str, int, str | None]:
    """Return (host, port, starttls). Strips scheme, userinfo, path and query."""
    s = raw.strip()
    s = re.sub(r"^[a-z][a-z0-9+.-]*://", "", s, flags=re.IGNORECASE)
    s = re.split(r"[/?#]", s, maxsplit=1)[0]
    if "@" in s:
        s = s.rsplit("@", 1)[1]  # never keep userinfo (may contain credentials)
    if not s:
        raise TargetError("empty target")
    if s.startswith("["):  # [ipv6]:port[:starttls]
        host, sep, rest = s[1:].partition("]")
        if not sep:
            raise TargetError("unterminated [ipv6] literal")
        if rest and not rest.startswith(":"):
            raise TargetError(f"unexpected text after ]: {rest!r}")
        parts = [host] + (rest[1:].split(":") if rest else [])
    elif s.count(":") >= 2 and _is_ip(s):  # bare IPv6 without port
        parts = [s]
    else:
        parts = s.split(":")
    if len(parts) > 3:
        raise TargetError("expected host[:port[:starttls]] (bracket IPv6 literals: [::1]:443)")
    host = parts[0]
    if not host or not re.fullmatch(r"[A-Za-z0-9._:%-]+", host):
        raise TargetError(f"invalid host {host!r}")
    port = 443
    if len(parts) >= 2 and parts[1]:
        if not (parts[1].isascii() and parts[1].isdigit()) or not 0 < int(parts[1]) < 65536:
            raise TargetError(f"invalid port {parts[1]!r}")
        port = int(parts[1])
    starttls = parts[2] if len(parts) >= 3 and parts[2] else DEFAULT_STARTTLS.get(port)
    if starttls and not re.fullmatch(r"[a-z0-9-]+", starttls):
        raise TargetError(f"invalid starttls protocol {starttls!r}")
    return host, port, starttls


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def leaf_cert_info(openssl_bin: str, out: str) -> dict:
    m = re.search(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", out, re.DOTALL)
    if not m:
        return {}
    try:
        r = subprocess.run([openssl_bin, "x509", "-noout", "-text"], input=m.group(0).encode(),
                           capture_output=True, timeout=10)
        text = r.stdout.decode("utf-8", "replace")
    except Exception:
        return {}
    sig = re.search(r"(?m)^\s*Signature Algorithm:\s*(\S+)", text)
    key = re.search(r"(?m)^\s*Public Key Algorithm:\s*(\S+)", text)
    return {"cert_sig": sig.group(1) if sig else None, "cert_key": key.group(1) if key else None}


def handshake(openssl_bin: str, host: str, port: int, starttls: str | None, groups: str | None, timeout: int) -> dict:
    connect = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    cmd = [openssl_bin, "s_client", "-connect", connect]
    if not _is_ip(host):  # SNI only for hostnames, never for IP literals
        cmd += ["-servername", host]
    if starttls:
        cmd += ["-starttls", starttls]
    if groups:
        cmd += ["-groups", groups]
    try:
        r = subprocess.run(cmd, input=b"", capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": "timeout"}
    except OSError as exc:
        return {"ok": False, "error": f"cannot run openssl: {exc}"}
    out = (r.stdout + r.stderr).decode("utf-8", "replace")

    def grab(pattern: str) -> str | None:
        m = re.search(pattern, out, re.MULTILINE)
        return m.group(1).strip() if m else None

    new = re.search(r"^New, (\S+), Cipher is (\S+)", out, re.MULTILINE)
    cipher = new.group(2) if new and new.group(2) != "(NONE)" else None
    # negotiated version is the separate "Protocol:" line (the "New, ..." version is the cipher's)
    proto = grab(r"^\s*Protocol\s*:\s*(TLSv\S+|SSLv\S+)")
    ok = bool(proto and cipher and r.returncode == 0)
    group = grab(r"^Negotiated TLS1\.3 group:\s*(\S+)") or grab(r"^(?:Server|Peer) Temp Key:\s*([^,\n]+)")
    res = {"ok": ok, "proto": proto, "cipher": cipher, "group": group if ok else None,
           "handshake_sig": grab(r"^Peer signature type:\s*(\S+)") if ok else None,
           "verify": grab(r"^Verify return code:\s*(.+)$") if ok else None}
    if ok:
        res.update(leaf_cert_info(openssl_bin, out))
    else:
        err = (grab(r"^.*?:error:[^:]*:[^:]*:[^:]*:([^:\n]+)")
               or grab(r"^(.*(?:refused|unreachable|resolve|No route|Name or service|timed out).*)$"))
        res["error"] = err or f"handshake did not complete (openssl exit {r.returncode})"
    return res


def is_pq(name: str | None) -> bool:
    return bool(name) and name.lower() in PQ_GROUPS


def classify_alg(alg: str | None) -> str:
    if not alg:
        return "-"
    s = alg.lower()
    if any(k in s for k in ("mldsa", "ml-dsa", "slh", "sphincs", "falcon", "fn-dsa")):
        return f"{alg} (PQ)"
    return f"{alg} (classical)"


def main() -> int:
    ap = argparse.ArgumentParser(description="Probe endpoints for TLS 1.3 post-quantum (ML-KEM) key exchange.",
                                 formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__.split("Usage:")[1])
    ap.add_argument("targets", nargs="*", help="host | host:port | host:port:starttls")
    ap.add_argument("--file", help="newline-delimited targets; '#' comments allowed")
    ap.add_argument("--openssl", help="path to OpenSSL >= 3.5 (or set PQC_OPENSSL)")
    ap.add_argument("--groups", default="X25519MLKEM768",
                    help="colon-separated PQ groups for the forced probe (default X25519MLKEM768). Allowed: "
                         "X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM512/768/1024")
    ap.add_argument("--timeout", type=int, default=10, help="seconds per handshake (default 10)")
    ap.add_argument("--json", action="store_true", help="emit JSON instead of a markdown table")
    args = ap.parse_args()

    if args.timeout <= 0:
        print("ERROR: --timeout must be positive", file=sys.stderr)
        return 2
    requested = [g for g in args.groups.split(":") if g]
    bad = [g for g in requested if not is_pq(g)]
    if not requested or bad:
        why = " (pre-standard Kyber groups are not accepted)" if any(PRESTANDARD.search(b) for b in bad) else ""
        print(f"ERROR: --groups must list only post-quantum groups; not PQ: {', '.join(bad) or '(empty)'}{why}",
              file=sys.stderr)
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

    try:
        openssl_bin, version = find_modern_openssl(args.openssl)
    except RuntimeError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    results = []
    for raw in targets:
        try:
            host, port, starttls = parse_target(raw)
        except TargetError as exc:
            results.append({"target": "<invalid>", "error": str(exc), "pq_pass": False, "default": {}, "forced": {}})
            continue
        label = (f"[{host}]" if ":" in host else host) + f":{port}" + (f" ({starttls})" if starttls else "")
        default = handshake(openssl_bin, host, port, starttls, None, args.timeout)
        forced = handshake(openssl_bin, host, port, starttls, ":".join(requested), args.timeout)
        group = forced.get("group") or ""
        passed = bool(forced["ok"] and forced.get("proto") == "TLSv1.3" and group.lower() in {g.lower() for g in requested})
        if forced["ok"] and not passed:
            forced["error"] = f"fell back to {forced.get('proto')} / {group or 'no group'}"
        results.append({"target": label, "host": host, "port": port, "starttls": starttls,
                        "default": default, "forced": forced, "pq_pass": passed,
                        "default_is_pq": bool(default.get("ok") and is_pq(default.get("group"))),
                        "default_is_prestandard": bool(default.get("group") and PRESTANDARD.search(default["group"]))})

    if args.json:
        print(json.dumps({"openssl": version, "forced_groups": requested, "results": results}, indent=2))
    else:
        print(f"OpenSSL: {openssl_bin} ({version})")
        print(f"Forced PQ groups: {':'.join(requested)}  (key-exchange group check only, not a compliance result)\n")
        print("| Target | Default proto | Default group | Forced PQ | Cert sig / key | Handshake sig | Notes |")
        print("|---|---|---|---|---|---|---|")
        for r in results:
            if "host" not in r:
                print(f"| `<invalid>` | - | - | **ERROR** | - | - | {r['error']} |")
                continue
            d, f = r["default"], r["forced"]
            info = d if d.get("ok") else f
            dgroup = d.get("group") or ("-" if d.get("ok") else "ERROR")
            notes = []
            if not d.get("ok"):
                notes.append(f"default: {d.get('error')}")
            if not r["pq_pass"]:
                notes.append(f"forced: {f.get('error')}")
            if r["pq_pass"] and not r["default_is_pq"] and d.get("ok"):
                notes.append("PQ supported, but the default handshake negotiated a classical group")
            if r["default_is_prestandard"]:
                notes.append("pre-standard Kyber group negotiated: migrate to ML-KEM")
            if info.get("verify") and not info["verify"].startswith("0 "):
                notes.append(f"cert verify: {info['verify']}")
            cert = f"{classify_alg(info.get('cert_sig'))} / {info.get('cert_key') or '-'}"
            print(f"| `{r['target']}` | {d.get('proto') or '-'} | `{dgroup}` | {'**PASS**' if r['pq_pass'] else '**FAIL**'} | "
                  f"{cert} | {info.get('handshake_sig') or '-'} | {'; '.join(notes) or '-'} |")
        print("\nReminder: this shows what the SERVER accepts. Every client runtime that connects to it "
              "must also offer the PQ group (see check_runtimes.py and the PQ-only test server harness).")

    return 0 if all(r["pq_pass"] for r in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
