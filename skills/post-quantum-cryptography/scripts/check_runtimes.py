#!/usr/bin/env python3
"""Inventory the local machine's crypto runtimes and say which can do PQ.

TLS is two-sided: a server that supports X25519MLKEM768 does nothing for a
client runtime that never offers it. Run this on every host or image that
initiates or terminates TLS/SSH (laptops, CI runners, containers, workers,
proxies) to see what each runtime actually links against.

Checks (each skipped silently if the tool is absent):
  openssl CLI, Python ssl + `cryptography`, Node.js, Go, OpenSSH client,
  curl, nginx, Caddy, Java, .NET, age, GnuPG

Usage:
  check_runtimes.py            # markdown table
  check_runtimes.py --json
  check_runtimes.py --python /usr/bin/python3.11 --node ~/.nvm/versions/node/v20.11.0/bin/node

Run it INSIDE a container to audit the image:
  docker run --rm -v "$PWD":/w:ro IMAGE python3 /w/check_runtimes.py

Each row has a SCOPE: "TLS" (outbound/inbound TLS offers a PQ group by default),
"API" (PQ primitives callable from code; says nothing about TLS), "SSH"
(compiled-in KEX support; per-host config can still disable it), "files".
Library versions show capability, not what a given application negotiates;
TLS rows assume default settings (an app can still override its groups).
Confirm doubtful clients against a PQ-only test server
(references/tools-and-installation.md section 7).

Exit code: 0 = at least one runtime found and every row is confirmed capable,
           1 = some row is not capable or could not be confirmed (error/unknown),
           2 = no crypto runtimes found at all.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import tempfile

Version = tuple[int, ...]


class ToolError(RuntimeError):
    """The tool exists but could not be inspected (timeout, crash, bad output)."""


def run(cmd: list[str], timeout: int = 15, ok_codes: tuple[int, ...] = (0,)) -> str | None:
    """None if the tool is absent; raises ToolError if present but failing."""
    if os.sep in cmd[0]:
        cmd = [os.path.abspath(cmd[0])] + cmd[1:]  # we run from a temp dir, so resolve relative paths first
        if not os.path.isfile(cmd[0]):
            return None
    elif not shutil.which(cmd[0]):
        return None
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, cwd=tempfile.gettempdir())
    except subprocess.TimeoutExpired:
        raise ToolError(f"`{' '.join(cmd[:2])}` timed out after {timeout}s")
    except OSError as exc:
        raise ToolError(f"`{cmd[0]}` could not run: {exc}")
    if r.returncode not in ok_codes:
        raise ToolError(f"`{' '.join(cmd[:2])}` exited {r.returncode}: {(r.stderr or r.stdout).strip()[:120]}")
    return (r.stdout + r.stderr).strip()


def ver(text: str | None, pattern: str) -> Version | None:
    if not text:
        return None
    m = re.search(pattern, text)
    return tuple(int(x) for x in m.groups() if x is not None) if m else None


def need(v, tool: str):
    """A tool that is present but whose version we cannot parse must surface, not vanish."""
    if not v:
        raise ToolError(f"{tool} is present but its version output was not recognised")
    return v


def vstr(v: Version | None) -> str:
    return ".".join(map(str, v)) if v else "?"


def row(component: str, found: str, ok: bool | None, need: str, note: str = "", scope: str = "TLS") -> dict:
    return {"component": component, "scope": scope, "found": found, "pq_capable": ok, "requirement": need, "note": note}


def check_openssl() -> list[dict]:
    out = run(["openssl", "version"])
    if out is None:
        return []
    if "LibreSSL" in out:
        return [row("openssl CLI", out, False, "OpenSSL >= 3.5",
                    "LibreSSL (macOS default) - install OpenSSL 3.5+ for probing")]
    v = need(ver(out, r"OpenSSL (\d+)\.(\d+)\.(\d+)"), "openssl")
    try:
        kems = run(["openssl", "list", "-kem-algorithms"]) or ""
    except ToolError:
        kems = ""
    has_mlkem = "ML-KEM" in kems.upper() or "MLKEM" in kems.upper()
    ok = bool(v and v[:2] >= (3, 5) and has_mlkem)
    note = "ML-KEM available; TLS default groups include X25519MLKEM768" if ok else "no ML-KEM; TLS stays classical"
    return [row("openssl CLI / libssl", f"OpenSSL {vstr(v)}", ok, ">= 3.5.0", note)]


PY_PROBE = r"""
import json, ssl
d = {"python": ssl.sys.version.split()[0], "ssl": ssl.OPENSSL_VERSION}
try:
    import cryptography
    d["cryptography"] = cryptography.__version__
    try:
        from cryptography.hazmat.backends.openssl import backend
        d["cryptography_ssl"] = backend.openssl_version_text()
    except Exception:
        pass
    try:
        from cryptography.hazmat.primitives.asymmetric import mlkem
        mlkem.MLKEM768PrivateKey.generate()
        d["mlkem"] = True
    except Exception as e:
        d["mlkem"] = False
        d["mlkem_err"] = type(e).__name__
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa
        mldsa.MLDSA65PrivateKey.generate()
        d["mldsa"] = True
    except Exception:
        d["mldsa"] = False
except ImportError:
    pass
print(json.dumps(d))
"""


def check_python(py: str) -> list[dict]:
    # not -I: the user site-packages may hold the `cryptography` the app imports.
    # cwd is the temp dir so nothing in the audited repo shadows stdlib modules.
    out = run([py, "-c", PY_PROBE])
    if out is None:
        return []
    if not out:
        raise ToolError(f"{py} produced no output")
    try:
        d = json.loads(out.splitlines()[-1])
    except Exception:
        raise ToolError(f"unexpected output from {py}")
    rows = []
    sv = ver(d["ssl"], r"OpenSSL (\d+)\.(\d+)\.(\d+)")
    is_boring_or_aws = bool(re.search(r"BoringSSL|AWS-LC", d["ssl"]))
    ok = bool(sv and sv[:2] >= (3, 5)) or is_boring_or_aws
    rows.append(row(f"Python {d['python']} ssl (requests/urllib/psycopg via libpq may differ)", d["ssl"], ok,
                    "linked OpenSSL >= 3.5",
                    "outbound TLS offers X25519MLKEM768" if ok else "outbound TLS is classical (X25519) - HNDL-exposed"))
    if "cryptography" in d:
        cv = ver(d["cryptography"], r"(\d+)\.(\d+)")
        rows.append(row("Python cryptography", f"{d['cryptography']} ({d.get('cryptography_ssl', '?')})",
                        bool(d.get("mlkem") and d.get("mldsa")), ">= 48 wheel (bundles OpenSSL 3.5+)", scope="API", note=
                        ("ML-KEM " + ("yes" if d.get("mlkem") else "no") + ", ML-DSA " + ("yes" if d.get("mldsa") else "no")
                         + ("" if cv and cv[0] >= 48 else "; upgrade: pip install -U 'cryptography>=48'"))))
    return rows


NODE_PROBE = ("const c=require('crypto');console.log(JSON.stringify({node:process.version,"
              "ssl:process.versions.openssl,encap:typeof c.encapsulate==='function',"
              "mlkem:(()=>{try{c.generateKeyPairSync('ml-kem-768');return true}catch(e){return false}})()}))")


def check_node(node: str) -> list[dict]:
    out = run([node, "-e", NODE_PROBE])
    if out is None:
        return []
    if not out:
        raise ToolError(f"{node} produced no output")
    try:
        d = json.loads(out.splitlines()[-1])
    except Exception:
        raise ToolError(f"unexpected output from {node}")
    sv = ver(d["ssl"], r"(\d+)\.(\d+)\.(\d+)")
    ok = bool(sv and sv[:2] >= (3, 5))
    note = ("outbound TLS offers X25519MLKEM768" if ok else "bundled OpenSSL < 3.5: fetch/https/pg/aws-sdk are classical")
    rows = [row(f"Node.js {d['node']}", f"OpenSSL {d['ssl']}", ok, "bundled OpenSSL >= 3.5 (24.5+, late-2026 22.x)", note)]
    rows.append(row(f"Node.js {d['node']} crypto API", "ml-kem / encapsulate", bool(d.get("mlkem") and d.get("encap")),
                    "24.7+ (ML-DSA 24.6, SLH-DSA 24.8)", "ML-KEM key type " + ("yes" if d.get("mlkem") else "no")
                    + ", crypto.encapsulate " + ("yes" if d.get("encap") else "no"), scope="API"))
    return rows


def check_go() -> list[dict]:
    out = run(["go", "version"])
    if out is None:
        return []
    v = need(ver(out, r"go(\d+)\.(\d+)"), "go")
    ok = v >= (1, 24)
    return [row("Go toolchain", f"go{vstr(v)}", ok, ">= 1.24 (mldsa: 1.27)",
                ("crypto/tls default includes X25519MLKEM768; crypto/mlkem" + ("; crypto/mldsa" if v >= (1, 27) else ""))
                if ok else "binaries built with this toolchain don't offer ML-KEM (1.23 had only pre-standard Kyber); rebuild with 1.24+")]


def check_ssh() -> list[dict]:
    banner = run(["ssh", "-V"])
    if banner is None:
        return []
    kex = run(["ssh", "-Q", "kex"]) or ""
    pq = [k for k in kex.split() if k.startswith(("mlkem", "sntrup"))]
    v = ver(banner, r"OpenSSH_(\d+)\.(\d+)")
    note = ("PQ KEX: " + ", ".join(pq)) if pq else "no PQ hybrid KEX"
    if pq and not any(k.startswith("mlkem") for k in pq):
        note += " (sntrup only; ML-KEM hybrid needs 9.9+, default in 10.0+)"
    note += "; compiled support only - check per-host config: ssh -G HOST | grep kexalgorithms"
    return [row("OpenSSH client", f"OpenSSH {vstr(v)}", bool(pq), ">= 9.0 (sntrup) / 10.0+ (mlkem default)", note, scope="SSH")]


def check_curl() -> list[dict]:
    out = run(["curl", "-V"])
    if not out:
        return []
    first = out.splitlines()[0]
    lib = re.search(r"(OpenSSL|BoringSSL|AWS-LC|LibreSSL|GnuTLS|wolfSSL|SecureTransport|Schannel|rustls)[/ ]?([\d.]*)", first)
    name, v = (lib.group(1), lib.group(2)) if lib else ("?", "")
    vv = ver(v, r"(\d+)\.(\d+)")
    ok: bool | None
    if name == "OpenSSL":
        ok = bool(vv and vv >= (3, 5))
    elif name in ("BoringSSL", "AWS-LC"):
        ok = True
    elif name == "rustls":
        ok = None
    else:
        ok = False
    return [row("curl", f"{name} {v}".strip(), ok, "OpenSSL >= 3.5 / BoringSSL / AWS-LC",
                "check with: curl -sv https://pq.cloudflareresearch.com 2>&1 | grep -i 'mlkem\\|kyber'" if ok is None else "")]


def check_nginx() -> list[dict]:
    out = run(["nginx", "-V"])
    if not out:
        return []
    built = re.search(r"built with OpenSSL (\d+)\.(\d+)\.(\d+)", out)
    running = re.search(r"running with OpenSSL (\d+)\.(\d+)\.(\d+)", out)
    m = running or built
    v = tuple(int(x) for x in m.groups()) if m else None
    ok = bool(v and v[:2] >= (3, 5)) or "BoringSSL" in out or "AWS-LC" in out
    return [row("nginx", f"linked OpenSSL {vstr(v)}", ok, "linked OpenSSL >= 3.5",
                "then set: ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;" if ok else "rebuild/upgrade against OpenSSL 3.5+")]


def check_caddy() -> list[dict]:
    out = run(["caddy", "version"])
    if out is None:
        return []
    v = need(ver(out, r"v(\d+)\.(\d+)\.(\d+)"), "caddy")
    ok = v[:2] >= (2, 10)
    return [row("Caddy", f"v{vstr(v)}", ok, ">= 2.10 (built with Go 1.24+)",
                "" if ok else "distro packages are often old; use Caddy's official repo")]


def check_java() -> list[dict]:
    out = run(["java", "-version"], ok_codes=(0, 1))
    if out is None:
        return []
    v = need(ver(out, r'version "(\d+)'), "java")
    return [row("Java", f"JDK {v[0]}", v[0] >= 24, "JDK 24+ for ML-KEM/ML-DSA APIs (JEP 496/497)",
                "API only: TLS hybrid support is separate; test against a PQ-only server", scope="API")]


def check_dotnet() -> list[dict]:
    out = run(["dotnet", "--version"])
    if out is None:
        return []
    v = need(ver(out, r"(\d+)\.(\d+)"), "dotnet")
    return [row(".NET SDK", vstr(v), None if v[0] >= 10 else False, ".NET 10+ for MLKem/MLDsa/SlhDsa APIs",
                "SDK version alone can't confirm: check MLKem.IsSupported at runtime (needs OS OpenSSL 3.5+ on Linux)",
                scope="API")]


def check_age() -> list[dict]:
    out = run(["age", "--version"])
    if out is None:
        return []
    v = need(ver(out, r"v?(\d+)\.(\d+)\.(\d+)"), "age")
    ok = v >= (1, 3, 0)
    return [row("age", f"v{vstr(v)}", ok, ">= 1.3.0", "age-keygen -pq makes ML-KEM-768+X25519 identities" if ok else "", scope="files")]


def check_gpg() -> list[dict]:
    out = run(["gpg", "--version"])
    if out is None:
        return []
    v = need(ver(out, r"gpg \(GnuPG\) (\d+)\.(\d+)\.(\d+)"), "gpg")
    ok = v[:2] >= (2, 5)
    return [row("GnuPG", vstr(v), ok, ">= 2.5 (ML-KEM+X25519 composite encryption)",
                "" if ok else "classical RSA/ECC only; PQ needs GnuPG 2.5+ and recipients who support it", scope="files")]


def main() -> int:
    ap = argparse.ArgumentParser(description="Check local crypto runtimes for post-quantum capability.")
    ap.add_argument("--python", default="python3", help="python interpreter to inspect (default: python3)")
    ap.add_argument("--node", default="node", help="node binary to inspect (default: node)")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    rows: list[dict] = []
    checks = [("openssl", check_openssl), (args.python, lambda: check_python(args.python)),
              (args.node, lambda: check_node(args.node)), ("go", check_go), ("ssh", check_ssh), ("curl", check_curl),
              ("nginx", check_nginx), ("caddy", check_caddy), ("java", check_java), ("dotnet", check_dotnet),
              ("age", check_age), ("gpg", check_gpg)]
    for name, fn in checks:
        try:
            rows += fn()
        except Exception as exc:  # one broken tool must not hide the rest
            rows.append(row(name, "error", None, "", f"could not inspect: {exc}", scope="?"))

    if args.json:
        print(json.dumps(rows, indent=2))
    else:
        print("| Component | Scope | Found | PQ capable | Requirement | Notes |")
        print("|---|---|---|---|---|---|")
        for r in rows:
            mark = {True: "yes", False: "**NO**", None: "unconfirmed"}[r["pq_capable"]]
            cells = [r["component"], r["scope"], r["found"], mark, r["requirement"], r["note"] or "-"]
            print("| " + " | ".join(str(c).replace("|", "\\|") for c in cells) + " |")
        if not rows:
            print("| - | - | no crypto runtimes found on PATH | - | - | - |")
    if not rows:
        return 2
    return 0 if all(r["pq_capable"] is True for r in rows) else 1


if __name__ == "__main__":
    raise SystemExit(main())
