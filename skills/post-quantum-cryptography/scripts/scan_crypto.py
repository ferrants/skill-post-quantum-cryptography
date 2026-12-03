#!/usr/bin/env python3
"""Static inventory of cryptography in a codebase, classified for PQ migration.

Walks a directory tree (read-only) and reports every place that uses
cryptographic primitives, grouped by what a quantum computer does to them:

  KEX-VULNERABLE   RSA encryption/key-wrap, (EC)DH, X25519/X448, classical-only
                   TLS group configs. Harvest-now-decrypt-later exposure.  -> HIGH
  SIG-VULNERABLE   RSA/ECDSA/EdDSA/DSA signatures, JWT RS*/ES*/PS*/EdDSA, SSH
                   host/user key types. Forgeable once a CRQC exists.        -> MEDIUM
  CLASSICAL-WEAK   MD5, SHA-1, DES/3DES, RC4, ECB, small RSA. Broken or
                   deprecated WITHOUT quantum computers. Fix regardless.     -> HIGH
  KEY-MATERIAL     Private keys / certificates committed to the tree.
                   (Path only. Contents are never printed.)                  -> HIGH/INFO
  SYMMETRIC-OK     AES-256, ChaCha20-Poly1305, SHA-2/3, HMAC, HKDF, Argon2,
                   scrypt, bcrypt. Already fine against quantum attacks.     -> INFO
  AES-128          Fine today; CNSA 2.0 and long-lived data prefer AES-256.  -> LOW
  PQC-PRESENT      ML-KEM / ML-DSA / SLH-DSA / LMS / XMSS / hybrids.         -> GOOD

It is a heuristic grep, not a parser: expect some false positives (comments,
docs, test vectors) and confirm each hit by reading the code.

Output is METADATA ONLY by default (file, line, category) so reports are safe to
save and share. `--show-snippets` adds source lines with string literals and long
tokens redacted; lines and files that look secret-bearing (.env, keys, lines
mentioning password/secret/token/api key, private-key markers) never show a
snippet, even then.

Usage:
  scan_crypto.py [PATH ...]                    # markdown report (default: .)
  scan_crypto.py src/ --json > crypto.json
  scan_crypto.py . --min-severity medium --summary
  scan_crypto.py . --include-tests --exclude 'legacy/*' --show-snippets

Exit code: 0 = no HIGH findings, 1 = at least one HIGH finding, 2 = bad args.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import stat
import sys
from collections import Counter, defaultdict
from pathlib import Path

SEVERITY_ORDER = {"good": 0, "info": 1, "low": 2, "medium": 3, "high": 4}

# (category, severity, label, regex). Case-insensitive unless the regex sets (?-i).
RULES: list[tuple[str, str, str, str]] = [
    # --- PQC present (check first so hybrids like X25519MLKEM768 are credited) ---
    ("PQC-PRESENT", "good", "ML-KEM / Kyber", r"\bml[-_]?kem(?:[-_]?(?:512|768|1024))?\b|\bkyber(?:512|768|1024)?\b|MLKEM\d"),
    ("PQC-PRESENT", "good", "ML-DSA / Dilithium", r"\bml[-_]?dsa(?:[-_]?(?:44|65|87))?\b|\bdilithium[235]?\b|MLDSA\d"),
    ("PQC-PRESENT", "good", "SLH-DSA / SPHINCS+", r"\bslh[-_]?dsa\b|\bsphincs\+?"),
    ("PQC-PRESENT", "good", "FN-DSA / Falcon", r"\bfn[-_]?dsa\b|\bfalcon[-_]?(?:512|1024)\b"),
    ("PQC-PRESENT", "good", "LMS / XMSS (stateful hash sigs)", r"\b(?:hss[-_])?lms\b(?!\w)|\bxmss(?:mt)?\b"),
    ("PQC-PRESENT", "good", "PQ hybrid TLS/SSH group", r"x25519mlkem768|secp256r1mlkem768|secp384r1mlkem1024|mlkem768x25519|sntrup761x25519|x25519kyber768"),
    ("PQC-PRESENT", "good", "age post-quantum recipient", r"\bage1pq1[0-9a-z]{20,}|age-keygen\s+-pq\b"),
    ("PQC-PRESENT", "good", "liboqs / oqs-provider", r"\bliboqs\b|\boqs[-_]?provider\b|\boqs\.(?:KeyEncapsulation|Signature)\b"),

    # --- Classical-weak: broken regardless of quantum ---
    ("CLASSICAL-WEAK", "high", "MD5", r"\bmd5\b|createHash\(\s*['\"]md5|hashlib\.md5|MessageDigest\.getInstance\(\s*\"MD5"),
    ("CLASSICAL-WEAK", "high", "SHA-1 (as hash/signature)", r"\bsha-?1\b(?!\d)|hashlib\.sha1|createHash\(\s*['\"]sha1['\"]|SHA1withRSA|RSA-SHA1"),
    ("CLASSICAL-WEAK", "high", "DES / 3DES", r"\b(?:3des|triple[-_]?des|des[-_]?ede3?|tripledes)\b|\bDES/(?:CBC|ECB)|\bdes-cbc\b|algorithms\.TripleDES"),
    ("CLASSICAL-WEAK", "high", "SSH RSA/SHA-1 signature algorithm enabled", r"(?:HostKeyAlgorithms|PubkeyAcceptedAlgorithms|PubkeyAcceptedKeyTypes|CASignatureAlgorithms)\s*[=+]?\s*[^\n#]*\bssh-rsa\b(?!-cert)"),
    ("CLASSICAL-WEAK", "high", "RC4", r"\brc4\b|\barcfour\b"),
    ("CLASSICAL-WEAK", "high", "ECB mode", r"\bmodes\.ECB\b|/ECB/|\baes-\d+-ecb\b|MODE_ECB|\bECB\("),
    ("CLASSICAL-WEAK", "high", "RSA key < 2048 bits", r"(?:key_size|modulusLength|bits|keysize|-newkey\s+rsa:)\s*[=:]?\s*(?:512|768|1024)\b"),
    ("CLASSICAL-WEAK", "medium", "TLS 1.0/1.1 or SSLv3 enabled", r"\bTLSv1(?:\.[01])?\b(?!\.[23])|\bSSLv3\b|PROTOCOL_TLSv1(?:_1)?\b|ssl_protocols[^;]*TLSv1(?:\.1)?\s"),

    # --- Quantum-vulnerable key establishment (HNDL) ---
    ("KEX-VULNERABLE", "high", "RSA encryption / key transport (OAEP, PKCS#1 v1.5)", r"\bOAEP\b|RSA/ECB/(?:OAEP|PKCS1)|publicEncrypt|privateDecrypt|RSA_PKCS1_(?:OAEP_)?PADDING|padding\.OAEP|rsa\.encrypt|EncryptOAEP|EncryptPKCS1v15|RSAES"),
    ("KEX-VULNERABLE", "high", "ECDH / X25519 / X448 key agreement", r"\becdh(?:e)?\b|\bx25519\b|\bx448\b|createECDH|\bKeyAgreement\b|\.exchange\(\s*ec\.ECDH|curve25519|ECDH-ES|crypto/ecdh|diffieHellman\(|nacl\.box|crypto_box|sealed_?box|libsodium.*box"),
    ("KEX-VULNERABLE", "high", "Finite-field Diffie-Hellman", r"createDiffieHellman|\bdh\.generate_parameters|DHParameterSpec|\bffdhe\d+|\bdhparam\b|diffie[-_ ]?hellman"),
    ("KEX-VULNERABLE", "medium", "TLS group/curve override with no PQ group on this line (check full list)", r"ssl_ecdh_curve|ecdhCurve|\bcurvePreferences\b|SSL_CTX_set1_(?:groups|curves)|ssl_conf_command\s+(?:Groups|Curves)|\b(?:groups|curves|Groups|Curves)\s*[=:]\s*['\"\[]?\s*(?:x25519|x448|secp|p-?256|p-?384|prime256|ffdhe)|-groups\s+(?:x25519|secp|p-?256|prime256)"),
    ("KEX-VULNERABLE", "high", "SSH classical KexAlgorithms", r"KexAlgorithms\s+[^\n]*(?:curve25519|ecdh|diffie)"),
    ("KEX-VULNERABLE", "medium", "Classical PGP/GPG, age X25519, JWE encryption", r"\bopenpgp\b|\bgpg\s+--encrypt|\bage1(?!pq1)[0-9a-z]{20,}|\"enc\"\s*:\s*\"A\d+GCM\"|RSA-OAEP(?:-256)?\b"),

    # --- Quantum-vulnerable signatures ---
    ("SIG-VULNERABLE", "medium", "RSA signatures / keys", r"\brsa\b(?!-?oaep)|RSASSA|PKCS1v15\(\)|rsa\.generate_private_key|generateKeyPair(?:Sync)?\(\s*['\"]rsa|KeyPairGenerator\.getInstance\(\s*\"RSA|SHA\d+withRSA|\bPSS\b"),
    ("SIG-VULNERABLE", "medium", "ECDSA / EC curve keys", r"\becdsa\b|SHA\d+withECDSA|ec\.generate_private_key|secp256r1|secp384r1|secp521r1|prime256v1|\bP-?(?:256|384|521)\b|secp256k1|elliptic\.P\d+"),
    ("SIG-VULNERABLE", "medium", "EdDSA (Ed25519/Ed448)", r"\bed25519|\bed448|\beddsa\b|ssh-ed25519|nacl\.sign|crypto_sign"),
    ("SIG-VULNERABLE", "medium", "DSA", r"\bdsa\b(?<!ml-dsa)(?<!slh-dsa)(?<!fn-dsa)|ssh-dss|SHA\d+withDSA"),
    ("SIG-VULNERABLE", "medium", "JWT/JWS asymmetric alg", r"['\"](?:RS|PS|ES)(?:256|384|512)['\"]|['\"]EdDSA['\"]|ES256K"),

    # --- Symmetric / hash: fine ---
    ("AES-128", "low", "AES-128", r"\baes[-_]?128\b|AES_128|aes128"),
    ("SYMMETRIC-OK", "info", "AES-256", r"\baes[-_]?256\b|AES_256|aes256"),
    ("SYMMETRIC-OK", "info", "AES-GCM (key size not determined)", r"\bAESGCM\b|aes-?gcm"),
    ("SYMMETRIC-OK", "info", "ChaCha20-Poly1305", r"chacha20|xchacha|poly1305"),
    ("SYMMETRIC-OK", "info", "SHA-2 / SHA-3 / BLAKE", r"\bsha-?(?:224|256|384|512)\b|\bsha3|\bshake(?:128|256)\b|\bblake[23]"),
    ("SYMMETRIC-OK", "info", "HMAC / HKDF / KDF / password hash", r"\bhmac\b|createHmac|\bhkdf\b|\bpbkdf2\b|\bargon2(?:id)?\b|\bscrypt\b|\bbcrypt\b"),
]
COMPILED = [(c, s, l, re.compile(rx, re.IGNORECASE)) for c, s, l, rx in RULES]
PQC_SPAN = re.compile("|".join(f"(?:{rx})" for c, _, _, rx in RULES if c == "PQC-PRESENT"), re.IGNORECASE)

PEM_HEADERS = {
    b"-----BEGIN RSA PRIVATE KEY-----": ("high", "RSA private key"),
    b"-----BEGIN EC PRIVATE KEY-----": ("high", "EC private key"),
    b"-----BEGIN DSA PRIVATE KEY-----": ("high", "DSA private key"),
    b"-----BEGIN OPENSSH PRIVATE KEY-----": ("high", "OpenSSH private key"),
    b"-----BEGIN PRIVATE KEY-----": ("high", "PKCS#8 private key"),
    b"-----BEGIN ENCRYPTED PRIVATE KEY-----": ("medium", "Encrypted PKCS#8 private key"),
    b"-----BEGIN PGP PRIVATE KEY BLOCK-----": ("high", "PGP private key"),
    b"AGE-SECRET-KEY-": ("high", "age secret key"),
    b"-----BEGIN CERTIFICATE-----": ("info", "X.509 certificate"),
}

DEFAULT_EXCLUDES = ["node_modules", ".git", ".hg", ".svn", "vendor", "dist", "build", "target", ".venv", "venv",
                    "__pycache__", ".tox", ".mypy_cache", ".next", ".nuxt", "coverage", "site-packages", ".terraform",
                    "*.min.js", "*.map", "*.lock", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "go.sum",
                    "Cargo.lock", "poetry.lock", "*.svg", "*.png", "*.jpg", "*.gif", "*.ico", "*.pdf", "*.woff*",
                    "*.zip", "*.gz", "*.tar", "*.jar", "*.class", "*.so", "*.dylib", "*.dll", "*.exe", "*.o", "*.a"]
TEST_HINT = re.compile(r"(?:^|/)(?:tests?|spec|__tests__|testdata|fixtures?|mocks?)(?:/|$)|[._-](?:test|spec)\.", re.I)
# token-like runs: 16+ chars of base64/hex/url-safe alphabet containing both a digit and a letter
SECRETISH = re.compile(r"(?<![A-Za-z0-9+/=_-])(?=[A-Za-z0-9+/=_-]*\d)(?=[A-Za-z0-9+/=_-]*[A-Za-z])[A-Za-z0-9+/=_-]{16,}")
PQ_GROUP = re.compile(r"x25519mlkem768|secp256r1mlkem768|secp384r1mlkem1024|mlkem768x25519|mlkem\d+nistp\d+|"
                      r"sntrup761x25519|\bmlkem(?:512|768|1024)\b", re.IGNORECASE)
BARE_CURVE = re.compile(r"^(?:x25519|x448|curve25519|prime256v1|secp\d+r1|p-?\d{3})$", re.IGNORECASE)
STRING_LIT = re.compile(r"(['\"`])(?:\\.|(?!\1).)*\1")
SENSITIVE_LINE = re.compile(r"[a-z][a-z0-9+.-]*://[^/\s@]*@|passw|secret|token|api[_-]?key|bearer|authorization|credential|private[_ -]?key|"
                            r"AGE-SECRET-KEY|BEGIN [A-Z ]*PRIVATE|client[_-]?secret|access[_-]?key", re.IGNORECASE)
SENSITIVE_FILE = re.compile(r"(?:^|/)(?:\.env[^/]*|[^/]*\.(?:pem|key|p12|pfx|jks|keystore|kdbx|tfstate)|id_[a-z0-9_]+|"
                            r"[^/]*(?:secret|credential|password)[^/]*)$", re.IGNORECASE)
MAX_FILE = 2 * 1024 * 1024


def redact(line: str, rel: str) -> str:
    if SENSITIVE_FILE.search(rel) or SENSITIVE_LINE.search(line):
        return "<not shown: possibly secret-bearing>"
    line = STRING_LIT.sub(lambda m: m.group(1) + "…" + m.group(1), line.strip())
    line = SECRETISH.sub("<redacted>", line)
    return line[:160] + ("..." if len(line) > 160 else "")


def excluded(rel: str, patterns: list[str]) -> bool:
    parts = rel.split("/")
    return any(fnmatch.fnmatch(p, pat) for pat in patterns for p in parts) or any(fnmatch.fnmatch(rel, pat) for pat in patterns)


def scan_file(path: Path, rel: str, skipped: Counter) -> list[dict]:
    try:
        st = path.lstat()
        if not stat.S_ISREG(st.st_mode):
            skipped["not a regular file"] += 1
            return []
        if st.st_size > MAX_FILE:
            skipped["larger than 2 MB"] += 1
            return []
        data = path.read_bytes()
    except OSError:
        skipped["unreadable"] += 1
        return []
    if b"\0" in data[:4096]:
        skipped["binary"] += 1
        return []
    findings: list[dict] = []
    for marker, (sev, label) in PEM_HEADERS.items():
        if marker in data:
            findings.append({"category": "KEY-MATERIAL", "severity": sev, "label": label,
                             "file": rel, "line": data[: data.index(marker)].count(b"\n") + 1})
    text = data.decode("utf-8", "replace")
    in_pem = False
    for lineno, line in enumerate(text.splitlines(), 1):
        if "-----BEGIN" in line:
            in_pem = True
        if in_pem:
            if "-----END" in line:
                in_pem = False
            continue
        if len(line) > 2000:  # minified / generated
            skipped["long lines skipped (minified?)"] += 1
            continue
        # Blank out PQ identifiers (e.g. X25519MLKEM768, ML-DSA) so their classical
        # substrings are not double-counted, while unrelated classical calls on the
        # same line (publicEncrypt(...) // TODO ML-KEM) are still reported.
        has_pq = bool(PQC_SPAN.search(line))
        classical_view = PQC_SPAN.sub(lambda m: " " * len(m.group(0)), line) if has_pq else line
        seen_labels = set()
        for cat, sev, label, rx in COMPILED:
            target = line if cat == "PQC-PRESENT" else classical_view
            m = rx.search(target)
            if not m or label in seen_labels:
                continue
            has_pq_group = bool(PQ_GROUP.search(line))  # an actual PQ group in a list, not just a mention
            if has_pq_group and cat != "PQC-PRESENT" and all(BARE_CURVE.match(x.group(0)) for x in rx.finditer(target)):
                continue  # classical fallback curve listed next to a PQ hybrid group
            if has_pq_group and label.startswith("TLS group/curve override"):
                continue  # the list on this line includes a PQ group
            seen_labels.add(label)
            findings.append({"category": cat, "severity": sev, "label": label, "file": rel,
                             "line": lineno, "_line": line})
    return findings


def walk(roots: list[str], excludes: list[str], include_tests: bool):
    for root in roots:
        rootp = Path(root)
        if rootp.is_file():
            yield rootp, rootp.name
            continue
        for dirpath, dirnames, filenames in os.walk(rootp):
            reld = os.path.relpath(dirpath, rootp)
            reld = "" if reld == "." else reld
            dirnames[:] = [d for d in dirnames if not excluded(f"{reld}/{d}".lstrip("/"), excludes)]
            for fn in filenames:
                rel = f"{reld}/{fn}".lstrip("/")
                if excluded(rel, excludes) or os.path.islink(os.path.join(dirpath, fn)):
                    continue
                if not include_tests and TEST_HINT.search(rel):
                    continue
                yield Path(dirpath) / fn, (f"{root.rstrip('/')}/{rel}" if root not in (".", "./") else rel)


def main() -> int:
    ap = argparse.ArgumentParser(description="Inventory cryptography usage and classify it for post-quantum migration.")
    ap.add_argument("paths", nargs="*", default=["."])
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument("--summary", action="store_true", help="counts only, no per-line table")
    ap.add_argument("--min-severity", choices=list(SEVERITY_ORDER), default="info",
                    help="hide findings below this severity (PQC-PRESENT 'good' is always shown in the summary)")
    ap.add_argument("--include-tests", action="store_true", help="also scan tests/fixtures/spec files")
    ap.add_argument("--exclude", action="append", default=[], help="extra glob to skip (repeatable)")
    ap.add_argument("--max-per-label", type=int, default=25, help="cap rows per label in the table (default 25)")
    ap.add_argument("--show-snippets", action="store_true",
                    help="include redacted source lines (never for secret-bearing files/lines)")
    args = ap.parse_args()

    for p in args.paths:
        if not Path(p).exists():
            print(f"ERROR: {p} does not exist", file=sys.stderr)
            return 2

    findings: list[dict] = []
    files = 0
    skipped: Counter = Counter()
    for path, rel in walk(args.paths, DEFAULT_EXCLUDES + args.exclude, args.include_tests):
        files += 1
        findings.extend(scan_file(path, rel, skipped))
    for f in findings:
        raw = f.pop("_line", None)
        if args.show_snippets:
            f["snippet"] = redact(raw, f["file"]) if raw is not None else "<not shown>"
    scanned = files - sum(v for k, v in skipped.items() if not k.startswith("long lines"))

    floor = SEVERITY_ORDER[args.min_severity]
    shown = [f for f in findings if SEVERITY_ORDER[f["severity"]] >= floor or f["severity"] == "good"]
    counts = Counter((f["category"], f["severity"], f["label"]) for f in findings)
    has_high = any(f["severity"] == "high" for f in findings)

    if args.json:
        print(json.dumps({"files_scanned": scanned, "files_skipped": dict(skipped), "counts": [
            {"category": c, "severity": s, "label": l, "count": n} for (c, s, l), n in counts.most_common()],
            "findings": shown}, indent=2))
        return 1 if has_high else 0

    skip_note = (" · skipped: " + ", ".join(f"{n} {k}" for k, n in skipped.items())) if skipped else ""
    print(f"# Crypto inventory ({scanned} files scanned{skip_note})\n")
    print("| Category | Severity | Primitive | Hits | Files |")
    print("|---|---|---|---:|---:|")
    files_by = defaultdict(set)
    for f in findings:
        files_by[(f["category"], f["severity"], f["label"])].add(f["file"])
    for key in sorted(counts, key=lambda k: (-SEVERITY_ORDER[k[1]], k[0], k[2])):
        c, s, l = key
        print(f"| {c} | {s} | {l} | {counts[key]} | {len(files_by[key])} |")
    if not findings:
        print("| - | - | no cryptographic primitives detected | 0 | 0 |")

    if not args.summary and shown:
        print("\n## Findings\n")
        cols = "| Severity | Category | Primitive | Location |" + (" Snippet |" if args.show_snippets else "")
        print(cols)
        print("|---|---|---|---|" + ("---|" if args.show_snippets else ""))
        per_label = Counter()
        for f in sorted(shown, key=lambda f: (-SEVERITY_ORDER[f["severity"]], f["category"], f["label"], f["file"], f["line"])):
            key = (f["category"], f["label"])
            per_label[key] += 1
            if per_label[key] > args.max_per_label:
                continue
            row = f"| {f['severity']} | {f['category']} | {f['label']} | `{f['file']}:{f['line']}` |"
            if args.show_snippets:
                snip = f["snippet"].replace("|", "\\|").replace("`", "'")
                row += f" `{snip}` |"
            print(row)
        capped = {k: n - args.max_per_label for k, n in per_label.items() if n > args.max_per_label}
        for (c, l), extra in capped.items():
            print(f"| ... | {c} | {l} | +{extra} more (use --json or --max-per-label) |" + (" |" if args.show_snippets else ""))

    print("\nHeuristic scan: confirm each hit in context. KEX-VULNERABLE (harvest-now-decrypt-later) and "
          "CLASSICAL-WEAK come first; SYMMETRIC-OK needs no PQ change.")
    return 1 if has_high else 0


if __name__ == "__main__":
    raise SystemExit(main())
