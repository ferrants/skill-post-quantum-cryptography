# skill-post-quantum-cryptography

A [Claude Code plugin](https://code.claude.com/docs/en/plugins) that teaches Claude about post-quantum cryptography (PQC). With it, Claude can audit a codebase or infrastructure for quantum readiness, explain what PQC is and isn't, pick algorithms and parameter sets, install and configure PQ-capable tooling, and write or review PQ code. It ships verified, read-only scripts for the parts that need evidence rather than opinion.

## Install

```sh
npx skills add ferrants/skill-post-quantum-cryptography
```

Or for a specific project only:

```sh
npx skills add ferrants/skill-post-quantum-cryptography --scope project
```

### Customize it

Clone the repo and ask your AI coding tool to tailor the skill to your stack, compliance regime, or report format:

```sh
git clone https://github.com/ferrants/skill-post-quantum-cryptography.git
```

## What it does

Once installed, Claude gains the `/post-quantum-cryptography` skill and can:

- **Audit for PQ readiness:** inventory crypto in a repo, probe live TLS/SSH endpoints, check every client runtime (TLS is two-sided), review key wrapping and backups, and produce a phased remediation report with a verification command for each step
- **Explain it clearly:** harvest-now-decrypt-later, Shor vs Grover, why AES is fine, why bigger RSA keys don't help, QKD vs PQC, and why hybrids
- **Choose algorithms:** ML-KEM / ML-DSA / SLH-DSA / LMS / XMSS parameter sets, sizes, CNSA 2.0, NIST IR 8547 deadlines
- **Explain the security arguments:** MLWE/MSIS assumptions, the FO transform and implicit rejection, QROM reductions, hybrid combiners, and what proofs *don't* cover (side channels, misuse)
- **Install and configure:** OpenSSL 3.5+, OpenSSH 10, age `-pq`, Python `cryptography`, Node, Go, Java, .NET, nginx, Caddy, HAProxy, Apache, sshd
- **Write and review code:** tested recipes for HPKE with hybrid ML-KEM, ML-DSA, ML-KEM to AES-GCM, plus an anti-pattern checklist

## Scripts

All read-only, stdlib Python 3.9+ (the self-test needs `cryptography>=48`), markdown output by default, `--json` available.

| Script | Purpose |
|---|---|
| `probe_tls.py` | Does a server negotiate `X25519MLKEM768` (or another PQ group, e.g. `MLKEM1024`)? A TLS 1.2 fallback counts as a FAIL, and only PQ groups can PASS. Also reports the certificate and handshake signature algorithms. Needs OpenSSL ≥ 3.5 locally or via Docker |
| `probe_ssh.py` | Which PQ hybrid KEX (`mlkem768x25519-sha256`, `sntrup761x25519`) does an SSH server offer? No auth, works with any local ssh |
| `scan_crypto.py` | Crypto inventory of a codebase, classified as HNDL-exposed / signature / classically weak / key material / fine / PQ present. Metadata-only output by default; optional redacted snippets |
| `check_runtimes.py` | Which local runtimes (OpenSSL, Python, Node, Go, OpenSSH, curl, nginx, Caddy, Java, .NET, age, GnuPG) can actually do PQ |
| `pqc_selftest.py` | 53 behavioral checks that ML-KEM, ML-DSA, and PQ HPKE behave as FIPS 203/204 specify, including tamper and implicit-rejection behavior |

```sh
python3 skills/post-quantum-cryptography/scripts/probe_tls.py cloudflare.com github.com
python3 skills/post-quantum-cryptography/scripts/probe_ssh.py github.com
python3 skills/post-quantum-cryptography/scripts/scan_crypto.py path/to/repo --summary
python3 skills/post-quantum-cryptography/scripts/check_runtimes.py
```

No modern OpenSSL locally? Run the probe in a container:

```sh
docker run --rm -v "$PWD/skills/post-quantum-cryptography/scripts":/w:ro alpine:latest \
  sh -c 'apk add -q openssl python3 >/dev/null && python3 /w/probe_tls.py example.com'
```

## Usage

Invoke the skill directly:

```
/post-quantum-cryptography
```

Or just ask. Claude invokes it automatically for anything about quantum-safe crypto, e.g. "audit this repo for post-quantum readiness", "is our API using hybrid TLS?", "which ML-DSA parameter set for firmware signing under CNSA 2.0?", or "is AES-256 safe against quantum computers?".

## Layout

```
skills/post-quantum-cryptography/
├── SKILL.md                     # mental model, ground rules, routing, audit summary
├── references/
│   ├── fundamentals.md          # what PQC is / isn't, HNDL, Mosca, misconceptions
│   ├── algorithms.md            # parameter sets, sizes, hybrids, CNSA 2.0, NIST timeline
│   ├── security-proofs.md       # assumptions, reductions, hybrids, limits, demonstrations
│   ├── audit.md                 # full audit procedure
│   ├── tools-and-installation.md
│   ├── code-recipes.md          # tested Python / Node / Go / OpenSSL / age snippets
│   └── sources.md               # NIST, NSA, IETF, and tool primary sources
├── assets/audit-report-template.md
└── scripts/                     # probe_tls, probe_ssh, scan_crypto, check_runtimes, pqc_selftest
```

## Requirements

- [Claude Code](https://claude.com/claude-code)
- Python 3.9+
- For TLS probing: OpenSSL ≥ 3.5 (`brew install openssl@3` on macOS; Debian 13 / Ubuntu 26.04 / Fedora / Alpine ship it), or Docker
- For the self-test: `pip install 'cryptography>=48'`

## Acknowledgements

- [Quantum-safe encryption in practice](https://heyferrante.com), the guide this skill's algorithm tables and file-encryption walkthrough build on
- [0xburn/post-quantum-pqc-audit-skill](https://github.com/0xburn/post-quantum-pqc-audit-skill) (MIT), whose audit procedure and TLS prober this skill extends. `probe_tls.py` is derived from its prober

## License

MIT
