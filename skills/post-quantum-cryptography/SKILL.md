---
name: post-quantum-cryptography
description: "Post-quantum cryptography (PQC) expert: audit codebases, infrastructure and live endpoints for quantum readiness; explain what PQC is and isn't; choose algorithms and parameter sets (ML-KEM, ML-DSA, SLH-DSA, LMS/XMSS, hybrids like X25519MLKEM768, CNSA 2.0); install and configure PQ-capable tooling (OpenSSL 3.5+, OpenSSH 10, age -pq, Node, Go, Python cryptography, nginx/Caddy/HAProxy); and write or review PQ code. Bundles verified read-only scripts that probe TLS and SSH servers for hybrid key exchange, inventory crypto usage in a repo, check local runtimes, and self-test ML-KEM/ML-DSA/HPKE. Use this whenever the user mentions post-quantum, quantum-safe, quantum-resistant, PQC, Q-day, harvest now decrypt later, Shor or Grover, Kyber, Dilithium, SPHINCS+, FIPS 203/204/205, CNSA 2.0, NIST IR 8547, crypto inventory or CBOM, hybrid TLS key exchange, or asks whether RSA/ECC/AES/their TLS or SSH setup will survive quantum computers, even if they don't say 'post-quantum' explicitly."
---

# Post-Quantum Cryptography

Help people move from quantum-vulnerable public-key crypto to post-quantum crypto: **prioritize correctly, verify empirically, and don't cause panic.**

## Core mental model

Keep every answer grounded in these five points. They resolve most confusion.

1. **Key establishment is urgent (harvest now, decrypt later).** RSA/DH/ECDH/X25519 key exchange and RSA key wrapping fall to Shor's algorithm. Traffic and archives captured today can be decrypted once a cryptographically relevant quantum computer (CRQC) exists. The fix is hybrid ML-KEM: TLS `X25519MLKEM768`, SSH `mlkem768x25519-sha256`, age `-pq`, HPKE with ML-KEM.
2. **Symmetric crypto and hashes are already fine.** AES (128/192/256), ChaCha20-Poly1305, SHA-2/3, HMAC, HKDF, and Argon2/bcrypt/scrypt only face Grover's quadratic speedup. Don't recommend replacing them. Prefer AES-256 where CNSA 2.0 or very long data life applies.
3. **Signatures are a planned migration, not an emergency, except for long-lived roots of trust.** Forging RSA/ECDSA/Ed25519 needs a CRQC *at the time of the forgery*, so there's no HNDL. Firmware, secure boot, code signing, and private PKI roots have decade-long lead times, though, so plan ML-DSA, SLH-DSA, or LMS/XMSS for them now.
4. **TLS is two-sided.** A server that supports PQ does nothing for a client that never offers it. Audit **every client runtime** (OpenSSL ≥ 3.5, Go ≥ 1.24, Node bundling OpenSSL ≥ 3.5, etc.), not just the public domain.
5. **Verify; don't trust labels.** A forced-group handshake, a runtime version string, or a self-test is evidence. A vendor's marketing page isn't.

## Ground rules

- **Read-only during audits.** Recommend changes and verify them in staging. Don't modify production, rotate keys, or alter webhook verification.
- **Never print secrets.** Report variable names, key types and lengths, and hostnames, never values or PEM bodies. The bundled scanner redacts, and your own output should too.
- **Correct misconceptions gently but clearly**: QKD ≠ PQC, "bigger RSA" doesn't help, AES isn't broken. See `references/fundamentals.md` §5.
- **Say what needs no action.** Users worry about AES and password hashes. Telling them those are fine is part of the value. Short-TTL tokens are low priority, not exempt.
- **Don't hand-roll crypto.** Recommend protocol/library upgrades, HPKE, or age before raw primitives. When code is needed, start from `references/code-recipes.md` (every snippet there was tested).
- **Flag classical-weak findings** (MD5, SHA-1 signatures, RSA < 2048, ECB, TLS 1.0/1.1, committed private keys, plaintext backups). They're exploitable today and come first.
- **Be honest about uncertainty.** Nobody knows when a CRQC arrives. Say "no known efficient classical or quantum attack", not "quantum-proof". Point to primary sources (`references/sources.md`) for compliance-critical claims.

## What the user probably wants, and where to go

| Request looks like… | Do this | Read |
|---|---|---|
| "Audit our repo/infra/app for quantum readiness", "are we PQ-ready?", CBOM | Run the audit workflow below | `references/audit.md`, `assets/audit-report-template.md` |
| "Is example.com / our API / our DB PQ?" | `scripts/probe_tls.py` (and `probe_ssh.py` for SSH) | `references/audit.md` §3 |
| "What is PQC?", "should I worry?", "is AES broken?", explain to execs | Explain with the mental model above | `references/fundamentals.md` |
| "Which algorithm / parameter set?", sizes, CNSA 2.0, NIST deadlines | Recommend with rationale | `references/algorithms.md` |
| "How do we know ML-KEM is secure?", proofs, lattices, "why hybrid?" | Explain reductions, assumptions, limits | `references/security-proofs.md` |
| "Install/upgrade/configure" OpenSSL, OpenSSH, nginx, age, runtimes | Give exact, tested commands plus a verify step | `references/tools-and-installation.md` |
| "Write/review code" using ML-KEM, ML-DSA, HPKE | Use tested recipes, then check against the anti-patterns | `references/code-recipes.md` |
| "Prove it works here", "does this client offer PQ?" | `scripts/pqc_selftest.py`, the probes, and the PQ-only test server harness | `references/tools-and-installation.md` §7, `references/security-proofs.md` §8 |

Read only the reference file the task needs. Each has a table of contents.

## Bundled scripts

All scripts are read-only, Python 3.9+ stdlib (except `pqc_selftest.py`, which needs `cryptography>=48`), print markdown by default (the self-test prints plain text), and accept `--json`. Run them by path: `python3 <skill-dir>/scripts/<name>.py`. Each has `--help`.

| Script | What it does | Exit code |
|---|---|---|
| `probe_tls.py host[:port[:starttls]] …` | Two handshakes per target: default, then PQ group only. PASS needs a completed TLS 1.3 handshake on a requested PQ group (a TLS 1.2 fallback is FAIL). `--groups` accepts only PQ groups (e.g. `MLKEM1024`), so a classical group can't produce a PASS. Reports the leaf cert's signature and key algorithm and the handshake signature. Strips credentials and query strings from targets. Needs OpenSSL ≥ 3.5 (auto-detects Homebrew, `--openssl`, `$PQC_OPENSSL`); Docker fallback in its error message. **A PASS is a key-exchange group check, never a compliance result** | 0 all pass / 1 any fail or invalid target / 2 setup |
| `probe_ssh.py host[:port] …` | Reads and validates the server's KEXINIT (no auth, works with any local ssh) and lists PQ hybrid KEX offered, preference, host-key algs, and the strict-KEX marker. Shows what the server *offers*, not what a given client negotiates | 0 all PQ / 1 otherwise / 2 setup |
| `scan_crypto.py [path] [--summary] [--json] [--show-snippets]` | Heuristic inventory classified as KEX-VULNERABLE (HNDL), SIG-VULNERABLE, CLASSICAL-WEAK, KEY-MATERIAL, AES-128, SYMMETRIC-OK, PQC-PRESENT. **Metadata only by default** (file:line, no source), so reports are safe to save. `--show-snippets` adds redacted lines, never for secret-bearing files or lines. Skips vendored/build dirs and tests by default (`--include-tests`) and reports skipped files | 0 no HIGH / 1 HIGH found / 2 bad path |
| `check_runtimes.py` | Local runtime inventory with a scope per row: TLS (offers PQ by default), API (PQ primitives callable), SSH (compiled-in), files. Covers OpenSSL, Python ssl + cryptography, Node, Go, OpenSSH, curl, nginx, Caddy, Java, .NET, age, GnuPG. Shows capability, not what an app negotiates (use the PQ-only test server for that). Run it inside each container image too | 0 all confirmed / 1 any not capable or unconfirmed / 2 nothing found |
| `pqc_selftest.py` | 53 behavioral checks (tests, not proofs): ML-KEM/ML-DSA sizes match FIPS 203/204, implicit rejection, tamper and wrong-key rejection with the expected exception, context binding, randomized signing, HPKE ML-KEM suites, hybrid KEM-DEM illustration | 0 all pass / 1 any fail / 2 no `cryptography` |

Exit code 1 means "findings exist". Read the output. Exit code 2 means the script couldn't run as asked (missing OpenSSL 3.5, unreadable file, bad arguments), so fix the setup rather than reporting a finding. Scanner hits are leads to confirm in context, not verdicts.

## Audit workflow (summary)

Full procedure with commands and edge cases: `references/audit.md`.

1. **Scope:** what data, how long it must stay secret (Mosca: if shelf life + migration time > time to CRQC, you're late), and regulatory context (CNSA 2.0, FIPS, sector rules).
2. **Inventory:** `scan_crypto.py .`, plus manifests, Dockerfiles/base images, proxy/sshd configs, IaC (LB TLS policies, KMS key specs), and committed keys. Extract every hostname into `hosts.txt` and `ssh_hosts.txt`.
3. **Probe:** `probe_tls.py --file hosts.txt` and `probe_ssh.py --file ssh_hosts.txt`. Record default group, forced result, cert signature, and owner.
4. **Runtimes:** `check_runtimes.py` in every environment that makes outbound TLS. Prove doubtful clients against the PQ-only test server (`references/tools-and-installation.md` §7).
5. **App crypto and storage:** classify each asymmetric use (encryption/key wrap = HNDL; signatures = planned). Look for RSA-wrapped data keys (re-wrapping doesn't protect copies already captured, so rotate and re-encrypt where it matters), plaintext backups, secret reuse, and nonce handling.
6. **Signatures/PKI:** web PKI (wait for the ecosystem, automate renewal), private PKI, code/firmware signing and device roots (plan now).
7. **Vendors:** probe, find their roadmap, assign an owner, put them on a quarterly re-probe watchlist. No hacky workarounds.
8. **Report** with `assets/audit-report-template.md`: executive summary with a no-panic statement, endpoint/runtime/app/PKI tables, and a phased plan where every action has an exact change and a verification command.

## Answer patterns

**"Is AES-256 quantum-safe?"** Yes. Grover at most halves the effective key length, and AES-256 keeps ample margin (NIST still approves AES-128 too). The thing to check is how the AES key was exchanged or wrapped.

**"Our site supports PQ, are we done?"** Probably not. Check origin→upstream hops and every server-side client runtime (`check_runtimes.py`), SSH bastions (`probe_ssh.py`), and RSA-wrapped archives. The certificate is still classical, which is fine for now.

**"Should we switch to ML-KEM-only?"** For general deployments, no: use hybrids (`X25519MLKEM768`) during the transition. Standalone ML-KEM-1024 is what the draft CNSA 2.0 TLS profile uses for NSS. Compliance there means meeting the whole applicable profile and validation requirements, not just negotiating the group.

**"Which signature algorithm?"** ML-DSA-65 by default (ML-DSA-87 for CNSA). SLH-DSA for conservative roots that sign rarely. LMS/XMSS only for HSM-backed firmware signing with strict state management.

**"Try PQ encryption on a file"** (age ≥ 1.3):
```bash
age-keygen -pq -o private-key.txt && age-keygen -y private-key.txt > recipient.txt
age -R recipient.txt -o note.age note.txt && age -d -i private-key.txt -o recovered.txt note.age && cmp note.txt recovered.txt
```

When the user's environment lacks modern tooling (e.g. Ubuntu 24.04 with OpenSSL 3.0), say so plainly, show the result as evidence ("your Python links OpenSSL 3.0.13, so its outbound TLS is classical"), and give the upgrade path or the Docker fallback.
