# PQC readiness audit: full procedure

Read this when asked to audit a codebase, infrastructure, product, or vendor for post-quantum readiness, or to build a cryptographic inventory (CBOM) or migration plan. The report skeleton is in `../assets/audit-report-template.md`.

## Contents
0. Ground rules
1. Scope and data shelf life
2. Inventory (code, config, keys, hosts)
3. Probe live endpoints (TLS, SSH, STARTTLS)
4. Audit client and proxy runtimes (the two-sided trap)
5. Application-layer crypto
6. Data at rest: key wrapping, KMS, backups
7. Signatures, PKI, code and firmware signing
8. Vendors and third parties
9. Prioritize
10. Report
11. Re-verification after fixes

---

## 0. Ground rules

- **Read-only.** Don't change production configs, rotate keys, or touch webhook verifiers during the audit. Recommend changes and verify them in staging.
- **Never print secrets.** For `.env`, Terraform state, Kubernetes secrets, cloud settings: report variable *names*, key *types/lengths*, and hostnames, never values. `scan_crypto.py` redacts long base64/hex runs and never prints PEM bodies. Hold your own output to the same standard.
- **Verify; don't assume.** Vendor marketing, docs, and "we support TLS 1.3" claims don't count. A probe result or a runtime version string does.
- **Separate what the team controls from what's vendor-blocked.** The plan should be actionable, not a list of other people's problems.
- **No unnecessary panic.** State explicitly when something does *not* need action: symmetric crypto, password hashes, and an already-PQ edge. Short-TTL signed URLs and tokens are *low priority*, not "no action": the signing keys still need a migration path. Also state plainly that the quantum threat doesn't call for emergency key rotation or password resets.
- **Probing third-party hosts:** a TLS/SSH handshake is ordinary client behavior, but stick to hosts the user's systems actually talk to, and keep it to a few handshakes per host.

## 1. Scope and data shelf life

Ask (or infer from the repo and conversation) the following:
- What data flows through or is stored by the system, and **how long must it stay confidential?** (x in Mosca's inequality)
- Regulatory context: NSS/CNSA 2.0, FedRAMP/FIPS, finance (PCI), health (HIPAA), EU (the coordinated roadmap asks member states to start transitioning by 2026 and finish high-risk systems by 2030).
- Device/firmware lifetimes: anything shipped now that will still be in the field in 2035.

Classify data: **long-lived confidential** (≥10 years) puts top priority on key establishment for those flows. **Short-lived** (sessions, OTPs, short-TTL URLs) is lower priority.

## 2. Inventory (code, config, keys, hosts)

Run the static scanner from the repo root:

```bash
python3 <skill>/scripts/scan_crypto.py . > crypto-inventory.md            # metadata only: safe to save
python3 <skill>/scripts/scan_crypto.py . --json > crypto-inventory.json   # for a CBOM / tracking
python3 <skill>/scripts/scan_crypto.py . --show-snippets | less           # redacted source lines, view locally
```

Read the hits. It's a heuristic grep, so confirm each one in context and drop false positives (docs, comments, unrelated "rsa" substrings). Also inspect manually:

- **Dependency manifests** (`package.json`, `requirements*.txt`, `pyproject.toml`, `go.mod`, `Cargo.toml`, `pom.xml`, `Gemfile`, `*.csproj`): crypto libraries and versions (`jsonwebtoken`, `jose`, `node-forge`, `pycryptodome`, `cryptography`, `bouncycastle`, `golang.org/x/crypto`, `ring`, `rustls`, `openssl` bindings, `libsodium`/`tweetnacl`).
- **Runtime/base images:** `Dockerfile` `FROM` lines (e.g. a pinned `node:22.x` that predates the OpenSSL 3.5 bump, `python:3.12-slim` on Debian bookworm with OpenSSL 3.0, `ubuntu:24.04` with OpenSSL 3.0.13), Lambda/Cloud Run/Vercel runtime settings, `.nvmrc`, `.python-version`, `go` directive in `go.mod`.
- **Proxy/server configs:** `nginx.conf` (`ssl_ecdh_curve`, `ssl_protocols`), `Caddyfile`, HAProxy (`curves`/`ssl-default-bind-curves`), Envoy (`ecdh_curves`), Traefik (`curvePreferences`), Apache (`SSLOpenSSLConfCmd Curves`), `sshd_config` (`KexAlgorithms`), IPsec/WireGuard configs.
- **Infra as code:** load balancer TLS policies (AWS ELB `ssl_policy`, e.g. PQ-enabled `ELBSecurityPolicy-TLS13-1-2-PQ-*` policies where offered; GCP SSL policies; Azure Front Door), CloudFront security policies, KMS key specs (`RSA_2048` asymmetric vs `SYMMETRIC_DEFAULT`), ACM cert key algorithms.
- **Key and cert files** found by the scanner (`KEY-MATERIAL`). Report path and type only. A committed private key is a finding regardless of quantum.
- **Hostnames:** extract every outbound and inbound endpoint from configs and env *names*: public web/API, origins behind CDNs, DB poolers *and* direct hosts, auth/identity hosts (often a different stack from the DB host at the same vendor), object storage (remember browser uploads to presigned URLs are a *separate* TLS connection from the API that issued the URL), queues, caches, third-party APIs (payments, email, LLMs, OAuth), SSH bastions, VPN endpoints, MQTT/IoT brokers.

Write `hosts.txt` (one `host[:port[:starttls]]` per line) and `ssh_hosts.txt`.

## 3. Probe live endpoints

Requires OpenSSL ≥ 3.5 for TLS. The script finds Homebrew paths automatically. If no modern OpenSSL is available, use the Docker one-liner in `tools-and-installation.md`.

```bash
python3 <skill>/scripts/probe_tls.py --file hosts.txt
python3 <skill>/scripts/probe_tls.py db.example.com:5432:postgres smtp.example.com:587
python3 <skill>/scripts/probe_ssh.py --file ssh_hosts.txt          # pure Python; any machine
```

How to read the output:
- **Default group** = what a modern OpenSSL client negotiates today. `X25519MLKEM768` means the server *prefers* PQ.
- **Forced PQ = PASS** only if TLS 1.3 completes with the PQ group. A TLS 1.2 fallback is reported as FAIL with "fell back to TLSv1.2", which is correct: RSA key transport and ECDHE-over-1.2 are both quantum-vulnerable.
- **"PQ supported, but the default handshake negotiated a classical group"** describes one OpenSSL client's negotiation with that server. Possible causes: the server's group preference, a HelloRetryRequest path, or middleboxes. Investigate the server's group configuration. Don't over-read it as the server's general preference.
- **Cert sig / key** is the leaf certificate's signature and public-key algorithm. **Handshake sig** is the CertificateVerify scheme. Both are classical almost everywhere today. That's expected and not an HNDL issue. Note them for the PKI section. `cert verify` notes are informational, since this audit is about key exchange.
- For NSS / CNSA-scoped systems, `--groups MLKEM1024` checks the *group* the draft CNSA 2.0 TLS profile uses. A PASS is not a compliance result: check the full profile (cipher suite, signatures, certificates, validated modules) separately.
- SSH: any of `mlkem768x25519-sha256` / `sntrup761x25519-sha512*` counts as PQ-hybrid. Also note missing strict-KEX (Terrapin) as a side finding.

Record for every host: default group, forced result, cert sig, and **owner** (team / platform / vendor).

## 4. Audit client and proxy runtimes (the two-sided trap)

A PQ-capable server negotiates PQ only with clients that offer it. Most teams miss this. The browser→CDN hop is PQ already, but **origin→DB, worker→S3, Lambda→third-party API, and proxy→upstream** hops often aren't.

Run the runtime checker **in every distinct environment** (dev machine, CI runner, each container image, each serverless runtime if you can exec into it):

```bash
python3 <skill>/scripts/check_runtimes.py
docker run --rm -v "$PWD/<skill>/scripts":/w:ro <image> python3 /w/check_runtimes.py   # if the image has python
docker run --rm <image> sh -c 'openssl version; node -p process.versions.openssl 2>/dev/null'
```

Minimums for outbound TLS that offers `X25519MLKEM768` by default:

| Runtime | PQ by default when… | Common trap |
|---|---|---|
| OpenSSL-linked (Python `ssl`, `requests`, `urllib3`, `psycopg`/libpq, curl, Ruby, PHP) | linked **OpenSSL ≥ 3.5** | Ubuntu 24.04 / Debian 12 ship OpenSSL 3.0.x, so everything on them is classical. Python's `ssl` uses the *system* OpenSSL, while the `cryptography` wheel bundles its own. The two can differ. |
| Node.js | bundled **OpenSSL ≥ 3.5**: Node 24.5+ and late-2026 22.x builds. Check `process.versions.openssl`. Primitive APIs: ML-DSA 24.6, ML-KEM/`encapsulate` 24.7, SLH-DSA 24.8 | Pinned older Node (e.g. 22.17 has OpenSSL 3.0.16) is classical. An ORM engine with its own TLS stack (e.g. a Rust query engine) may be PQ while Node's own `fetch`/`pg`/AWS SDK isn't |
| Go | binary **built with Go ≥ 1.24** | Old binaries (including Caddy < 2.10, older Terraform providers and CLIs) stay classical until rebuilt. Go 1.23 offered only pre-standard Kyber. `CurvePreferences` is an *enablement set* (order is ignored in 1.24+), so a list *without* `X25519MLKEM768` disables it, and `GODEBUG=tlsmlkem=0` does too |
| Java | JDK 24+ has ML-KEM/ML-DSA APIs. Hybrid TLS groups come in later JDKs | Check `jdk.tls.namedGroups` and the JDK release notes. Verify against a PQ-only test server |
| .NET | .NET 10 APIs. TLS uses the OS stack (SChannel/OpenSSL) | The OS TLS library decides |
| Rust | rustls (recent 0.23.x with aws-lc-rs) prefers X25519MLKEM768 | `ring`-only providers may not |
| nginx / HAProxy / Envoy / Apache | linked OpenSSL ≥ 3.5 / BoringSSL / AWS-LC **and** a curve list that includes the hybrid | An explicit `ssl_ecdh_curve X25519:prime256v1` *removes* PQ even on a capable build |
| Electron | Chromium side (`net.fetch`) is PQ. The main-process Node `fetch` uses Node's OpenSSL | Use `net.fetch` or an Electron version whose Node bundles OpenSSL ≥ 3.5 |
| Mobile | Chrome/Android WebView and Cronet: PQ. Apple: iOS/macOS 26 URLSession/Network.framework enable hybrid PQ TLS | Custom TLS stacks and certificate pinning libraries may lag |
| OpenSSH | client/server ≥ 9.0 (sntrup) or ≥ 9.9/10.0 (mlkem) | Old bastions and appliances. `KexAlgorithms` overrides that drop the PQ entries |
| Java/Go/Python SSH libraries (paramiko, golang.org/x/crypto/ssh, JSch) | check the library changelog for `mlkem768x25519-sha256` | Automation and CI deploy tooling often uses these |

Definitive client test: point the client at a local server that accepts **only TLS 1.3 with the PQ group** (`openssl s_server -tls1_3 -groups X25519MLKEM768`, with a test CA the client trusts; recipe in `tools-and-installation.md` §7). Success proves the client offered PQ. A failure is a strong signal but only conclusive once you've ruled out trust, SNI, and connectivity errors.

## 5. Application-layer crypto

From the scanner output and code reading, classify every asymmetric use:

| Use | Quantum exposure | Typical action |
|---|---|---|
| RSA-OAEP / RSA-KEM / ECIES / ECDH-ES (JWE) / NaCl `box` / libsodium sealed boxes / PGP / age X25519, encrypting **stored or transmitted** data | **HNDL. High** for long-lived data | Move to HPKE with ML-KEM (hybrid), age `-pq`, or a symmetric KEK in KMS/HSM |
| JWT/JWS RS256/ES256/EdDSA, session tokens | Forgery once a CRQC exists. Low HNDL | Short TTLs limit how long a *captured* token is useful, but don't stop an attacker who can mint fresh tokens while verifiers still trust the vulnerable key. Plan ML-DSA, and plan to **remove vulnerable verification keys from verifiers**, as libraries/IdPs allow. Symmetric HS256 between services you control is already quantum-safe |
| Webhook signature verification (Stripe, GitHub, Slack, etc.) | Vendor's choice | **Never change unilaterally.** Many are HMAC (already safe). Track the vendors that use Ed25519/RSA |
| Signed URLs (CloudFront RSA, GCS) | Forgery at time of use, by anyone who can sign while the key is trusted | Low priority today. Track the provider's PQ signing support |
| Custom protocol / homegrown hybrid | Depends | Replace with HPKE/TLS/Noise-PQ. Don't hand-roll combiners |
| Password hashing, HMAC, AES-GCM, ChaCha20-Poly1305, HKDF, SHA-2/3 | None meaningful | **No change.** Say so explicitly in the report |

Also check:
- **Secret reuse and blast radius:** one root secret used for cookies, OAuth state, JWTs, and column encryption. Recommend per-purpose keys or HKDF with distinct `info` labels. This isn't a quantum issue, but the inventory surfaces it, so report it.
- **Classical-weak findings** (MD5/SHA-1 signatures, RSA < 2048, ECB, DES/3DES/RC4, TLS 1.0/1.1): fix *before* PQ work. They're exploitable today.
- **Nonce handling** for AES-GCM (random 96-bit nonces under one key are fine up to ~2^32 messages; counters must never repeat).
- **Crypto-agility:** are algorithms hardcoded or configurable? Are ciphertexts and signatures versioned so that you can migrate them?

## 6. Data at rest: key wrapping, KMS, backups

The data is encrypted with AES, which is fine. Check **how the data key is protected**:
- **Envelope encryption with a symmetric KEK** inside KMS/HSM (AWS KMS `SYMMETRIC_DEFAULT`, GCP/Azure symmetric keys) is quantum-safe as long as the API calls to KMS go over PQ TLS. Many cloud KMS endpoints already support hybrid PQ TLS. Probe them.
- **Data keys wrapped with RSA-OAEP** (asymmetric KMS keys, PGP-encrypted backups, `openssl rsautl` scripts, S3 client-side encryption with RSA): an attacker who copies the archive and the wrapped key today can unwrap it with a CRQC. Treat this as **HNDL, high** for long-lived archives. **Re-wrapping** the same data key under ML-KEM or a symmetric KEK protects *future* copies only: any copy of the old RSA wrap that was already captured still exposes that key. If that matters, **rotate the data key and re-encrypt the retained data**, then destroy the old ciphertext and wraps per retention policy, accepting that copies outside your control can't be recalled.
- **Backups and dumps:** look for unencrypted `.sql`, `.sql.gz`, `.dump`, `.bak`, `.tar` in repos, buckets, and developer machines. Plaintext is worse than any quantum risk.
- **Object storage:** default encryption on, public access blocked, bucket policy denying `aws:SecureTransport=false`.
- **Database TLS:** client `sslmode=verify-full` (or the equivalent), and a server-side TLS library that supports PQ.

## 7. Signatures, PKI, code and firmware signing

- **Web PKI certificates** (ECDSA/RSA): classical everywhere. Browsers don't yet accept ML-DSA web certificates, and approaches like Merkle Tree Certificates are being trialed. *Action:* none urgent, but make certificate automation (ACME, short lifetimes) solid so the eventual swap is routine.
- **Private PKI** (internal CAs, mTLS, device identity): you control both ends. Plan ML-DSA-65/87 (or composite/hybrid certificates) roots and intermediates, check that your CA software, HSMs, and relying parties parse them (OpenSSL 3.5+ can issue and verify ML-DSA X.509), and budget for larger chains.
- **Code signing / software updates / firmware / secure boot:** the CNSA 2.0 priority and the Dec 2026 NSA advisory focus. Inventory every verification key baked into devices or installers, and its replacement path. Plan **LMS/XMSS** (HSM-backed, state-managed) or **ML-DSA-87** for new roots, and ship dual-signature verifiers *before* the classical root must be retired.
- **SSH host and user keys:** classical in mainstream servers today. Low HNDL risk. Track vendor support.
- **DNSSEC, document signing, timestamping:** long-lived verification needs. Note them for roadmap planning.

## 8. Vendors and third parties

For each vendor in the data path (CDN, cloud, DB-as-a-service, auth, payments, email, LLM APIs, MDM, VPN, HSM/KMS), record: probe result, published PQ roadmap (link), whether *their* outbound connections (e.g. webhooks to you) are PQ, contract or procurement clauses (CNSA 2.0 / NIST timelines), and an owner. Don't propose hacky workarounds such as tunneling around a vendor. Put the vendor on a watchlist with a quarterly re-probe.

## 9. Prioritize

Order by **exposure × data shelf life × control**:

1. **Now (team controls, high exposure):** classical-weak primitives, committed private keys and plaintext backups, server TLS configs that block PQ, client runtimes linked to OpenSSL < 3.5 (including Node builds bundling it) or built with Go < 1.24 that carry long-lived data, RSA-wrapped archives, SSH bastions without PQ KEX.
2. **Next (runtime/platform upgrades):** base images, serverless runtimes, proxies, DB drivers, SSH tooling libraries. Plus crypto-agility work (versioned ciphertexts, configurable algorithms).
3. **Planned (signatures/PKI):** private PKI roots, code/firmware signing, device trust anchors, long-term document signatures. Start early because of lead time.
4. **Watchlist (vendor-blocked):** documented, owned, re-probed quarterly.

Say explicitly which items need **no action** (AES/ChaCha/SHA-2/HMAC/password hashes, an already-PQ edge) and which are merely **low priority** (short-TTL tokens and signed URLs, whose signing keys still need a migration path).

## 10. Report

Use `../assets/audit-report-template.md`. It must include:
1. Executive summary (5–8 lines: posture, top 3 risks, what's already fine, no-panic statement)
2. Live endpoint table (TLS + SSH) with owner
3. Client runtime table
4. Application crypto, secrets, and storage table
5. Signatures/PKI section
6. Phased remediation plan with **exact commands/config diffs and the verification command for each**
7. Vendor watchlist with re-probe command
8. Appendix: scanner summary, tool versions, date of probes

## 11. Re-verification after fixes

Every remediation item gets a verification line, e.g.:
- nginx curve fix → `probe_tls.py app.example.com` shows default group `X25519MLKEM768`
- Node upgrade → `node -p process.versions.openssl` ≥ 3.5, plus a handshake against a PQ-only test server
- SSH → `probe_ssh.py bastion` lists `mlkem768x25519-sha256`
- Archive key rotation/re-encryption → test restore with the new key, confirm old ciphertext and RSA wraps are destroyed per retention policy, and record residual exposure from copies captured earlier

Schedule a quarterly re-run of `probe_tls.py --file hosts.txt` and `probe_ssh.py --file ssh_hosts.txt` (cron/systemd timer/CI) for the vendor watchlist.
