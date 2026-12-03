# Changelog

## 1.0.0

- Initial release
- post-quantum-cryptography skill: audit workflow, algorithm selection, fundamentals, security proofs, tools/installation, tested code recipes, audit report template
- Scripts (verified against OpenSSL 3.5/4.x, OpenSSH 10.3, Node 22/24, Go 1.27, pyca/cryptography 48 and 51):
  - `probe_tls.py`: TLS default vs forced PQ group probe (TLS 1.2 fallback counts as FAIL; cert signature reporting; STARTTLS; CNSA groups)
  - `probe_ssh.py`: SSH KEXINIT reader for PQ hybrid KEX (no auth, no modern ssh needed)
  - `scan_crypto.py`: crypto inventory classified for PQ migration, with secret redaction
  - `check_runtimes.py`: local runtime PQ capability (OpenSSL, Python, Node, Go, OpenSSH, curl, nginx, Caddy, Java, .NET, age, GnuPG)
  - `pqc_selftest.py`: 53 behavioural checks of ML-KEM, ML-DSA, PQ HPKE, and a hybrid KEM-DEM
- Reviewed with Codex before release: scanner output is metadata-only by default; `--groups` accepts only PQ groups; probes report the leaf cert signature separately from the handshake signature and sanitise targets; SSH KEXINIT validation; runtime checker reports scope and unconfirmed results; NIST IR 8547 final (Oct 2026) and CNSA 2.0 acquisition-gate timelines; Node/Go version details; hardened PQ-only client test harness
