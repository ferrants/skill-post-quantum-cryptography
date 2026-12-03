# Tools, installation, and server configuration

Read this when installing PQ-capable tooling, upgrading a runtime, configuring a server/proxy for hybrid key exchange, or setting up a test harness. Commands marked ✅ were run successfully while building this skill (Dec 2026: Alpine OpenSSL 3.5.10, OpenSSH 10.3, age 1.3.2, nginx + HAProxy 3.4 on OpenSSL 3.5, Node 24.23, Go 1.27, pyca/cryptography 48.0.1 and 51.0.0).

## Contents
1. Version cheat sheet
2. OpenSSL 3.5+ (macOS, Linux, Docker)
3. OpenSSH
4. age (file encryption)
5. Language runtimes: Python, Node.js, Go, Java, .NET, Rust
6. Server and proxy configuration (nginx, Caddy, HAProxy, Apache, Envoy, Traefik, sshd)
7. Test harness: PQ-only server, packet capture, browser check
8. Other tools worth knowing

---

## 1. Version cheat sheet

| Tool | PQ capability arrives | Notes |
|---|---|---|
| OpenSSL | **3.5.0** (LTS, Apr 2025) | ML-KEM, ML-DSA, SLH-DSA. TLS default groups include `X25519MLKEM768`. 4.x continues this |
| BoringSSL / AWS-LC | yes | Chrome, Cloudflare, AWS s2n |
| LibreSSL | recent versions add ML-KEM hybrids | macOS `/usr/bin/openssl` is LibreSSL. Don't use it for probing |
| OpenSSH | 9.0 (sntrup761 default), 9.9 (mlkem768x25519 added), **10.0 (mlkem default)** | 10.1+ warns when a non-PQ KEX is negotiated |
| age | **1.3.0** | `age-keygen -pq` (ML-KEM-768 + X25519) |
| GnuPG | 2.5.x | ML-KEM (Kyber) composite encryption per the OpenPGP PQC draft. Both sides need support |
| Python `cryptography` | **48** | ML-KEM-768/1024, ML-DSA-44/65/87, HPKE incl. ML-KEM suites, in binary wheels |
| Python `ssl` | linked OpenSSL ≥ 3.5 | python.org/Homebrew builds and Debian 13 / Ubuntu 26.04 based images |
| Node.js | any release **bundling OpenSSL ≥ 3.5**: 24.5+ (24.4 still had 3.0 ✅), and late-2026 22.x builds (22.23.5 bundles 3.5.9 ✅). APIs: ML-DSA 24.6, ML-KEM + `encapsulate` 24.7, SLH-DSA 24.8 ✅ | `crypto.encapsulate/decapsulate`, `ml-kem-*`, `ml-dsa-*`, `slh-dsa-*` key types |
| Go | **1.24** (`crypto/mlkem`, TLS default hybrid), 1.26 (adds NIST-curve hybrids to the default), **1.27** (`crypto/mldsa`) | Older binaries must be rebuilt. 1.23 had only pre-standard Kyber |
| Java | JDK 24 (ML-KEM JEP 496, ML-DSA JEP 497) | Hybrid TLS groups in later JDKs. Verify with a PQ-only server |
| .NET | .NET 10 (`MLKem`, `MLDsa`, `SlhDsa`) | Depends on the OS crypto library |
| Caddy | 2.10 | Built with Go 1.24+. Hybrid by default |
| nginx / HAProxy / Apache | any version **linked to OpenSSL ≥ 3.5** (or AWS-LC/BoringSSL) | Plus a curve list that includes the hybrid |
| Chrome / Edge 131+, Firefox 132+ | `X25519MLKEM768` by default | Safari/iOS/macOS 26 enable hybrid PQ TLS |

Base images (checked Dec 2026): `debian:trixie` 3.5.x ✅, `ubuntu:26.04` 3.5.x ✅, `fedora:latest` 4.0.x ✅, `alpine:latest` 3.5.x ✅, `python:3.13-slim` (trixie) 3.5.x ✅. **`ubuntu:24.04` 3.0.13 ✅, so it stays classical.** Node bundles its own OpenSSL, so check `process.versions.openssl`: Node 22.17 bundled 3.0.16, while `node:22` images from Dec 2026 (22.23.5) bundle 3.5.9 ✅. Pinned older images remain classical.

## 2. OpenSSL 3.5+

```bash
openssl version                                   # need 3.5.0+
openssl list -kem-algorithms | grep -i ml-kem     # ✅ ML-KEM-512/768/1024, X25519MLKEM768, SecP256r1MLKEM768 ...
openssl list -tls-groups | tr ':' '\n' | grep -i mlkem   # ✅ X25519MLKEM768, SecP384r1MLKEM1024, MLKEM1024 ...
```

**macOS**
```bash
brew install openssl@3
$(brew --prefix openssl@3)/bin/openssl version
export PQC_OPENSSL="$(brew --prefix openssl@3)/bin/openssl"     # probe_tls.py picks this up
```

**Linux:** use a distro that ships 3.5+ (Debian 13, Ubuntu 26.04, Fedora 42+, Alpine 3.22+, RHEL 10.x per vendor notes). On Ubuntu 24.04 / Debian 12, don't replace the system OpenSSL. Use a container or a separately installed build in `/opt` instead.

**Docker fallback for probing from any machine** ✅
```bash
docker run --rm -v "$PWD/<skill>/scripts":/w:ro alpine:latest sh -c \
  'apk add -q openssl python3 >/dev/null && python3 /w/probe_tls.py example.com api.example.com'
```

Manual handshake checks ✅:
```bash
echo | openssl s_client -connect example.com:443 -servername example.com -brief 2>&1 | grep -E "Protocol|group|Temp Key"
# PQ:        "Negotiated TLS1.3 group: X25519MLKEM768"
# classical: "Peer Temp Key: X25519, 253 bits"
echo | openssl s_client -connect example.com:443 -servername example.com -groups X25519MLKEM768 -brief   # forced
```

## 3. OpenSSH

```bash
ssh -V
ssh -Q kex | grep -E 'mlkem|sntrup'                      # ✅ client support
ssh -vv -o BatchMode=yes user@host exit 2>&1 | grep 'kex: algorithm'   # what was negotiated (needs network access)
python3 <skill>/scripts/probe_ssh.py host                # ✅ what the server offers, no auth
```

Server config (`/etc/ssh/sshd_config`). On OpenSSH 10.x the defaults are already PQ-first, so the best fix is often to **delete** a custom `KexAlgorithms` line. To be explicit:
```
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org
```
Validate before reloading: `sshd -t && systemctl reload ssh` (or `sshd`). Keep an existing session open while you test.

## 4. age (file encryption) ✅

```bash
age --version                                   # need v1.3.0+
age-keygen -pq -o private-key.txt               # hybrid ML-KEM-768 + X25519 identity
age-keygen -y private-key.txt > recipient.txt   # "age1pq1..." (~1,960 chars)
age -R recipient.txt -o note.age note.txt
age -d -i private-key.txt -o recovered.txt note.age
cmp note.txt recovered.txt && echo "round trip OK"
```
Share `recipient.txt` and keep `private-key.txt` private. PQ recipients are long. Use `-R file` rather than pasting them on the command line. Install: `brew install age`, `apk add age`, `apt install age` (check the version), or a GitHub release binary.

## 5. Language runtimes

**Python** ✅
```bash
python3 -c "import ssl; print(ssl.OPENSSL_VERSION)"      # outbound TLS (requests/urllib3/httpx) uses this
pip install -U 'cryptography>=48'                          # ML-KEM/ML-DSA/HPKE in the binary wheel
python3 <skill>/scripts/pqc_selftest.py                    # 53 behavioral checks
```
`psycopg`/`psycopg2` use **libpq's** OpenSSL, which may differ from Python's. `boto3`/`requests` follow Python's `ssl`. Upgrading the base image is usually the fix.

**Node.js** ✅
```bash
node -p "process.version + ' OpenSSL ' + process.versions.openssl"   # need bundled OpenSSL >= 3.5
nvm install 24 && nvm use 24        # or the latest 22.x; or FROM node:24-slim / Lambda nodejs24.x where available
# Node 22's tls getEphemeralKeyInfo() returns {} for hybrid groups, so verify with the PQ-only server in section 7 instead
```
Also check the TLS stacks that platforms put *in front of* Node (serverless edge, ORMs with native engines).

**Go** ✅
```bash
go version       # 1.24+: crypto/tls offers X25519MLKEM768 by default; crypto/mlkem; 1.27+: crypto/mldsa
```
Rebuild binaries with a 1.24+ toolchain. `tls.Config.CurvePreferences` is an enablement set (Go ignores its order and uses an internal preference), so leave it empty or make sure it includes `tls.X25519MLKEM768`. The opt-out is `GODEBUG=tlsmlkem=0`, so check for it in deploy configs.

**Java:** JDK 24+ `KeyPairGenerator.getInstance("ML-KEM")`, `KEM.getInstance("ML-KEM")`, `Signature.getInstance("ML-DSA")`. For TLS hybrids, check `jdk.tls.namedGroups` support in your JDK's release notes, and test against the PQ-only server below. Bouncy Castle provides PQ algorithms for older JDKs.

**.NET 10:** `System.Security.Cryptography.MLKem`, `MLDsa`, `SlhDsa`. Check `MLKem.IsSupported` at runtime (it depends on the OS library).

**Rust:** `rustls` with the `aws-lc-rs` provider offers `X25519MLKEM768` by default in recent 0.23.x. Pure-Rust options include `libcrux-ml-kem` (formally verified) and RustCrypto `ml-kem`/`ml-dsa` crates (check maturity and audit status).

## 6. Server and proxy configuration

**nginx** (linked OpenSSL ≥ 3.5, check with `nginx -V`) ✅
```nginx
ssl_protocols TLSv1.2 TLSv1.3;
ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;
```
Without an explicit `ssl_ecdh_curve`, an OpenSSL 3.5 build already uses PQ-first defaults. An explicit **classical-only** list (e.g. `X25519:prime256v1`) **disables PQ**. Verified: that config probes as FAIL.

**HAProxy** (linked OpenSSL ≥ 3.5 or AWS-LC) ✅
```
global
    ssl-default-bind-curves X25519MLKEM768:X25519:P-256
```
For backends (HAProxy as a client): `ssl-default-server-curves` or per-server `curves`.

**Caddy ≥ 2.10:** hybrid by default. If the Caddyfile sets `curves`, include `x25519mlkem768`.

**Apache httpd** (mod_ssl, OpenSSL ≥ 3.5): `SSLOpenSSLConfCmd Curves X25519MLKEM768:X25519:prime256v1`

**Envoy** (BoringSSL): `ecdh_curves: ["X25519MLKEM768", "X25519", "P-256"]` in `tls_params` (check your Envoy version's docs for the exact name).

**Traefik / Go servers:** Go 1.24+ build. Any `curvePreferences` list must include `X25519MLKEM768`.

**CDNs/load balancers:** Cloudflare (edge and origin connections support hybrid), AWS ELB/CloudFront (PQ TLS security policies where offered), GCP/Azure (check current docs). Always verify with `probe_tls.py`. Don't rely on the console label.

After any change: `nginx -t` / `haproxy -c -f` / `apachectl configtest`, reload, then `probe_tls.py host` → default group `X25519MLKEM768`.

## 7. Test harness

**PQ-only TLS server (tests whether a CLIENT offers PQ)** ✅
```bash
T=$(mktemp -d) && cd "$T"          # throwaway dir; delete it afterwards
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout k.pem -out c.pem \
  -subj /CN=localhost -addext subjectAltName=DNS:localhost -days 1
# loopback only, TLS 1.3 only, PQ group only: a classical or TLS 1.2 handshake cannot succeed
openssl s_server -accept 127.0.0.1:7443 -tls1_3 -groups X25519MLKEM768 -cert c.pem -key k.pem -www &
# each client trusts the test cert explicitly (no -k / verification disabled):
curl -s --cacert c.pem -o /dev/null -w '%{http_code}\n' https://localhost:7443/
python3 -c "import ssl,sys,urllib.request;print(urllib.request.urlopen('https://localhost:7443/',context=ssl.create_default_context(cafile=sys.argv[1])).status)" c.pem
node -e "require('https').get('https://localhost:7443/',{ca:require('fs').readFileSync('c.pem')},r=>console.log(r.statusCode)).on('error',e=>console.log('handshake failed:',e.code||e.message))"
kill %1; cd - && rm -rf "$T"
```
**Success (200) proves the client offered PQ**, because the server can't complete any other handshake. Verified: Node 24 and 22.23 succeed, and Node 22.17 (OpenSSL 3.0) fails with `EPROTO`. A **failure** is strong evidence, but confirm it's a handshake failure (alert/EPROTO) and not a trust, SNI, or connection error before concluding.

**ML-DSA certificate (private PKI experiments)** ✅
```bash
openssl req -x509 -newkey ML-DSA-65 -nodes -keyout ca.key -out ca.crt -subj "/CN=PQ Test CA" -days 30
openssl x509 -in ca.crt -noout -text | grep -E "Signature Algorithm|Public Key Algorithm"   # ML-DSA-65
```

**Packet-level evidence:** capture only the test peer, e.g. `sudo tcpdump -i <iface> -w hs.pcap 'host <server-ip> and tcp port 443'`, and delete the file afterwards (captures can contain unrelated metadata). Open it in Wireshark, filter `tls.handshake.type == 1`. In the ClientHello `key_share`, look for group `0x11ec` (X25519MLKEM768). In the ServerHello, look for the selected group.

**Browser:** `https://pq.cloudflareresearch.com`, or Chrome DevTools → Security → Connection: "X25519MLKEM768".

## 8. Other tools worth knowing

- **Open Quantum Safe** (`liboqs`, `oqs-provider`): prototyping and research, with many more algorithms. Its own docs say not to rely on it for production. Prefer OpenSSL 3.5+ native support.
- **sslscan / testssl.sh / nmap `ssl-enum-ciphers`:** recent versions list PQ groups. Useful for broad sweeps, but always confirm with a forced-group handshake.
- **ssh-audit:** SSH server/client configuration audit, including PQ KEX (`pip install ssh-audit`).
- **CBOM** (CycloneDX Cryptography Bill of Materials): a standard format for the crypto inventory. `scan_crypto.py --json` output maps onto it.
- **Rosenpass:** adds a PQ pre-shared key to WireGuard (WireGuard itself is not PQ).
- **Signal / iMessage / Chrome / Cloudflare:** useful for explaining to stakeholders that PQ is already mainstream.
