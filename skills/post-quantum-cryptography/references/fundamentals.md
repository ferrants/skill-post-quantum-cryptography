# Post-quantum cryptography: what it is, what it isn't, and why it helps

Read this when you need to explain PQC to someone, correct a misconception, or justify prioritization. Each section can stand alone.

## Contents
1. The one-paragraph version
2. What a quantum computer breaks and what it doesn't
3. Harvest now, decrypt later, and Mosca's inequality
4. What PQC is
5. What PQC is not (misconceptions)
6. How PQC makes a system more secure, concretely
7. Hybrids: why we combine classical and PQ
8. Timeline anchors
9. Explaining it to non-specialists

---

## 1. The one-paragraph version

Today's public-key cryptography (RSA, Diffie–Hellman, elliptic curves including X25519/Ed25519/ECDSA) relies on factoring and discrete logarithms. A large fault-tolerant quantum computer, usually called a **cryptographically relevant quantum computer (CRQC)**, could solve both efficiently with **Shor's algorithm**. **Post-quantum cryptography** replaces those algorithms with ones built on different math (lattices, hash functions, codes). Those algorithms run on ordinary computers, and no efficient quantum attack on them is known. Symmetric crypto (AES, ChaCha20, SHA-2/3, HMAC) is only mildly affected and stays in place. The urgent part is **key establishment**, because traffic recorded today can be decrypted later. **Signatures** are less urgent but have long migration lead times: firmware, roots of trust and PKI.

## 2. What a quantum computer breaks and what it doesn't

| Primitive | Examples | Quantum attack | Effect | Action |
|---|---|---|---|---|
| Factoring-based | RSA encryption, RSA-KEM, RSA signatures | Shor | **Broken** (polynomial time) | Replace |
| Discrete-log (finite field) | DH, DSA, ElGamal | Shor | **Broken** | Replace |
| Discrete-log (elliptic curve) | ECDH, X25519, X448, ECDSA, Ed25519, secp256k1 | Shor (variant) | **Broken**, and ECC needs *fewer* qubits than RSA at comparable classical strength | Replace |
| Block/stream ciphers | AES-128/192/256, ChaCha20 | Grover | Quadratic key-search speedup at best; Grover parallelizes badly and needs very long serial runs | Keep. Prefer AES-256 where policy (CNSA 2.0) or very long data life demands it |
| Hash functions | SHA-256/384/512, SHA-3 | Grover / BHT | Preimage: quadratic speedup. Collision: theoretical gains outweighed by memory costs | Keep. SHA-384/512 for CNSA |
| MACs / KDFs / password hashing | HMAC, HKDF, PBKDF2, Argon2, bcrypt, scrypt | Grover | Minor | Keep |

Two consequences people miss:
- **Bigger RSA keys do not help.** Shor scales polynomially, so RSA-4096 buys little. Replace the algorithm rather than resizing it.
- **"AES-128 is broken by Grover" is false in practice.** NIST continues to approve AES-128/192/256 (NIST PQC FAQ). Grover needs ~2^64 *sequential* quantum operations on a fault-tolerant machine, and splitting the work across machines gives only a square-root benefit. AES-256 is still the conservative choice and is required by CNSA 2.0.

**How far away is a CRQC?** Nobody knows, and the honest answer is a range. Resource estimates have fallen sharply: 2019 estimates for RSA-2048 were ~20 million noisy qubits running for about 8 hours (Gidney–Ekerå). A 2025 estimate put it under a million noisy qubits in under a week (Gidney). Hardware is far smaller than that today. Treat expert surveys as giving a meaningful probability within 10–15 years. That uncertainty is the reason to migrate now and not wait for a demonstration.

## 3. Harvest now, decrypt later, and Mosca's inequality

**Harvest now, decrypt later (HNDL)**, also called "store now, decrypt later," works like this: an adversary records encrypted traffic or steals encrypted archives *today*, then breaks the key exchange or key wrapping *once a CRQC exists*. The confidentiality of anything with a long shelf life is already at risk. Examples are health records, state secrets, source code, M&A data, biometrics, and long-lived credentials sent over the wire.

**Mosca's inequality**: if **x + y > z**, you are already late.
- **x** = how long the data must stay confidential
- **y** = how long your migration will take, realistically (often 5–10+ years for large organizations, firmware, and PKI)
- **z** = time until a CRQC exists

HNDL applies to **key establishment and key wrapping**: TLS/SSH/VPN handshakes, RSA- or ECDH-wrapped data keys, PGP/age/JWE encryption to classical keys, and KMS envelope keys protected by RSA.

HNDL does **not** apply to signatures and authentication. Forging a signature needs the CRQC at the moment the forgery is used. A recorded TLS session cannot be retroactively impersonated. Signatures still matter because:
- **long-lived trust anchors** (root CAs, firmware/boot keys, code-signing keys, HSM-protected roots, DNSSEC KSKs) can take a decade to rotate across a fleet
- **devices in the field** that can't change their verification key will accept forged updates once a CRQC exists
- **documents and contracts** may need their signatures to stay verifiable for decades

## 4. What PQC is

- **Classical algorithms running on classical hardware.** No quantum hardware, no special network, no new physics. ML-KEM keygen/encaps/decaps is as fast as X25519 or faster on a laptop. The costs are bigger keys, ciphertexts, and signatures.
- **Standardized.** NIST published FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), and FIPS 205 (SLH-DSA) in August 2024. SP 800-208 covers the stateful hash-based signatures LMS and XMSS. FN-DSA (Falcon, FIPS 206) and HQC (a code-based backup KEM selected in March 2025) are in progress.
- **Built on different hard problems:**
  - *Module lattices* (ML-KEM, ML-DSA). The core problem is "Module Learning With Errors" (MLWE): solve noisy linear equations over polynomial rings. Decades of study, with no quantum speedup beyond small generic ones.
  - *Hash functions* (SLH-DSA, LMS, XMSS). Secure as long as the hash function is (preimage/second-preimage resistance etc.). This is the most conservative assumption available.
  - *Codes* (HQC, Classic McEliece). Decoding random linear codes, studied since 1978.
- **A drop-in at the protocol layer, usually not at the API layer.** You mostly get PQC by upgrading a library or protocol (TLS 1.3 with `X25519MLKEM768`, OpenSSH `mlkem768x25519-sha256`, age `-pq`, HPKE with ML-KEM suites) rather than by calling ML-KEM directly.

## 5. What PQC is not (misconceptions to correct)

| Misconception | Reality |
|---|---|
| "Quantum cryptography" = PQC | **Quantum key distribution (QKD)** is different: it uses photons and special hardware/links, only does key distribution, needs an authenticated classical channel anyway, and has had real implementation attacks. NSA and the UK NCSC do not recommend QKD for their systems and prefer PQC. |
| "PQC needs a quantum computer" | It runs on today's CPUs, phones, microcontrollers and HSMs. |
| "Quantum-proof / unbreakable" | It means *no known efficient attack, classical or quantum*. Two NIST-round candidates (SIKE, Rainbow) were broken *classically* in 2022. That is why hybrids and crypto-agility matter. |
| "We need to replace AES and SHA-256" | No. Symmetric primitives stay. Spend the effort on key exchange, key wrapping, and signatures. |
| "Just use bigger RSA/ECC keys" | Shor scales polynomially, so larger classical keys don't fix it. |
| "Our TLS server supports PQ, so we're done" | TLS is negotiated. Every client also has to offer the PQ group, and many server-side *clients* (older Node builds bundling OpenSSL 3.0, Python on OpenSSL 3.0, old Go/Java, proxies, ORMs) don't. The certificate is still classical, which is fine for HNDL but not for long-term authentication. |
| "A KEM is a drop-in for Diffie–Hellman" | A KEM is a one-shot *encapsulation to a public key*. It has no non-interactive static–static agreement, and authenticated key exchanges built on DH (X3DH, Noise patterns, Signal) need protocol redesign (e.g. PQXDH, PQ Noise). |
| "PQ signatures fix compromised keys / bad passwords / phishing" | PQC changes the math under the primitive. It does nothing for key management, endpoint compromise, misuse, or social engineering. |
| "Encrypting with ML-KEM" | ML-KEM doesn't encrypt messages. It establishes a 32-byte shared secret, and you then use a KDF and an AEAD (AES-GCM / ChaCha20-Poly1305). HPKE packages this correctly. |
| "Kyber == ML-KEM" | Close but not byte-compatible. FIPS 203 changed details from Kyber round 3, and pre-standard `X25519Kyber768Draft00` is not `X25519MLKEM768`. Treat Kyber-era deployments as migration targets. |
| "PQC is slow" | ML-KEM and ML-DSA are fast. The costs are *size* (about 1–2 KB extra in a TLS ClientHello, multi-KB signatures) and occasional middlebox breakage from larger handshakes. SLH-DSA is slow to sign and large, by design. |
| "Signatures are as urgent as key exchange" | Not for HNDL. For long-lived roots of trust and firmware, though, lead times make them urgent too (CNSA 2.0 prioritizes software/firmware signing). |

## 6. How PQC makes a system more secure, concretely

1. **It closes the HNDL window going forward.** Once a TLS/SSH/VPN session negotiates a hybrid group, a recording of it is useless to a future CRQC unless ML-KEM itself is broken. Traffic already captured under classical key exchange stays exposed: migration protects future sessions, not past recordings. Data you encrypt to an ML-KEM recipient (age `-pq`, HPKE ML-KEM) or wrap under it stays confidential past Q-day.
2. **It removes a single point of mathematical failure.** In a hybrid, an attacker must break *both* X25519 and ML-KEM. A classical breakthrough against lattices doesn't hurt you, and neither does a quantum computer against curves.
3. **It protects long-lived trust anchors before they're needed.** Firmware verified with ML-DSA or LMS/XMSS can't be forged by a future CRQC. Devices shipped today with a PQ verification key stay updatable safely for their whole service life.
4. **It forces a crypto inventory.** In practice the migration finds MD5/SHA-1, RSA-1024, ECB, hardcoded keys, unrotated secrets, plaintext backups, and one secret reused across five purposes. Fixing those often matters more *today* than the quantum threat. Report them.
5. **It builds crypto-agility.** Systems that can swap algorithms by configuration survive the next break too, whether quantum or classical.

## 7. Hybrids: why we combine classical and PQ

ML-KEM is new (the standards are from 2024), implementations are young, and parameter estimates rest on cryptanalysis that keeps moving. Classical ECDH has decades of deployed confidence but no quantum resistance. A **hybrid** runs both and feeds both secrets into the key derivation. The result stays secure if **either** component holds (see `security-proofs.md` §5 for why).

- TLS 1.3: `X25519MLKEM768` (default in Chrome, Firefox, Edge, Cloudflare, Go 1.24+, OpenSSL 3.5+, Node builds bundling OpenSSL 3.5+, rustls, BoringSSL, AWS-LC), plus `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` for NIST-curve or FIPS-oriented stacks.
- SSH: `mlkem768x25519-sha256` (default in OpenSSH 10.0+), and the older `sntrup761x25519-sha512@openssh.com` (default 9.0–9.9).
- Files: age `-pq` recipients (ML-KEM-768 + X25519), HPKE `MLKEM768-X25519`.
- Messaging: Signal PQXDH and its triple ratchet, Apple iMessage PQ3.

Pure (non-hybrid) PQ is used where policy demands it. The **CNSA 2.0** TLS profile uses standalone ML-KEM-1024. For general-purpose deployments, hybrid is the norm and the safer default.

## 8. Timeline anchors

| Date | Event |
|---|---|
| 1994 | Shor's algorithm published |
| 2016 | NIST PQC competition opens |
| 2022 | NIST selects Kyber, Dilithium, SPHINCS+, Falcon. SIKE and Rainbow broken classically. NSA publishes CNSA 2.0 |
| Aug 2024 | FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA) final |
| Late 2024 | Chrome 131 / Firefox switch to `X25519MLKEM768`. NIST IR 8547 initial draft published |
| Mar 2025 | NIST selects HQC as a backup KEM |
| Apr 2025 | OpenSSH 10.0 makes `mlkem768x25519-sha256` the default. OpenSSL 3.5 (LTS) ships ML-KEM/ML-DSA/SLH-DSA and hybrid TLS groups by default |
| 2025–2026 | Go 1.24 (`crypto/mlkem`, default hybrid TLS), Node 24.5 (bundles OpenSSL 3.5) and 24.6–24.8 (ML-DSA, ML-KEM, SLH-DSA APIs), pyca/cryptography 48 (ML-KEM, HPKE), age 1.3 (`-pq`), Go 1.27 (`crypto/mldsa`) |
| Oct 2026 | Final NIST IR 8547: all quantum-vulnerable public-key algorithms **deprecated after 2030, disallowed after 2035**. Federal high-value/high-impact systems (EO 14412, OMB M-26-15): PQ key establishment by **Dec 31, 2030**, signatures by **Dec 31, 2031** |
| Jan 1, 2027 | CNSA 2.0 acquisition gate: new NSS acquisitions must be CNSA 2.0 compliant unless excepted. Later CNSA milestones: check the current CNSSP 15 / NSA FAQ |
| Dec 2, 2026 | NSA advisory urging NSS owners/vendors to accelerate migration, prioritizing firmware signatures and hardware roots of trust |

Verify any date that matters for a compliance decision against the primary source (NIST CSRC, NSA CNSA FAQ). Timelines get revised.

## 9. Explaining it to non-specialists

- **The lock analogy:** "The padlocks on our data (AES) are fine. The problem is how we hand each other the keys. Today we pass keys in envelopes that a future machine will open, and someone may be photocopying the envelopes now. PQC is a new envelope."
- **The one-sentence risk:** "Anything we send today that must stay secret for 10+ years is exposed to future decryption unless the connection uses post-quantum key exchange."
- **The reassuring part:** "This doesn't mean emergency password resets, new hardware, or replacing our encryption. It's mostly upgrading libraries and configs, and the browsers and big clouds have already done their part."
