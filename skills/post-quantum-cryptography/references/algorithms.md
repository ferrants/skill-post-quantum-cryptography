# Algorithm and parameter selection

Read this when choosing algorithms or parameter sets, answering "which one should I use", sizing protocols, or checking compliance (NIST, CNSA 2.0).

## Contents
1. Which algorithm does what
2. ML-KEM parameter sets
3. ML-DSA parameter sets
4. SLH-DSA parameter sets
5. Stateful hash-based signatures (LMS / XMSS)
6. FN-DSA (Falcon) and HQC, still in progress
7. Size and speed comparison with classical
8. Hybrid identifiers you'll see in the wild
9. CNSA 2.0 (U.S. National Security Systems)
10. NIST transition (IR 8547)
11. Decision guide

---

## 1. Which algorithm does what

| Job | Algorithm | Use it when | Standard |
|---|---|---|---|
| Establish a shared secret | **ML-KEM** (from Kyber) | A protocol needs a secret over a public channel. Feed the 32-byte secret into a KDF, then an AEAD | FIPS 203, SP 800-227 |
| Encrypt/authenticate data | **AES-256-GCM** (or ChaCha20-Poly1305 where allowed) | Protecting bulk data once you have a symmetric key. GCM needs a **unique nonce per encryption under a key** | SP 800-38D |
| General-purpose signatures | **ML-DSA** (from Dilithium) | Certificates, signed messages, software updates, tokens, whenever the ecosystem supports it | FIPS 204 |
| Conservative signatures | **SLH-DSA** (from SPHINCS+) | You want security from hash functions alone and can afford large/slow signatures (roots, long-term archives, low-volume signing) | FIPS 205 |
| Firmware/software signing in controlled environments | **LMS / HSS** or **XMSS / XMSS^MT** | The signer can *reliably* track one-time key usage. Under SP 800-208, keygen and signing happen in a hardware module that doesn't allow private-key export | SP 800-208, RFC 8554, RFC 8391 |
| Hash | **SHA-256 / SHA-384 / SHA-512, SHA-3** | Everywhere. SHA-384/512 for CNSA 2.0 | FIPS 180-4, FIPS 202 |

ML-KEM and ML-DSA are lattice-based. SLH-DSA, LMS, and XMSS are hash-based. None of them depend on RSA or elliptic curves. **A protocol can still include an elliptic curve** (hybrid), and the certificate algorithm is a separate choice from the key-exchange group.

## 2. ML-KEM parameter sets (FIPS 203)

| Parameter set | NIST category | Encapsulation (public) key | Decapsulation key | Ciphertext | Shared secret | Typical reason |
|---|---:|---:|---:|---:|---:|---|
| ML-KEM-512 | 1 (≈AES-128) | 800 B | 1,632 B | 768 B | 32 B | Protocol supports it, category 1 is acceptable, small messages matter |
| **ML-KEM-768** | 3 (≈AES-192) | 1,184 B | 2,400 B | 1,088 B | 32 B | **Default choice**; the ML-KEM half of `X25519MLKEM768` |
| ML-KEM-1024 | 5 (≈AES-256) | 1,568 B | 3,168 B | 1,568 B | 32 B | More margin; **required by CNSA 2.0** |

Implementations may store the decapsulation key as a 64-byte seed (d‖z), as pyca/cryptography does. The sizes above are from FIPS 203. `scripts/pqc_selftest.py` checks the ML-KEM-768/1024 public-key, ciphertext, and shared-secret sizes, plus the 64-byte seed, against the local library (ML-KEM-512 and expanded decapsulation keys aren't exercised, because pyca/cryptography doesn't expose them).

Notes:
- ML-KEM uses **implicit rejection**: a correctly sized ciphertext that fails the re-encryption check decapsulates to a pseudorandom wrong secret without raising an error (wrongly sized inputs are rejected explicitly). Your AEAD tag check is what detects tampering, so don't skip it.
- Validate encapsulation keys on import (FIPS 203 §7.2 modulus check). Good libraries do this for you.
- Never reuse the KEM shared secret directly as an AEAD key across messages. Run it through a KDF with context (HPKE does this).

## 3. ML-DSA parameter sets (FIPS 204)

| Parameter set | NIST category | Public key | Signature | Private key (seed) | Use |
|---|---:|---:|---:|---:|---|
| ML-DSA-44 | 2 | 1,312 B | 2,420 B | 32 B seed (2,560 B expanded) | Size-sensitive, category 2 acceptable |
| **ML-DSA-65** | 3 | 1,952 B | 3,309 B | 32 B seed (4,032 B expanded) | **Default general-purpose** |
| ML-DSA-87 | 5 | 2,592 B | 4,627 B | 32 B seed (4,896 B expanded) | **CNSA 2.0**, long-lived roots |

- **Hedged signing** (randomized plus deterministic components) is the default. It is a *mitigation* against some fault and side-channel attacks whose effectiveness depends on the implementation. A deterministic variant exists for constrained or testing cases.
- **Context strings** (0–255 bytes) bind a signature to a purpose (for example `firmware-v1`). Use them for domain separation.
- **HashML-DSA** (pre-hash) exists, but pure ML-DSA is preferred. For large messages, use "external μ" (a pre-hashed message representative, RFC 9881) when the signer is an HSM.

## 4. SLH-DSA parameter sets (FIPS 205)

12 sets: {SHA2, SHAKE} × {128, 192, 256} × {s = small/slow, f = fast/large}.

| Set | Category | Public key | Signature | Signing speed |
|---|---:|---:|---:|---|
| SLH-DSA-*-128s | 1 | 32 B | 7,856 B | slow (≈ hundreds of ms) |
| SLH-DSA-*-128f | 1 | 32 B | 17,088 B | faster |
| SLH-DSA-*-192s | 3 | 48 B | 16,224 B | slow |
| SLH-DSA-*-192f | 3 | 48 B | 35,664 B | faster |
| SLH-DSA-*-256s | 5 | 64 B | 29,792 B | slow |
| SLH-DSA-*-256f | 5 | 64 B | 49,856 B | faster |

Choose SLH-DSA when you want a second mathematical foundation (a hedge against a lattice break), sign rarely, and verify often. Root CAs, software release signing, and archival signatures are good fits. CNSA 2.0 does **not** include SLH-DSA.

## 5. Stateful hash-based signatures (LMS / XMSS)

- Each one-time key may sign **exactly once**. Reusing state (a VM snapshot restore, a backup restore, two HSMs sharing one key, a crash before the state counter is persisted) can let an attacker forge signatures.
- SP 800-208 requires key generation and signing in a **hardware cryptographic module that does not allow private-key export**.
- The number of signatures is fixed at keygen (tree height), e.g. 2^20 or 2^25.
- Small signatures (~1–3 KB for typical LMS parameters) and fast verification make them a good fit for **boot ROM / firmware verification**. CNSA 2.0 lists LMS/XMSS for software and firmware signing.
- Use them only for low-volume signing with a strong operational process. Otherwise use ML-DSA or SLH-DSA.

## 6. FN-DSA (Falcon) and HQC, still in progress

- **FN-DSA** (FIPS 206, based on Falcon): compact lattice signatures (Falcon-512: ~897 B public key, ~666 B signature; Falcon-1024: ~1,793 B / ~1,280 B). Signing needs careful floating-point/constant-time implementation. Don't deploy it in production until the final FIPS and validated implementations exist.
- **HQC**: code-based KEM selected in March 2025 as a backup to ML-KEM, so the portfolio doesn't rest only on lattices. Standard expected around 2027.
- **Classic McEliece**: very large public keys (≈260 KB–1.3 MB), tiny ciphertexts, and a very conservative assumption. ISO standardization track; not a NIST FIPS.

## 7. Size and speed comparison with classical

| Algorithm | Public key | Ciphertext / signature | Notes |
|---|---:|---:|---|
| X25519 | 32 B | 32 B | classical KEX |
| **X25519MLKEM768** (TLS) | 1,216 B client key share | 1,120 B server key share | 2,272 B more than two X25519 shares, before framing |
| RSA-2048 | 256 B modulus | 256 B | classical (SPKI encoding adds ~38 B) |
| ECDSA P-256 | 64 B raw point | 64 B raw (r‖s; DER ~70–72 B) | classical |
| Ed25519 | 32 B | 64 B | classical |
| ML-DSA-65 | 1,952 B | 3,309 B | ~50× Ed25519 signature |
| SLH-DSA-128s | 32 B | 7,856 B | tiny key, big signature |

Speed: ML-KEM operations are tens of microseconds, comparable to X25519 and much faster than RSA decryption. ML-DSA signing and verification are fast, comparable to ECDSA. The real-world costs are **bytes**: a larger ClientHello can split across packets and break buggy middleboxes, and a TLS certificate chain with ML-DSA adds ~15–20 KB.

## 8. Hybrid identifiers you'll see in the wild

| Context | Identifier | Status |
|---|---|---|
| TLS 1.3 group | `X25519MLKEM768` (0x11EC) | **Current default** across browsers, Cloudflare, OpenSSL 3.5+, Go, Node (OpenSSL 3.5+ builds), rustls, BoringSSL/AWS-LC |
| TLS 1.3 group | `SecP256r1MLKEM768` (0x11EB), `SecP384r1MLKEM1024` (0x11ED) | NIST-curve hybrids (FIPS-oriented) |
| TLS 1.3 group | `MLKEM512`, `MLKEM768`, `MLKEM1024` | Pure PQ. `MLKEM1024` is used by the CNSA 2.0 TLS profile |
| TLS 1.3 group | `X25519Kyber768Draft00` (0x6399) | **Obsolete pre-standard**. Treat as a migration target |
| SSH KEX | `mlkem768x25519-sha256` | OpenSSH 9.9+, default 10.0+ |
| SSH KEX | `sntrup761x25519-sha512@openssh.com` / `sntrup761x25519-sha512` | OpenSSH 8.5+, default 9.0–9.9; still PQ-hybrid |
| SSH KEX | `mlkem768nistp256-sha256`, `mlkem1024nistp384-sha384` | NIST-curve hybrids |
| HPKE KEM | ML-KEM-768/1024, MLKEM768-X25519, MLKEM1024-P384 | pyca/cryptography 48+ |
| age | `age1pq1…` recipient, `AGE-SECRET-KEY-PQ-1…` identity | age 1.3+ (`age-keygen -pq`) |
| IKEv2 | RFC 9370 additional key exchanges + ML-KEM | Vendor-dependent |

The order of a TLS hybrid group name isn't the order of concatenation: `X25519MLKEM768` puts the ML-KEM secret first in the combined secret. That only matters if you're implementing the protocol.

## 9. CNSA 2.0 (U.S. National Security Systems)

| Function | Selection |
|---|---|
| Key establishment | **ML-KEM-1024** |
| Symmetric | **AES-256** (mode per profile) |
| General signatures | **ML-DSA-87** (including software/firmware) |
| Software/firmware signing alternatives | **LMS** or **XMSS** (SP 800-208) |
| Hash | **SHA-384 / SHA-512** |

- SLH-DSA is not in CNSA 2.0. The draft CNSA 2.0 TLS 1.3 profile uses **standalone ML-KEM-1024**, **ML-DSA-87**, and `TLS_AES_256_GCM_SHA384`.
- **Acquisition gate:** per NSA's CNSA 2.0 FAQ and the updated CNSSP 15, new NSS acquisitions must be CNSA 2.0 compliant from **January 1, 2027**, unless an exception applies (NSA guidance, a Protection Profile or Capability Package, or a waiver).
- **Later milestones:** NSA's original per-category schedule (support and prefer from 2025–2027, exclusive use by 2030–2033, all NSS by 2035) has been tightened by the CNSSP 15 update. Secondary sources report phase-out and mandated-use dates around 2030–2031. Read the current CNSSP 15 and NSA CNSA 2.0 FAQ text before quoting any date after 2027 in a plan or contract. nsa.gov blocks most automated fetches, so ask the user to check it in a browser.
- On Dec 2, 2026, NSA urged NSS owners, operators, and vendors to accelerate and prioritize firmware signatures and hardware roots of trust.
- For an NSS deployment, follow the applicable NSA protocol profile and product-validation requirements (NIAP, CMVP/FIPS 140-3). For general-purpose deployments, use what your clients and servers can agree on (usually hybrids).

`scripts/probe_tls.py --groups MLKEM1024` checks only whether a server negotiates the standalone ML-KEM-1024 *group*. That is necessary for the draft CNSA 2.0 TLS profile but nowhere near sufficient: the profile also fixes the cipher suite, signature algorithms, certificates, and validated-module requirements. Never report a probe PASS as "CNSA compliant". `SecP384r1MLKEM1024` is a hybrid group and is *not* what the draft CNSA TLS profile specifies.

## 10. NIST transition (IR 8547)

Final IR 8547 (October 2026):
- **All** quantum-vulnerable public-key algorithms (RSA, ECDSA, EdDSA, DH, ECDH, at every security strength) are **deprecated after 2030** and **disallowed under NIST standards after 2035**. This replaces SP 800-57's earlier plan to disallow 112-bit schemes in 2031.
- **Federal policy on top of NIST:** EO 14412 and OMB M-26-15 direct agencies to mitigate as much quantum risk as feasible by Dec 31, 2030. High-value assets and high-impact systems (and other highly sensitive systems, including data still mission-sensitive in 2030) must adopt PQC for **key establishment by Dec 31, 2030** and **digital signatures by Dec 31, 2031**. Agencies must also support **TLS 1.3 by Jan 2, 2030**. NSM-10's overall 2035 target remains.
- The 2030–2035 deprecation window is for lower-risk and legacy systems. It does not relax the earlier federal deadlines.
- FIPS 140-3 validated modules are adding ML-KEM/ML-DSA/SLH-DSA. If you need FIPS validation, check the CMVP certificate for the algorithms *and* the module version.
- Hybrids: NIST permits combining an approved PQ KEM with classical key establishment (SP 800-227 and SP 800-56C key combination). The approved component is what carries the FIPS claim.

## 11. Decision guide

```
Need confidentiality over a network?            -> use the protocol's hybrid: TLS X25519MLKEM768, SSH mlkem768x25519
Encrypting files/blobs to a recipient key?      -> age -pq, or HPKE MLKEM768-X25519 + AES-256-GCM (NSS: follow the applicable CNSA profile)
Wrapping data keys (envelope encryption)?       -> ML-KEM (via HPKE) or symmetric KEK (AES-256 key wrap) in KMS/HSM; not RSA-OAEP
Signing general data / tokens / certs?          -> ML-DSA-65 (CNSA: ML-DSA-87); hybrid/composite if ecosystem requires
Root of trust that must outlive lattice risk?   -> SLH-DSA, or LMS/XMSS in an HSM with strict state management
Firmware/boot verification on constrained HW?   -> LMS/XMSS (small sigs, simple verifier) or ML-DSA
Symmetric/hash?                                 -> keep AES-256-GCM / ChaCha20-Poly1305 / SHA-2/3; don't "migrate" them
Ecosystem doesn't support PQ yet?               -> track the vendor, make the config agile, don't hand-roll replacements
```
