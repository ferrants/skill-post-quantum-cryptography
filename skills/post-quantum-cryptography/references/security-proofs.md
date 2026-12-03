# Why the PQ algorithms are believed secure, and what that does and doesn't mean

Read this when someone asks "how do we know it's secure?", "what's the proof?", "could lattices be broken?", or "why hybrid?". It also covers **empirical demonstrations** you can run to show the properties hold in a given environment.

## Contents
1. What a "proof" means in cryptography
2. ML-KEM: from a hard lattice problem to IND-CCA2
3. ML-DSA: Fiat–Shamir with aborts, EUF-CMA/SUF-CMA
4. SLH-DSA, LMS, XMSS: security from hash functions alone
5. Hybrid combiners: why "secure if either holds"
6. What the proofs do NOT cover
7. Cryptanalysis track record (the evidence beyond proofs)
8. Empirical demonstrations you can run
9. How to talk about assurance honestly

---

## 1. What a "proof" means in cryptography

Modern crypto does not prove that algorithms are unbreakable. It proves **reductions**: *"any attacker who breaks scheme S with advantage ε, using resources T, can be turned into an algorithm that solves hard problem P with advantage ≈ε′ using resources ≈T′."* Confidence then rests on two things:

1. **The reduction:** a mathematical proof, often machine-checked for parts of ML-KEM. It can be *tight* (ε′ ≈ ε) or *loose* (ε′ much smaller, so it says less about concrete parameters).
2. **The assumption:** that problem P (e.g. Module-LWE) is hard for classical *and quantum* computers. This is **not proven**. It's supported by decades of failed attacks, worst-case-to-average-case connections for lattices, and public cryptanalysis.

Proofs live in models:
- **Standard model:** no idealized components.
- **Random oracle model (ROM):** hash functions treated as ideal random functions.
- **Quantum random oracle model (QROM):** the attacker can query the hash *in superposition*. This is the right model for post-quantum claims, and both ML-KEM and ML-DSA have QROM proofs.

Security goals you'll see:
- **IND-CCA2** for KEMs and encryption: even an attacker who can get any *other* ciphertext decapsulated can't distinguish the real shared secret from random.
- **EUF-CMA / SUF-CMA** for signatures: after seeing signatures on chosen messages, the attacker can't produce a valid signature on a new message (EUF), or even a new signature on an old message (SUF).

**NIST security categories** (1/3/5) map parameter sets to "at least as hard as key search on AES-128/192/256". Categories 2 and 4 are pegged to SHA-256/SHA-384 collision search.

## 2. ML-KEM: from a hard lattice problem to IND-CCA2

**Hard problem: Module Learning With Errors (MLWE).** Pick a secret vector **s** of small polynomials. Publish a random matrix **A** and **t = A·s + e**, where **e** is small "noise". Recovering **s**, or even telling **(A, t)** apart from uniform random, is believed hard. LWE (Regev 2005) has a *worst-case to average-case* reduction: solving random instances is at least as hard as solving certain lattice problems (approximate SIVP/GapSVP) in the *worst case*, for quantum algorithms. The module/ring versions add algebraic structure for efficiency. That structure is studied intensively, and no useful attack on the module setting at these parameters is known.

**Construction (two layers):**
1. **K-PKE** is a simple LWE public-key encryption scheme. It is **IND-CPA** secure (secure against passive attackers) assuming MLWE is hard.
2. The **Fujisaki–Okamoto (FO) transform** with **implicit rejection** turns it into an IND-CCA2 KEM. On decapsulation, the recipient *re-encrypts* the recovered message and checks the result matches the ciphertext. If it doesn't, the output is a pseudorandom value derived from a secret `z` instead of an error. For correctly formatted ciphertexts, attackers can't tell a rejection from a success, which blocks chosen-ciphertext and reaction attacks.

Scope of implicit rejection: it covers a **correctly formatted** ciphertext that fails the re-encryption check. Inputs of the wrong length, or encapsulation keys that fail FIPS 203's input checks, are rejected explicitly with an error. That's fine, because those checks don't depend on secret data.

**Proof status:** IND-CCA2 security of the FO-transformed KEM reduces to IND-CPA of K-PKE in the QROM (Hofheinz–Hövelmanns–Kiltz 2017 and follow-ups), assuming the hash functions behave as random oracles. The QROM bounds are non-tight. Parameter selection therefore relies on **concrete cryptanalysis** (the "lattice estimator": costs of the best BKZ/sieving attacks, including quantum sieving speedups) and not on the reduction's numbers. Formal verification efforts (e.g. EasyCrypt/Jasmin and the formally verified libcrux/ML-KEM implementations) have machine-checked parts of the spec, the proof, and implementation correctness.

`pqc_selftest.py` checks implicit rejection directly: flip one bit of the ciphertext and decapsulation returns a *different* 32-byte secret with no error.

## 3. ML-DSA: Fiat–Shamir with aborts

**Hard problems:** MLWE (so the public key hides the secret) and **Module-SIS / SelfTargetMSIS**: finding a short vector **z** with **A·z = 0** (or hitting a hash-derived target) is hard.

**Construction:** a lattice identification protocol made non-interactive with **Fiat–Shamir**: the challenge is a hash of the commitment and message. The signer computes **z = y + c·s**. To keep **z** from leaking **s**, the signer **rejects and retries** ("aborts") whenever **z** would fall outside a range chosen so the distribution of accepted **z** values doesn't depend on **s**. That property, together with hints and other signature components, is what the security proof analyzes. It is not a claim that the entire signature is statistically independent of the key. Hedged randomness (`rnd`) is a mitigation against some fault and side-channel attacks, and the deterministic component keeps signing safe if the RNG fails. How much it helps depends on the implementation.

**Proof status:** Kiltz–Lyubashevsky–Schaffner (2018) proved QROM security for a *variant* of Dilithium under MLWE and SelfTargetMSIS. Later work, including NIST-supported analysis, has examined the standardized scheme's QROM security more directly, with its own assumptions and bounds. FIPS 204 targets **strong** unforgeability. As with ML-KEM, parameters are set by concrete cryptanalysis, not by the reductions' numbers. When precision matters, cite the specific paper, security goal, model, and parameter scope.

Behavioral checks in the self-test: tampered message, tampered signature, wrong key, and a mismatched **context string** are all rejected, and two signatures on the same message differ, which shows randomized signing is active. These checks show the implementation behaves as specified. They don't show fault or side-channel resistance.

## 4. SLH-DSA, LMS, XMSS: security from hash functions alone

These rely only on properties of the hash function (preimage resistance, second-preimage resistance, PRF security, plus some "tweakable hash" properties in SLH-DSA). Quantum computers give at most a **Grover-type square-root** speedup against these, which the parameter sets already account for.

- **One-time signatures** (Lamport, Winternitz/WOTS+): sign by revealing hash preimages. Safe for exactly one message.
- **Merkle trees** authenticate many one-time public keys under one root (the public key).
- **Stateful** (LMS, XMSS): the signer tracks which leaf is next. Small signatures, fast, but state misuse is fatal.
- **Stateless** (SLH-DSA): a hypertree of Merkle trees plus a *few-time* signature (FORS) at the leaves, with leaf choice derived pseudorandomly from the message. No state, but large signatures and slow signing.

Why this matters: **hash-based schemes are the most conservative choice available.** If a breakthrough ever hits lattices, SLH-DSA and LMS/XMSS stay standing, which is why roots of trust and firmware are good candidates for them.

## 5. Hybrid combiners: why "secure if either holds"

A hybrid KEM produces `K = KDF(ss_classical ‖ ss_pq ‖ transcript/context)`. The argument, simplified:

- If the attacker can't learn `ss_pq` (ML-KEM is secure), then the KDF input contains a high-entropy secret unknown to the attacker. Modeling the KDF as a random oracle or a **dual-PRF**, `K` is indistinguishable from random regardless of what happened to `ss_classical`. The same holds the other way round.
- **What gets bound differs per combiner, and each design is analyzed on its own terms:**
  - **TLS 1.3 hybrids (RFC 10024):** the concatenated secrets go into the TLS key schedule, which already hashes the whole handshake transcript (both key shares included).
  - **X-Wing:** hashes both shared secrets plus the X25519 ciphertext and public key. It *deliberately omits* the ML-KEM ciphertext and public key, relying on ML-KEM's own binding properties.
  - **HPKE hybrid KEMs:** follow their own specification.
  - Don't generalize "always hash everything". Use a specified combiner rather than inventing one.
- In TLS 1.3, the concatenated secret goes into HKDF-Extract inside the handshake key schedule, so the "either holds" argument applies to the session keys.

The `pqc_selftest.py` hybrid demo is an *illustration*: changing either component secret breaks decryption. It isn't a proof of combiner security and isn't a vetted combiner.

**Caveat:** "secure if either holds" covers *confidentiality of the established key*. It doesn't protect against an implementation bug that leaks the combined key, or against a broken authentication (signature) layer.

## 6. What the proofs do NOT cover

- **Side channels:** timing, power, EM, cache. Example: *KyberSlash* (2023–24), a variable-time division in several Kyber implementations that leaked key bits over timing. The math was fine and the code was not. Prefer constant-time, widely reviewed implementations (OpenSSL 3.5+, BoringSSL/AWS-LC, Go stdlib, libcrux, PQClean-derived code) and keep them patched.
- **Fault attacks** on signing: hedged ML-DSA helps, but hardware fault resistance is an implementation property.
- **Misuse:** reusing an LMS/XMSS state, reusing AES-GCM nonces, using the KEM secret directly as a long-term key, skipping AEAD tag verification, rolling your own hybrid without transcript binding.
- **Protocol-level issues:** downgrade attacks (a hybrid that falls back silently to classical), authentication still classical, mis-scoped trust.
- **Parameter uncertainty:** lattice attack cost estimates move by a few bits over time. Category 3/5 parameters leave margin, and categories are lower bounds, not exact figures.
- **Unknown unknowns:** a new algorithmic idea. Hybrids and a second foundation (hash-based signatures, HQC) are the hedge against this.

## 7. Cryptanalysis track record (the evidence beyond proofs)

- **Lattices:** studied since the 1980s (LLL, BKZ). The best attacks are still exponential. Quantum algorithms give only modest speedups to lattice sieving. In April 2024 a preprint claimed a polynomial-time quantum algorithm for LWE. Experts found a bug within about 10 days, and the claim was withdrawn. That episode shows the community's scrutiny working, and it is a reason to keep using hybrids.
- **What failed in the NIST process:** **SIKE** (isogenies) was broken classically in about an hour on a laptop (Castryck–Decru, 2022). **Rainbow** (multivariate) was broken classically over a weekend (Beullens, 2022). Neither shares math with ML-KEM/ML-DSA. They show that *young* assumptions can fall, which is why NIST favored lattices (studied far longer) and hash-based schemes, and why hybrids are recommended during the transition.
- **Hash-based:** the security of SHA-2/SHA-3 is among the best-studied assumptions in cryptography.
- **Codes (McEliece, HQC):** McEliece (1978) has survived over 45 years of cryptanalysis.

## 8. Empirical demonstrations you can run

These are tests, not proofs. They confirm the deployed implementation behaves as the specification and proofs require.

| Claim | Demonstration |
|---|---|
| ML-KEM encaps/decaps agree; sizes match FIPS 203 | `python3 scripts/pqc_selftest.py` |
| Implicit rejection (tampered ciphertext gives a different secret, no error) | same |
| ML-DSA rejects modified message/signature/wrong key; context binds; signing is hedged | same |
| HPKE ML-KEM suites authenticate ciphertext and `info` | same |
| Hybrid needs both secrets | same (hybrid section) |
| A server *actually negotiates* PQ key exchange | `python3 scripts/probe_tls.py host` (forced-group PASS needs TLS 1.3 + PQ group) |
| An SSH server offers PQ KEX | `python3 scripts/probe_ssh.py host` |
| A client runtime will offer PQ | `python3 scripts/check_runtimes.py` (capability), then the PQ-only test server (`tools-and-installation.md` §7) for proof |
| Browser PQ | visit `https://pq.cloudflareresearch.com` and check that it reports PQ key agreement, or check DevTools → Security → "Key exchange: X25519MLKEM768" |
| Packet-level evidence | capture only the test handshake (`sudo tcpdump -i <iface> -w hs.pcap 'host <server-ip> and tcp port 443'`), then delete the capture and inspect it in Wireshark: ClientHello `key_share` contains group 0x11EC (4588), ServerHello selects it |

## 9. How to talk about assurance honestly

- Say "**no known efficient classical or quantum attack**", not "quantum-proof".
- Say ML-KEM/ML-DSA are "**secure under the Module-LWE/SIS assumptions, with security reductions in the quantum random oracle model**".
- Recommend **hybrids** for general deployments during the transition, and say why: proven deployment track record plus quantum resistance.
- Recommend **SLH-DSA or LMS/XMSS** where a lattice break would be catastrophic and the operational cost is acceptable.
- Separate **mathematical security** (very strong), **implementation security** (depends on library maturity and patching), and **deployment security** (depends on whether both ends actually negotiate it, which you verify with the probes).
