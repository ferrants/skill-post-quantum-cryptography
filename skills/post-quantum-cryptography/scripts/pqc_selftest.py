#!/usr/bin/env python3
"""Behavioural tests: do the PQ primitives in this environment work as specified?

These are tests of one implementation, not security proofs. They confirm sizes
and behaviours that the specifications and proofs assume.

Uses pyca/cryptography (>= 48; ML-KEM, ML-DSA and PQ HPKE suites ship in the
binary wheels). For each primitive it checks behaviour AND the byte sizes
published in FIPS 203 / FIPS 204, then demonstrates the security properties
people ask about:

  ML-KEM   encapsulate/decapsulate agree; 32-byte secret; a tampered
           ciphertext yields a DIFFERENT secret with no error (implicit
           rejection - the FO transform's answer to chosen-ciphertext attacks)
  ML-DSA   sign/verify; tampered message, tampered signature, wrong context
           string and wrong key all fail; signing is hedged/randomized
  HPKE     MLKEM768-X25519 and MLKEM1024 suites: round trip, and AEAD rejects
           any modified ciphertext or wrong `info`
  Hybrid   a hand-built X25519 + ML-KEM-768 -> HKDF -> AES-256-GCM flow, to show
           what a KEM-DEM / combiner does: changing EITHER component secret
           breaks decryption. This is an illustration, not a vetted combiner -
           in production use HPKE, X-Wing or the protocol's defined combiner.

Usage:
  python3 pqc_selftest.py            # plain-text report
  python3 pqc_selftest.py --json

Exit codes: 0 = all checks pass, 1 = a check failed or a primitive is missing,
            2 = pyca/cryptography not importable.

If `cryptography` is missing or too old:
  python3 -m venv /tmp/pqc && /tmp/pqc/bin/pip install 'cryptography>=48'
  /tmp/pqc/bin/python pqc_selftest.py
"""

from __future__ import annotations

import argparse
import json
import os
import sys

RESULTS: list[dict] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    RESULTS.append({"check": name, "pass": bool(cond), "detail": detail})


def flip(b: bytes, i: int = 0) -> bytes:
    return b[:i] + bytes([b[i] ^ 0x01]) + b[i + 1:]


# FIPS 203 Table 3 / FIPS 204 Table 2 (bytes)
MLKEM_SIZES = {"ML-KEM-768": (1184, 1088), "ML-KEM-1024": (1568, 1568)}
MLDSA_SIZES = {"ML-DSA-44": (1312, 2420), "ML-DSA-65": (1952, 3309), "ML-DSA-87": (2592, 4627)}


def test_mlkem() -> None:
    from cryptography.hazmat.primitives.asymmetric import mlkem
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    for name, cls in (("ML-KEM-768", mlkem.MLKEM768PrivateKey), ("ML-KEM-1024", mlkem.MLKEM1024PrivateKey)):
        sk = cls.generate()
        pk = sk.public_key()
        pk_raw = pk.public_bytes(Encoding.Raw, PublicFormat.Raw)
        ss_sender, ct = pk.encapsulate()
        ss_recipient = sk.decapsulate(ct)
        exp_pk, exp_ct = MLKEM_SIZES[name]
        check(f"{name}: shared secrets match", ss_sender == ss_recipient)
        check(f"{name}: shared secret is 32 bytes", len(ss_sender) == 32, f"{len(ss_sender)} B")
        check(f"{name}: public key size = FIPS 203", len(pk_raw) == exp_pk, f"{len(pk_raw)} B (expected {exp_pk})")
        check(f"{name}: ciphertext size = FIPS 203", len(ct) == exp_ct, f"{len(ct)} B (expected {exp_ct})")
        check(f"{name}: private key stored as 64-byte seed", len(sk.private_bytes_raw()) == 64)
        ss_bad = sk.decapsulate(flip(ct, 5))
        check(f"{name}: tampered ciphertext -> different secret, no exception (implicit rejection)",
              ss_bad != ss_recipient and len(ss_bad) == 32)
        ss2, ct2 = pk.encapsulate()
        check(f"{name}: encapsulation is randomized", ct2 != ct and ss2 != ss_sender)
        sk2 = cls.from_seed_bytes(sk.private_bytes_raw())
        check(f"{name}: key re-derives deterministically from seed", sk2.decapsulate(ct) == ss_recipient)


def test_mldsa() -> None:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric import mldsa
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    def fails(fn) -> bool:
        try:
            fn()
            return False
        except InvalidSignature:
            return True

    msg = b"release-v2.4.1.tar.gz sha256=..."
    for name, cls in (("ML-DSA-44", mldsa.MLDSA44PrivateKey), ("ML-DSA-65", mldsa.MLDSA65PrivateKey),
                      ("ML-DSA-87", mldsa.MLDSA87PrivateKey)):
        sk = cls.generate()
        pk = sk.public_key()
        sig = sk.sign(msg)
        exp_pk, exp_sig = MLDSA_SIZES[name]
        pk_raw = pk.public_bytes(Encoding.Raw, PublicFormat.Raw)
        check(f"{name}: valid signature verifies", not fails(lambda: pk.verify(sig, msg)))
        check(f"{name}: public key size = FIPS 204", len(pk_raw) == exp_pk, f"{len(pk_raw)} B (expected {exp_pk})")
        check(f"{name}: signature size = FIPS 204", len(sig) == exp_sig, f"{len(sig)} B (expected {exp_sig})")
        check(f"{name}: modified message rejected", fails(lambda: pk.verify(sig, msg + b"!")))
        check(f"{name}: modified signature rejected", fails(lambda: pk.verify(flip(sig, 10), msg)))
        check(f"{name}: wrong public key rejected", fails(lambda: cls.generate().public_key().verify(sig, msg)))
        sig_ctx = sk.sign(msg, context=b"firmware-v1")
        check(f"{name}: context string is bound into the signature",
              not fails(lambda: pk.verify(sig_ctx, msg, context=b"firmware-v1"))
              and fails(lambda: pk.verify(sig_ctx, msg, context=b"docs-v1")))
        check(f"{name}: signing is hedged (randomized)", sk.sign(msg) != sig)


def test_hpke() -> None:
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives import hpke
    from cryptography.hazmat.primitives.asymmetric import mlkem, x25519

    suites = [
        ("HPKE MLKEM768-X25519 / HKDF-SHA256 / AES-256-GCM",
         hpke.Suite(hpke.KEM.MLKEM768_X25519, hpke.KDF.HKDF_SHA256, hpke.AEAD.AES_256_GCM),
         lambda: hpke.MLKEM768X25519PrivateKey(mlkem.MLKEM768PrivateKey.generate(), x25519.X25519PrivateKey.generate())),
        ("HPKE MLKEM1024 / HKDF-SHA384 / AES-256-GCM",
         hpke.Suite(hpke.KEM.MLKEM1024, hpke.KDF.HKDF_SHA384, hpke.AEAD.AES_256_GCM),
         mlkem.MLKEM1024PrivateKey.generate),
    ]
    for name, suite, keygen in suites:
        sk = keygen()
        pk = sk.public_key()
        pt = b"quarterly-payroll.csv contents"
        info = b"app=payroll;v=1"
        ct = suite.encrypt(pt, pk, info=info)
        check(f"{name}: round trip", suite.decrypt(ct, sk, info=info) == pt, f"overhead {len(ct) - len(pt)} B")
        for label, bad_ct, bad_info, bad_sk in (("tampered ciphertext", flip(ct, len(ct) - 1), info, sk),
                                                 ("tampered encapsulation", flip(ct, 3), info, sk),
                                                 ("wrong info", ct, b"app=other", sk),
                                                 ("wrong recipient key", ct, info, keygen())):
            try:
                suite.decrypt(bad_ct, bad_sk, info=bad_info)
                ok, how = False, "accepted"
            except InvalidTag:
                ok, how = True, "InvalidTag"
            except Exception as exc:  # unrelated failure must not count as a rejection
                ok, how = False, f"unexpected {type(exc).__name__}"
            check(f"{name}: {label} rejected", ok, how)


def test_hybrid_kemdem() -> None:
    """Educational: what a hybrid combiner + DEM looks like. Prefer HPKE in real code."""
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import mlkem, x25519
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    raw = (Encoding.Raw, PublicFormat.Raw)
    # recipient long-term keys
    r_kem = mlkem.MLKEM768PrivateKey.generate()
    r_x = x25519.X25519PrivateKey.generate()
    # sender
    ss_pq, ct_pq = r_kem.public_key().encapsulate()
    e_x = x25519.X25519PrivateKey.generate()
    ss_x = e_x.exchange(r_x.public_key())
    e_pub = e_x.public_key().public_bytes(*raw)
    # combiner input: both secrets, plus both ciphertexts/ephemerals and both recipient public keys
    transcript = (ct_pq + e_pub + r_x.public_key().public_bytes(*raw)
                  + r_kem.public_key().public_bytes(*raw))

    def kdf(a: bytes, b: bytes) -> bytes:
        return HKDF(hashes.SHA256(), 32, salt=None, info=b"demo-hybrid-v1" + transcript).derive(a + b)

    key = kdf(ss_pq, ss_x)
    nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, b"hello, future", transcript)
    # recipient
    ss_pq2 = r_kem.decapsulate(ct_pq)
    ss_x2 = r_x.exchange(x25519.X25519PublicKey.from_public_bytes(e_pub))
    check("Hybrid X25519+ML-KEM-768 -> HKDF -> AES-256-GCM round trip",
          AESGCM(kdf(ss_pq2, ss_x2)).decrypt(nonce, ct, transcript) == b"hello, future")

    def rejected(k: bytes) -> bool:
        try:
            AESGCM(k).decrypt(nonce, ct, transcript)
            return False
        except InvalidTag:
            return True

    check("Hybrid: knowing only the ML-KEM secret (X25519 secret wrong) does not decrypt",
          rejected(kdf(ss_pq2, os.urandom(32))))
    check("Hybrid: knowing only the X25519 secret (ML-KEM secret wrong) does not decrypt",
          rejected(kdf(os.urandom(32), ss_x2)))


def main() -> int:
    ap = argparse.ArgumentParser(description="Behavioural tests of PQ primitives (ML-KEM, ML-DSA, PQ HPKE) in this Python environment.",
                                 formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__.split("Usage:")[1])
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    try:
        import cryptography
        from cryptography.hazmat.backends.openssl import backend
        env = {"python": sys.version.split()[0], "cryptography": cryptography.__version__,
               "backend": backend.openssl_version_text()}
    except ImportError:
        print("ERROR: pyca/cryptography not installed. Try:\n"
              "  python3 -m venv /tmp/pqc && /tmp/pqc/bin/pip install 'cryptography>=48' && "
              "/tmp/pqc/bin/python pqc_selftest.py", file=sys.stderr)
        return 2

    for name, fn in (("ML-KEM", test_mlkem), ("ML-DSA", test_mldsa), ("HPKE", test_hpke), ("Hybrid", test_hybrid_kemdem)):
        try:
            fn()
        except (ImportError, AttributeError) as exc:
            check(f"{name}: available in this cryptography build", False, f"{type(exc).__name__}: {exc}")
        except Exception as exc:
            check(f"{name}: unexpected error", False, f"{type(exc).__name__}: {exc}")

    passed = sum(r["pass"] for r in RESULTS)
    if args.json:
        print(json.dumps({"environment": env, "passed": passed, "total": len(RESULTS), "results": RESULTS}, indent=2))
    else:
        print(f"Python {env['python']} | cryptography {env['cryptography']} | {env['backend']}\n")
        for r in RESULTS:
            print(f"  [{'PASS' if r['pass'] else 'FAIL'}] {r['check']}" + (f"  ({r['detail']})" if r["detail"] else ""))
        print(f"\n{passed}/{len(RESULTS)} checks passed")
        if passed != len(RESULTS) and any("available" in r["check"] for r in RESULTS if not r["pass"]):
            print("Some primitives are missing: upgrade with  pip install -U 'cryptography>=48'  (binary wheel).")
    return 0 if passed == len(RESULTS) else 1


if __name__ == "__main__":
    raise SystemExit(main())
