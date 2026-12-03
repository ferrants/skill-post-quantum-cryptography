# Code recipes (tested)

Read this when writing or reviewing code that uses PQ primitives directly. Every snippet below was run successfully while building this skill: Python with pyca/cryptography 48.0.1 and 51.0.0, Node.js 24.23, Go 1.27, OpenSSL 3.5.10, age 1.3.2.

**First choice is no direct crypto code.** Get PQ through TLS/SSH upgrades, HPKE, age, or a vetted protocol library. Use raw ML-KEM only when you control both ends and no higher-level construction fits.

## Contents
1. Python: HPKE with hybrid ML-KEM (recommended pattern)
2. Python: ML-DSA signatures
3. Python: raw ML-KEM → HKDF → AES-256-GCM
4. Node.js: ML-KEM KEM-DEM and ML-DSA
5. Go: ML-KEM, ML-DSA, TLS config
6. OpenSSL CLI
7. age CLI
8. Anti-patterns to flag in review

---

## 1. Python: HPKE with hybrid ML-KEM (recommended pattern)

HPKE (RFC 9180) packages KEM + KDF + AEAD correctly, so you get nonces, key schedule, and context binding without writing them yourself. For a higher security margin, use `hpke.KEM.MLKEM1024` (or `MLKEM1024_P384`) with `KDF.HKDF_SHA384` and `AEAD.AES_256_GCM`. For National Security Systems, the applicable NSA/CNSA protocol profile decides; an algorithm choice alone isn't compliance.

```python
# Encrypt to a recipient with hybrid ML-KEM-768 + X25519 HPKE (pyca/cryptography >= 48)
from cryptography.hazmat.primitives import hpke
from cryptography.hazmat.primitives.asymmetric import mlkem, x25519

suite = hpke.Suite(hpke.KEM.MLKEM768_X25519, hpke.KDF.HKDF_SHA256, hpke.AEAD.AES_256_GCM)

# recipient: generate once, publish the public key, keep the private key safe
recipient_sk = hpke.MLKEM768X25519PrivateKey(
    mlkem.MLKEM768PrivateKey.generate(), x25519.X25519PrivateKey.generate()
)
recipient_pk = recipient_sk.public_key()

# sender
info = b"myapp/backup/v1"  # context: binds ciphertext to a purpose
ciphertext = suite.encrypt(b"database dump bytes", recipient_pk, info=info)

# recipient
plaintext = suite.decrypt(ciphertext, recipient_sk, info=info)
assert plaintext == b"database dump bytes"
print("HPKE OK", len(ciphertext))
```

Overhead for this suite: 1,120-byte encapsulation + 16-byte tag.

## 2. Python: ML-DSA signatures

```python
# Sign and verify with ML-DSA-65 (pyca/cryptography >= 48)
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mldsa

sk = mldsa.MLDSA65PrivateKey.generate()
pk = sk.public_key()
artifact = open(__file__, "rb").read()
sig = sk.sign(artifact, context=b"release-signing-v1")

pem = pk.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
verifier = serialization.load_pem_public_key(pem)
try:
    verifier.verify(sig, artifact, context=b"release-signing-v1")
    print("ML-DSA OK", len(sig))
except InvalidSignature:
    raise SystemExit("signature invalid")
```

Use a **context string** per purpose (domain separation). Keys serialize to standard PEM/SPKI and PKCS#8.

## 3. Python: raw ML-KEM → HKDF → AES-256-GCM

Only when HPKE isn't an option. Note the KDF with an `info` label, the random nonce, and the KEM ciphertext bound as AAD.

```python
# Raw ML-KEM-768 -> HKDF -> AES-256-GCM (only when you control both ends and cannot use HPKE)
import os
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import mlkem
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

sk = mlkem.MLKEM768PrivateKey.generate()
pk = sk.public_key()

# sender
shared, kem_ct = pk.encapsulate()
key = HKDF(hashes.SHA256(), 32, salt=None, info=b"myapp/v1/aes-256-gcm").derive(shared)
nonce = os.urandom(12)
body = AESGCM(key).encrypt(nonce, b"hello", kem_ct)  # AAD binds the KEM ciphertext
wire = kem_ct + nonce + body  # 1088 + 12 + len+16

# recipient
kem_ct, nonce, body = wire[:1088], wire[1088:1100], wire[1100:]
key = HKDF(hashes.SHA256(), 32, salt=None, info=b"myapp/v1/aes-256-gcm").derive(sk.decapsulate(kem_ct))
assert AESGCM(key).decrypt(nonce, body, kem_ct) == b"hello"
print("raw KEM-DEM OK")
```

## 4. Node.js: ML-KEM KEM-DEM and ML-DSA

```javascript
// ML-KEM-768 + HKDF + AES-256-GCM in Node.js (needs crypto.encapsulate: Node 24.7+)
import crypto from 'node:crypto';

const { publicKey, privateKey } = crypto.generateKeyPairSync('ml-kem-768');
const pubPem = publicKey.export({ type: 'spki', format: 'pem' }); // distribute this

// sender
const { sharedKey, ciphertext: kemCt } = crypto.encapsulate(crypto.createPublicKey(pubPem));
const key = Buffer.from(crypto.hkdfSync('sha256', sharedKey, Buffer.alloc(0), 'myapp/v1/aes-256-gcm', 32));
const iv = crypto.randomBytes(12);
const c = crypto.createCipheriv('aes-256-gcm', key, iv);
c.setAAD(kemCt);
const body = Buffer.concat([c.update('hello'), c.final()]);
const tag = c.getAuthTag();

// recipient
const ss = crypto.decapsulate(privateKey, kemCt);
const key2 = Buffer.from(crypto.hkdfSync('sha256', ss, Buffer.alloc(0), 'myapp/v1/aes-256-gcm', 32));
const d = crypto.createDecipheriv('aes-256-gcm', key2, iv);
d.setAAD(kemCt);
d.setAuthTag(tag);
console.log('node KEM-DEM:', Buffer.concat([d.update(body), d.final()]).toString());

// ML-DSA-65 signatures
const sigKeys = crypto.generateKeyPairSync('ml-dsa-65');
const sig = crypto.sign(null, Buffer.from('release.tar.gz'), sigKeys.privateKey);
console.log('node ML-DSA verify:', crypto.verify(null, Buffer.from('release.tar.gz'), sigKeys.publicKey, sig));
```

Node API minimums (verified): ML-DSA 24.6, ML-KEM + `crypto.encapsulate` 24.7, SLH-DSA key types (`slh-dsa-sha2-128s` etc.) 24.8.

## 5. Go: ML-KEM, ML-DSA, TLS config

```go
// ML-KEM-768 (Go 1.24+) and ML-DSA-65 (Go 1.27+)
package main

import (
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/tls"
	"fmt"
	"log"
)

func main() {
	// KEM
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		log.Fatal(err)
	}
	ekBytes := dk.EncapsulationKey().Bytes() // publish these 1184 bytes

	ek, err := mlkem.NewEncapsulationKey768(ekBytes)
	if err != nil {
		log.Fatal(err)
	}
	senderSecret, ct := ek.Encapsulate()
	recipientSecret, err := dk.Decapsulate(ct)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("ML-KEM agree:", string(senderSecret) == string(recipientSecret))

	// Signatures
	sk, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		log.Fatal(err)
	}
	msg := []byte("firmware.bin")
	sig, err := sk.Sign(nil, msg, nil)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("ML-DSA verify:", mldsa.Verify(sk.PublicKey(), msg, sig, nil) == nil, len(sig))

	// TLS: Go 1.24+ offers X25519MLKEM768 by default. CurvePreferences is an
	// enablement set (order ignored); if you set it, include the hybrid.
	_ = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256}}
}
```

## 6. OpenSSL CLI (3.5+)

These write unencrypted private keys and raw shared secrets to disk. The subshell below works in a private temporary directory, stops on the first error, and deletes everything on exit. It never writes to your current directory.

```bash
(
  set -eu
  T=$(mktemp -d); trap 'rm -rf "$T"' EXIT; cd "$T"
  echo 'release contents' > release.tar.gz   # stand-in for a real artifact
  # ML-KEM: key pair, encapsulate, decapsulate
  openssl genpkey -algorithm ML-KEM-768 -out kem.pem
  openssl pkey -in kem.pem -pubout -out kem.pub
  openssl pkeyutl -encap -pubin -inkey kem.pub -out ct.bin -secret ss_sender.bin
  openssl pkeyutl -decap -inkey kem.pem -in ct.bin -secret ss_recipient.bin
  cmp ss_sender.bin ss_recipient.bin && echo "same 32-byte secret"

  # ML-DSA sign / verify (-rawin: sign the message itself, not a pre-hash)
  openssl genpkey -algorithm ML-DSA-65 -out sig.pem
  openssl pkey -in sig.pem -pubout -out sig.pub
  openssl pkeyutl -sign   -inkey sig.pem -rawin -in release.tar.gz -out release.sig
  openssl pkeyutl -verify -pubin -inkey sig.pub -rawin -in release.tar.gz -sigfile release.sig

  # SLH-DSA (7,856-byte signatures for -128s)
  openssl genpkey -algorithm SLH-DSA-SHA2-128s -out slh.pem

  # ML-DSA self-signed CA (private PKI experiments)
  openssl req -x509 -newkey ML-DSA-65 -nodes -keyout ca.key -out ca.crt -subj "/CN=PQ Test CA" -days 30
)
```

The OpenSSL CLI exposes raw KEM operations, not a complete file-encryption format. For files, use age or HPKE.

## 7. age CLI (1.3+)

```bash
age-keygen -pq -o private-key.txt
age-keygen -y private-key.txt > recipient.txt
age -R recipient.txt -o note.age note.txt
age -d -i private-key.txt -o recovered.txt note.age
cmp note.txt recovered.txt
```

## 8. Anti-patterns to flag in review

| Pattern | Why it's wrong | Fix |
|---|---|---|
| Using the KEM shared secret directly as the AES key for many messages | No domain separation, and nonce management gets fragile | KDF with `info`, or HPKE |
| Ignoring the AEAD tag / decrypting without auth | ML-KEM implicit rejection gives a *wrong key*, not an error. Only the AEAD tag detects tampering | Always use AEAD and verify |
| Hand-rolled hybrid: `key = ss_x25519 XOR ss_mlkem`, or hashing without the ciphertexts/public keys | Breaks the "secure if either holds" argument and CCA binding | HPKE hybrid KEM, X-Wing, or the protocol's defined combiner |
| Kyber round-3 / `X25519Kyber768Draft00` / liboqs in production | Pre-standard, not interoperable with FIPS 203 | FIPS 203 ML-KEM via OpenSSL 3.5+/Go/Node/pyca |
| Reusing an LMS/XMSS private key across machines, or restoring it from backup | One-time key reuse enables forgeries | HSM with state management, or ML-DSA/SLH-DSA |
| Setting a TLS curve list that omits the hybrid (`ssl_ecdh_curve X25519:…`, Go `CurvePreferences`, Node `ecdhCurve`) | Silently disables PQ | Include `X25519MLKEM768` (first, where order matters), or remove the override |
| `GODEBUG=tlsmlkem=0` left in deploy config | Disables Go's PQ default | Remove it |
| "Upgrading" AES-GCM/HMAC/SHA-256 for quantum reasons | Wasted effort and new bugs | Keep them. AES-256 if policy requires |
| Bigger RSA keys as a "quantum fix" | Shor scales polynomially | Migrate the algorithm |
| Non-constant-time, unaudited PQ implementations | Side channels (e.g. KyberSlash) | Mainstream libraries, kept patched |
