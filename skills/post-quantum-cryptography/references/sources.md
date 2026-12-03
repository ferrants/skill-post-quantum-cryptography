# Primary sources

Cite these, not blog posts, when a claim matters for a compliance or architecture decision. Check them for revisions: timelines and drafts change.

## NIST
- PQC overview: https://www.nist.gov/cybersecurity-and-privacy/what-post-quantum-cryptography
- PQC FAQ (incl. Grover / AES guidance): https://csrc.nist.gov/projects/post-quantum-cryptography/faqs
- FIPS 203 ML-KEM: https://csrc.nist.gov/pubs/fips/203/final
- FIPS 204 ML-DSA: https://csrc.nist.gov/pubs/fips/204/final
- FIPS 205 SLH-DSA: https://csrc.nist.gov/pubs/fips/205/final
- SP 800-227 KEM recommendations: https://csrc.nist.gov/pubs/sp/800/227/final
- SP 800-208 stateful hash-based signatures (LMS/XMSS): https://csrc.nist.gov/pubs/sp/800/208/final
- SP 800-38D GCM: https://csrc.nist.gov/pubs/sp/800/38/d/final
- IR 8547 transition to PQC: https://csrc.nist.gov/pubs/ir/8547/final

## NSA (CNSA 2.0)
- CNSA Suite: https://www.nsa.gov/Resources/CNSA-Suite/
- CNSA 2.0 FAQ: https://www.nsa.gov/Press-Room/Digital-Media-Center/Document-Gallery/igphoto/2003071836/
- CNSA 2.0 TLS profile (Internet-Draft): https://datatracker.ietf.org/doc/draft-becker-cnsa2-tls-profile/
- December 2026 advisory: https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/

## IETF
- Hybrid ECDHE-MLKEM key agreement for TLS 1.3 (`X25519MLKEM768`): https://datatracker.ietf.org/doc/html/rfc10024
- HPKE: https://datatracker.ietf.org/doc/html/rfc9180
- LMS: RFC 8554 · XMSS: RFC 8391 · IKEv2 multiple key exchanges: RFC 9370
- ML-DSA in X.509: RFC 9881

## Tools and libraries
- age 1.3.0 release: https://github.com/FiloSottile/age/releases/tag/v1.3.0 · age-keygen manual: https://github.com/FiloSottile/age/blob/main/doc/age-keygen.1.ronn
- pyca/cryptography changelog: https://cryptography.io/en/stable/changelog/ · HPKE API: https://cryptography.io/en/stable/hazmat/primitives/hpke/
- Node.js crypto: https://nodejs.org/docs/latest-v24.x/api/crypto.html
- Go `crypto/mlkem`: https://pkg.go.dev/crypto/mlkem · `crypto/mldsa`: https://pkg.go.dev/crypto/mldsa
- OpenSSL pkeyutl (encap/decap): https://docs.openssl.org/3.5/man1/openssl-pkeyutl/
- OpenSSH release notes: https://www.openssh.com/releasenotes.html
- Open Quantum Safe: https://openquantumsafe.org/

## Related work
- Quantum-safe encryption in practice (guide this skill builds on): https://heyferrante.com
- 0xburn/post-quantum-pqc-audit-skill (audit procedure and TLS prober this skill extends): https://github.com/0xburn/post-quantum-pqc-audit-skill
