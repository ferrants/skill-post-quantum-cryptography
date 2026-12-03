# Post-Quantum Readiness Audit: <system / org name>

**Date:** <YYYY-MM-DD> · **Auditor:** <name/agent> · **Scope:** <repos, environments, hosts> · **Method:** static scan, live TLS/SSH probes, runtime inventory (read-only)

## 1. Executive summary

- **Overall posture:** <e.g. "Edge is PQ; 3 of 7 server-side client runtimes are classical; RSA-wrapped backups are the main HNDL risk.">
- **Top risks:** 1) … 2) … 3) …
- **Already quantum-safe, no action needed:** AES-256-GCM data encryption, HMAC webhooks, Argon2 password hashing, <…>
- **No emergency action required.** No passwords or keys need emergency rotation because of the quantum threat. The work is library/config upgrades and planned migrations.
- **Data shelf life considered:** <e.g. customer PII retained 7 years, so key exchange for those flows is priority 1>

## 2. Live endpoints

### TLS
| Host | Default group | Forced `X25519MLKEM768` | Cert signature | Owner | Notes |
|---|---|---|---|---|---|
| | | PASS/FAIL | | You / Platform / Vendor | |

### SSH
| Host | Server | PQ KEX offered | Owner | Notes |
|---|---|---|---|---|
| | | | | |

## 3. Client and proxy runtimes
| Environment | Runtime | TLS library | Offers PQ? | Carries | Impact |
|---|---|---|---|---|---|
| e.g. API container `node:22.17` | Node 22.17 | OpenSSL 3.0.16 | **No** | DB + S3 + Stripe | HNDL on DB traffic |

## 4. Application crypto, secrets, and storage
| Primitive / use | Location | Category | Exposure | Finding / action |
|---|---|---|---|---|
| RSA-OAEP key wrap of backup keys | `scripts/backup.sh:42` | KEX-VULNERABLE | HNDL, 7-yr data | Rotate data key + re-encrypt under age -pq / HPKE ML-KEM; earlier captured wraps stay exposed |
| HS256 JWT | `auth/jwt.ts:10` | SYMMETRIC-OK | none | No change |

## 5. Signatures and PKI
| Trust anchor / signing use | Algorithm | Lifetime / where verified | Plan |
|---|---|---|---|
| Firmware signing root | ECDSA P-256 | devices in field until 2036 | Dual-sign with LMS (HSM) / ML-DSA-87 by <date> |

## 6. Remediation plan

### Phase 1: high-impact items the team controls (now)
| # | Action | Exact change | Verify with |
|---|---|---|---|
| 1 | | ```diff …``` / command | `probe_tls.py …` |

### Phase 2: client and worker runtime upgrades
| # | Action | Exact change | Verify with |
|---|---|---|---|

### Phase 3: secrets separation, storage, and crypto-agility
| # | Action | Exact change | Verify with |
|---|---|---|---|

### Phase 4: signatures and PKI roadmap
| # | Action | Target date | Dependency |
|---|---|---|---|

## 7. Vendor-blocked watchlist
| Vendor / host | Current state | Vendor roadmap link | Owner | Next re-probe |
|---|---|---|---|---|

Re-probe quarterly:
```bash
python3 scripts/probe_tls.py --file hosts.txt; python3 scripts/probe_ssh.py --file ssh_hosts.txt   # run both even if one finds failures
```

## Appendix
- Scanner summary (`scan_crypto.py --summary`)
- Tool versions: OpenSSL <…>, Python <…>, probe date/time and vantage point
- Classical-weak findings fixed regardless of quantum (MD5/SHA-1/RSA-1024/ECB/TLS 1.0)
