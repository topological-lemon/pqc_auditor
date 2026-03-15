# pqc-auditor

A static analysis tool for identifying cryptographic algorithms vulnerable
to quantum attack in Python, Go, and Java codebases. Produces structured
migration reports mapped to NIST Post-Quantum Cryptography standards.

## Why this exists

Harvest Now, Decrypt Later (HNDL) attacks are already underway. Adversaries
are collecting encrypted traffic today with the intention of decrypting it
once cryptographically-relevant quantum computers (CRQCs) are available.
For long-lived secrets — government communications, medical records,
financial data — the migration window is not years away. It is now.

Most engineering teams do not have a clear picture of where quantum-vulnerable
cryptography lives in their codebase. This tool produces that picture.

## What it detects

| Algorithm | Quantum threat | HNDL risk | NIST replacement |
|-----------|---------------|-----------|-----------------|
| RSA (all key sizes) | Shor's algorithm | ✓ Critical | ML-KEM, ML-DSA |
| ECDSA / ECDH | Shor's (ECDLP) | ✓ Critical | ML-DSA, FALCON |
| DSA | Shor's algorithm | ✓ Critical | ML-DSA, SPHINCS+ |
| DH / DHE | Shor's algorithm | ✓ Critical | ML-KEM |
| AES-128 | Grover's algorithm | ✗ | Upgrade to AES-256 |
| SHA-1 | Grover's + classically broken | ✗ | SHA-3, SHA-256 |
| MD5 | Classically broken | ✗ | SHA-256 |

## Installation

```
pip install -e .
```

## Usage

```bash
# Scan a codebase (application mode — recommended)
pqc-auditor ./my-repo

# Generate a markdown report
pqc-auditor ./my-repo --format markdown --output report.md

# JSON output for CI integration
pqc-auditor ./my-repo --format json --output findings.json

# Library mode — includes crypto library internals
pqc-auditor ./my-repo --mode library --min-severity critical
```

## Scan modes

**application** (default): Excludes crypto library implementation files
(hazmat/, Crypto/, ssl.py, hashlib.py etc.) and focuses on call sites —
the locations that represent actual migration work.

**library**: Scans everything including crypto library internals. Use this
to audit the cryptographic libraries themselves.

The distinction matters. Scanning CPython's stdlib produces 128 findings in
library mode and 86 in application mode. The 42-finding delta is the filter
correctly suppressing implementation files. On a real application codebase
the score difference between modes is more pronounced.

## Real-world scan: CPython stdlib

Scanned against /usr/lib/python3 to validate detection coverage:

- 3,507 files scanned (application mode)
- 86 findings across ssl, hashlib, imaplib, ftplib, http, and third-party
  packages (paramiko, pyOpenSSL) installed into the stdlib path
- Risk score: 100/100 — driven by RSA, ECDSA, DSA, and ECDH usage with
  HNDL weighting
- Score saturation is expected on large platform libraries; the score is
  more discriminating on application codebases with fewer crypto call sites

## Risk scoring

Findings are weighted by severity and HNDL exposure:

- Critical (HNDL): 10 × 1.5 = 15 points per finding
- Critical (no HNDL): 10 points
- High: 6 points
- Medium: 3 points
- Low: 1 point

Score is normalised to 0–100. A score above 60 with any HNDL findings
should be treated as requiring immediate migration planning.

## Limitations

- Python files are parsed with AST (accurate). Go and Java use regex
  (higher false-positive rate — verify findings manually).
- Does not detect cryptography in binary dependencies, native extensions,
  or network calls to external services.
- Does not assess key management, protocol configuration, or
  implementation correctness — only algorithm usage.
- Application mode may miss call sites in packages with non-standard
  directory structures. Use --mode library and add manual --exclude flags
  in those cases.

## NIST PQC standards (FIPS 203/204/205)

NIST finalised the first post-quantum standards in August 2024:

- **ML-KEM** (FIPS 203, formerly CRYSTALS-Kyber) — key encapsulation
- **ML-DSA** (FIPS 204, formerly CRYSTALS-Dilithium) — digital signatures
- **SLH-DSA** (FIPS 205, formerly SPHINCS+) — stateless hash-based signatures
- **FN-DSA** (FIPS 206, draft — based on FALCON, final standard expected 2026/2027) — compact lattice signatures

NIST also selected HQC (March 2025) as a code-based KEM alternative
to ML-KEM — standardisation in progress.

Migration priority: replace RSA/ECDH key exchange with ML-KEM first
(addresses HNDL), then migrate signature schemes.

## Development

```
pytest --cov=pqc_auditor tests/
```
