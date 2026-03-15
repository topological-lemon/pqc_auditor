"""Cryptographic algorithm rules and detection patterns."""

from __future__ import annotations

from typing import TypedDict


class AlgorithmRule(TypedDict):
    risk_level: str                  # 'critical' | 'high' | 'medium'
    harvest_now_decrypt_later: bool
    quantum_threat: str
    nist_replacement: list[str]
    migration_complexity: str        # 'low' | 'medium' | 'high'
    notes: str


VULNERABLE_ALGORITHMS: dict[str, AlgorithmRule] = {
    "RSA": {
        "risk_level": "critical",
        "harvest_now_decrypt_later": True,
        "quantum_threat": "Shor's algorithm",
        "nist_replacement": ["ML-KEM (FIPS 203, formerly CRYSTALS-Kyber)", "ML-DSA (FIPS 204, formerly CRYSTALS-Dilithium)"],
        "migration_complexity": "high",
        "notes": (
            "All key sizes (1024, 2048, 4096) are broken by Shor's algorithm on a "
            "sufficiently large quantum computer. Widely used for key exchange and "
            "digital signatures; high migration surface area."
        ),
    },
    "ECDSA": {
        "risk_level": "critical",
        "harvest_now_decrypt_later": True,
        "quantum_threat": "Shor's algorithm (elliptic curve variant)",
        "nist_replacement": ["ML-DSA (FIPS 204, formerly CRYSTALS-Dilithium)", "SLH-DSA (FIPS 205, formerly SPHINCS+)"],
        "migration_complexity": "high",
        "notes": (
            "Elliptic curve discrete logarithm is efficiently solved by Shor's algorithm. "
            "Affects all named curves (P-256, P-384, P-521, secp256k1). "
            "Common in TLS certificates and code-signing pipelines."
        ),
    },
    "ECDH": {
        "risk_level": "critical",
        "harvest_now_decrypt_later": True,
        "quantum_threat": "Shor's algorithm (elliptic curve variant)",
        "nist_replacement": ["ML-KEM (FIPS 203, formerly CRYSTALS-Kyber)", "FrodoKEM"],
        "migration_complexity": "medium",
        "notes": (
            "Used for ephemeral key exchange in TLS and similar protocols. "
            "Harvest-now-decrypt-later is a direct threat to recorded sessions. "
            "Static ECDH keys carry higher risk than ephemeral variants."
        ),
    },
    "DSA": {
        "risk_level": "critical",
        "harvest_now_decrypt_later": True,
        "quantum_threat": "Shor's algorithm (discrete logarithm)",
        "nist_replacement": ["ML-DSA (FIPS 204, formerly CRYSTALS-Dilithium)", "SLH-DSA (FIPS 205, formerly SPHINCS+)"],
        "migration_complexity": "medium",
        "notes": (
            "Classic discrete-logarithm-based signature scheme. "
            "Already deprecated by NIST in SP 800-131A Rev. 2 (2019) for classical "
            "reasons; quantum threat makes it doubly urgent to migrate."
        ),
    },
    "DH": {
        "risk_level": "critical",
        "harvest_now_decrypt_later": True,
        "quantum_threat": "Shor's algorithm (discrete logarithm)",
        "nist_replacement": ["ML-KEM (FIPS 203, formerly CRYSTALS-Kyber)", "FrodoKEM"],
        "migration_complexity": "medium",
        "notes": (
            "Classic Diffie-Hellman key exchange over finite fields. "
            "Broken by the quantum discrete-logarithm variant of Shor's algorithm. "
            "Static DH parameters compound the harvest-now-decrypt-later threat."
        ),
    },
    "AES-128": {
        "risk_level": "medium",
        "harvest_now_decrypt_later": True,
        "quantum_threat": "Grover's algorithm (quadratic speedup)",
        "nist_replacement": ["AES-256 (no migration needed — quantum safe)"],
        "migration_complexity": "low",
        "notes": (
            "Grover's algorithm reduces the effective key strength from 128 bits to "
            "~64 bits against a quantum adversary — below the 128-bit post-quantum "
            "security target. Upgrade to AES-256 for long-lived data."
        ),
    },
    "AES-256": {
        "risk_level": "low",
        "harvest_now_decrypt_later": False,
        "quantum_threat": "Grover's algorithm (quadratic speedup)",
        "nist_replacement": ["AES-256 (no migration needed — quantum safe)"],
        "migration_complexity": "low",
        "notes": (
            "Grover's algorithm reduces effective security to ~128 bits — still "
            "considered sufficient under NIST post-quantum guidance. "
            "No replacement required; flag only for awareness in long-lived contexts."
        ),
    },
    "SHA-1": {
        "risk_level": "high",
        "harvest_now_decrypt_later": False,
        "quantum_threat": "Grover's algorithm (preimage) + classical collision attacks",
        "nist_replacement": ["SHA-256 (no migration needed — quantum safe)", "SHA-3 (no migration needed — quantum safe)"],
        "migration_complexity": "low",
        "notes": (
            "Classically broken for collision resistance (SHAttered, 2017). "
            "Grover's algorithm further halves preimage resistance to ~80 bits. "
            "NIST deprecated SHA-1 for most uses; migration is low-effort."
        ),
    },
    "SHA-256": {
        "risk_level": "medium",
        "harvest_now_decrypt_later": False,
        "quantum_threat": "Grover's algorithm (preimage speedup)",
        "nist_replacement": ["SHA-256 (no migration needed — quantum safe)", "SHA-3 (no migration needed — quantum safe)"],
        "migration_complexity": "low",
        "notes": (
            "Grover's algorithm reduces preimage security to ~128 bits, which meets "
            "NIST's post-quantum threshold. Collision resistance (128 bits classical) "
            "is unaffected. Flagged for awareness; consider SHA-384/SHA3-256 for "
            "new designs requiring conservative security margins."
        ),
    },
    "MD5": {
        "risk_level": "high",
        "harvest_now_decrypt_later": False,
        "quantum_threat": "Grover's algorithm (preimage) + classical collision attacks",
        "nist_replacement": ["SHA-256 (no migration needed — quantum safe)", "SHA-3 (no migration needed — quantum safe)"],
        "migration_complexity": "low",
        "notes": (
            "Classically broken for collision resistance. Grover's algorithm reduces "
            "preimage resistance to ~64 bits. Should not be used for any security "
            "purpose; retain only where checksums are purely non-security integrity checks."
        ),
    },
}


# ---------------------------------------------------------------------------
# Library import paths → algorithm name(s)
# Each key is a dotted import path or attribute access pattern found in source.
# The value is the canonical algorithm name as it appears in VULNERABLE_ALGORITHMS.
# ---------------------------------------------------------------------------

CRYPTO_PATTERNS: dict[str, list[str]] = {
    # --- cryptography (PyCA) -------------------------------------------------
    "cryptography.hazmat.primitives.asymmetric.rsa": ["RSA"],
    "cryptography.hazmat.primitives.asymmetric.padding.PKCS1v15": ["RSA"],
    "cryptography.hazmat.primitives.asymmetric.padding.OAEP": ["RSA"],
    "cryptography.hazmat.primitives.asymmetric.ec": ["ECDSA", "ECDH"],
    "cryptography.hazmat.primitives.asymmetric.ec.ECDSA": ["ECDSA"],
    "cryptography.hazmat.primitives.asymmetric.ec.ECDH": ["ECDH"],
    "cryptography.hazmat.primitives.asymmetric.dsa": ["DSA"],
    "cryptography.hazmat.primitives.asymmetric.dh": ["DH"],
    "cryptography.hazmat.primitives.ciphers.algorithms.AES": ["AES-128", "AES-256"],
    "cryptography.hazmat.primitives.hashes.SHA1": ["SHA-1"],
    "cryptography.hazmat.primitives.hashes.SHA256": ["SHA-256"],
    "cryptography.hazmat.primitives.hashes.MD5": ["MD5"],

    # --- PyCryptodome / PyCrypto (Crypto.*) ----------------------------------
    "Crypto.PublicKey.RSA": ["RSA"],
    "Crypto.PublicKey.DSA": ["DSA"],
    "Crypto.PublicKey.ECC": ["ECDSA", "ECDH"],
    "Crypto.Signature.DSS": ["ECDSA", "DSA"],
    "Crypto.Signature.pkcs1_15": ["RSA"],
    "Crypto.Cipher.PKCS1_OAEP": ["RSA"],
    "Crypto.Cipher.AES": ["AES-128", "AES-256"],
    "Crypto.Hash.SHA1": ["SHA-1"],
    "Crypto.Hash.SHA256": ["SHA-256"],
    "Crypto.Hash.MD5": ["MD5"],
    "Crypto.Protocol.KDF.ECDH": ["ECDH"],

    # --- ssl (standard library) ----------------------------------------------
    "ssl.PROTOCOL_TLSv1": ["RSA", "ECDSA", "DH", "ECDH"],
    "ssl.PROTOCOL_TLSv1_1": ["RSA", "ECDSA", "DH", "ECDH"],
    "ssl.PROTOCOL_TLSv1_2": ["RSA", "ECDSA", "DH", "ECDH"],
    "ssl.OP_NO_SSLv2": ["RSA", "DSA"],
    "ssl.OP_NO_SSLv3": ["RSA", "DSA"],

    # --- hashlib (standard library) ------------------------------------------
    "hashlib.md5": ["MD5"],
    "hashlib.sha1": ["SHA-1"],
    "hashlib.sha256": ["SHA-256"],

    # --- OpenSSL (pyOpenSSL) -------------------------------------------------
    "OpenSSL.crypto.TYPE_RSA": ["RSA"],
    "OpenSSL.crypto.TYPE_DSA": ["DSA"],
    "OpenSSL.crypto.PKey": ["RSA", "DSA", "ECDSA"],
    "OpenSSL.SSL.TLSv1_METHOD": ["RSA", "ECDSA", "DH", "ECDH"],
    "OpenSSL.SSL.TLSv1_1_METHOD": ["RSA", "ECDSA", "DH", "ECDH"],
    "OpenSSL.SSL.TLSv1_2_METHOD": ["RSA", "ECDSA", "DH", "ECDH"],
    "OpenSSL.crypto.sign": ["RSA", "DSA", "ECDSA"],
    "OpenSSL.crypto.verify": ["RSA", "DSA", "ECDSA"],
}
