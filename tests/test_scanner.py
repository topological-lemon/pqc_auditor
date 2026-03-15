"""Scanner tests — uses pytest's built-in tmp_path fixture."""

from __future__ import annotations

from pathlib import Path

import pytest

from pqc_auditor.scanner import Scanner


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _write(tmp_path: Path, name: str, content: str) -> Path:
    """Write *content* to tmp_path/name and return the Path."""
    p = tmp_path / name
    p.write_text(content, encoding="utf-8")
    return p


def _algorithms(findings) -> list[str]:
    return [f.algorithm for f in findings]


# ---------------------------------------------------------------------------
# Positive tests — scanner SHOULD find these
# ---------------------------------------------------------------------------

def test_finds_pycryptodome_rsa_import(tmp_path):
    """from Crypto.PublicKey import RSA → RSA finding."""
    _write(tmp_path, "app.py", "from Crypto.PublicKey import RSA\n")
    findings = Scanner(tmp_path).scan()
    assert "RSA" in _algorithms(findings)


def test_finds_pycryptodome_rsa_finding_is_critical(tmp_path):
    """RSA finding must carry critical severity."""
    _write(tmp_path, "app.py", "from Crypto.PublicKey import RSA\n")
    findings = Scanner(tmp_path).scan()
    rsa_findings = [f for f in findings if f.algorithm == "RSA"]
    assert rsa_findings, "expected at least one RSA finding"
    assert all(f.severity == "critical" for f in rsa_findings)


def test_finds_hashlib_md5_call(tmp_path):
    """hashlib.md5(...) attribute access → MD5 finding."""
    _write(tmp_path, "utils.py", "import hashlib\ndigest = hashlib.md5(data).hexdigest()\n")
    findings = Scanner(tmp_path).scan()
    assert "MD5" in _algorithms(findings)


def test_finds_cryptography_asymmetric_rsa_import(tmp_path):
    """from cryptography.hazmat.primitives.asymmetric import rsa → RSA finding."""
    _write(
        tmp_path, "crypto_utils.py",
        "from cryptography.hazmat.primitives.asymmetric import rsa\n",
    )
    findings = Scanner(tmp_path).scan()
    assert "RSA" in _algorithms(findings)


def test_finds_cryptography_ec_import(tmp_path):
    """from cryptography.hazmat.primitives.asymmetric import ec → ECDSA / ECDH findings."""
    _write(
        tmp_path, "signing.py",
        "from cryptography.hazmat.primitives.asymmetric import ec\n",
    )
    findings = Scanner(tmp_path).scan()
    algs = _algorithms(findings)
    assert "ECDSA" in algs or "ECDH" in algs


def test_finds_sha1_hash(tmp_path):
    """hashlib.sha1 attribute access → SHA-1 finding."""
    _write(tmp_path, "legacy.py", "import hashlib\nhashlib.sha1(data)\n")
    findings = Scanner(tmp_path).scan()
    assert "SHA-1" in _algorithms(findings)


def test_finding_carries_correct_line_number(tmp_path):
    """line_number on the Finding should point at the import line."""
    src = "# header comment\nfrom Crypto.PublicKey import RSA\n"
    _write(tmp_path, "app.py", src)
    findings = Scanner(tmp_path).scan()
    rsa = [f for f in findings if f.algorithm == "RSA"]
    assert rsa, "expected RSA finding"
    assert rsa[0].line_number == 2


def test_finding_context_contains_source_line(tmp_path):
    """context field should echo the raw import line (stripped)."""
    _write(tmp_path, "app.py", "from Crypto.PublicKey import RSA\n")
    findings = Scanner(tmp_path).scan()
    rsa = [f for f in findings if f.algorithm == "RSA"]
    assert rsa
    assert "RSA" in rsa[0].context


# ---------------------------------------------------------------------------
# Exclusion tests
# ---------------------------------------------------------------------------

def test_excludes_test_prefixed_files(tmp_path):
    """Files starting with test_ must be skipped."""
    _write(tmp_path, "test_crypto.py", "from Crypto.PublicKey import RSA\n")
    findings = Scanner(tmp_path).scan()
    assert not findings


def test_excludes_vendored_directory(tmp_path):
    """Files inside a vendor/ sub-directory must be skipped."""
    vendor = tmp_path / "vendor"
    vendor.mkdir()
    _write(vendor, "app.py", "from Crypto.PublicKey import RSA\n")
    findings = Scanner(tmp_path).scan()
    assert not findings


def test_excludes_venv_directory(tmp_path):
    """Files inside .venv/ must be skipped."""
    venv = tmp_path / ".venv"
    venv.mkdir()
    _write(venv, "app.py", "import hashlib\nhashlib.md5(x)\n")
    findings = Scanner(tmp_path).scan()
    assert not findings


# ---------------------------------------------------------------------------
# Negative test — AESGCM should produce no critical findings
# ---------------------------------------------------------------------------

def test_aesgcm_import_produces_no_critical_findings(tmp_path):
    """
    AESGCM (AES-GCM authenticated encryption) is not listed in CRYPTO_PATTERNS.
    Importing it should not trigger any critical finding.
    """
    _write(
        tmp_path, "secure.py",
        "from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n"
        "key = AESGCM.generate_key(bit_length=256)\n",
    )
    findings = Scanner(tmp_path).scan()
    critical = [f for f in findings if f.severity == "critical"]
    assert critical == [], f"unexpected critical findings: {critical}"
