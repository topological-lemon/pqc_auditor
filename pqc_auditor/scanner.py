"""File and codebase scanner for cryptographic usage."""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from pathlib import Path

from pqc_auditor.rules import CRYPTO_PATTERNS, VULNERABLE_ALGORITHMS

# ---------------------------------------------------------------------------
# Exclusion rules
# ---------------------------------------------------------------------------
EXCLUDED_DIRS = {".venv", "venv", "node_modules", "vendor", ".git", "__pycache__", "dist", "build"}
EXCLUDED_FILE_PATTERNS = {"test_", "_test.py", "spec.py"}

# Directory / module names that are part of crypto library implementations.
# When scan_mode="application" these are skipped so that findings reflect
# call sites in application code rather than the libraries themselves.
CRYPTO_LIBRARY_PATHS = {
    "hazmat", "primitives", "Crypto", "OpenSSL", "cryptography",
    "_ssl", "ssl", "hashlib", "_hashlib",
}

_PYTHON_EXT = ".py"
_OTHER_EXTS = frozenset({".go", ".java", ".js", ".ts"})


# ---------------------------------------------------------------------------
# Finding
# ---------------------------------------------------------------------------

@dataclass
class Finding:
    file_path: str
    line_number: int
    algorithm: str
    context: str       # the raw source line
    language: str
    severity: str      # mirrors risk_level from VULNERABLE_ALGORITHMS


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _severity(algorithm: str) -> str:
    rule = VULNERABLE_ALGORITHMS.get(algorithm)
    return rule["risk_level"] if rule else "medium"


def _highest_severity(algorithms: list[str]) -> str:
    order = {"critical": 3, "high": 2, "medium": 1, "low": 0}
    return max(algorithms, key=lambda a: order.get(_severity(a), 0),
               default="medium")


def _match_crypto_patterns(dotted: str) -> list[str]:
    """Return a flat, deduplicated list of algorithm names for a dotted path."""
    algorithms: list[str] = []
    for key, algs in CRYPTO_PATTERNS.items():
        if dotted == key or dotted.startswith(key + "."):
            for alg in algs:
                if alg not in algorithms:
                    algorithms.append(alg)
    return algorithms


# ---------------------------------------------------------------------------
# Per-language regex patterns for non-Python files
# Each entry: (compiled_pattern, [algorithm, ...])
# ---------------------------------------------------------------------------

_GO_PATTERNS: list[tuple[re.Pattern[str], list[str]]] = [
    # stdlib imports
    (re.compile(r'"crypto/rsa"'),                                          ["RSA"]),
    (re.compile(r'"crypto/ecdsa"'),                                        ["ECDSA"]),
    (re.compile(r'"crypto/elliptic"'),                                     ["ECDSA", "ECDH"]),
    (re.compile(r'"crypto/dsa"'),                                          ["DSA"]),
    (re.compile(r'"crypto/dh"'),                                           ["DH"]),
    (re.compile(r'"crypto/aes"'),                                          ["AES-128", "AES-256"]),
    (re.compile(r'"crypto/sha1"'),                                         ["SHA-1"]),
    (re.compile(r'"crypto/sha256"'),                                       ["SHA-256"]),
    (re.compile(r'"crypto/md5"'),                                          ["MD5"]),
    # golang.org/x/crypto
    (re.compile(r'"golang\.org/x/crypto/rsa"'),                           ["RSA"]),
    (re.compile(r'"golang\.org/x/crypto/ecdsa"'),                         ["ECDSA"]),
    (re.compile(r'"golang\.org/x/crypto/elliptic"'),                      ["ECDSA", "ECDH"]),
    # call-site patterns
    (re.compile(r'\brsa\.(?:GenerateKey|Encrypt|Decrypt|Sign|Verify)'),   ["RSA"]),
    (re.compile(r'\becdsa\.(?:GenerateKey|Sign|Verify)'),                 ["ECDSA"]),
    (re.compile(r'\bdsa\.(?:GenerateKey|Sign|Verify)'),                   ["DSA"]),
    (re.compile(r'\baes\.NewCipher\b'),                                    ["AES-128", "AES-256"]),
    (re.compile(r'\bsha1\.(?:New|Sum)\b'),                                 ["SHA-1"]),
    (re.compile(r'\bsha256\.(?:New|Sum)\b'),                               ["SHA-256"]),
    (re.compile(r'\bmd5\.(?:New|Sum)\b'),                                  ["MD5"]),
]

_JAVA_PATTERNS: list[tuple[re.Pattern[str], list[str]]] = [
    # import statements
    (re.compile(r'import\s+java\.security\.interfaces\.RSA'),             ["RSA"]),
    (re.compile(r'import\s+java\.security\.interfaces\.DSA'),             ["DSA"]),
    (re.compile(r'import\s+java\.security\.interfaces\.ECKey'),           ["ECDSA", "ECDH"]),
    (re.compile(r'import\s+javax\.crypto\b'),                             ["AES-128", "AES-256"]),
    (re.compile(r'import\s+java\.security\.MessageDigest\b'),             ["MD5", "SHA-1", "SHA-256"]),
    # factory calls
    (re.compile(r'KeyPairGenerator\.getInstance\(["\']\s*RSA\s*["\']'),   ["RSA"]),
    (re.compile(r'KeyPairGenerator\.getInstance\(["\']\s*DSA\s*["\']'),   ["DSA"]),
    (re.compile(r'KeyPairGenerator\.getInstance\(["\']\s*EC\s*["\']'),    ["ECDSA", "ECDH"]),
    (re.compile(r'KeyAgreement\.getInstance\(["\']\s*ECDH\s*["\']'),      ["ECDH"]),
    (re.compile(r'KeyAgreement\.getInstance\(["\']\s*DH\s*["\']'),        ["DH"]),
    (re.compile(r'Cipher\.getInstance\(["\']\s*RSA'),                     ["RSA"]),
    (re.compile(r'Cipher\.getInstance\(["\']\s*AES'),                     ["AES-128", "AES-256"]),
    (re.compile(r'MessageDigest\.getInstance\(["\']\s*MD5\s*["\']'),      ["MD5"]),
    (re.compile(r'MessageDigest\.getInstance\(["\']\s*SHA-1\s*["\']'),    ["SHA-1"]),
    (re.compile(r'MessageDigest\.getInstance\(["\']\s*SHA-256\s*["\']'),  ["SHA-256"]),
    (re.compile(r'Signature\.getInstance\(["\']\S+[Ww]ith\s*RSA'),        ["RSA"]),
    (re.compile(r'Signature\.getInstance\(["\']\S+[Ww]ith\s*DSA'),        ["DSA"]),
    (re.compile(r'Signature\.getInstance\(["\']\S+[Ww]ith\s*ECDSA'),      ["ECDSA"]),
]

_JS_TS_PATTERNS: list[tuple[re.Pattern[str], list[str]]] = [
    # Node.js built-in crypto
    (re.compile(r'createHash\(["\']md5["\']'),                            ["MD5"]),
    (re.compile(r'createHash\(["\']sha1["\']'),                           ["SHA-1"]),
    (re.compile(r'createHash\(["\']sha256["\']'),                         ["SHA-256"]),
    (re.compile(r'createSign\(["\']RSA'),                                 ["RSA"]),
    (re.compile(r'createSign\(["\']DSA'),                                 ["DSA"]),
    (re.compile(r'createSign\(["\']EC'),                                  ["ECDSA"]),
    (re.compile(r'createCipheriv\(["\']aes-128'),                         ["AES-128"]),
    (re.compile(r'createCipheriv\(["\']aes-256'),                         ["AES-256"]),
    # WebCrypto subtle API
    (re.compile(r'\bcrypto\.subtle\b'),                                   ["RSA", "ECDSA", "ECDH", "AES-128", "AES-256"]),
    (re.compile(r'subtle\.(?:generateKey|importKey|exportKey)\(.*RSA'),   ["RSA"]),
    (re.compile(r'subtle\.(?:generateKey|importKey|exportKey)\(.*EC'),    ["ECDSA", "ECDH"]),
    # third-party packages
    (re.compile(r'require\(["\']node-forge["\']'),                        ["RSA", "ECDSA", "AES-128", "AES-256"]),
    (re.compile(r'from\s+["\']node-forge["\']'),                          ["RSA", "ECDSA", "AES-128", "AES-256"]),
    (re.compile(r'require\(["\']elliptic["\']'),                          ["ECDSA", "ECDH"]),
    (re.compile(r'from\s+["\']elliptic["\']'),                            ["ECDSA", "ECDH"]),
    (re.compile(r'require\(["\']jsrsasign["\']'),                         ["RSA", "ECDSA", "DSA"]),
    (re.compile(r'from\s+["\']jsrsasign["\']'),                           ["RSA", "ECDSA", "DSA"]),
]

_LANGUAGE_PATTERNS: dict[str, list[tuple[re.Pattern[str], list[str]]]] = {
    ".go":   _GO_PATTERNS,
    ".java": _JAVA_PATTERNS,
    ".js":   _JS_TS_PATTERNS,
    ".ts":   _JS_TS_PATTERNS,
}

_EXT_TO_LANGUAGE: dict[str, str] = {
    ".py":   "python",
    ".go":   "go",
    ".java": "java",
    ".js":   "javascript",
    ".ts":   "typescript",
}


# ---------------------------------------------------------------------------
# Scanner
# ---------------------------------------------------------------------------

class Scanner:
    def __init__(self, root: Path, scan_mode: str = "application") -> None:
        self.root = Path(root)
        self.scan_mode = scan_mode

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def scan(self) -> list[Finding]:
        findings: list[Finding] = []
        for path in self._iter_files():
            if path.suffix == _PYTHON_EXT:
                findings.extend(self._scan_python(path))
            else:
                findings.extend(self._scan_with_regex(path))
        return findings

    # ------------------------------------------------------------------
    # File iteration
    # ------------------------------------------------------------------

    def _iter_files(self):
        all_exts = {_PYTHON_EXT} | _OTHER_EXTS
        for path in self.root.rglob("*"):
            if not path.is_file():
                continue
            if path.suffix not in all_exts:
                continue
            if self._is_excluded(path):
                continue
            yield path

    def _is_excluded(self, path: Path) -> bool:
        parts = set(path.parts)
        if EXCLUDED_DIRS & parts:
            return True
        if self.scan_mode == "application" and CRYPTO_LIBRARY_PATHS & parts:
            return True
        name = path.name
        # Also catch single-file modules (e.g. ssl.py, hashlib.py) in application mode
        if self.scan_mode == "application" and path.stem in CRYPTO_LIBRARY_PATHS:
            return True
        for pattern in EXCLUDED_FILE_PATTERNS:
            if name.startswith(pattern) or name.endswith(pattern):
                return True
        return False

    # ------------------------------------------------------------------
    # Python — AST-based
    # ------------------------------------------------------------------

    def _scan_python(self, path: Path) -> list[Finding]:
        try:
            source = path.read_text(encoding="utf-8", errors="replace")
            tree = ast.parse(source, filename=str(path))
        except SyntaxError:
            return []

        lines = source.splitlines()
        raw: list[tuple[int, str]] = []  # (lineno, algorithm)

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    for alg in _match_crypto_patterns(alias.name):
                        raw.append((node.lineno, alg))

            elif isinstance(node, ast.ImportFrom):
                if node.module:
                    # match the module itself
                    for alg in _match_crypto_patterns(node.module):
                        raw.append((node.lineno, alg))
                    # match module.name for each imported name
                    for alias in node.names:
                        full = f"{node.module}.{alias.name}"
                        for alg in _match_crypto_patterns(full):
                            raw.append((node.lineno, alg))

            elif isinstance(node, ast.Attribute):
                dotted = self._resolve_attribute(node)
                if dotted:
                    for alg in _match_crypto_patterns(dotted):
                        raw.append((node.lineno, alg))

        return self._to_findings(raw, lines, path, "python")

    @staticmethod
    def _resolve_attribute(node: ast.Attribute) -> str | None:
        """Reconstruct a dotted name from a chain of ast.Attribute nodes."""
        parts: list[str] = []
        current: ast.expr = node
        while isinstance(current, ast.Attribute):
            parts.append(current.attr)
            current = current.value
        if isinstance(current, ast.Name):
            parts.append(current.id)
        else:
            return None
        return ".".join(reversed(parts))

    # ------------------------------------------------------------------
    # Non-Python — regex-based
    # ------------------------------------------------------------------

    def _scan_with_regex(self, path: Path) -> list[Finding]:
        patterns = _LANGUAGE_PATTERNS.get(path.suffix)
        if not patterns:
            return []

        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return []

        raw: list[tuple[int, str]] = []
        for lineno, line in enumerate(lines, start=1):
            for pattern, algorithms in patterns:
                if pattern.search(line):
                    for alg in algorithms:
                        raw.append((lineno, alg))

        language = _EXT_TO_LANGUAGE.get(path.suffix, path.suffix.lstrip("."))
        return self._to_findings(raw, lines, path, language)

    # ------------------------------------------------------------------
    # Shared result builder
    # ------------------------------------------------------------------

    @staticmethod
    def _to_findings(
        raw: list[tuple[int, str]],
        lines: list[str],
        path: Path,
        language: str,
    ) -> list[Finding]:
        seen: set[tuple[str, int, str]] = set()
        findings: list[Finding] = []
        for lineno, algorithm in raw:
            key = (str(path), lineno, algorithm)
            if key in seen:
                continue
            seen.add(key)
            context = lines[lineno - 1].strip() if 0 < lineno <= len(lines) else ""
            findings.append(Finding(
                file_path=str(path),
                line_number=lineno,
                algorithm=algorithm,
                context=context,
                language=language,
                severity=_severity(algorithm),
            ))
        return findings
