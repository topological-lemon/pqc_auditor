"""Reporter tests — risk scoring and deduplication."""

from __future__ import annotations

import pytest

from pqc_auditor.reporter import Reporter
from pqc_auditor.rules import AlgorithmRule
from pqc_auditor.scanner import Finding


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _finding(
    algorithm: str,
    severity: str,
    file_path: str = "app.py",
    line_number: int = 1,
) -> Finding:
    return Finding(
        file_path=file_path,
        line_number=line_number,
        algorithm=algorithm,
        context="",
        language="python",
        severity=severity,
    )


def _rule(
    risk_level: str,
    hndl: bool,
    migration_complexity: str = "low",
) -> AlgorithmRule:
    return AlgorithmRule(
        risk_level=risk_level,
        harvest_now_decrypt_later=hndl,
        quantum_threat="test-threat",
        nist_replacement=[],
        migration_complexity=migration_complexity,
        notes="",
    )


# ---------------------------------------------------------------------------
# Risk score — boundary conditions
# ---------------------------------------------------------------------------

def test_empty_findings_score_is_zero():
    assert Reporter([]).score == 0


def test_single_low_non_hndl_finding_scores_above_zero():
    rules = {"ALGO": _rule("low", hndl=False)}
    reporter = Reporter([_finding("ALGO", "low")], rules=rules)
    assert reporter.score > 0


def test_score_capped_at_100():
    """Many critical HNDL findings must not exceed 100."""
    rules = {"ALGO": _rule("critical", hndl=True)}
    findings = [_finding("ALGO", "critical", file_path=f"file_{i}.py") for i in range(20)]
    assert Reporter(findings, rules=rules).score == 100


# ---------------------------------------------------------------------------
# HNDL vs non-HNDL scoring
# ---------------------------------------------------------------------------

def test_hndl_finding_scores_higher_than_non_hndl_same_severity():
    """
    Two findings with identical severity — the one whose algorithm has
    harvest_now_decrypt_later=True must produce a strictly higher score.
    """
    rules = {
        "ALGO_HNDL":    _rule("high", hndl=True),
        "ALGO_NO_HNDL": _rule("high", hndl=False),
    }
    score_hndl    = Reporter([_finding("ALGO_HNDL",    "high")], rules=rules).score
    score_no_hndl = Reporter([_finding("ALGO_NO_HNDL", "high")], rules=rules).score
    assert score_hndl > score_no_hndl


def test_hndl_multiplier_is_applied_across_all_severities():
    """HNDL > non-HNDL holds for every severity level."""
    for severity in ("critical", "high", "medium", "low"):
        rules = {
            "HNDL":    _rule(severity, hndl=True),
            "NO_HNDL": _rule(severity, hndl=False),
        }
        score_hndl    = Reporter([_finding("HNDL",    severity)], rules=rules).score
        score_no_hndl = Reporter([_finding("NO_HNDL", severity)], rules=rules).score
        assert score_hndl > score_no_hndl, (
            f"HNDL score ({score_hndl}) should exceed non-HNDL ({score_no_hndl}) "
            f"at severity={severity}"
        )


# ---------------------------------------------------------------------------
# Severity weighting
# ---------------------------------------------------------------------------

def test_higher_severity_produces_higher_score():
    """critical > high > medium > low when HNDL is held constant."""
    severities = ["critical", "high", "medium", "low"]
    rules = {s: _rule(s, hndl=False) for s in severities}
    scores = [Reporter([_finding(s, s)], rules=rules).score for s in severities]
    assert scores == sorted(scores, reverse=True), (
        f"Expected descending scores for {severities}, got {scores}"
    )


# ---------------------------------------------------------------------------
# Deduplication
# ---------------------------------------------------------------------------

def test_duplicate_file_algorithm_pair_counted_once():
    """Two findings for the same file+algorithm should be deduplicated."""
    rules = {"RSA": _rule("critical", hndl=True)}
    f1 = _finding("RSA", "critical", file_path="auth.py", line_number=1)
    f2 = _finding("RSA", "critical", file_path="auth.py", line_number=5)
    reporter = Reporter([f1, f2], rules=rules)
    assert len(reporter.findings) == 1


def test_different_files_same_algorithm_not_deduplicated():
    """Same algorithm in two different files should produce two findings."""
    rules = {"RSA": _rule("critical", hndl=True)}
    f1 = _finding("RSA", "critical", file_path="auth.py")
    f2 = _finding("RSA", "critical", file_path="payment.py")
    reporter = Reporter([f1, f2], rules=rules)
    assert len(reporter.findings) == 2


def test_deduplication_preserves_first_occurrence():
    """After deduplication the retained finding should be the first one seen."""
    rules = {"RSA": _rule("critical", hndl=True)}
    f1 = _finding("RSA", "critical", file_path="auth.py", line_number=3)
    f2 = _finding("RSA", "critical", file_path="auth.py", line_number=99)
    reporter = Reporter([f1, f2], rules=rules)
    assert reporter.findings[0].line_number == 3
