"""Output formatting and report generation."""

from __future__ import annotations

import json
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any

from rich import box
from rich.console import Console
from rich.table import Table
from rich.text import Text

from pqc_auditor.rules import AlgorithmRule, VULNERABLE_ALGORITHMS
from pqc_auditor.scanner import Finding

# ---------------------------------------------------------------------------
# Scoring constants
# ---------------------------------------------------------------------------

_SEVERITY_WEIGHTS: dict[str, float] = {
    "critical": 10.0,
    "high":      5.0,
    "medium":    2.0,
    "low":       1.0,
}
_HNDL_MULTIPLIER = 1.5

# Lower number = higher priority
_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
_COMPLEXITY_ORDER = {"low": 0, "medium": 1, "high": 2}

_SEVERITY_RICH_STYLE = {
    "critical": "bold red",
    "high":     "yellow",
    "medium":   "cyan",
    "low":      "green",
}


# ---------------------------------------------------------------------------
# Reporter
# ---------------------------------------------------------------------------

class Reporter:
    def __init__(
        self,
        findings: list[Finding],
        rules: dict[str, AlgorithmRule] | None = None,
    ) -> None:
        self.rules: dict[str, AlgorithmRule] = rules if rules is not None else VULNERABLE_ALGORITHMS
        self.findings = self._deduplicate(findings)
        self.score = self._compute_score()

    # ------------------------------------------------------------------
    # Deduplication — unique on (file_path, algorithm)
    # ------------------------------------------------------------------

    def _deduplicate(self, findings: list[Finding]) -> list[Finding]:
        seen: set[tuple[str, str]] = set()
        deduped: list[Finding] = []
        for f in findings:
            key = (f.file_path, f.algorithm)
            if key not in seen:
                seen.add(key)
                deduped.append(f)
        return deduped

    # ------------------------------------------------------------------
    # Risk score (0–100)
    # Each finding contributes severity_weight * hndl_multiplier.
    # Score is capped at 100.
    # ------------------------------------------------------------------

    def _compute_score(self) -> int:
        raw = 0.0
        for f in self.findings:
            weight = _SEVERITY_WEIGHTS.get(f.severity, 1.0)
            rule = self.rules.get(f.algorithm)
            multiplier = _HNDL_MULTIPLIER if (rule and rule["harvest_now_decrypt_later"]) else 1.0
            raw += weight * multiplier
        return min(100, round(raw))

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _sorted_findings(self) -> list[Finding]:
        return sorted(
            self.findings,
            key=lambda f: (_SEVERITY_ORDER.get(f.severity, 99), f.file_path),
        )

    def _severity_counts(self) -> dict[str, int]:
        counts: dict[str, int] = defaultdict(int)
        for f in self.findings:
            counts[f.severity] += 1
        return dict(counts)

    def _algorithms_found(self) -> list[str]:
        return sorted({f.algorithm for f in self.findings})

    def _hndl_count(self) -> int:
        return sum(
            1 for f in self.findings
            if self.rules.get(f.algorithm, {}).get("harvest_now_decrypt_later")  # type: ignore[union-attr]
        )

    @staticmethod
    def _risk_band(score: int) -> str:
        if score >= 75:
            return "CRITICAL"
        if score >= 40:
            return "HIGH"
        if score >= 15:
            return "MEDIUM"
        return "LOW"

    def _priority_ordered_algorithms(self) -> list[str]:
        """Sort algorithms by: HNDL first, then severity, then migration complexity."""
        return sorted(
            self._algorithms_found(),
            key=lambda a: (
                0 if self.rules.get(a, {}).get("harvest_now_decrypt_later") else 1,  # type: ignore[union-attr]
                _SEVERITY_ORDER.get(self.rules.get(a, {}).get("risk_level", "low"), 99),  # type: ignore[union-attr]
                _COMPLEXITY_ORDER.get(self.rules.get(a, {}).get("migration_complexity", "high"), 2),  # type: ignore[union-attr]
            ),
        )

    # ------------------------------------------------------------------
    # Output 1 — Rich terminal table
    # ------------------------------------------------------------------

    def print_table(self, console: Console | None = None) -> None:
        if console is None:
            console = Console()

        band = self._risk_band(self.score)
        table = Table(
            title=f"PQC Audit Results  ·  Risk Score: {self.score}/100 ({band})",
            box=box.ROUNDED,
            show_lines=True,
            highlight=True,
        )
        table.add_column("File",      style="cyan",  no_wrap=False, max_width=40)
        table.add_column("Line",      justify="right", style="dim", width=6)
        table.add_column("Algorithm", style="bold",  width=12)
        table.add_column("Severity",  width=10)
        table.add_column("HNDL",      justify="center", width=6)
        table.add_column("Context",   style="dim",   no_wrap=False, max_width=50)

        for f in self._sorted_findings():
            rule = self.rules.get(f.algorithm)
            hndl = rule["harvest_now_decrypt_later"] if rule else False
            severity_cell = Text(f.severity.upper(), style=_SEVERITY_RICH_STYLE.get(f.severity, "white"))
            hndl_cell = Text("yes", style="bold red") if hndl else Text("no", style="dim")
            table.add_row(
                f.file_path,
                str(f.line_number),
                f.algorithm,
                severity_cell,
                hndl_cell,
                f.context,
            )

        console.print(table)
        console.print()
        score_style = _SEVERITY_RICH_STYLE.get(self._risk_band(self.score).lower(), "white")
        console.print(
            f"[bold]Repo risk score:[/bold] "
            f"[{score_style}]{self.score}/100 — {band}[/{score_style}]"
        )

    # ------------------------------------------------------------------
    # Output 2 — JSON
    # ------------------------------------------------------------------

    def to_json(self) -> dict[str, Any]:
        return {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "risk_score": self.score,
            "risk_band": self._risk_band(self.score),
            "summary": {
                "total_findings": len(self.findings),
                "by_severity": self._severity_counts(),
                "algorithms_detected": self._algorithms_found(),
                "hndl_exposed_findings": self._hndl_count(),
            },
            "findings": [
                {
                    "file_path":               f.file_path,
                    "line_number":             f.line_number,
                    "algorithm":               f.algorithm,
                    "severity":                f.severity,
                    "harvest_now_decrypt_later": (
                        self.rules[f.algorithm]["harvest_now_decrypt_later"]
                        if f.algorithm in self.rules else False
                    ),
                    "context":                 f.context,
                    "language":                f.language,
                    "nist_replacements": (
                        self.rules[f.algorithm]["nist_replacement"]
                        if f.algorithm in self.rules else []
                    ),
                }
                for f in self._sorted_findings()
            ],
        }

    def to_json_string(self, indent: int = 2) -> str:
        return json.dumps(self.to_json(), indent=indent)

    # ------------------------------------------------------------------
    # Output 3 — Markdown
    # ------------------------------------------------------------------

    def to_markdown(self) -> str:
        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        severity_counts = self._severity_counts()
        algorithms_found = self._algorithms_found()
        hndl_count = self._hndl_count()
        band = self._risk_band(self.score)
        lines: list[str] = []

        # ── Title ─────────────────────────────────────────────────────
        lines += [
            "# PQC Audit Report",
            "",
            f"_Generated: {now}_",
            "",
        ]

        # ── Executive Summary ──────────────────────────────────────────
        lines += [
            "## Executive Summary",
            "",
            f"**Repo risk score: {self.score}/100 — {band}**",
            "",
            f"The audit identified **{len(self.findings)} unique finding(s)** "
            f"across **{len(algorithms_found)} cryptographic algorithm(s)**. "
            "Algorithms marked as vulnerable to quantum attack are listed below "
            "alongside NIST-recommended post-quantum replacements.",
            "",
            "| Severity | Findings |",
            "|----------|----------|",
        ]
        for sev in ("critical", "high", "medium", "low"):
            count = severity_counts.get(sev, 0)
            if count:
                lines.append(f"| {sev.capitalize()} | {count} |")
        lines.append("")

        if hndl_count:
            lines += [
                f"> ⚠️ **{hndl_count} finding(s) carry harvest-now-decrypt-later (HNDL) exposure.** "
                "Ciphertext recorded by an adversary today can be decrypted retroactively once a "
                "cryptographically-relevant quantum computer becomes available. "
                "These findings should be treated as the highest migration priority regardless of timeline.",
                "",
            ]

        # ── Findings table ─────────────────────────────────────────────
        lines += [
            "## Findings",
            "",
            "Sorted by severity (critical → low).",
            "",
            "| Severity | File | Line | Algorithm | HNDL | Context |",
            "|----------|------|------|-----------|------|---------|",
        ]
        for f in self._sorted_findings():
            rule = self.rules.get(f.algorithm)
            hndl = "yes" if (rule and rule["harvest_now_decrypt_later"]) else "no"
            context_escaped = f.context.replace("|", "\\|").replace("`", "'")
            lines.append(
                f"| **{f.severity.upper()}** "
                f"| `{f.file_path}` "
                f"| {f.line_number} "
                f"| {f.algorithm} "
                f"| {hndl} "
                f"| `{context_escaped}` |"
            )
        lines.append("")

        # ── NIST PQC recommendations ───────────────────────────────────
        lines += [
            "## NIST PQC Replacement Recommendations",
            "",
            "Recommendations follow NIST IR 8547 and the finalized PQC standards "
            "(FIPS 203 / ML-KEM, FIPS 204 / ML-DSA, FIPS 205 / SLH-DSA).",
            "",
        ]
        for alg in sorted(
            algorithms_found,
            key=lambda a: _SEVERITY_ORDER.get(
                self.rules.get(a, {}).get("risk_level", "low"), 99  # type: ignore[union-attr]
            ),
        ):
            rule = self.rules.get(alg)
            if not rule:
                continue
            hndl_note = " *(HNDL risk)*" if rule["harvest_now_decrypt_later"] else ""
            replacements = ", ".join(rule["nist_replacement"]) or "N/A"
            lines += [
                f"### {alg}{hndl_note}",
                "",
                f"- **Risk level:** {rule['risk_level'].capitalize()}",
                f"- **Quantum threat:** {rule['quantum_threat']}",
                f"- **NIST replacement(s):** {replacements}",
                f"- **Migration complexity:** {rule['migration_complexity'].capitalize()}",
                f"- **Notes:** {rule['notes']}",
                "",
            ]

        # ── Priority migration order ───────────────────────────────────
        lines += [
            "## Priority Migration Order",
            "",
            "Algorithms are ranked by urgency using three criteria:",
            "",
            "1. **HNDL exposure** — algorithms whose use enables harvest-now-decrypt-later are ranked first",
            "2. **Severity** — critical before high before medium before low",
            "3. **Migration complexity** — within the same tier, lower-effort migrations are listed first",
            "",
        ]
        for rank, alg in enumerate(self._priority_ordered_algorithms(), start=1):
            rule = self.rules.get(alg)
            if not rule:
                lines.append(f"{rank}. **{alg}**")
                continue
            hndl_tag = " 🚨 *HNDL*" if rule["harvest_now_decrypt_later"] else ""
            replacements = ", ".join(rule["nist_replacement"])
            lines.append(
                f"{rank}. **{alg}**{hndl_tag}  "
                f"→ replace with: _{replacements}_  "
                f"(complexity: {rule['migration_complexity']})"
            )

        lines += [
            "",
            "---",
            "",
            f"_Report generated by pqc-auditor · {now}_",
            "",
        ]

        return "\n".join(lines)
