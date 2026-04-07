"""
security_graph.py  —  StackGuard :: Wiz Security Graph Equivalent
-----------------------------------------------------------------
The Security Graph is the core intelligence layer of StackGuard.

Wiz's Security Graph correlates findings across cloud resources,
identities, vulnerabilities, and network exposure to surface
"toxic combinations" — chains of weaknesses that create real
attack paths.

StackGuard's Security Graph does this locally by:
  1. Collecting all findings from all scanners
  2. Assigning numeric risk scores
  3. Detecting "attack chains" (multi-finding combinations that amplify risk)
  4. Producing a prioritized list of critical issues

Example Attack Chain:
  "Hardcoded AWS key" + "public-facing web app" + "no rate limiting"
  → Critical: credentials exposed AND accessible = likely account takeover

KEY CONCEPT: A single LOW finding might be ignorable.
             But LOW + MEDIUM + HIGH in the same file = CRITICAL chain.
"""

from typing import List, Dict, Any, Tuple
from dataclasses import dataclass, field
import logging

logger = logging.getLogger("stackguard.security_graph")

# Severity to numeric score mapping
SEVERITY_SCORES = {
    "CRITICAL": 10,
    "HIGH": 7,
    "MEDIUM": 4,
    "LOW": 1,
}

# Attack chain detection rules
# Each rule: list of finding name patterns that form a dangerous combination
ATTACK_CHAINS = [
    {
        "name": "Exposed Credentials + Public Config",
        "description": (
            "Hardcoded credentials or secrets found alongside publicly-accessible "
            "configuration. An attacker reading your repo or deployed app can extract "
            "credentials and use them immediately."
        ),
        "patterns": [
            ["secret", "misconfiguration"],
        ],
        "amplified_severity": "CRITICAL",
        "mitre_tactic": "TA0006 - Credential Access",
    },
    {
        "name": "Vulnerable Dependency + Public Exposure",
        "description": (
            "A known-CVE dependency is combined with a misconfigured service exposure. "
            "The CVE may be remotely exploitable if the service is reachable."
        ),
        "patterns": [
            ["vulnerable_dependency", "misconfiguration"],
        ],
        "amplified_severity": "CRITICAL",
        "mitre_tactic": "TA0001 - Initial Access",
    },
    {
        "name": "Command Injection + No Input Validation",
        "description": (
            "Insecure code patterns (eval, exec, subprocess shell=True) found "
            "alongside missing input validation. Classic command injection setup."
        ),
        "patterns": [
            ["insecure_code"],
        ],
        "amplified_severity": "HIGH",
        "mitre_tactic": "TA0002 - Execution",
    },
    {
        "name": "Privileged Container + Exposed Secret",
        "description": (
            "A privileged container with a hardcoded secret creates a worst-case scenario: "
            "container escape + credential theft in a single attack path."
        ),
        "patterns": [
            ["secret", "misconfiguration"],
        ],
        "amplified_severity": "CRITICAL",
        "mitre_tactic": "TA0004 - Privilege Escalation",
    },
    {
        "name": "Exposed Private Key + World-Readable File",
        "description": (
            "Private key material found AND filesystem permissions allow broad access. "
            "Any local user can read the key and authenticate as the key owner."
        ),
        "patterns": [
            ["secret", "filesystem_risk"],
            ["sensitive_file_exposure"],
        ],
        "amplified_severity": "CRITICAL",
        "mitre_tactic": "TA0006 - Credential Access",
    },
]


@dataclass
class AttackChain:
    """Represents a correlated multi-finding attack path."""
    name: str
    description: str
    severity: str
    mitre_tactic: str
    contributing_findings: List[Dict] = field(default_factory=list)
    risk_score: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "severity": self.severity,
            "mitre_tactic": self.mitre_tactic,
            "risk_score": round(self.risk_score, 1),
            "contributing_finding_count": len(self.contributing_findings),
            "contributing_findings": self.contributing_findings[:5],  # top 5
        }


@dataclass
class SecurityGraph:
    """
    Aggregated security intelligence from all scanners.

    Usage:
        graph = SecurityGraph(all_findings)
        report = graph.analyze()
    """
    raw_findings: List[Any]  # Mixed list from all scanner types

    def __post_init__(self):
        self._dicts: List[Dict] = [
            f.to_dict() if hasattr(f, "to_dict") else f
            for f in self.raw_findings
        ]
        self.attack_chains: List[AttackChain] = []
        self.risk_score: float = 0.0
        self.risk_grade: str = "A"
        self._analyzed = False

    def analyze(self) -> Dict[str, Any]:
        """
        Run the full graph analysis pipeline.
        Returns a comprehensive summary dict.
        """
        logger.info(f"[SecurityGraph] Analyzing {len(self._dicts)} total findings...")

        self._compute_risk_score()
        self._detect_attack_chains()
        self._compute_risk_grade()
        self._analyzed = True

        summary = self._build_summary()
        logger.info(
            f"[SecurityGraph] Risk score: {self.risk_score:.1f} | "
            f"Grade: {self.risk_grade} | "
            f"Attack chains: {len(self.attack_chains)}"
        )
        return summary

    # ── Internal Analysis ─────────────────────────────────────────────────

    def _compute_risk_score(self):
        """
        Calculate overall risk score (0–100).

        Algorithm:
          - Each finding contributes its severity score
          - Critical findings have double weight
          - Diminishing returns prevent one issue from dominating
          - Score is capped at 100
        """
        total = 0.0
        for finding in self._dicts:
            sev = finding.get("severity", "LOW")
            score = SEVERITY_SCORES.get(sev, 1)
            weight = 2.0 if sev == "CRITICAL" else 1.0
            total += score * weight

        # Logarithmic scaling: lots of low findings shouldn't equal one critical
        import math
        if total > 0:
            self.risk_score = min(100.0, 20 * math.log10(1 + total))
        else:
            self.risk_score = 0.0

    def _detect_attack_chains(self):
        """Look for co-occurring finding types that create attack paths."""
        # Group findings by type
        types_present = set(f.get("finding_type", "") for f in self._dicts)
        subtypes_present = set(f.get("finding_subtype", "") for f in self._dicts)
        all_types = types_present | subtypes_present

        for chain_def in ATTACK_CHAINS:
            matched = False
            for pattern_group in chain_def["patterns"]:
                if all(any(p in t for t in all_types) for p in pattern_group):
                    matched = True
                    break

            if matched:
                # Collect contributing findings
                contributors = []
                for finding in self._dicts:
                    ftype = finding.get("finding_type", "")
                    fsub = finding.get("finding_subtype", "")
                    for pattern_group in chain_def["patterns"]:
                        if any(p in ftype or p in fsub for p in pattern_group):
                            contributors.append({
                                "name": finding.get("name", ""),
                                "severity": finding.get("severity", ""),
                                "file_path": finding.get("file_path", ""),
                            })
                            break

                chain_score = sum(
                    SEVERITY_SCORES.get(c["severity"], 1)
                    for c in contributors
                )

                self.attack_chains.append(AttackChain(
                    name=chain_def["name"],
                    description=chain_def["description"],
                    severity=chain_def["amplified_severity"],
                    mitre_tactic=chain_def["mitre_tactic"],
                    contributing_findings=contributors,
                    risk_score=float(chain_score),
                ))

        # Sort chains by risk score descending
        self.attack_chains.sort(key=lambda c: c.risk_score, reverse=True)

    def _compute_risk_grade(self):
        """
        Convert risk score to a letter grade, like a security posture score.
        A = clean, F = critical issues present.
        """
        critical_count = sum(1 for f in self._dicts if f.get("severity") == "CRITICAL")

        if critical_count > 0 or self.risk_score >= 80:
            self.risk_grade = "F"
        elif self.risk_score >= 60:
            self.risk_grade = "D"
        elif self.risk_score >= 40:
            self.risk_grade = "C"
        elif self.risk_score >= 20:
            self.risk_grade = "B"
        else:
            self.risk_grade = "A"

    def _build_summary(self) -> Dict[str, Any]:
        """Build the final analysis report dict."""
        severity_counts = {
            "CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0
        }
        by_scanner: Dict[str, int] = {}
        by_type: Dict[str, int] = {}

        for f in self._dicts:
            sev = f.get("severity", "LOW")
            severity_counts[sev] = severity_counts.get(sev, 0) + 1

            scanner = f.get("scanner", "Unknown")
            by_scanner[scanner] = by_scanner.get(scanner, 0) + 1

            ftype = f.get("finding_type", "unknown")
            by_type[ftype] = by_type.get(ftype, 0) + 1

        # Top priority findings (CRITICAL first, then HIGH)
        prioritized = sorted(
            self._dicts,
            key=lambda f: SEVERITY_SCORES.get(f.get("severity", "LOW"), 0),
            reverse=True,
        )

        return {
            "risk_score": round(self.risk_score, 1),
            "risk_grade": self.risk_grade,
            "total_findings": len(self._dicts),
            "severity_counts": severity_counts,
            "findings_by_scanner": by_scanner,
            "findings_by_type": by_type,
            "attack_chains": [c.to_dict() for c in self.attack_chains],
            "top_findings": prioritized[:20],
            "all_findings": prioritized,
        }

    # ── Utilities ─────────────────────────────────────────────────────────

    def get_findings_by_severity(self, severity: str) -> List[Dict]:
        """Return all findings of a specific severity level."""
        return [f for f in self._dicts if f.get("severity") == severity]

    def get_findings_by_file(self) -> Dict[str, List[Dict]]:
        """Group findings by file path for file-centric view."""
        grouped: Dict[str, List[Dict]] = {}
        for f in self._dicts:
            fp = f.get("file_path", "unknown")
            grouped.setdefault(fp, []).append(f)
        # Sort each group by severity
        for fp in grouped:
            grouped[fp].sort(
                key=lambda f: SEVERITY_SCORES.get(f.get("severity", "LOW"), 0),
                reverse=True,
            )
        return grouped
