"""
json_reporter.py  —  StackGuard JSON/Terminal Reporter
-------------------------------------------------------
Handles two output modes:
  1. JSON file output — structured data for integration with other tools
  2. Terminal (stdout) — colored, human-readable summary

The JSON output can feed into SIEM tools, CI/CD pipeline gates,
or your own scripts — mirroring how Wiz integrates with SIEMs and SOAR.
"""

import json
import sys
from typing import Dict, Any
from datetime import datetime, timezone

# ANSI terminal colors
RESET = "\033[0m"
BOLD = "\033[1m"
RED = "\033[91m"
ORANGE = "\033[33m"
YELLOW = "\033[93m"
BLUE = "\033[94m"
GREEN = "\033[92m"
CYAN = "\033[96m"
MAGENTA = "\033[95m"
DIM = "\033[2m"


def _sev_color(severity: str) -> str:
    return {
        "CRITICAL": RED + BOLD,
        "HIGH": ORANGE + BOLD,
        "MEDIUM": YELLOW,
        "LOW": BLUE,
    }.get(severity, RESET)


def write_json(analysis: Dict[str, Any], scan_target: str, output_path: str):
    """
    Write full analysis results to a JSON file.
    Useful for CI/CD integration and downstream tooling.
    """
    output = {
        "tool": "StackGuard",
        "version": "1.0.0",
        "scan_target": scan_target,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "risk_score": analysis.get("risk_score"),
        "risk_grade": analysis.get("risk_grade"),
        "total_findings": analysis.get("total_findings"),
        "severity_counts": analysis.get("severity_counts"),
        "attack_chains": analysis.get("attack_chains", []),
        "findings": analysis.get("all_findings", []),
    }
    with open(output_path, "w") as f:
        json.dump(output, f, indent=2, default=str)


def print_terminal_summary(analysis: Dict[str, Any], scan_target: str):
    """Print a colored, human-readable summary to stdout."""
    grade = analysis.get("risk_grade", "A")
    score = analysis.get("risk_score", 0)
    counts = analysis.get("severity_counts", {})
    chains = analysis.get("attack_chains", [])
    total = analysis.get("total_findings", 0)
    by_scanner = analysis.get("findings_by_scanner", {})

    grade_color = {
        "A": GREEN, "B": CYAN, "C": YELLOW, "D": ORANGE, "F": RED
    }.get(grade, RESET)

    print()
    print(f"{BOLD}{CYAN}╔══════════════════════════════════════════════════╗{RESET}")
    print(f"{BOLD}{CYAN}║           StackGuard Security Report             ║{RESET}")
    print(f"{BOLD}{CYAN}╚══════════════════════════════════════════════════╝{RESET}")
    print()
    print(f"  Target   : {BOLD}{scan_target}{RESET}")
    print(f"  Grade    : {grade_color}{BOLD}{grade}{RESET}")
    print(f"  Score    : {grade_color}{score:.1f}/100{RESET}")
    print(f"  Findings : {BOLD}{total}{RESET} total")
    print()

    print(f"  {BOLD}Severity Breakdown:{RESET}")
    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
        count = counts.get(sev, 0)
        if count == 0:
            continue
        bar = "█" * min(count, 40)
        color = _sev_color(sev)
        print(f"    {color}{sev:10}{RESET}  {color}{bar}{RESET}  {BOLD}{count}{RESET}")

    print()
    print(f"  {BOLD}Scanner Breakdown:{RESET}")
    scanner_labels = {
        "CodeScanner": "Code (Secrets + SAST)",
        "ConfigScanner": "Config (CSPM)",
        "DependencyScanner": "Dependencies (SCA)",
        "FilesystemScanner": "Filesystem (Host)",
    }
    for scanner, count in sorted(by_scanner.items(), key=lambda x: x[1], reverse=True):
        label = scanner_labels.get(scanner, scanner)
        print(f"    {CYAN}{label:28}{RESET}  {BOLD}{count}{RESET}")

    if chains:
        print()
        print(f"  {RED}{BOLD}Attack Chains ({len(chains)}):{RESET}")
        for chain in chains[:3]:
            sev = chain.get("severity", "HIGH")
            col = _sev_color(sev)
            print(f"    {col}[{sev}]{RESET} {chain['name']}")
            print(f"         {DIM}{chain['description'][:80]}...{RESET}")
    else:
        print()
        print(f"  {GREEN}✓ No attack chains detected{RESET}")

    # Top findings
    top = analysis.get("top_findings", [])[:10]
    if top:
        print()
        print(f"  {BOLD}Top Findings:{RESET}")
        print(f"  {'Severity':<10}  {'Name':<40}  {'File':<30}")
        print(f"  {DIM}{'─'*9}  {'─'*39}  {'─'*29}{RESET}")
        for f in top:
            sev = f.get("severity", "LOW")
            name = f.get("name", "")[:39]
            fp = f.get("file_path", "")
            # Shorten path
            fp_short = ("..." + fp[-27:]) if len(fp) > 30 else fp
            col = _sev_color(sev)
            print(f"  {col}{sev:<10}{RESET}  {name:<40}  {DIM}{fp_short:<30}{RESET}")

    print()
    print(f"  {DIM}Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}{RESET}")
    print()

    # Exit code guidance
    critical = counts.get("CRITICAL", 0)
    high = counts.get("HIGH", 0)
    if critical > 0:
        print(f"  {RED}{BOLD}⚠  {critical} CRITICAL finding(s) require immediate attention!{RESET}")
    elif high > 0:
        print(f"  {ORANGE}⚠  {high} HIGH finding(s) should be addressed soon.{RESET}")
    else:
        print(f"  {GREEN}✓  No critical or high severity findings.{RESET}")
    print()
