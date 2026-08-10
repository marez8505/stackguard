#!/usr/bin/env python3
"""
stackguard.py  —  StackGuard CLI Entry Point
=============================================
Personal CNAPP Security Scanner — Inspired by Wiz

StackGuard mirrors the three core pillars of the Wiz platform:

  ┌─────────────────────────────────────────────────────────────────┐
  │  Wiz Code      →  CodeScanner        (secrets + SAST)          │
  │  Wiz Cloud     →  ConfigScanner      (misconfigurations/CSPM)  │
  │  Wiz Defend    →  FilesystemScanner  (host security posture)   │
  │  + SCA         →  DependencyScanner  (CVE checking via OSV.dev)│
  │  + NPM         →  NpmMalwareScanner  (malware/supply-chain)    │
  │  + Graph       →  SecurityGraph      (attack chain correlation)│
  └─────────────────────────────────────────────────────────────────┘

Usage Examples:
  python stackguard.py /path/to/project
  python stackguard.py . --skip-deps --output report.html
  python stackguard.py /app --scan-fs --json-output results.json
  python stackguard.py . --only code
  python stackguard.py . --severity-threshold HIGH
  python stackguard.py . --skip-npmscan --no-npm-registry  # fully offline npm checks

Exit Codes:
  0  — Clean scan (no critical/high findings)
  1  — Critical findings detected
  2  — High findings detected (no critical)
  3  — Scan error
"""

import argparse
import sys
import os
import logging
from pathlib import Path

# ── Ensure project root is in path ────────────────────────────────────────────
sys.path.insert(0, str(Path(__file__).parent))

from scanners.code_scanner import CodeScanner
from scanners.config_scanner import ConfigScanner
from scanners.dependency_scanner import DependencyScanner
from scanners.filesystem_scanner import FilesystemScanner
from scanners.npm_malware_scanner import NpmMalwareScanner
from graph.security_graph import SecurityGraph
from reporters.html_reporter import HTMLReporter
from reporters.json_reporter import write_json, print_terminal_summary


VERSION = "1.1.0"
BANNER = f"""
╔══════════════════════════════════════════════════════════════╗
║  StackGuard v{VERSION} — Personal CNAPP Security Scanner      ║
║  Inspired by Wiz (wiz.io)  |  github.com/marez8505           ║
╚══════════════════════════════════════════════════════════════╝
"""


def setup_logging(verbose: bool):
    level = logging.DEBUG if verbose else logging.WARNING
    logging.basicConfig(
        format="%(asctime)s [%(name)s] %(levelname)s: %(message)s",
        level=level,
        stream=sys.stderr,
    )


def parse_args():
    parser = argparse.ArgumentParser(
        prog="stackguard",
        description="StackGuard — Personal CNAPP Security Scanner (Wiz-inspired)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )

    parser.add_argument(
        "target",
        nargs="?",
        default=".",
        help="Path to scan (file or directory). Defaults to current directory.",
    )
    parser.add_argument(
        "--only",
        choices=["code", "config", "deps", "fs", "npm"],
        default=None,
        help="Run only one scanner: code, config, deps, fs (filesystem), or npm.",
    )
    parser.add_argument(
        "--skip-deps",
        action="store_true",
        default=False,
        help="Skip dependency CVE scanning (useful offline or for speed).",
    )
    parser.add_argument(
        "--skip-npm",
        action="store_true",
        default=False,
        help="Skip NPM malware and supply-chain scanning.",
    )
    parser.add_argument(
        "--no-npm-registry",
        action="store_true",
        default=False,
        help="Skip npm registry metadata checks (faster, works offline).",
    )
    parser.add_argument(
        "--skip-npmscan",
        action="store_true",
        default=False,
        help=(
            "Skip npmscan.com enrichment (GitHub maintainer trust scoring, "
            "typosquat confidence scoring, GHSA advisory detail)."
        ),
    )
    parser.add_argument(
        "--scan-fs",
        action="store_true",
        default=False,
        help="Enable filesystem scanner (checks permissions, SUID, etc.).",
    )
    parser.add_argument(
        "--output",
        metavar="FILE.html",
        default=None,
        help="Write HTML report to this file (e.g. report.html).",
    )
    parser.add_argument(
        "--json-output",
        metavar="FILE.json",
        default=None,
        help="Write JSON results to this file.",
    )
    parser.add_argument(
        "--severity-threshold",
        choices=["CRITICAL", "HIGH", "MEDIUM", "LOW"],
        default="LOW",
        help="Minimum severity level to report (default: LOW = show all).",
    )
    parser.add_argument(
        "--skip-tests",
        action="store_true",
        default=False,
        help="Skip test directories (test/, tests/, spec/).",
    )
    parser.add_argument(
        "--verbose", "-v",
        action="store_true",
        default=False,
        help="Enable verbose debug logging.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"StackGuard {VERSION}",
    )
    parser.add_argument(
        "--no-banner",
        action="store_true",
        default=False,
        help="Suppress the startup banner (useful for CI).",
    )
    return parser.parse_args()


def run_scanners(args) -> list:
    """Execute selected scanners and collect all findings."""
    target = str(Path(args.target).resolve())
    all_findings = []

    run_all = args.only is None
    run_code = run_all or args.only == "code"
    run_config = run_all or args.only == "config"
    run_deps = (run_all or args.only == "deps") and not args.skip_deps
    run_fs = args.scan_fs or args.only == "fs"
    run_npm = (run_all or args.only == "npm") and not args.skip_npm

    # ── 1. Code Scanner (Wiz Code equivalent) ────────────────────────────
    if run_code:
        print("  [1/5] Running Code Scanner (secrets + SAST)...", end=" ", flush=True)
        scanner = CodeScanner(target, skip_tests=args.skip_tests)
        findings = scanner.scan()
        all_findings.extend(findings)
        stats = scanner.stats
        print(
            f"✓  {stats['scanned_files']} files  "
            f"| C:{stats['critical']} H:{stats['high']} M:{stats['medium']} L:{stats['low']}"
        )

    # ── 2. Config Scanner (Wiz Cloud CSPM equivalent) ────────────────────
    if run_config:
        print("  [2/5] Running Config Scanner (CSPM / misconfigurations)...", end=" ", flush=True)
        scanner = ConfigScanner(target)
        findings = scanner.scan()
        all_findings.extend(findings)
        stats = scanner.stats
        print(
            f"✓  {stats['scanned_files']} files  "
            f"| C:{stats['critical']} H:{stats['high']} M:{stats['medium']} L:{stats['low']}"
        )

    # ── 3. Dependency Scanner (SCA / CVE checking) ────────────────────────
    if run_deps:
        print("  [3/5] Running Dependency Scanner (CVE check via OSV.dev)...", end=" ", flush=True)
        scanner = DependencyScanner(target)
        findings = scanner.scan()
        all_findings.extend(findings)
        stats = scanner.stats
        print(
            f"✓  {stats['packages_checked']} packages  "
            f"| C:{stats['critical']} H:{stats['high']} M:{stats['medium']} L:{stats['low']}"
        )
    elif not args.skip_deps and args.only not in ("code", "config", "fs"):
        pass  # Already skipped by --skip-deps
    else:
        if args.skip_deps:
            print("  [3/5] Dependency Scanner SKIPPED (--skip-deps)")

    # ── 4. NPM Malware & Supply-Chain Scanner ─────────────────────────────
    if run_npm:
        print("  [4/5] Running NPM Malware Scanner (supply-chain / malware)...", end=" ", flush=True)
        check_registry = not args.no_npm_registry
        scanner = NpmMalwareScanner(
            target, check_registry=check_registry, check_npmscan=not args.skip_npmscan
        )
        findings = scanner.scan()
        all_findings.extend(findings)
        stats = scanner.stats
        print(
            f"✓  {stats['packages_checked']} packages  "
            f"| C:{stats['critical']} H:{stats['high']} M:{stats['medium']} L:{stats['low']}"
        )
    else:
        if args.skip_npm:
            print("  [4/5] NPM Malware Scanner SKIPPED (--skip-npm)")
        elif args.only not in ("code", "config", "deps", "fs"):
            print("  [4/5] NPM Malware Scanner SKIPPED (no package.json found or --skip-npm)")

    # ── 5. Filesystem Scanner (Wiz Defend equivalent) ─────────────────────
    if run_fs:
        print("  [5/5] Running Filesystem Scanner (host security posture)...", end=" ", flush=True)
        scanner = FilesystemScanner(
            target_paths=[target],
            scan_suid=True,
            scan_world_writable=True,
        )
        findings = scanner.scan()
        all_findings.extend(findings)
        stats = scanner.stats
        print(
            f"✓  {stats['files_checked']} files  "
            f"| C:{stats['critical']} H:{stats['high']} M:{stats['medium']} L:{stats['low']}"
        )
    elif not run_fs and args.only != "fs":
        print("  [5/5] Filesystem Scanner SKIPPED (use --scan-fs to enable)")

    return all_findings


def filter_findings(findings: list, threshold: str) -> list:
    """Filter findings below the severity threshold."""
    order = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    threshold_idx = order.index(threshold)
    return [f for f in findings if order.index(
        f.to_dict().get("severity", "LOW") if hasattr(f, "to_dict") else f.get("severity", "LOW")
    ) <= threshold_idx]


def main():
    args = parse_args()
    setup_logging(args.verbose)

    if not args.no_banner:
        print(BANNER)

    target = str(Path(args.target).resolve())
    if not Path(target).exists():
        print(f"ERROR: Target path does not exist: {target}", file=sys.stderr)
        sys.exit(3)

    print(f"Scanning: {target}\n")

    # ── Run Scanners ──────────────────────────────────────────────────────
    try:
        all_findings = run_scanners(args)
    except KeyboardInterrupt:
        print("\nScan interrupted.")
        sys.exit(3)
    except Exception as e:
        print(f"\nScan error: {e}", file=sys.stderr)
        if args.verbose:
            import traceback
            traceback.print_exc()
        sys.exit(3)

    # ── Apply Severity Filter ─────────────────────────────────────────────
    if args.severity_threshold != "LOW":
        filtered = filter_findings(all_findings, args.severity_threshold)
        print(f"\n  Filtered to {args.severity_threshold}+ severity: "
              f"{len(all_findings)} → {len(filtered)} findings")
        all_findings = filtered

    # ── Security Graph Analysis ───────────────────────────────────────────
    print("\n  Building Security Graph and correlating attack chains...")
    graph = SecurityGraph(all_findings)
    analysis = graph.analyze()

    # ── Output ────────────────────────────────────────────────────────────
    print_terminal_summary(analysis, target)

    # HTML report
    html_path = args.output or "stackguard_report.html"
    reporter = HTMLReporter(analysis, target)
    with open(html_path, "w", encoding="utf-8") as f:
        f.write(reporter.generate())
    print(f"  HTML report saved: {html_path}")

    # JSON output
    if args.json_output:
        write_json(analysis, target, args.json_output)
        print(f"  JSON output saved: {args.json_output}")

    # ── Exit Code ─────────────────────────────────────────────────────────
    counts = analysis.get("severity_counts", {})
    if counts.get("CRITICAL", 0) > 0:
        sys.exit(1)
    elif counts.get("HIGH", 0) > 0:
        sys.exit(2)
    else:
        sys.exit(0)


if __name__ == "__main__":
    main()
