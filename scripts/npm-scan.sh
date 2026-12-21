#!/usr/bin/env bash
# =============================================================================
#  npm-scan.sh  —  StackGuard NPM Security Scan Wrapper
# =============================================================================
#  Wraps multiple security tools to audit an npm project for:
#    • Known CVEs         (npm audit + OSV.dev)
#    • Malware patterns   (StackGuard NpmMalwareScanner)
#    • Typosquatting      (StackGuard NpmMalwareScanner + npmscan.com scoring)
#    • Supply chain risks (registry metadata checks)
#    • Maintainer trust   (npmscan.com GitHub account/contributor signals)
#    • Community scanner  (@araptus/npm-security-scanner, optional)
#
#  Usage:
#    ./scripts/npm-scan.sh [PROJECT_DIR] [OPTIONS]
#
#  Options:
#    -h, --help          Show this help message
#    -j, --json          Save JSON report to npm_scan_report.json
#    --no-audit          Skip 'npm audit' (useful if npm is not installed)
#    --no-registry       Skip npm registry metadata checks (faster, offline)
#    --no-npmscan        Skip npmscan.com enrichment (trust scoring, GHSA links)
#    --advisories        Show latest CRITICAL/HIGH npm advisories from npmscan.com
#    --community         Also run @araptus/npm-security-scanner via npx
#    --severity LEVEL    Minimum severity to display: CRITICAL|HIGH|MEDIUM|LOW
#                        Default: LOW (show all)
#
#  Examples:
#    ./scripts/npm-scan.sh .
#    ./scripts/npm-scan.sh ~/myapp --severity HIGH -j
#    ./scripts/npm-scan.sh . --community --no-registry
#    ./scripts/npm-scan.sh . --advisories --no-npmscan
#
#  References:
#    OWASP NPM Security Cheat Sheet:
#      https://cheatsheetseries.owasp.org/cheatsheets/NPM_Security_Cheat_Sheet.html
#    npmscan.com (BlockHacks.io):    https://npmscan.com  — malware/trust API + MCP server
#    Socket Security:                https://socket.dev
#    @araptus/npm-security-scanner:  https://araptus.com/software/npm-security-scanner
#    OSV.dev:                        https://osv.dev
# =============================================================================

set -euo pipefail

# ── Colours ───────────────────────────────────────────────────────────────────
RED='\033[0;31m'; YELLOW='\033[0;33m'; GREEN='\033[0;32m'
CYAN='\033[0;36m'; BOLD='\033[1m'; RESET='\033[0m'

# ── Defaults ──────────────────────────────────────────────────────────────────
PROJECT_DIR="."
RUN_AUDIT=true
RUN_REGISTRY=true
RUN_NPMSCAN=true
SHOW_ADVISORIES=false
RUN_COMMUNITY=false
SAVE_JSON=false
SEVERITY="LOW"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STACKGUARD_ROOT="$(dirname "$SCRIPT_DIR")"
EXIT_CODE=0

# ── Usage ─────────────────────────────────────────────────────────────────────
usage() {
  grep '^#' "$0" | sed 's/^# \{0,1\}//' | sed '1d'
  exit 0
}

# ── Parse Arguments ───────────────────────────────────────────────────────────
while [[ $# -gt 0 ]]; do
  case "$1" in
    -h|--help)        usage ;;
    -j|--json)        SAVE_JSON=true ; shift ;;
    --no-audit)       RUN_AUDIT=false ; shift ;;
    --no-registry)    RUN_REGISTRY=false ; shift ;;
    --no-npmscan)     RUN_NPMSCAN=false ; shift ;;
    --advisories)     SHOW_ADVISORIES=true ; shift ;;
    --community)      RUN_COMMUNITY=true ; shift ;;
    --severity)       SEVERITY="${2^^}" ; shift 2 ;;
    -*)               echo "Unknown option: $1" >&2 ; exit 1 ;;
    *)                PROJECT_DIR="$1" ; shift ;;
  esac
done

PROJECT_DIR="$(realpath "$PROJECT_DIR")"

# ── Banner ────────────────────────────────────────────────────────────────────
echo ""
echo -e "${BOLD}╔══════════════════════════════════════════════════════════════╗${RESET}"
echo -e "${BOLD}║  StackGuard — NPM Security Scanner                           ║${RESET}"
echo -e "${BOLD}║  Scanning: ${CYAN}$(basename "$PROJECT_DIR")${RESET}${BOLD}$(printf '%*s' $((39 - ${#PROJECT_DIR##*/})) '')║${RESET}"
echo -e "${BOLD}╚══════════════════════════════════════════════════════════════╝${RESET}"
echo ""

# ── Validate project ──────────────────────────────────────────────────────────
if [[ ! -d "$PROJECT_DIR" ]]; then
  echo -e "${RED}ERROR: Directory not found: $PROJECT_DIR${RESET}" >&2
  exit 1
fi

if [[ ! -f "$PROJECT_DIR/package.json" ]]; then
  echo -e "${YELLOW}WARNING: No package.json found in $PROJECT_DIR${RESET}"
  echo "  This scanner works best in a Node.js project directory."
  echo ""
fi

# ── Summary counters ──────────────────────────────────────────────────────────
TOTAL_CRITICAL=0; TOTAL_HIGH=0; TOTAL_MEDIUM=0; TOTAL_LOW=0
TOOLS_RAN=()

# ── Step 1: npm audit ─────────────────────────────────────────────────────────
if $RUN_AUDIT; then
  echo -e "${BOLD}[1/3] npm audit${RESET} — Checking known CVEs via npm registry..."
  if command -v npm &>/dev/null; then
    cd "$PROJECT_DIR"

    # Determine if package-lock.json exists (audit requires it)
    if [[ ! -f "package-lock.json" ]] && [[ ! -f "yarn.lock" ]] && [[ ! -f "pnpm-lock.yaml" ]]; then
      echo -e "  ${YELLOW}⚠  No lock file found. Run 'npm install' first for full audit coverage.${RESET}"
    fi

    AUDIT_OUT=$(npm audit --json 2>/dev/null || true)

    # Parse counts from JSON
    if echo "$AUDIT_OUT" | python3 -c "import sys,json; d=json.load(sys.stdin); \
        m=d.get('metadata',{}); v=m.get('vulnerabilities',{}); \
        print(v.get('critical',0), v.get('high',0), v.get('moderate',0), v.get('low',0))" \
        > /tmp/_npm_audit_counts.txt 2>/dev/null; then
      read -r AC AH AM AL < /tmp/_npm_audit_counts.txt
      TOTAL_CRITICAL=$((TOTAL_CRITICAL + AC))
      TOTAL_HIGH=$((TOTAL_HIGH + AH))
      TOTAL_MEDIUM=$((TOTAL_MEDIUM + AM))
      TOTAL_LOW=$((TOTAL_LOW + AL))

      if [[ $((AC + AH + AM + AL)) -eq 0 ]]; then
        echo -e "  ${GREEN}✓ npm audit: No vulnerabilities found${RESET}"
      else
        [[ $AC -gt 0 ]] && echo -e "  ${RED}  CRITICAL: $AC${RESET}"
        [[ $AH -gt 0 ]] && echo -e "  ${RED}  HIGH:     $AH${RESET}"
        [[ $AM -gt 0 ]] && echo -e "  ${YELLOW}  MEDIUM:   $AM${RESET}"
        [[ $AL -gt 0 ]] && echo -e "  ${CYAN}  LOW:      $AL${RESET}"
        echo -e "  ${YELLOW}→ Run 'npm audit' for details, 'npm audit fix' to auto-remediate${RESET}"
      fi

      if $SAVE_JSON; then
        echo "$AUDIT_OUT" > /tmp/npm_audit_raw.json
      fi
    else
      echo -e "  ${YELLOW}⚠  Could not parse npm audit output (project may need 'npm install')${RESET}"
    fi
    TOOLS_RAN+=("npm audit")
    cd - &>/dev/null
  else
    echo -e "  ${YELLOW}⚠  npm not found — skipping. Install Node.js to enable this check.${RESET}"
  fi
else
  echo -e "[1/3] npm audit SKIPPED (--no-audit)"
fi

echo ""

# ── Step 2: StackGuard NpmMalwareScanner ─────────────────────────────────────
echo -e "${BOLD}[2/3] StackGuard NpmMalwareScanner${RESET} — Malware patterns, typosquatting, registry checks..."

PYTHON_EXEC=""
for py in python3 python; do
  if command -v "$py" &>/dev/null; then
    PYTHON_EXEC="$py"
    break
  fi
done

if [[ -z "$PYTHON_EXEC" ]]; then
  echo -e "  ${YELLOW}⚠  Python 3 not found — skipping StackGuard malware scan.${RESET}"
else
  REGISTRY_FLAG="--check-registry"
  $RUN_REGISTRY || REGISTRY_FLAG="--no-registry"

  NPMSCAN_FLAG="--check-npmscan"
  $RUN_NPMSCAN || NPMSCAN_FLAG="--no-npmscan"

  SG_JSON_FILE="/tmp/npm_malware_scan.json"

  "$PYTHON_EXEC" - "$PROJECT_DIR" "$REGISTRY_FLAG" "$SG_JSON_FILE" "$NPMSCAN_FLAG" <<'PYEOF'
import sys
import json
from pathlib import Path

sys.path.insert(0, str(Path(sys.argv[0]).parent if Path(sys.argv[0]).exists() else Path(".")))

# Locate stackguard root
target = sys.argv[1]
use_registry = (sys.argv[2] == "--check-registry")
out_file = sys.argv[3]
use_npmscan = (sys.argv[4] == "--check-npmscan")

# Try to import from installed location or relative path
import importlib.util, os

# Walk upward to find stackguard root
def find_stackguard_root(start: str) -> str:
    p = Path(start).resolve()
    for _ in range(6):
        if (p / "scanners" / "npm_malware_scanner.py").exists():
            return str(p)
        p = p.parent
    return ""

root = find_stackguard_root(__file__) if "__file__" in dir() else find_stackguard_root(".")
if not root:
    # Fallback: check common locations
    candidates = [
        Path.home() / "stackguard",
        Path("/opt/stackguard"),
        Path(os.getcwd()),
    ]
    for c in candidates:
        if (c / "scanners" / "npm_malware_scanner.py").exists():
            root = str(c)
            break

if not root:
    print("  WARN: Could not locate StackGuard scanners directory.")
    sys.exit(0)

sys.path.insert(0, root)
from scanners.npm_malware_scanner import NpmMalwareScanner

scanner = NpmMalwareScanner(target, check_registry=use_registry, check_npmscan=use_npmscan)
findings = scanner.scan()
stats = scanner.stats

# Output JSON
output = {
    "stats": stats,
    "findings": [f.to_dict() for f in findings],
}
with open(out_file, "w") as fh:
    json.dump(output, fh, indent=2)

# Print summary to stdout
sev_order = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
for f in findings:
    sev_counts[f.severity] = sev_counts.get(f.severity, 0) + 1

if not findings:
    print("  \033[0;32m✓ No malware indicators or supply-chain risks detected\033[0m")
else:
    for f in findings:
        label = f.severity
        colour = "\033[0;31m" if label in ("CRITICAL","HIGH") else "\033[0;33m"
        reset = "\033[0m"
        print(f"  {colour}[{label}]{reset} {f.name}")
        print(f"         {f.description[:120]}")
        print(f"         Fix: {f.remediation[:100]}")
        if getattr(f, "npmscan_url", None):
            print(f"         Write-up: {f.npmscan_url}")
        print()
PYEOF

  if [[ -f "$SG_JSON_FILE" ]]; then
    # Add StackGuard counts to totals
    read -r SGC SGH SGM SGL < <(
      python3 -c "
import json, sys
try:
    d = json.load(open('/tmp/npm_malware_scan.json'))
    s = d.get('stats', {})
    print(s.get('critical',0), s.get('high',0), s.get('medium',0), s.get('low',0))
except:
    print('0 0 0 0')
" 2>/dev/null || echo "0 0 0 0"
    )
    TOTAL_CRITICAL=$((TOTAL_CRITICAL + SGC))
    TOTAL_HIGH=$((TOTAL_HIGH + SGH))
    TOTAL_MEDIUM=$((TOTAL_MEDIUM + SGM))
    TOTAL_LOW=$((TOTAL_LOW + SGL))
    TOOLS_RAN+=("StackGuard NpmMalwareScanner")
  fi
fi

echo ""

# ── Optional: Latest npm Advisories feed (npmscan.com) ────────────────────────
if $SHOW_ADVISORIES; then
  echo -e "${BOLD}Latest npm Advisories${RESET} — via npmscan.com (curated GitHub Security Advisories)..."
  if [[ -n "$PYTHON_EXEC" ]]; then
    "$PYTHON_EXEC" - <<'PYEOF'
import json
import urllib.request
import urllib.error

try:
    req = urllib.request.Request(
        "https://npmscan.com/api/advisories/latest?severity=critical&page=1",
        headers={"Accept": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        data = json.loads(resp.read(2 * 1024 * 1024).decode("utf-8", errors="ignore"))
    advisories = data.get("advisories", []) if isinstance(data, dict) else []
    if not advisories:
        print("  No critical advisories returned.")
    for adv in advisories[:5]:
        pkgs = ", ".join(p.get("name", "?") for p in adv.get("packages", [])[:3])
        print(f"  \033[0;31m[{adv.get('severity','?').upper()}]\033[0m {adv.get('summary','')[:100]}")
        print(f"         Package(s): {pkgs}  |  https://npmscan.com/vulnerability/{adv.get('id','')}")
except (urllib.error.URLError, TimeoutError):
    print("  \033[0;33m⚠  npmscan.com unreachable — skipping advisories feed.\033[0m")
except Exception as e:
    print(f"  \033[0;33m⚠  Could not fetch advisories: {e}\033[0m")
PYEOF
  fi
  echo ""
fi

# ── Step 3: Community Scanner (@araptus/npm-security-scanner) ─────────────────
if $RUN_COMMUNITY; then
  echo -e "${BOLD}[3/3] @araptus/npm-security-scanner${RESET} — Community malicious-package database..."
  if command -v npx &>/dev/null; then
    cd "$PROJECT_DIR"
    npx --yes @araptus/npm-security-scanner 2>&1 | sed 's/^/  /' || true
    TOOLS_RAN+=("@araptus/npm-security-scanner")
    cd - &>/dev/null
  else
    echo -e "  ${YELLOW}⚠  npx not found — skipping community scanner.${RESET}"
  fi
else
  echo -e "[3/3] Community scanner SKIPPED (pass --community to enable)"
fi

echo ""

# ── Final Summary ─────────────────────────────────────────────────────────────
echo -e "${BOLD}══════════════════════════════════════════════════════════════${RESET}"
echo -e "${BOLD}  SCAN SUMMARY${RESET}"
echo -e "${BOLD}══════════════════════════════════════════════════════════════${RESET}"
echo -e "  Tools run:  ${TOOLS_RAN[*]:-none}"
echo -e "  Target:     $PROJECT_DIR"
echo ""

if [[ $TOTAL_CRITICAL -gt 0 ]]; then
  echo -e "  ${RED}${BOLD}CRITICAL: $TOTAL_CRITICAL${RESET}"
  EXIT_CODE=1
fi
if [[ $TOTAL_HIGH -gt 0 ]]; then
  echo -e "  ${RED}HIGH:     $TOTAL_HIGH${RESET}"
  [[ $EXIT_CODE -eq 0 ]] && EXIT_CODE=2
fi
if [[ $TOTAL_MEDIUM -gt 0 ]]; then
  echo -e "  ${YELLOW}MEDIUM:   $TOTAL_MEDIUM${RESET}"
fi
if [[ $TOTAL_LOW -gt 0 ]]; then
  echo -e "  ${CYAN}LOW:      $TOTAL_LOW${RESET}"
fi

TOTAL_ALL=$((TOTAL_CRITICAL + TOTAL_HIGH + TOTAL_MEDIUM + TOTAL_LOW))
if [[ $TOTAL_ALL -eq 0 ]]; then
  echo -e "  ${GREEN}${BOLD}✓ All checks passed — no issues found${RESET}"
fi

# ── Save JSON report ──────────────────────────────────────────────────────────
if $SAVE_JSON; then
  REPORT_FILE="$PROJECT_DIR/npm_scan_report.json"
  python3 - "$REPORT_FILE" "$PROJECT_DIR" "$TOTAL_CRITICAL" "$TOTAL_HIGH" "$TOTAL_MEDIUM" "$TOTAL_LOW" <<'PYEOF'
import json, sys
from datetime import datetime, timezone

report_file, project, crit, high, med, low = sys.argv[1:]

malware_data = {}
try:
    malware_data = json.load(open("/tmp/npm_malware_scan.json"))
except Exception:
    pass

audit_data = {}
try:
    audit_data = json.load(open("/tmp/npm_audit_raw.json"))
except Exception:
    pass

report = {
    "scan_time": datetime.now(timezone.utc).isoformat(),
    "project": project,
    "summary": {
        "CRITICAL": int(crit), "HIGH": int(high),
        "MEDIUM": int(med), "LOW": int(low),
    },
    "npm_audit": audit_data.get("vulnerabilities", {}),
    "malware_scan": malware_data.get("findings", []),
}

with open(report_file, "w") as fh:
    json.dump(report, fh, indent=2)

print(f"  JSON report saved: {report_file}")
PYEOF
fi

echo ""
echo -e "${BOLD}Remediation references:${RESET}"
echo -e "  npm audit fix                 — auto-fix known CVEs"
echo -e "  npm install --ignore-scripts  — disable lifecycle scripts on install"
echo -e "  https://npmscan.com           — trust scoring + advisories used above (--no-npmscan to disable)"
echo -e "  https://socket.dev            — advanced supply-chain protection"
echo -e "  https://osv.dev               — open source vulnerability database"
echo ""

exit $EXIT_CODE
