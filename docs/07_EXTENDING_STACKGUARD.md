# Extending StackGuard: Adding Your Own Rules and Scanners

## Architecture Recap

StackGuard is designed to be extended. The architecture is intentionally modular:

```
rules/          ← Add patterns here (no code changes to scanners needed)
scanners/       ← Add new scanner modules here
graph/          ← Modify attack chain logic here
reporters/      ← Add new output formats here
```

---

## Adding a Secret Pattern

Open `rules/secrets_patterns.py` and add an entry to `SECRET_PATTERNS`:

```python
{
    "name": "Twilio Account SID + Auth Token",
    "regex": re.compile(r"AC[a-f0-9]{32}"),
    "severity": "HIGH",
    "description": "Twilio Account SID. Combine with auth token for full account access.",
    "remediation": "Revoke at console.twilio.com. Use environment variables.",
    "cwe": "CWE-798",
},
{
    "name": "Twilio Auth Token",
    "regex": re.compile(r"""(?i)twilio.{0,20}['""]([a-f0-9]{32})['"""]"""),
    "severity": "CRITICAL",
    "description": "Twilio Auth Token found. Full SMS/call API access.",
    "remediation": "Revoke at console.twilio.com. Store in environment variable.",
    "cwe": "CWE-798",
},
```

That's it. No other changes needed. The `CodeScanner` automatically loads all patterns from `SECRET_PATTERNS`.

---

## Adding a Code Security Pattern

Open `rules/code_patterns.py` and add an entry to `CODE_PATTERNS`:

```python
{
    "name": "Python input() in server code",
    "regex": re.compile(r"\binput\s*\("),
    "severity": "MEDIUM",
    "languages": ["py"],
    "description": "input() blocks execution waiting for stdin. Unexpected in server/API code.",
    "cwe": "CWE-20",
    "remediation": "Use request parameters, not stdin. Remove input() from production server code.",
},
{
    "name": "Insecure random number generation",
    "regex": re.compile(r"\brandom\.(?:random|randint|choice|shuffle)\s*\("),
    "severity": "MEDIUM",
    "languages": ["py"],
    "description": "Python random module is not cryptographically secure. Don't use for tokens or keys.",
    "cwe": "CWE-338",
    "remediation": "Use secrets.token_hex() or secrets.token_bytes() for security-sensitive randomness.",
},
```

---

## Adding a Config Rule

### For Docker:
```python
# In rules/config_rules.py, DOCKER_RULES list
{
    "name": "HEALTHCHECK missing",
    "check_type": "dockerfile_missing",
    "pattern": "HEALTHCHECK",
    "severity": "LOW",
    "description": "No HEALTHCHECK defined. Container orchestrators can't detect unhealthy containers.",
    "cwe": "CWE-703",
    "remediation": "Add: HEALTHCHECK --interval=30s CMD curl -f http://localhost/ || exit 1",
},
```

### For Kubernetes:
```python
# In rules/config_rules.py, KUBERNETES_RULES list
{
    "name": "Image pull policy: Always not set",
    "regex": re.compile(r"imagePullPolicy\s*:\s*IfNotPresent"),
    "severity": "LOW",
    "description": "IfNotPresent may use cached outdated/vulnerable images.",
    "cwe": "CWE-1104",
    "remediation": "Set imagePullPolicy: Always for production workloads.",
},
```

---

## Adding a Completely New Scanner

Let's say you want to add a **GitLeaks-style** scanner that checks git commit history for secrets:

### 1. Create the scanner file

```python
# scanners/git_history_scanner.py
"""
git_history_scanner.py  —  StackGuard Git History Scanner
---------------------------------------------------------
Scans git commit history for secrets that were previously committed
and removed. Even "deleted" secrets remain in git history.
"""

import subprocess
from pathlib import Path
from typing import List
from rules.secrets_patterns import SECRET_PATTERNS


class GitHistoryFinding:
    def __init__(self, name, severity, commit_hash, file_path, description, remediation, cwe):
        self.scanner = "GitHistoryScanner"
        self.finding_type = "historical_secret"
        self.name = name
        self.severity = severity
        self.file_path = file_path
        self.commit_hash = commit_hash
        self.description = description
        self.remediation = remediation
        self.cwe = cwe
        self.line_number = 0
        self.line_content = f"[commit: {commit_hash[:8]}]"

    def to_dict(self):
        return {
            "scanner": self.scanner,
            "finding_type": self.finding_type,
            "name": self.name,
            "severity": self.severity,
            "file_path": self.file_path,
            "description": self.description,
            "remediation": self.remediation,
            "cwe": self.cwe,
            "line_number": self.line_number,
            "line_content": self.line_content,
        }


class GitHistoryScanner:
    def __init__(self, target_path: str, max_commits: int = 100):
        self.target_path = Path(target_path)
        self.max_commits = max_commits
        self.findings: List[GitHistoryFinding] = []

    def scan(self) -> List[GitHistoryFinding]:
        try:
            result = subprocess.run(
                ["git", "log", f"-{self.max_commits}", "--pretty=format:%H", "--diff-filter=D", "-p"],
                cwd=str(self.target_path),
                capture_output=True,
                text=True,
            )
            if result.returncode != 0:
                return []
            
            current_commit = None
            for line in result.stdout.splitlines():
                if len(line) == 40 and all(c in "0123456789abcdef" for c in line):
                    current_commit = line
                elif line.startswith("-") and not line.startswith("---"):
                    removed_line = line[1:]
                    for pattern in SECRET_PATTERNS:
                        if pattern["regex"].search(removed_line):
                            self.findings.append(GitHistoryFinding(
                                name=f"Historical {pattern['name']}",
                                severity=pattern["severity"],
                                commit_hash=current_commit or "unknown",
                                file_path=str(self.target_path),
                                description=f"{pattern['description']} Found in deleted line in git history.",
                                remediation=f"{pattern['remediation']} ALSO: rewrite git history with BFG Repo Cleaner.",
                                cwe=pattern.get("cwe", ""),
                            ))
        except FileNotFoundError:
            pass  # Git not installed
        return self.findings

    @property
    def stats(self):
        return {"total_findings": len(self.findings)}
```

### 2. Add to stackguard.py

```python
# In stackguard.py, inside run_scanners():
from scanners.git_history_scanner import GitHistoryScanner

if run_code:  # Add to code scanning section
    print("  Scanning git history for historical secrets...", end=" ", flush=True)
    git_scanner = GitHistoryScanner(target)
    findings = git_scanner.scan()
    all_findings.extend(findings)
    print(f"✓  {len(findings)} historical secrets found")
```

---

## Adding a New Attack Chain

In `graph/security_graph.py`, add to `ATTACK_CHAINS`:

```python
{
    "name": "Historical Secret + Active Deployment",
    "description": (
        "A secret was found in git history AND the same codebase is actively deployed. "
        "Historical secrets must be rotated even if 'deleted' from current code."
    ),
    "patterns": [
        ["historical_secret", "misconfiguration"],
    ],
    "amplified_severity": "CRITICAL",
    "mitre_tactic": "TA0006 - Credential Access",
},
```

---

## Adding a New Report Format

### CSV Reporter (for spreadsheet analysis)

```python
# reporters/csv_reporter.py
import csv
from typing import Dict, Any

def write_csv(analysis: Dict[str, Any], output_path: str):
    """Write findings as a CSV file."""
    findings = analysis.get("all_findings", [])
    if not findings:
        return
    
    fieldnames = ["severity", "name", "finding_type", "file_path", 
                  "line_number", "description", "remediation", "cwe", "scanner"]
    
    with open(output_path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(findings)
```

Add `--csv-output` to `stackguard.py`'s argparser and call `write_csv()` in `main()`.

---

## Testing Your New Rules

Always test against the sample targets:

```bash
# Test against intentionally vulnerable files
python stackguard.py sample_targets/ --verbose

# Test a single file
python stackguard.py sample_targets/code/example_bad.py --only code

# Test configs only
python stackguard.py sample_targets/configs/ --only config
```

Write a proper test when adding new rules:

```python
# tests/test_code_scanner.py
from scanners.code_scanner import CodeScanner

def test_detects_aws_key(tmp_path):
    (tmp_path / "config.py").write_text('key = "AKIAIOSFODNN7EXAMPLE"\n')
    scanner = CodeScanner(str(tmp_path))
    findings = scanner.scan()
    names = [f.name for f in findings]
    assert "AWS Access Key ID" in names

def test_detects_eval(tmp_path):
    (tmp_path / "app.py").write_text('result = eval(user_input)\n')
    scanner = CodeScanner(str(tmp_path))
    findings = scanner.scan()
    names = [f.name for f in findings]
    assert "Python eval() usage" in names
```

Run tests:
```bash
pip install pytest
pytest tests/ -v
```

---

## Ideas for Further Enhancement

1. **Cloud API Integration** — Use `boto3` to scan actual AWS configs (becomes a real CSPM)
2. **GitHub Actions Integration** — Scan PRs automatically
3. **Entropy Analysis** — Use Shannon entropy to reduce secret false positives
4. **SARIF Output** — Industry-standard format for security tool results
5. **Slack Notifications** — Post findings to a Slack channel
6. **Historical Trending** — Track risk score changes over time with SQLite
7. **AI Remediation** — Use an LLM to generate specific fix PRs
8. **Container Image Scanning** — Parse Docker image layers for vulnerabilities
