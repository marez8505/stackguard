# StackGuard — Personal CNAPP Security Scanner

> **Inspired by [Wiz.io](https://wiz.io)** — a personal, offline-capable Cloud Native Application Protection Platform (CNAPP) for developers and security students.

[![Python 3.8+](https://img.shields.io/badge/python-3.8+-blue.svg)](https://python.org)
[![No External Deps](https://img.shields.io/badge/deps-zero%20required-green.svg)]()
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

---

## What is StackGuard?

StackGuard is a personal security scanner that mirrors the three core pillars of [Wiz](https://wiz.io), the leading enterprise Cloud Native Application Protection Platform (CNAPP):

| Wiz Product | StackGuard Equivalent | What It Does |
|---|---|---|
| **Wiz Code** | `CodeScanner` | Finds secrets and insecure code patterns |
| **Wiz Cloud** | `ConfigScanner` | Detects infrastructure misconfigurations (CSPM) |
| **Wiz Defend** | `FilesystemScanner` | Checks host security posture |
| *(SCA layer)* | `DependencyScanner` | Finds vulnerable libraries via OSV.dev CVE database |
| **Security Graph** | `SecurityGraph` | Correlates findings into ranked attack chains |

**No cloud account required. No API keys. Fully local.**

---

## Quick Start

```bash
# Clone the repo
git clone https://github.com/marez8505/stackguard.git
cd stackguard

# Scan current directory (all scanners)
python stackguard.py .

# Scan a specific project
python stackguard.py /path/to/your/project

# Full scan with HTML report
python stackguard.py . --output my_report.html

# Try the included sample vulnerable targets
python stackguard.py sample_targets/ --output demo_report.html
```

---

## All CLI Options

```
Usage: python stackguard.py [TARGET] [OPTIONS]

Arguments:
  TARGET               Path to scan (file or directory). Default: .

Scanner Control:
  --only {code,config,deps,fs,npm} Run only one scanner
  --skip-deps                    Skip CVE dependency check (faster, offline)
  --skip-npm                     Skip NPM malware/supply-chain scanning
  --no-npm-registry              Skip npm registry metadata checks (offline)
  --skip-npmscan                 Skip npmscan.com enrichment (trust scoring, GHSA links)
  --scan-fs                      Enable filesystem scanner (off by default)

Output:
  --output FILE.html             Save HTML dashboard report
  --json-output FILE.json        Save JSON results (for CI/CD integration)
  --severity-threshold LEVEL     Only show findings at this level or higher
                                 Choices: CRITICAL, HIGH, MEDIUM, LOW

Misc:
  --skip-tests                   Skip test directories
  --verbose / -v                 Enable debug logging
  --no-banner                    Suppress startup banner (for CI)
  --version                      Show version number
```

### Exit Codes (for CI/CD)
| Code | Meaning |
|------|---------|
| `0` | Clean — no critical or high findings |
| `1` | Critical findings detected |
| `2` | High findings detected (no critical) |
| `3` | Scan error |

---

## Example Output

```
  [1/4] Running Code Scanner (secrets + SAST)......   ✓  47 files | C:3 H:5 M:2 L:0
  [2/4] Running Config Scanner (CSPM)..............   ✓   6 files | C:2 H:4 M:1 L:0
  [3/4] Running Dependency Scanner (CVE check)....   ✓  12 pkgs  | C:1 H:3 M:2 L:1
  [4/4] Filesystem Scanner SKIPPED (use --scan-fs)

  Grade    : F
  Score    : 78.3/100
  Findings : 24 total

  Severity Breakdown:
    CRITICAL    ██████   6
    HIGH        ████████████   12
    MEDIUM      █████   5
    LOW         █   1

  Attack Chains (2):
    [CRITICAL] Exposed Credentials + Public Config
    [HIGH]     Vulnerable Dependency + Public Exposure

  ⚠  6 CRITICAL finding(s) require immediate attention!
```

---

## What Gets Scanned

### Code Scanner — Secrets & SAST
Scans all `.py`, `.js`, `.ts`, `.sh`, `.php`, `.java`, `.yaml`, `.json`, `.tf` files for:

- **Hardcoded secrets**: AWS keys, GitHub tokens, Stripe keys, SendGrid keys, Slack tokens, Google API keys, JWT tokens, private keys, database connection strings, passwords
- **Insecure patterns**: `eval()`, `exec()`, `pickle.loads()`, `subprocess shell=True`, `os.system()`, MD5/SHA-1, SQL string concatenation, XSS-prone JS, `curl | bash` scripts

### Config Scanner — Misconfigurations (CSPM)
Scans infrastructure files for dangerous settings:

| File Type | Issues Detected |
|---|---|
| `Dockerfile` | Root user, `:latest` tag, sensitive files copied in, unverified remote ADD |
| `docker-compose.yml` | Privileged mode, Docker socket mount, host network |
| Kubernetes YAML | Privileged pods, hostPID, hostNetwork, wildcard RBAC, missing resource limits |
| `sshd_config` | PermitRootLogin, PasswordAuthentication, PermitEmptyPasswords |
| `nginx.conf` | Weak TLS, directory autoindex, server version exposure |
| Terraform `.tf` | Public S3 ACLs, open security groups (0.0.0.0/0), unencrypted RDS |
| `.env` files | Detected and flagged when present in project |

### Dependency Scanner — CVE Checking
Parses manifest files and queries [OSV.dev](https://osv.dev) (free, no auth):

| File | Ecosystem |
|---|---|
| `requirements.txt` | PyPI |
| `package.json` / `package-lock.json` | npm |
| `go.mod` | Go |
| `Gemfile.lock` | RubyGems |

### NPM Malware & Supply-Chain Scanner
Goes beyond CVEs to catch malicious/compromised packages that have no CVE filed yet, via `NpmMalwareScanner`:

- **Lifecycle script analysis** — flags `postinstall`/`preinstall` scripts that download files, `eval()`, spawn shells, or write to sensitive paths
- **Typosquatting** — Levenshtein distance against the top 100 npm packages
- **Registry metadata red flags** — brand-new packages, missing repo, dependency-confusion candidates (package not found on the public registry)
- **npmscan.com enrichment** (on by default, `--skip-npmscan` to disable):
  - **Maintainer trust scoring** — cross-references a package's top GitHub contributor against account age/followers/repo count, catching account-takeover attacks that package-age heuristics alone miss
  - **Typosquat confidence scoring** — attaches npmscan's popularity score to typosquat findings
  - **GHSA write-up links** — attaches a `https://npmscan.com/vulnerability/<id>` deep link to CVE findings that have a GitHub Security Advisory

Run it standalone via `./scripts/npm-scan.sh <project-dir>` for a combined `npm audit` + StackGuard report (see `--help` for `--advisories` and `--no-npmscan`).

### Filesystem Scanner — Host Posture
Checks local filesystem for:
- World-writable files
- Non-standard SUID/SGID binaries
- Insecure permissions on `~/.ssh`, `~/.aws`, `~/.kube`
- Private keys or credentials with overly permissive access

### Security Graph — Attack Chain Correlation
Inspired by Wiz's Security Graph, this layer correlates findings to detect **toxic combinations** — situations where multiple findings together create a much more dangerous attack path than any single finding alone.

Example chains detected:
- **Exposed Credentials + Public Config** → credential theft + immediate exploitation
- **Vulnerable Dependency + Service Exposure** → remote CVE exploitation
- **Privileged Container + Hardcoded Secret** → container escape + credential theft

---

## Integrations

### npmscan.com (BlockHacks.io)
StackGuard's `NpmMalwareScanner` calls the free, keyless [npmscan.com](https://npmscan.com) REST API (`scanners/npmscan_client.py`) for signals that neither OSV.dev nor the npm registry expose on their own — GitHub maintainer trust data and curated advisory write-ups. It's best-effort enrichment: every call degrades silently to "no finding" if npmscan.com is unreachable, so a scan never fails or blocks on it. Disable it entirely with `--skip-npmscan` for a fully offline run.

### npmscan MCP server (for AI-assisted triage)
Separately from StackGuard's own scan pipeline, npmscan.com also runs a public [MCP](https://modelcontextprotocol.io) server for interactive package investigation from an AI coding assistant (Claude Code, Claude Desktop, Cursor, etc.) — useful for digging into a specific finding StackGuard surfaced. No API key required:

```bash
claude mcp add --transport http npmscan https://npmscan.com/api/mcp
```

or in `.mcp.json` / `~/.claude.json`:

```json
{
  "mcpServers": {
    "npmscan": {
      "type": "http",
      "url": "https://npmscan.com/api/mcp"
    }
  }
}
```

---

## Architecture

```
stackguard/
├── stackguard.py              # CLI entry point (argparse + orchestration)
│
├── scanners/
│   ├── code_scanner.py        # Wiz Code: secrets + insecure patterns
│   ├── config_scanner.py      # Wiz Cloud: CSPM / misconfigurations
│   ├── dependency_scanner.py  # SCA: CVE checking via OSV.dev API
│   ├── npm_malware_scanner.py # NPM: malware/typosquat/trust scoring
│   ├── npmscan_client.py      # npmscan.com API client (trust + GHSA)
│   └── filesystem_scanner.py  # Wiz Defend: host security posture
│
├── rules/
│   ├── secrets_patterns.py    # Compiled regex for 18+ secret types
│   ├── code_patterns.py       # Insecure code patterns (SAST)
│   └── config_rules.py        # Misconfiguration rules for all file types
│
├── graph/
│   └── security_graph.py      # Attack chain correlation + risk scoring
│
├── reporters/
│   ├── html_reporter.py       # Dark-mode HTML dashboard
│   └── json_reporter.py       # JSON output + terminal summary
│
├── docs/                      # Learning documentation
│   ├── 00_OVERVIEW.md
│   ├── 01_WHAT_IS_CNAPP.md
│   ├── 02_WHAT_IS_WIZ.md
│   ├── 03_CODE_SCANNING.md
│   ├── 04_CSPM_EXPLAINED.md
│   ├── 05_DEPENDENCY_SCANNING.md
│   ├── 06_SECURITY_GRAPH.md
│   └── 07_EXTENDING_STACKGUARD.md
│
└── sample_targets/            # Intentionally vulnerable files for testing
    ├── code/example_bad.py
    ├── configs/Dockerfile.insecure
    ├── configs/docker-compose.insecure.yml
    ├── configs/sshd_config.insecure
    └── deps/requirements.txt
```

---

## Learning Resources

See the [`docs/`](docs/) folder for complete learning guides:

1. **[Overview](docs/00_OVERVIEW.md)** — What StackGuard is and how it maps to Wiz
2. **[What is CNAPP?](docs/01_WHAT_IS_CNAPP.md)** — Cloud Native Application Protection Platforms explained
3. **[What is Wiz?](docs/02_WHAT_IS_WIZ.md)** — Deep dive into the Wiz platform
4. **[Code Scanning](docs/03_CODE_SCANNING.md)** — How SAST and secrets scanning work
5. **[CSPM Explained](docs/04_CSPM_EXPLAINED.md)** — Cloud Security Posture Management fundamentals
6. **[Dependency Scanning](docs/05_DEPENDENCY_SCANNING.md)** — CVE databases and SCA
7. **[Security Graph](docs/06_SECURITY_GRAPH.md)** — Attack path correlation theory and practice
8. **[Extending StackGuard](docs/07_EXTENDING_STACKGUARD.md)** — How to add your own rules

---

## CI/CD Integration

```yaml
# .github/workflows/security.yml
name: StackGuard Security Scan
on: [push, pull_request]

jobs:
  security:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: '3.11'
      - name: Run StackGuard
        run: |
          python stackguard.py . \
            --no-banner \
            --severity-threshold HIGH \
            --json-output results.json \
            --output report.html
      - uses: actions/upload-artifact@v4
        with:
          name: security-report
          path: report.html
```

---

## Comparing StackGuard vs Wiz

| Feature | Wiz (Enterprise) | StackGuard (Personal) |
|---|---|---|
| Cloud API scanning (AWS/GCP/Azure) | ✅ | ❌ (local only) |
| Agentless cloud inventory | ✅ | ❌ |
| Source code scanning | ✅ | ✅ |
| Container/IaC misconfigurations | ✅ | ✅ |
| Dependency CVE checking | ✅ | ✅ (OSV.dev) |
| Security Graph (attack paths) | ✅ | ✅ (simplified) |
| Host security posture | ✅ | ✅ |
| Runtime threat detection (eBPF) | ✅ | ❌ |
| SIEM / SOAR integration | ✅ | JSON output |
| Cost | $$$$ | Free |
| Requires cloud credentials | Yes | No |

---

## Extending With Your Own Rules

### Add a new secret pattern
Edit `rules/secrets_patterns.py`:
```python
{
    "name": "My Custom Token",
    "regex": re.compile(r"mytoken_[a-zA-Z0-9]{32}"),
    "severity": "HIGH",
    "description": "Custom token pattern",
    "remediation": "Move to environment variables.",
    "cwe": "CWE-798",
}
```

### Add a new config rule
Edit `rules/config_rules.py` in the appropriate section (DOCKER_RULES, KUBERNETES_RULES, etc.).

### Add a new scanner module
1. Create `scanners/my_scanner.py` with a class that has a `.scan()` method returning a list of finding objects with `.to_dict()`
2. Import and call it in `stackguard.py`

---

## Related Tools in My Portfolio
- [CloudHunter](https://github.com/marez8505/CloudHunter) — Cloud threat hunting
- [VulnScout](https://github.com/marez8505/VulnScout) — Vulnerability scanner
- [NetProbe](https://github.com/marez8505/NetProbe) — Network security probing

---

## License
MIT License — see [LICENSE](LICENSE)

## Author
**Edward Marez** | ACC BAS Cybersecurity Program  
GitHub: [@marez8505](https://github.com/marez8505)
