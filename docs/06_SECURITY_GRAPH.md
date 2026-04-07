# The Security Graph: Attack Path Correlation

## The Core Insight Behind Wiz's Security Graph

Most security tools produce lists:
```
MEDIUM: Outdated library (flask 0.12)
LOW:    Debug mode enabled
HIGH:   Weak SSL cipher in nginx
LOW:    No resource limits on K8s pod
MEDIUM: Container runs as root
```

**The problem**: A list doesn't tell you which issues matter RIGHT NOW. Security teams waste time triaging thousands of low-priority alerts while the one critical attack path goes unnoticed.

Wiz's breakthrough was building a **graph** — a data structure that represents relationships between findings, not just the findings themselves.

---

## Graph Theory Basics (What You Need to Know)

A **graph** in computer science has:
- **Nodes** (vertices) — entities (a VM, a finding, an IAM role, a secret)
- **Edges** — relationships between nodes ("this VM has this CVE", "this IAM role can access this bucket")

Graph databases are excellent at answering **path queries**: "Is there ANY path from Node A to Node B?"

This is exactly what security needs: "Is there any path from the internet to my production database?"

---

## How Wiz's Security Graph Works

Wiz builds a graph of your entire cloud environment:

```
[Internet] ──→ [EC2 Instance: nginx 1.14.1] ──→ [IAM Role: s3-full-access] ──→ [S3 Bucket: prod-data]
                     │                                    │
                     │ has CVE-2021-XXXX                  │ allows ListBucket, GetObject
                     │                                    │
                [Finding: CRITICAL]               [Finding: HIGH - overprivileged]
```

The Security Graph engine runs queries against this graph to find paths like:
- "Internet-accessible resource → vulnerable software → sensitive data store"
- "Public endpoint → over-privileged IAM → production database"

Each of these paths is an **attack path** — a route an attacker could actually follow.

---

## StackGuard's SecurityGraph Implementation

StackGuard implements a simplified version of this concept using finding types and co-occurrence analysis:

```python
# From graph/security_graph.py

ATTACK_CHAINS = [
    {
        "name": "Exposed Credentials + Public Config",
        "patterns": [["secret", "misconfiguration"]],
        "amplified_severity": "CRITICAL",
        "mitre_tactic": "TA0006 - Credential Access",
    },
    {
        "name": "Vulnerable Dependency + Public Exposure",
        "patterns": [["vulnerable_dependency", "misconfiguration"]],
        "amplified_severity": "CRITICAL",
        "mitre_tactic": "TA0001 - Initial Access",
    },
    ...
]
```

If both a `secret` finding AND a `misconfiguration` finding are present, they form an attack chain — because:
1. The misconfiguration makes part of your system accessible/exploitable
2. The secret in your code is now extractable by an attacker who exploits that misconfiguration

Together, they create a path from "attacker" to "credential theft + account compromise."

---

## The Risk Scoring Algorithm

StackGuard computes a **risk score** (0–100) using a logarithmic scale:

```python
# Severity weights
SEVERITY_SCORES = {
    "CRITICAL": 10,
    "HIGH": 7,
    "MEDIUM": 4,
    "LOW": 1,
}

# Critical findings get double weight
for finding in findings:
    weight = 2.0 if finding.severity == "CRITICAL" else 1.0
    total += score * weight

# Logarithmic scaling prevents many low issues = one critical
score = min(100.0, 20 * log10(1 + total))
```

**Why logarithmic?** 100 LOW findings shouldn't equal 1 CRITICAL finding. Log scaling gives diminishing returns — the 100th LOW finding contributes almost nothing to the score. This keeps the score calibrated to actual risk level.

**Risk grades:**

| Grade | Score Range | Meaning |
|---|---|---|
| **A** | 0–19 | Clean — minimal issues |
| **B** | 20–39 | Low risk — minor improvements needed |
| **C** | 40–59 | Moderate risk — several issues to address |
| **D** | 60–79 | High risk — significant remediation needed |
| **F** | 80–100 OR any CRITICAL | Critical — immediate action required |

---

## MITRE ATT&CK Framework

The Security Graph maps attack chains to **MITRE ATT&CK** tactics — a globally recognized framework for classifying attacker behaviors:

| ATT&CK Tactic | ID | What It Means |
|---|---|---|
| Initial Access | TA0001 | How attacker gets into the environment |
| Execution | TA0002 | Running attacker-controlled code |
| Persistence | TA0003 | Maintaining access after initial compromise |
| Privilege Escalation | TA0004 | Gaining higher-level permissions |
| Defense Evasion | TA0005 | Avoiding detection |
| Credential Access | TA0006 | Stealing credentials |
| Lateral Movement | TA0008 | Moving from one system to another |
| Exfiltration | TA0010 | Stealing data out of the environment |

When StackGuard reports "TA0006 - Credential Access" for an attack chain involving hardcoded secrets, it's telling you which phase of the MITRE kill chain this represents.

---

## Attack Chain Examples

### Chain 1: The Most Common Cloud Breach Pattern
```
Developer commits AWS key to GitHub         [TA0006: Credential Access]
    │
    └─→ Bot finds key within seconds
    └─→ Spins up 1,000 EC2 instances for crypto mining
    └─→ $50,000 AWS bill
```

StackGuard detects this via:
- `CodeScanner` → `secret` finding (AWS Access Key)
- `ConfigScanner` → `misconfiguration` (if public config exists)

### Chain 2: The Supply Chain Attack Path
```
Vulnerable library in requirements.txt      [TA0001: Initial Access]
    │
    └─→ CVE allows remote code execution
    └─→ Container running as root (CWPP finding)
    └─→ No resource limits (can run coin miner)
    └─→ Docker socket mounted (container escape)
    └─→ Full host compromise
```

StackGuard detects this via:
- `DependencyScanner` → `vulnerable_dependency`
- `ConfigScanner` → Docker `privileged` or socket mount

### Chain 3: The Forgotten Debug Endpoint
```
Flask app with DEBUG=True in production     [TA0002: Execution]
    │
    └─→ Werkzeug debugger exposed on `:5000`
    └─→ Debugger allows arbitrary Python execution via PIN
    └─→ Attacker pivots to internal network
```

StackGuard detects `DEBUG = True` in code (SAST finding).

---

## The "Blast Radius" Concept

Wiz uses the term **blast radius** to describe the potential damage if a particular resource is compromised.

Example:
- A compromised personal developer laptop: blast radius = maybe a few repos
- A compromised IAM admin account: blast radius = entire cloud organization

StackGuard's attack chain severity is partly a proxy for blast radius — a `CRITICAL` chain suggests that an attacker exploiting it could have very wide impact.

---

## Why Correlation Matters More Than Count

A common misconception is that more findings = less secure. But consider two scenarios:

**Scenario A**: 1 CRITICAL finding
```
Hardcoded database password → anyone with code access can connect to prod DB
```
Risk: CRITICAL. Fix: Rotate password, use secrets manager.

**Scenario B**: 50 LOW findings
```
50x TODO comments referencing old, already-patched functions
```
Risk: LOW. These are technical debt, not exploitable.

The CRITICAL single finding is vastly more dangerous than 50 LOWs. Score-based and count-based approaches miss this. Graph-based correlation surfaces it.

---

## Further Reading

- [MITRE ATT&CK Framework](https://attack.mitre.org) — Complete attacker tactics catalog
- [Neo4j Graph Database](https://neo4j.com) — The kind of graph DB Wiz might use internally
- [OWASP Attack Surface Analysis](https://owasp.org/www-community/Attack_Surface_Analysis_Cheat_Sheet)
- [Wiz Security Graph Blog](https://www.wiz.io/blog/introducing-the-wiz-security-graph)
