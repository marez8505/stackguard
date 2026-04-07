# What is Wiz?

## The Leading Enterprise CNAPP

**Wiz** (wiz.io) is the dominant Cloud Native Application Protection Platform (CNAPP) in enterprise security. Founded in 2020, it became the fastest-growing enterprise software company in history, reaching $100M ARR in 18 months.

In 2024, Google agreed to acquire Wiz for $23 billion (later withdrawn; Wiz chose to IPO instead). That valuation tells you how important cloud security has become.

---

## Wiz's Three Core Products

### 1. Wiz Code
*"Start secure from code to CI/CD to cloud"*

Wiz Code secures the development pipeline:
- **Secrets scanning** — finds hardcoded API keys, passwords, tokens in source code
- **IaC scanning** — finds misconfigurations in Terraform, CloudFormation, Helm charts *before* deployment
- **SCA** — identifies vulnerable open-source libraries
- **SAST** — static analysis for insecure code patterns
- **CI/CD integration** — runs as a GitHub Action, GitLab CI step, etc.
- **Fix PRs** — automatically suggests or creates pull requests to fix issues

### 2. Wiz Cloud
*"Detect and prevent risks agentlessly"*

Wiz Cloud is the core CSPM (Cloud Security Posture Management) engine:

**Agentless Architecture**: Wiz connects to your cloud provider (AWS, GCP, Azure) via read-only API access. It does NOT install agents on your VMs. Within minutes of connecting, it:

1. Inventories every cloud resource (VMs, containers, databases, buckets, lambdas, etc.)
2. Checks configurations against security best practices (CIS benchmarks, NIST, SOC2, PCI-DSS)
3. Scans workload snapshots for CVEs, malware, and exposed secrets
4. Maps IAM relationships to find overprivileged identities
5. Builds the **Wiz Security Graph**

**The Security Graph**: The crown jewel of Wiz Cloud. It's a live graph database of all your cloud resources and their relationships. Wiz uses this to:
- Identify "toxic combinations" — multiple weaknesses that together form exploitable attack paths
- Prioritize findings by actual exploitability, not just CVSS score
- Reduce alert noise by 95%+ (only surfacing truly critical paths)

### 3. Wiz Defend
*"Runtime protection and threat detection"*

Wiz Defend is the Security Operations (SecOps) layer:
- **eBPF sensor** — ultra-lightweight agent for runtime threat detection (doesn't slow containers)
- **Behavioral analytics** — detects anomalous activity patterns in real-time
- **Identity Detection & Response (ITDR)** — detects compromised credentials in use
- **Cloud threat intelligence** — integrates threat intel feeds
- **Incident response** — one-click containment, pre-built playbooks, forensics
- **MTTD reduction** — Wiz claims 10x faster threat detection vs traditional tools

---

## Wiz's Key Differentiators

### 1. Agentless First
Most legacy security tools require installing an agent on every VM. This is operationally painful:
- Agents need updates
- Agents consume CPU/memory
- Agents may not work in serverless/container environments
- Agents create a large deployment surface

Wiz uses cloud provider APIs to scan **snapshot copies** of workloads. Zero performance impact on production. Full visibility in minutes.

### 2. Security Graph as the Core Primitive
Traditional security tools produce flat lists of alerts. Wiz produces a graph. This matters because:

A graph can answer questions like:
- "Which of my 10,000 CVEs are actually on internet-facing, privileged workloads?"
- "If an attacker compromised this VM, what's the blast radius?"
- "Show me every path from the internet to my production database"

### 3. Code-to-Cloud Traceability
Wiz connects a runtime finding all the way back to the infrastructure-as-code (Terraform, CloudFormation) that created it. This means:
- Security team sees: "VM X has critical vulnerability"
- Wiz shows: "This was created by `terraform/modules/ec2/main.tf`, line 47, last modified by developer Y"
- Automated PR is created to fix the IaC before it re-deploys

### 4. AI-Powered (Wiz AI)
Wiz has integrated AI for:
- Natural language queries on your security posture ("Show me all paths from the internet to production databases with PII")
- Automated investigation and triage
- Suggested remediation steps
- "Blue Agent" for autonomous investigation

---

## Wiz's Architecture (How It Works Internally)

```
Cloud Provider APIs (AWS/GCP/Azure)
         │
         ▼
   Agentless Scanner
   (creates temporary snapshots, reads IAM, checks configs)
         │
         ▼
   Data Ingestion Layer
   (normalizes data from multi-cloud into common schema)
         │
         ▼
   Wiz Security Graph
   (graph DB: Resources ←→ Identities ←→ Vulnerabilities ←→ Network)
         │
         ▼
   Risk Engine
   (correlates findings, scores attack paths, reduces noise)
         │
         ▼
   Products Layer
   ┌─────────────┬─────────────┬─────────────┐
   │  Wiz Code   │  Wiz Cloud  │  Wiz Defend │
   │  (Dev/SAST) │  (CSPM)     │  (SecOps)   │
   └─────────────┴─────────────┴─────────────┘
         │
         ▼
   Integrations
   (Slack, Jira, ServiceNow, Splunk, PagerDuty, GitHub...)
```

---

## StackGuard's Mapping to Wiz

| Wiz Feature | StackGuard Implementation | Gap |
|---|---|---|
| Secrets scanning | `rules/secrets_patterns.py` | Similar coverage |
| IaC scanning | `scanners/config_scanner.py` | Local only |
| SCA/CVE scanning | `scanners/dependency_scanner.py` + OSV.dev | Free but less comprehensive |
| CSPM (cloud APIs) | `scanners/config_scanner.py` | Local config files only |
| Security Graph | `graph/security_graph.py` | Simplified correlation |
| Runtime (eBPF) | ❌ Not implemented | Requires kernel-level access |
| Cloud API scanning | ❌ Not implemented | Would need cloud credentials |
| AI investigation | ❌ Not implemented | Could add LLM layer |
| Multi-cloud inventory | ❌ Not implemented | Enterprise feature |

---

## Real-World Wiz Attack Path Example (SeleniumGreed)

Wiz documented a real-world attack:

1. Attacker finds **publicly exposed Selenium service** in a Kubernetes cluster on AWS
2. Exploits Selenium to open a **reverse shell** on the pod
3. Reads **AWS metadata endpoint** (169.254.169.254) to get pod's IAM credentials
4. IAM role has **excessive S3 permissions** (CIEM finding)
5. Exfiltrates data from S3 buckets

Wiz's Security Graph would have shown:
- Kubernetes pod exposed to internet (KSPM finding)
- Pod running outdated Selenium (CVE finding)
- Pod's IAM role has S3 access (CIEM finding)
- S3 bucket contains sensitive data (DSPM finding)

All four findings connected into one **CRITICAL attack path** — vs. four separate medium/low alerts in traditional tools.

---

## Key Concepts to Remember

| Concept | Definition |
|---|---|
| **Agentless scanning** | Using cloud APIs instead of installing agents on workloads |
| **Security posture** | How secure your environment is configured *right now* |
| **Attack path** | A chain of weaknesses an attacker can follow to reach a target |
| **Toxic combination** | Two or more findings that together create an exploitable attack path |
| **Blast radius** | How much damage is possible if a particular resource is compromised |
| **CSPM** | Continuous monitoring of cloud configuration for misconfigs and compliance |
| **Lateral movement** | An attacker moving from one compromised resource to another |
| **Zero-trust** | Security model where no access is trusted by default; always verify |

---

## Further Reading

- [Wiz Blog](https://www.wiz.io/blog) — Research, threat intel, product updates
- [Wiz Academy](https://www.wiz.io/academy) — Free cloud security education
- [Wiz Threat Center](https://threats.wiz.io) — Active cloud threat intelligence
