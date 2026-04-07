# What is a CNAPP?

## Cloud Native Application Protection Platform

A **CNAPP** (Cloud Native Application Protection Platform) is a unified security solution that protects cloud-native applications across their entire lifecycle — from the code a developer writes to the cloud workloads that code runs on.

Think of it as the "one platform to rule them all" for cloud security.

---

## Why CNAPPs Exist: The Problem They Solve

Before CNAPPs, organizations used many separate tools:

| Old Problem | Old Tool | What It Scanned |
|---|---|---|
| Cloud misconfigurations | CSPM tool | Cloud settings |
| Container vulnerabilities | CWPP tool | Running containers |
| Too many permissions | CIEM tool | IAM roles |
| Vulnerable libraries | SCA scanner | Package dependencies |
| Insecure code | SAST scanner | Source code |
| Sensitive data exposure | DSPM tool | Data stores |

This meant **5–6 different tools, 5–6 dashboards, 5–6 alert streams.**

An attacker might exploit a path like:
```
Vulnerable library (SCA alert) 
→ Running in a misconfigured container (CWPP alert)
→ That has overprivileged IAM role (CIEM alert)
→ Giving access to a public S3 bucket (CSPM alert)
```

Each tool sees one piece. No tool sees the whole path. Security teams are flooded with thousands of disconnected alerts and can't tell which ones actually matter.

---

## The CNAPP Solution: Unified Context

A CNAPP **replaces all those point solutions** with a single platform that:

1. **Ingests data from every layer** — code, containers, cloud APIs, identities, network
2. **Correlates findings** — understands that one CVE + one misconfiguration = one real attack path
3. **Prioritizes what actually matters** — surfaces "toxic combinations" instead of noise
4. **Provides end-to-end visibility** — traces a runtime issue back to the source code that caused it

---

## CNAPP Components (The Alphabet Soup)

| Acronym | Full Name | What It Does |
|---|---|---|
| **CSPM** | Cloud Security Posture Management | Monitors cloud config for misconfigurations and compliance violations |
| **CWPP** | Cloud Workload Protection Platform | Secures VMs, containers, serverless functions |
| **CIEM** | Cloud Infrastructure Entitlement Management | Manages IAM permissions, prevents over-privilege |
| **KSPM** | Kubernetes Security Posture Management | K8s-specific CSPM |
| **DSPM** | Data Security Posture Management | Finds and protects sensitive data in cloud |
| **CDR** | Cloud Detection & Response | Runtime threat detection and incident response |
| **SCA** | Software Composition Analysis | Finds CVEs in open-source dependencies |
| **SAST** | Static Application Security Testing | Finds vulnerabilities in source code |

A CNAPP integrates all of these under one roof.

---

## The CNAPP Security Graph Concept

The most powerful feature of a modern CNAPP is the **Security Graph** — a live map of all your cloud resources and their relationships.

```
EC2 Instance (public-facing)
    └── Has CVE-2024-XXXX (vulnerable library)
    └── Uses IAM Role: FullS3Access
         └── Can access: S3 Bucket "customer-data" (PUBLIC)
              └── Contains: 50,000 SSNs (DSPM detected)
```

Without a Security Graph, you see:
- Alert: "CVE in library" (severity: Medium)
- Alert: "Overprivileged IAM role" (severity: Low)
- Alert: "Public S3 bucket" (severity: High)

**3 disconnected medium/low alerts.**

With a Security Graph:
- **CRITICAL ATTACK PATH**: Remote code execution on public instance → escalate via IAM → exfiltrate 50k SSNs from public bucket.

Same data. Completely different prioritization.

---

## CNAPP vs Traditional Security Tools

| Dimension | Traditional | CNAPP |
|---|---|---|
| Visibility | Siloed by tool | Unified across stack |
| Alert volume | High noise | Prioritized by exploitability |
| Context | Single layer | Full code-to-cloud context |
| Deployment | Agent-based (heavy) | Agentless (lightweight) |
| Time to value | Weeks of integration | Minutes |
| Attack path analysis | Manual correlation | Automated graph analysis |

---

## How StackGuard Implements These Concepts

StackGuard is a **simplified, local CNAPP** for learning and personal use:

| CNAPP Component | StackGuard Module | Notes |
|---|---|---|
| CSPM | `config_scanner.py` | Scans local config files instead of cloud APIs |
| CWPP | `config_scanner.py` | Docker/K8s misconfig checks |
| SCA | `dependency_scanner.py` | Uses OSV.dev CVE database |
| SAST | `code_scanner.py` | Regex-based pattern matching |
| Secrets Scanning | `code_scanner.py` | 18+ secret types |
| Host Security | `filesystem_scanner.py` | SUID, permissions, exposed keys |
| Security Graph | `security_graph.py` | Attack chain correlation |

The key difference from enterprise Wiz: StackGuard operates on **local files** rather than cloud APIs. But the architecture and concepts are identical.

---

## Key Takeaways

1. **CNAPPs unified cloud security** by combining CSPM, CWPP, CIEM, SAST, SCA, and CDR
2. **Context is everything** — a finding in isolation is noise; correlated findings are signals
3. **Attack paths** are what really matter, not raw vulnerability counts
4. **Agentless scanning** was the key innovation that made modern CNAPPs practical
5. **Wiz pioneered the Security Graph** concept — showing not just what's broken, but how it can be exploited

---

## Further Reading

- [Wiz CNAPP Academy](https://www.wiz.io/academy/cloud-security/what-is-a-cloud-native-application-protection-platform-cnapp)
- [NIST Cloud Security Reference Architecture](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.500-332.pdf)
- [CIS Cloud Security Benchmarks](https://www.cisecurity.org/cis-benchmarks)
