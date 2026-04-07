# CSPM: Cloud Security Posture Management

## What Is CSPM?

**Cloud Security Posture Management (CSPM)** continuously monitors your cloud environment for misconfigurations — settings that deviate from security best practices.

Unlike vulnerability scanners that look for known CVEs in software, CSPM focuses on **how things are configured**:
- Is this S3 bucket public when it shouldn't be?
- Does this security group allow SSH from the entire internet?
- Is this database missing encryption at rest?
- Are these container images running as root?

Misconfigurations are the #1 cause of cloud breaches (Gartner estimates 99% of cloud security failures through 2025 will be the customer's fault — mostly misconfigs).

---

## StackGuard's ConfigScanner: Local CSPM

Since StackGuard runs locally (no cloud API access), it scans the **config files** that define your infrastructure:

| Production Tool | Local Equivalent |
|---|---|
| AWS Security Hub (S3 bucket policies) | Terraform `aws_s3_bucket` with public ACL |
| AWS Container Scanning (ECS) | Dockerfile / docker-compose misconfigs |
| AWS Config Rules (K8s) | Kubernetes manifest checks |
| CIS Benchmarks (SSH) | `sshd_config` analysis |
| CloudFront/WAF issues | nginx.conf security checks |

---

## Docker Security Misconfigurations

### Issue 1: Running Containers as Root

**Why it matters:** If your container runs as root (UID 0) and an attacker exploits a vulnerability in your app, they have root inside the container. If there's any container escape vulnerability, they have root on the HOST.

```dockerfile
# BAD — no USER instruction means Docker defaults to root
FROM python:3.11
WORKDIR /app
COPY . .
CMD ["python", "app.py"]

# GOOD
FROM python:3.11
WORKDIR /app
COPY . .
RUN useradd -r -u 1001 appuser && chown -R appuser:appuser /app
USER appuser
CMD ["python", "app.py"]
```

### Issue 2: Docker Socket Mounted
```yaml
# BAD — this gives the container full control over the host's Docker daemon
volumes:
  - /var/run/docker.sock:/var/run/docker.sock
```
With access to the Docker socket, a container can:
- Start new privileged containers
- Mount the host filesystem
- Effectively root the host

This is the classic "container escape via Docker socket" technique.

### Issue 3: Privileged Mode
```yaml
# BAD — equivalent to running without a container
privileged: true
```
A privileged container can access all host devices, load kernel modules, and modify host network settings. It completely eliminates container isolation.

### Issue 4: Using `:latest` Tag
```dockerfile
FROM python:latest  # BAD
FROM python:3.11.9-slim  # GOOD
```
`:latest` changes over time. A working build today might fail tomorrow when `:latest` gets a new version. More importantly, you can't audit exactly what's running.

---

## Kubernetes Security Misconfigurations

### Security Context

A Kubernetes **security context** defines privilege settings for a pod or container. Not setting one means accepting insecure defaults:

```yaml
# BAD — no security context
spec:
  containers:
  - name: app
    image: myapp:1.0

# GOOD
spec:
  containers:
  - name: app
    image: myapp:1.0
    securityContext:
      runAsNonRoot: true
      runAsUser: 10001
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      capabilities:
        drop: ["ALL"]
```

### RBAC (Role-Based Access Control)

Kubernetes RBAC controls what actions service accounts can perform on the API server:

```yaml
# BAD — wildcard verbs = can do anything
rules:
- apiGroups: ["*"]
  resources: ["*"]
  verbs: ["*"]  # ← This is the equivalent of sudoers ALL=ALL

# GOOD — minimal permissions
rules:
- apiGroups: ["apps"]
  resources: ["deployments"]
  verbs: ["get", "list", "watch"]
```

### Resource Limits

Without resource limits, a compromised pod can consume all cluster resources (CPU/memory exhaustion = DoS):

```yaml
resources:
  limits:
    cpu: "500m"
    memory: "256Mi"
  requests:
    cpu: "100m"
    memory: "128Mi"
```

---

## SSH Security Misconfigurations

SSH configuration (`/etc/ssh/sshd_config`) is a common source of critical misconfigs:

| Setting | Insecure Value | Secure Value | Why |
|---|---|---|---|
| `PermitRootLogin` | `yes` | `no` | Root login bypasses audit logging; attacker gets root directly |
| `PasswordAuthentication` | `yes` | `no` | Passwords can be brute-forced; use keys |
| `PermitEmptyPasswords` | `yes` | `no` | Any account without a password is completely open |
| `X11Forwarding` | `yes` | `no` | Creates attack surface for display-based attacks |
| `Protocol` | `1` | `2` | SSH v1 has known cryptographic weaknesses |

---

## CIS Benchmarks

The **Center for Internet Security (CIS)** publishes security benchmarks for virtually every platform — AWS, GCP, Azure, Docker, Kubernetes, etc.

These benchmarks contain specific, tested recommendations with three levels:
- **Level 1** — Basic security, minimal performance impact, suitable for most
- **Level 2** — More restrictive, some trade-offs, for high-security environments

StackGuard's config rules are inspired by CIS Benchmarks. Production CSPM tools like Wiz, AWS Security Hub, and Prisma Cloud map their findings directly to CIS controls.

Key CIS benchmarks to study:
- [CIS Docker Benchmark](https://www.cisecurity.org/benchmark/docker)
- [CIS Kubernetes Benchmark](https://www.cisecurity.org/benchmark/kubernetes)
- [CIS AWS Foundations Benchmark](https://www.cisecurity.org/benchmark/amazon_web_services)

---

## How ConfigScanner Identifies File Types

The scanner uses filename patterns to dispatch to the right rule set:

```python
DOCKERFILE_NAMES = re.compile(r"(?i)^Dockerfile(\..*)?$")
COMPOSE_NAMES = re.compile(r"(?i)^docker-compose(\..*)?\.ya?ml$")
K8S_KINDS = re.compile(r"(?i)^kind\s*:\s*(Pod|Deployment|DaemonSet...)")
```

For YAML files, it checks the content for Kubernetes `kind:` fields to distinguish K8s manifests from other YAML files (like GitHub Actions configs, Ansible playbooks, etc.).

---

## Terraform: Infrastructure as Code Security

When using Terraform, your cloud infrastructure is defined in `.tf` files:

```hcl
# BAD — public S3 bucket
resource "aws_s3_bucket" "data" {
  bucket = "my-company-data"
  acl    = "public-read"  # ← Anyone on the internet can read this
}

# BAD — database without encryption
resource "aws_db_instance" "main" {
  storage_encrypted = false  # ← Data at rest is unencrypted
}

# BAD — security group open to world
resource "aws_security_group_rule" "ssh" {
  type        = "ingress"
  from_port   = 22
  to_port     = 22
  cidr_blocks = ["0.0.0.0/0"]  # ← SSH accessible from entire internet
}
```

Scanning Terraform files **before deployment** (as Wiz Code does) is far better than finding these misconfigs in production. This is "shift-left security" — moving security checks earlier in the development cycle.

---

## Key Concepts

| Term | Definition |
|---|---|
| **Misconfiguration** | A security setting that deviates from best practice |
| **Posture** | The overall security configuration state of your environment |
| **CIS Benchmark** | Industry-standard security configuration guidelines |
| **Shift-left security** | Moving security checks earlier (into development/CI/CD) |
| **Defense in depth** | Layering multiple security controls so no single failure is catastrophic |
| **Principle of least privilege** | Grant only the minimum permissions necessary |
