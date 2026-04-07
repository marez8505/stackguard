"""
config_rules.py
---------------
Rules for scanning infrastructure and config files for misconfigurations.
Inspired by Wiz Cloud (CSPM) posture management.

Covers:
  - Docker / docker-compose
  - Kubernetes YAML
  - SSH configuration
  - Nginx / Apache configs
  - Environment (.env) files
  - Terraform (basic HCL patterns)
"""

import re

# ── Docker Rules ─────────────────────────────────────────────────────────────

DOCKER_RULES = [
    {
        "name": "Container running as root",
        "check_type": "dockerfile",
        "regex": re.compile(r"(?i)^USER\s+root\s*$", re.MULTILINE),
        "severity": "HIGH",
        "description": "Container explicitly runs as root. If compromised, attacker has root inside container.",
        "cwe": "CWE-250",
        "remediation": "Add 'USER nonroot' or create a specific non-root user with minimal permissions.",
    },
    {
        "name": "No USER instruction (defaults to root)",
        "check_type": "dockerfile_missing",
        "pattern": "USER",
        "severity": "MEDIUM",
        "description": "No USER instruction found. Docker defaults to root user.",
        "cwe": "CWE-250",
        "remediation": "Add 'RUN useradd -r appuser && USER appuser' before the entrypoint.",
    },
    {
        "name": "Sensitive file copied into image",
        "check_type": "dockerfile",
        "regex": re.compile(r"(?i)^COPY\s+.*(?:\.ssh|id_rsa|\.pem|\.key|\.p12|\.pfx|\.env)", re.MULTILINE),
        "severity": "CRITICAL",
        "description": "Sensitive file (key, cert, .env) being copied into Docker image.",
        "cwe": "CWE-312",
        "remediation": "Never COPY sensitive files into images. Use Docker secrets or environment variables at runtime.",
    },
    {
        "name": "ADD instruction used instead of COPY",
        "check_type": "dockerfile",
        "regex": re.compile(r"(?i)^ADD\s+https?://", re.MULTILINE),
        "severity": "MEDIUM",
        "description": "ADD with remote URL downloads content at build time without checksum verification.",
        "cwe": "CWE-494",
        "remediation": "Use RUN curl -L <url> | sha256sum -c to verify downloads. Or use COPY with a pre-verified local file.",
    },
    {
        "name": "Privileged mode enabled",
        "check_type": "compose",
        "regex": re.compile(r"privileged\s*:\s*true", re.IGNORECASE),
        "severity": "CRITICAL",
        "description": "Container running in privileged mode. Has full access to host kernel and devices.",
        "cwe": "CWE-250",
        "remediation": "Remove 'privileged: true'. Use specific capabilities with cap_add instead.",
    },
    {
        "name": "Docker socket mounted",
        "check_type": "compose",
        "regex": re.compile(r"/var/run/docker\.sock"),
        "severity": "CRITICAL",
        "description": "Docker socket mounted into container. Allows container escape and full host control.",
        "cwe": "CWE-269",
        "remediation": "Remove the Docker socket mount. Use Docker API over TLS with restricted permissions if needed.",
    },
    {
        "name": "Host network mode",
        "check_type": "compose",
        "regex": re.compile(r"network_mode\s*:\s*['\"]?host['\"]?", re.IGNORECASE),
        "severity": "HIGH",
        "description": "Container shares host network namespace. Eliminates network isolation.",
        "cwe": "CWE-653",
        "remediation": "Use bridge networking. Only use host network for specific performance-critical cases.",
    },
    {
        "name": "Latest tag used",
        "check_type": "dockerfile",
        "regex": re.compile(r"(?i)^FROM\s+\S+:latest", re.MULTILINE),
        "severity": "MEDIUM",
        "description": "Using 'latest' tag means unpinned image versions. Breaks reproducibility.",
        "cwe": "CWE-1104",
        "remediation": "Pin to a specific digest or version tag: FROM python:3.11.9-slim",
    },
]

# ── Kubernetes Rules ──────────────────────────────────────────────────────────

KUBERNETES_RULES = [
    {
        "name": "Privileged container",
        "regex": re.compile(r"privileged\s*:\s*true"),
        "severity": "CRITICAL",
        "description": "Kubernetes pod running privileged container. Equivalent to root on host.",
        "cwe": "CWE-250",
        "remediation": "Set securityContext.privileged: false. Use specific capabilities if needed.",
    },
    {
        "name": "hostPID enabled",
        "regex": re.compile(r"hostPID\s*:\s*true"),
        "severity": "HIGH",
        "description": "Container shares host PID namespace. Can inspect and signal host processes.",
        "cwe": "CWE-653",
        "remediation": "Remove hostPID: true from pod spec.",
    },
    {
        "name": "hostNetwork enabled",
        "regex": re.compile(r"hostNetwork\s*:\s*true"),
        "severity": "HIGH",
        "description": "Container shares host network. Can bind to any host port.",
        "cwe": "CWE-653",
        "remediation": "Remove hostNetwork: true. Use service ports instead.",
    },
    {
        "name": "runAsRoot (runAsUser: 0)",
        "regex": re.compile(r"runAsUser\s*:\s*0\b"),
        "severity": "HIGH",
        "description": "Container explicitly configured to run as UID 0 (root).",
        "cwe": "CWE-250",
        "remediation": "Set runAsUser to a non-zero UID. Set runAsNonRoot: true.",
    },
    {
        "name": "allowPrivilegeEscalation: true",
        "regex": re.compile(r"allowPrivilegeEscalation\s*:\s*true"),
        "severity": "HIGH",
        "description": "Container allows privilege escalation via setuid/setgid binaries.",
        "cwe": "CWE-250",
        "remediation": "Set allowPrivilegeEscalation: false in securityContext.",
    },
    {
        "name": "No resource limits defined",
        "check_type": "k8s_missing",
        "pattern": "resources",
        "severity": "MEDIUM",
        "description": "No resource limits found. Container can consume all host resources (DoS risk).",
        "cwe": "CWE-770",
        "remediation": "Set resources.limits.cpu and resources.limits.memory for all containers.",
    },
    {
        "name": "Wildcard RBAC verb",
        "regex": re.compile(r"""verbs\s*:\s*\[?\s*['"]\*['"]"""),
        "severity": "HIGH",
        "description": "RBAC rule grants wildcard (*) verbs. Over-permissive access.",
        "cwe": "CWE-269",
        "remediation": "Explicitly list only required verbs (get, list, watch, create, etc.).",
    },
]

# ── SSH Configuration Rules ───────────────────────────────────────────────────

SSH_RULES = [
    {
        "name": "PermitRootLogin enabled",
        "regex": re.compile(r"(?i)^PermitRootLogin\s+yes\s*$", re.MULTILINE),
        "severity": "CRITICAL",
        "description": "SSH allows root login. Attacker with credentials has immediate root.",
        "cwe": "CWE-250",
        "remediation": "Set PermitRootLogin no. Use sudo for privilege escalation.",
    },
    {
        "name": "Password authentication enabled",
        "regex": re.compile(r"(?i)^PasswordAuthentication\s+yes\s*$", re.MULTILINE),
        "severity": "HIGH",
        "description": "SSH password authentication enabled. Brute-force attack risk.",
        "cwe": "CWE-307",
        "remediation": "Set PasswordAuthentication no. Use key-based authentication only.",
    },
    {
        "name": "Empty passwords permitted",
        "regex": re.compile(r"(?i)^PermitEmptyPasswords\s+yes\s*$", re.MULTILINE),
        "severity": "CRITICAL",
        "description": "SSH allows empty passwords. Any account without a password is freely accessible.",
        "cwe": "CWE-258",
        "remediation": "Set PermitEmptyPasswords no immediately.",
    },
    {
        "name": "X11 forwarding enabled",
        "regex": re.compile(r"(?i)^X11Forwarding\s+yes\s*$", re.MULTILINE),
        "severity": "LOW",
        "description": "X11 forwarding can expose display to server-side attacks.",
        "cwe": "CWE-284",
        "remediation": "Set X11Forwarding no unless explicitly required.",
    },
]

# ── Nginx / Web Server Rules ──────────────────────────────────────────────────

NGINX_RULES = [
    {
        "name": "Server version exposed",
        "regex": re.compile(r"(?i)server_tokens\s+on\s*;"),
        "severity": "LOW",
        "description": "Nginx server_tokens on exposes version information to attackers.",
        "cwe": "CWE-200",
        "remediation": "Add 'server_tokens off;' to nginx.conf http block.",
    },
    {
        "name": "Weak SSL/TLS protocol",
        "regex": re.compile(r"(?i)ssl_protocols.*(?:SSLv2|SSLv3|TLSv1\b|TLSv1\.0|TLSv1\.1)"),
        "severity": "HIGH",
        "description": "Weak SSL/TLS protocols enabled (SSLv2/3, TLS 1.0/1.1 are deprecated).",
        "cwe": "CWE-326",
        "remediation": "Use 'ssl_protocols TLSv1.2 TLSv1.3;' only.",
    },
    {
        "name": "Autoindex enabled",
        "regex": re.compile(r"(?i)autoindex\s+on\s*;"),
        "severity": "MEDIUM",
        "description": "Directory listing is enabled. Exposes file structure to clients.",
        "cwe": "CWE-548",
        "remediation": "Set 'autoindex off;' in nginx.conf.",
    },
]

# ── .env File Rules ───────────────────────────────────────────────────────────

ENV_FILE_RULES = [
    {
        "name": ".env file in repository",
        "check_type": "file_exists",
        "filename_pattern": re.compile(r"^\.env$|^\.env\.(local|prod|production|staging)$"),
        "severity": "HIGH",
        "description": ".env file committed to repository. Likely contains secrets.",
        "cwe": "CWE-312",
        "remediation": "Add .env to .gitignore. Remove from git history with 'git filter-branch' or BFG Repo Cleaner.",
    },
]

# ── Terraform Rules ───────────────────────────────────────────────────────────

TERRAFORM_RULES = [
    {
        "name": "S3 bucket public ACL",
        "regex": re.compile(r"""(?i)acl\s*=\s*['"]public-read"""),
        "severity": "HIGH",
        "description": "S3 bucket or object with public-read ACL. Data may be publicly accessible.",
        "cwe": "CWE-732",
        "remediation": "Use private ACL. Enable S3 Block Public Access settings.",
    },
    {
        "name": "Security group open to world",
        "regex": re.compile(r"""cidr_blocks\s*=\s*\[?\s*['"]0\.0\.0\.0/0['"]"""),
        "severity": "HIGH",
        "description": "Security group rule open to all IPs (0.0.0.0/0).",
        "cwe": "CWE-284",
        "remediation": "Restrict CIDR blocks to specific IP ranges. Use VPN or bastion for access.",
    },
    {
        "name": "Unencrypted RDS instance",
        "regex": re.compile(r"""(?i)storage_encrypted\s*=\s*false"""),
        "severity": "HIGH",
        "description": "RDS instance created without storage encryption.",
        "cwe": "CWE-311",
        "remediation": "Set storage_encrypted = true. Enable KMS encryption.",
    },
]
