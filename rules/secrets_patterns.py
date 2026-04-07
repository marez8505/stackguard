"""
secrets_patterns.py
-------------------
Regex patterns for detecting hardcoded secrets in source code.
Inspired by Wiz Code's secrets scanning capability.

Each pattern entry contains:
  - name:        Human-readable finding name
  - regex:       Compiled regex pattern
  - severity:    CRITICAL | HIGH | MEDIUM | LOW
  - description: What this secret does / why it's dangerous
  - remediation: How to fix it
"""

import re

SECRET_PATTERNS = [
    # ── AWS ──────────────────────────────────────────────────────────────
    {
        "name": "AWS Access Key ID",
        "regex": re.compile(r"(?<![A-Z0-9])(AKIA|ABIA|ACCA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])"),
        "severity": "CRITICAL",
        "description": "Hardcoded AWS Access Key ID found. Allows authentication to AWS services.",
        "remediation": "Rotate key immediately via AWS IAM. Use environment variables or AWS Secrets Manager.",
        "cwe": "CWE-798",
    },
    {
        "name": "AWS Secret Access Key",
        "regex": re.compile(r"(?i)aws.{0,20}secret.{0,20}['\"]([a-zA-Z0-9/+]{40})['\"]"),
        "severity": "CRITICAL",
        "description": "Hardcoded AWS Secret Access Key. Full account compromise risk.",
        "remediation": "Rotate immediately. Store in AWS Secrets Manager or use IAM roles.",
        "cwe": "CWE-798",
    },
    # ── Google ────────────────────────────────────────────────────────────
    {
        "name": "Google API Key",
        "regex": re.compile(r"AIza[0-9A-Za-z\-_]{35}"),
        "severity": "HIGH",
        "description": "Hardcoded Google API key. May expose Maps, Firebase, GCP services.",
        "remediation": "Restrict key in Google Cloud Console. Move to environment variable.",
        "cwe": "CWE-798",
    },
    {
        "name": "Google OAuth Client Secret",
        "regex": re.compile(r"(?i)google.{0,20}['\"]([a-zA-Z0-9\-_]{24})['\"]"),
        "severity": "HIGH",
        "description": "Possible Google OAuth client secret.",
        "remediation": "Regenerate in Google Cloud Console. Use environment variables.",
        "cwe": "CWE-798",
    },
    # ── GitHub ────────────────────────────────────────────────────────────
    {
        "name": "GitHub Personal Access Token",
        "regex": re.compile(r"ghp_[A-Za-z0-9]{36}"),
        "severity": "CRITICAL",
        "description": "GitHub Personal Access Token. Allows repo read/write and account actions.",
        "remediation": "Revoke immediately at github.com/settings/tokens. Use GitHub Secrets for CI/CD.",
        "cwe": "CWE-798",
    },
    {
        "name": "GitHub OAuth Token",
        "regex": re.compile(r"gho_[A-Za-z0-9]{36}"),
        "severity": "CRITICAL",
        "description": "GitHub OAuth token found.",
        "remediation": "Revoke via GitHub Settings > Applications.",
        "cwe": "CWE-798",
    },
    {
        "name": "GitHub App Token",
        "regex": re.compile(r"(ghs_|ghu_)[A-Za-z0-9]{36}"),
        "severity": "HIGH",
        "description": "GitHub App installation or user token.",
        "remediation": "Rotate the GitHub App credentials.",
        "cwe": "CWE-798",
    },
    # ── Slack ─────────────────────────────────────────────────────────────
    {
        "name": "Slack Bot Token",
        "regex": re.compile(r"xoxb-[0-9]{10,13}-[0-9]{10,13}-[a-zA-Z0-9]{24}"),
        "severity": "HIGH",
        "description": "Slack bot token. Can read/write messages and manage workspace.",
        "remediation": "Revoke at api.slack.com/apps. Use environment variables.",
        "cwe": "CWE-798",
    },
    {
        "name": "Slack User Token",
        "regex": re.compile(r"xoxp-[0-9]{10,13}-[0-9]{10,13}-[0-9]{10,13}-[a-zA-Z0-9]{32}"),
        "severity": "CRITICAL",
        "description": "Slack user token. Acts with full user permissions.",
        "remediation": "Revoke at api.slack.com. Switch to scoped bot tokens.",
        "cwe": "CWE-798",
    },
    # ── Generic High-Value ────────────────────────────────────────────────
    {
        "name": "Generic API Key Assignment",
        "regex": re.compile(
            r"""(?i)(?:api[_\-\s]?key|apikey|api[_\-\s]?secret|app[_\-\s]?secret)\s*[=:]\s*['"]([a-zA-Z0-9\-_\.]{16,64})['"]"""
        ),
        "severity": "HIGH",
        "description": "Generic API key or secret assignment pattern detected.",
        "remediation": "Move to environment variables or a secrets manager.",
        "cwe": "CWE-798",
    },
    {
        "name": "Generic Password Assignment",
        "regex": re.compile(
            r"""(?i)(?:password|passwd|pwd)\s*[=:]\s*['"]([^'"]{6,})['"]"""
        ),
        "severity": "HIGH",
        "description": "Hardcoded password found in source code.",
        "remediation": "Use environment variables or a vault. Never hardcode passwords.",
        "cwe": "CWE-259",
    },
    {
        "name": "Private Key Header",
        "regex": re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
        "severity": "CRITICAL",
        "description": "Private key material embedded in source code.",
        "remediation": "Remove immediately. Store keys in secure key management systems.",
        "cwe": "CWE-321",
    },
    # ── Tokens / Misc ─────────────────────────────────────────────────────
    {
        "name": "Bearer Token",
        "regex": re.compile(r"""(?i)bearer\s+[a-zA-Z0-9\-_\.]{20,}"""),
        "severity": "MEDIUM",
        "description": "Possible bearer token hardcoded in code.",
        "remediation": "Tokens should not be committed. Use token refresh flows.",
        "cwe": "CWE-798",
    },
    {
        "name": "Connection String (DB)",
        "regex": re.compile(
            r"(?i)(?:mysql|postgresql|postgres|mongodb|mssql|sqlite)://[^'\"\s]+"
        ),
        "severity": "HIGH",
        "description": "Database connection string with potential credentials.",
        "remediation": "Move connection strings to environment variables or config files excluded from version control.",
        "cwe": "CWE-312",
    },
    {
        "name": "SendGrid API Key",
        "regex": re.compile(r"SG\.[a-zA-Z0-9\-_]{22}\.[a-zA-Z0-9\-_]{43}"),
        "severity": "HIGH",
        "description": "SendGrid API key. Can send emails and manage contact lists.",
        "remediation": "Revoke at sendgrid.com/settings/api_keys.",
        "cwe": "CWE-798",
    },
    {
        "name": "Stripe Secret Key",
        "regex": re.compile(r"sk_live_[0-9a-zA-Z]{24}"),
        "severity": "CRITICAL",
        "description": "Stripe live secret key. Allows full payment API access.",
        "remediation": "Revoke immediately at dashboard.stripe.com/apikeys.",
        "cwe": "CWE-798",
    },
    {
        "name": "JWT Token",
        "regex": re.compile(r"eyJ[A-Za-z0-9\-_=]+\.[A-Za-z0-9\-_=]+\.?[A-Za-z0-9\-_.+/=]*"),
        "severity": "MEDIUM",
        "description": "JSON Web Token found. May contain user identity or auth claims.",
        "remediation": "JWTs should be kept in secure storage, not source code.",
        "cwe": "CWE-312",
    },
]
