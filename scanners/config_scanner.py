"""
config_scanner.py  —  StackGuard :: Wiz Cloud (CSPM) Equivalent
----------------------------------------------------------------
Scans infrastructure and configuration files for misconfigurations.

Detects issues in:
  - Dockerfiles
  - docker-compose.yml / .yaml
  - Kubernetes manifests (.yaml/.yml with kind:)
  - SSH sshd_config
  - Nginx / Apache config files
  - .env files committed to repositories
  - Terraform (.tf) files

Each finding maps to a real-world attack scenario, similar to how
Wiz Cloud flags posture issues in your cloud environment.
"""

import os
import re
from pathlib import Path
from typing import List, Dict, Any
import logging

from rules.config_rules import (
    DOCKER_RULES,
    KUBERNETES_RULES,
    SSH_RULES,
    NGINX_RULES,
    TERRAFORM_RULES,
    ENV_FILE_RULES,
)

logger = logging.getLogger("stackguard.config_scanner")

# File name patterns to identify config file types
DOCKERFILE_NAMES = re.compile(r"(?i)^Dockerfile(\..*)?$")
COMPOSE_NAMES = re.compile(r"(?i)^docker-compose(\..*)?\.ya?ml$")
K8S_KINDS = re.compile(r"(?i)^kind\s*:\s*(Pod|Deployment|DaemonSet|StatefulSet|ReplicaSet|Job|CronJob|Role|ClusterRole|RoleBinding|ClusterRoleBinding|NetworkPolicy)")
SSH_CONFIG_NAMES = re.compile(r"(?i)^sshd?_config$")
NGINX_CONFIG_NAMES = re.compile(r"(?i)(nginx\.conf|sites-(available|enabled))$")
TF_EXTENSION = ".tf"
ENV_EXTENSION = ".env"


class ConfigFinding:
    """A single misconfiguration finding."""

    def __init__(
        self,
        scanner: str,
        config_type: str,
        name: str,
        severity: str,
        file_path: str,
        line_number: int,
        line_content: str,
        description: str,
        remediation: str,
        cwe: str = "",
    ):
        self.scanner = scanner
        self.config_type = config_type
        self.name = name
        self.severity = severity
        self.file_path = file_path
        self.line_number = line_number
        self.line_content = line_content.strip()
        self.description = description
        self.remediation = remediation
        self.cwe = cwe
        self.finding_type = "misconfiguration"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "scanner": self.scanner,
            "finding_type": self.finding_type,
            "config_type": self.config_type,
            "name": self.name,
            "severity": self.severity,
            "file_path": self.file_path,
            "line_number": self.line_number,
            "line_content": self.line_content[:200],
            "description": self.description,
            "remediation": self.remediation,
            "cwe": self.cwe,
        }


class ConfigScanner:
    """
    Scans a project directory for infrastructure misconfigurations.

    Mirrors Wiz Cloud's CSPM (Cloud Security Posture Management) capability
    but operates on local config files rather than cloud APIs.
    """

    def __init__(self, target_path: str):
        self.target_path = Path(target_path)
        self.findings: List[ConfigFinding] = []
        self._scanned_files = 0

    def scan(self) -> List[ConfigFinding]:
        """Walk directory and scan all config files."""
        logger.info(f"[ConfigScanner] Scanning: {self.target_path}")
        self.findings = []
        self._scanned_files = 0

        if self.target_path.is_file():
            self._dispatch_file(self.target_path)
        else:
            for root, dirs, files in os.walk(self.target_path, followlinks=False):  # L-21
                # Skip .git and node_modules
                dirs[:] = [d for d in dirs if d not in {".git", "node_modules", "__pycache__", ".venv", "venv"}]
                for fname in files:
                    fpath = Path(root) / fname
                    self._dispatch_file(fpath)

        logger.info(
            f"[ConfigScanner] Done. Scanned {self._scanned_files} config files. "
            f"Found {len(self.findings)} misconfigurations."
        )
        return self.findings

    @property
    def stats(self) -> Dict[str, int]:
        return {
            "scanned_files": self._scanned_files,
            "total_findings": len(self.findings),
            "critical": sum(1 for f in self.findings if f.severity == "CRITICAL"),
            "high": sum(1 for f in self.findings if f.severity == "HIGH"),
            "medium": sum(1 for f in self.findings if f.severity == "MEDIUM"),
            "low": sum(1 for f in self.findings if f.severity == "LOW"),
        }

    # ── Dispatch ──────────────────────────────────────────────────────────

    def _dispatch_file(self, fpath: Path):
        """Route each file to the appropriate scanner based on name/content."""
        name = fpath.name
        ext = fpath.suffix.lower()

        if DOCKERFILE_NAMES.match(name):
            self._scan_dockerfile(fpath)
        elif COMPOSE_NAMES.match(name):
            self._scan_compose(fpath)
        elif SSH_CONFIG_NAMES.match(name):
            self._scan_ssh(fpath)
        elif NGINX_CONFIG_NAMES.search(name):
            self._scan_nginx(fpath)
        elif ext == TF_EXTENSION:
            self._scan_terraform(fpath)
        elif ext in {".yaml", ".yml"}:
            self._scan_yaml(fpath)
        elif name.startswith(".env") and ext in {"", ".local", ".prod", ".staging", ".production"}:
            self._scan_env_file(fpath)

    # ── Individual Scanners ───────────────────────────────────────────────

    def _scan_dockerfile(self, fpath: Path):
        """Check Dockerfile for container security misconfigs."""
        content = self._read(fpath)
        if content is None:
            return
        self._scanned_files += 1
        lines = content.split("\n")

        for rule in DOCKER_RULES:
            if rule.get("check_type") == "dockerfile_missing":
                # Check for absence of a required instruction
                if rule["pattern"] not in content.upper():
                    self.findings.append(ConfigFinding(
                        scanner="ConfigScanner",
                        config_type="Dockerfile",
                        name=rule["name"],
                        severity=rule["severity"],
                        file_path=str(fpath),
                        line_number=0,
                        line_content="(not found in file)",
                        description=rule["description"],
                        remediation=rule["remediation"],
                        cwe=rule.get("cwe", ""),
                    ))
            elif rule.get("check_type") == "dockerfile":
                self._apply_regex_rules(
                    [rule], lines, fpath, "Dockerfile"
                )

    def _scan_compose(self, fpath: Path):
        """Check docker-compose for dangerous settings."""
        content = self._read(fpath)
        if content is None:
            return
        self._scanned_files += 1
        lines = content.split("\n")
        compose_rules = [r for r in DOCKER_RULES if r.get("check_type") == "compose"]
        self._apply_regex_rules(compose_rules, lines, fpath, "docker-compose")

    def _scan_yaml(self, fpath: Path):
        """Check YAML files that look like Kubernetes manifests."""
        content = self._read(fpath)
        if content is None:
            return
        # Quick heuristic: is this a K8s manifest?
        if not K8S_KINDS.search(content):
            return
        self._scanned_files += 1
        lines = content.split("\n")

        k8s_regex_rules = [r for r in KUBERNETES_RULES if "regex" in r]
        self._apply_regex_rules(k8s_regex_rules, lines, fpath, "Kubernetes")

        # Missing resource limits
        for rule in KUBERNETES_RULES:
            if rule.get("check_type") == "k8s_missing" and rule["pattern"] not in content:
                self.findings.append(ConfigFinding(
                    scanner="ConfigScanner",
                    config_type="Kubernetes",
                    name=rule["name"],
                    severity=rule["severity"],
                    file_path=str(fpath),
                    line_number=0,
                    line_content="(not found in manifest)",
                    description=rule["description"],
                    remediation=rule["remediation"],
                    cwe=rule.get("cwe", ""),
                ))

    def _scan_ssh(self, fpath: Path):
        """Check SSH daemon config for insecure settings."""
        content = self._read(fpath)
        if content is None:
            return
        self._scanned_files += 1
        lines = content.split("\n")
        self._apply_regex_rules(SSH_RULES, lines, fpath, "SSH Config")

    def _scan_nginx(self, fpath: Path):
        """Check Nginx config for common security issues."""
        content = self._read(fpath)
        if content is None:
            return
        self._scanned_files += 1
        lines = content.split("\n")
        self._apply_regex_rules(NGINX_RULES, lines, fpath, "Nginx Config")

    def _scan_terraform(self, fpath: Path):
        """Check Terraform files for cloud misconfigurations."""
        content = self._read(fpath)
        if content is None:
            return
        self._scanned_files += 1
        lines = content.split("\n")
        self._apply_regex_rules(TERRAFORM_RULES, lines, fpath, "Terraform")

    def _scan_env_file(self, fpath: Path):
        """Flag .env files — they should never be committed to version control."""
        self._scanned_files += 1
        # Check if inside a git repo
        is_in_git = self._is_git_tracked(fpath)
        severity = "HIGH" if is_in_git else "MEDIUM"
        msg = (
            ".env file appears to be tracked by git — secrets likely committed."
            if is_in_git
            else ".env file found in project directory."
        )
        self.findings.append(ConfigFinding(
            scanner="ConfigScanner",
            config_type="Environment File",
            name=".env file in project",
            severity=severity,
            file_path=str(fpath),
            line_number=0,
            line_content=str(fpath.name),
            description=msg,
            remediation="Add .env to .gitignore. Use .env.example with placeholder values instead.",
            cwe="CWE-312",
        ))

    # ── Helpers ───────────────────────────────────────────────────────────

    def _apply_regex_rules(
        self,
        rules: List[Dict],
        lines: List[str],
        fpath: Path,
        config_type: str,
    ):
        """Apply a set of regex rules line-by-line."""
        for rule in rules:
            regex = rule.get("regex")
            if not regex:
                continue
            for line_num, line in enumerate(lines, start=1):
                if regex.search(line):
                    self.findings.append(ConfigFinding(
                        scanner="ConfigScanner",
                        config_type=config_type,
                        name=rule["name"],
                        severity=rule["severity"],
                        file_path=str(fpath),
                        line_number=line_num,
                        line_content=line,
                        description=rule["description"],
                        remediation=rule["remediation"],
                        cwe=rule.get("cwe", ""),
                    ))

    def _read(self, fpath: Path):
        """Safely read a file's content."""
        try:
            return fpath.read_text(encoding="utf-8", errors="ignore")
        except (PermissionError, OSError) as e:
            logger.warning(f"Cannot read {fpath}: {e}")
            return None

    def _is_git_tracked(self, fpath: Path) -> bool:
        """
        M-11 fix: Heuristic — check whether fpath lives inside a git repo by
        walking up looking for a .git directory.  This replaces the previous
        subprocess.run(["git", "ls-files", ...]) call which (a) used a
        user-controlled cwd derived from uploaded zip contents, and (b) could
        trigger .git/hooks/ if ever changed to a mutating git command.
        """
        try:
            for parent in [fpath] + list(fpath.parents):
                if (parent / ".git").is_dir():
                    return True
            return False
        except Exception:
            return False
