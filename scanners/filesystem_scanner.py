"""
filesystem_scanner.py  —  StackGuard :: Wiz Defend (Local Host Security)
-------------------------------------------------------------------------
Scans the local filesystem for security issues:

  1. World-writable files in sensitive directories
  2. Sensitive files with overly permissive permissions
  3. SUID/SGID binaries outside of standard system directories
  4. Exposed private key and certificate files
  5. Unprotected credential files (.ssh, .gnupg, .aws, etc.)

This mirrors Wiz Defend's workload protection and Wiz Cloud's CSPM
for host-based security posture — checking "what can an attacker
use if they land on this machine?"

NOTE: Requires read access to the paths being scanned.
      On Linux/macOS, run with appropriate privileges.
"""

import os
import stat
from pathlib import Path
from typing import List, Dict, Any
import logging

logger = logging.getLogger("stackguard.filesystem_scanner")

# Sensitive file name patterns
SENSITIVE_FILE_PATTERNS = [
    ("Private SSH Key", r"id_rsa$|id_ed25519$|id_ecdsa$|id_dsa$"),
    ("PEM Private Key", r"\.pem$"),
    ("PKCS12 Certificate", r"\.(p12|pfx)$"),
    ("GPG Private Key", r"secring\.gpg$|private\.key$"),
    ("AWS Credentials", r"credentials$"),
    ("Kubernetes Config", r"kubeconfig$|\.kube/config$"),
    ("Docker Auth Config", r"config\.json$"),
    ("Environment File", r"\.env$|\.env\.local$|\.env\.prod$"),
    ("Password File Shadow", r"^shadow$"),
    ("SSL Certificate Bundle", r"\.crt$|\.cer$"),
]

import re

SENSITIVE_COMPILED = [
    (name, re.compile(pattern, re.IGNORECASE))
    for name, pattern in SENSITIVE_FILE_PATTERNS
]

# Directories considered sensitive — check permissions carefully
SENSITIVE_DIRS = [
    "~/.ssh",
    "~/.gnupg",
    "~/.aws",
    "~/.config/gcloud",
    "~/.kube",
    "~/.docker",
]

# Standard locations for SUID binaries — others are suspicious
STANDARD_SUID_DIRS = {
    "/bin", "/sbin", "/usr/bin", "/usr/sbin",
    "/usr/local/bin", "/usr/local/sbin",
    "/usr/lib", "/usr/libexec",
}


class FilesystemFinding:
    """A single filesystem security finding."""

    def __init__(
        self,
        name: str,
        severity: str,
        file_path: str,
        description: str,
        remediation: str,
        permissions: str = "",
        cwe: str = "",
        finding_subtype: str = "filesystem",
    ):
        self.scanner = "FilesystemScanner"
        self.finding_type = "filesystem_risk"
        self.finding_subtype = finding_subtype
        self.name = name
        self.severity = severity
        self.file_path = file_path
        self.description = description
        self.remediation = remediation
        self.permissions = permissions
        self.cwe = cwe

    def to_dict(self) -> Dict[str, Any]:
        return {
            "scanner": self.scanner,
            "finding_type": self.finding_type,
            "finding_subtype": self.finding_subtype,
            "name": self.name,
            "severity": self.severity,
            "file_path": self.file_path,
            "description": self.description,
            "remediation": self.remediation,
            "permissions": self.permissions,
            "cwe": self.cwe,
            "line_number": 0,
            "line_content": "",
        }


class FilesystemScanner:
    """
    Performs host-based security checks on the local filesystem.

    Default scan targets:
      - User home directory (~)
      - /tmp directory
      - Any custom path provided

    For full system scans (like SUID binary hunting), run as root.
    """

    def __init__(
        self,
        target_paths: List[str] = None,
        scan_suid: bool = True,
        scan_world_writable: bool = True,
        max_depth: int = 8,
    ):
        self.target_paths = [Path(p).expanduser() for p in (target_paths or ["~"])]
        self.scan_suid = scan_suid
        self.scan_world_writable = scan_world_writable
        self.max_depth = max_depth
        self.findings: List[FilesystemFinding] = []
        self._files_checked = 0

    def scan(self) -> List[FilesystemFinding]:
        """Run all filesystem checks."""
        logger.info(f"[FilesystemScanner] Scanning paths: {self.target_paths}")
        self.findings = []
        self._files_checked = 0

        # Check sensitive directory permissions
        self._check_sensitive_directories()

        # Walk target paths
        for base_path in self.target_paths:
            if base_path.exists():
                self._walk(base_path, depth=0)

        logger.info(
            f"[FilesystemScanner] Done. Checked {self._files_checked} files. "
            f"Found {len(self.findings)} issues."
        )
        return self.findings

    @property
    def stats(self) -> Dict[str, int]:
        return {
            "files_checked": self._files_checked,
            "total_findings": len(self.findings),
            "critical": sum(1 for f in self.findings if f.severity == "CRITICAL"),
            "high": sum(1 for f in self.findings if f.severity == "HIGH"),
            "medium": sum(1 for f in self.findings if f.severity == "MEDIUM"),
            "low": sum(1 for f in self.findings if f.severity == "LOW"),
        }

    # ── Internal Checks ───────────────────────────────────────────────────

    def _walk(self, base: Path, depth: int):
        """Recursively walk directory up to max_depth."""
        if depth > self.max_depth:
            return
        skip_dirs = {".git", "proc", "sys", "dev", "run", "snap", "flatpak"}
        try:
            for entry in base.iterdir():
                try:
                    if entry.is_symlink():
                        continue
                    if entry.is_dir():
                        if entry.name not in skip_dirs:
                            self._walk(entry, depth + 1)
                    elif entry.is_file():
                        self._files_checked += 1
                        self._check_file(entry)
                except (PermissionError, OSError):
                    pass
        except (PermissionError, OSError):
            pass

    def _check_file(self, fpath: Path):
        """Run all file-level checks."""
        try:
            file_stat = fpath.stat()
        except (PermissionError, OSError):
            return

        mode = file_stat.st_mode
        perm_str = oct(stat.S_IMODE(mode))

        # Check SUID/SGID
        if self.scan_suid:
            self._check_suid(fpath, mode, perm_str)

        # Check world-writable
        if self.scan_world_writable:
            self._check_world_writable(fpath, mode, perm_str)

        # Check sensitive file exposure
        self._check_sensitive_file(fpath, mode, perm_str)

    def _check_suid(self, fpath: Path, mode: int, perm_str: str):
        """Flag SUID/SGID binaries outside standard system directories."""
        has_suid = bool(mode & stat.S_ISUID)
        has_sgid = bool(mode & stat.S_ISGID)

        if not (has_suid or has_sgid):
            return

        # Only flag if outside standard system directories
        parent = str(fpath.parent)
        if any(parent.startswith(sd) for sd in STANDARD_SUID_DIRS):
            return

        bit_type = "SUID" if has_suid else "SGID"
        self.findings.append(FilesystemFinding(
            name=f"Non-standard {bit_type} binary",
            severity="HIGH",
            file_path=str(fpath),
            description=(
                f"{bit_type} bit set on {fpath} which is outside standard system directories. "
                f"SUID binaries run with the owner's privileges — attackers use these for privilege escalation."
            ),
            remediation=f"Remove {bit_type} bit: chmod u-s {fpath}. Investigate if the bit is intentional.",
            permissions=perm_str,
            cwe="CWE-269",
            finding_subtype="suid_sgid",
        ))

    def _check_world_writable(self, fpath: Path, mode: int, perm_str: str):
        """Flag world-writable files (anyone can modify them)."""
        if not (mode & stat.S_IWOTH):
            return
        # World-writable + not sticky directory = dangerous for files
        self.findings.append(FilesystemFinding(
            name="World-writable file",
            severity="MEDIUM",
            file_path=str(fpath),
            description=(
                f"{fpath} is writable by all users (permissions: {perm_str}). "
                "Any local user can modify this file — dangerous for scripts or configs."
            ),
            remediation=f"Remove world-write: chmod o-w {fpath}. Review whether broad access is needed.",
            permissions=perm_str,
            cwe="CWE-732",
            finding_subtype="world_writable",
        ))

    def _check_sensitive_file(self, fpath: Path, mode: int, perm_str: str):
        """Flag sensitive files with overly permissive access."""
        for type_name, pattern in SENSITIVE_COMPILED:
            if pattern.search(str(fpath)):
                # Check if group-readable or world-readable
                group_read = bool(mode & stat.S_IRGRP)
                world_read = bool(mode & stat.S_IROTH)

                if world_read:
                    severity = "CRITICAL"
                    access_type = "world-readable"
                elif group_read:
                    severity = "HIGH"
                    access_type = "group-readable"
                else:
                    return  # Properly restricted

                self.findings.append(FilesystemFinding(
                    name=f"Exposed {type_name}",
                    severity=severity,
                    file_path=str(fpath),
                    description=(
                        f"{type_name} at {fpath} is {access_type} (permissions: {perm_str}). "
                        "This file likely contains sensitive credentials or key material."
                    ),
                    remediation=f"Restrict permissions: chmod 600 {fpath} (owner read/write only).",
                    permissions=perm_str,
                    cwe="CWE-312",
                    finding_subtype="sensitive_file_exposure",
                ))
                break

    def _check_sensitive_directories(self):
        """Check that sensitive directories like ~/.ssh have correct permissions."""
        dir_requirements = {
            "~/.ssh": (0o700, "700"),
            "~/.gnupg": (0o700, "700"),
            "~/.aws": (0o700, "700"),
            "~/.kube": (0o700, "700"),
        }
        for dir_path, (expected_mode, expected_str) in dir_requirements.items():
            full_path = Path(dir_path).expanduser()
            if not full_path.exists():
                continue
            try:
                actual_mode = stat.S_IMODE(full_path.stat().st_mode)
                if actual_mode != expected_mode:
                    actual_str = oct(actual_mode)
                    self.findings.append(FilesystemFinding(
                        name=f"Insecure permissions on {full_path.name}",
                        severity="HIGH",
                        file_path=str(full_path),
                        description=(
                            f"Sensitive directory {full_path} has permissions {actual_str} "
                            f"(expected {expected_str}). Other users may be able to read its contents."
                        ),
                        remediation=f"Run: chmod {expected_str} {full_path}",
                        permissions=actual_str,
                        cwe="CWE-732",
                        finding_subtype="directory_permissions",
                    ))
            except (PermissionError, OSError):
                pass
