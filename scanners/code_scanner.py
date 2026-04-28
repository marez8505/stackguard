"""
code_scanner.py  —  StackGuard :: Wiz Code Equivalent
------------------------------------------------------
Scans source code files for:
  1. Hardcoded secrets  (API keys, passwords, tokens, private keys)
  2. Insecure coding patterns  (eval, pickle, SQLi, XSS, etc.)

Supported languages:
  Python (.py), JavaScript (.js), TypeScript (.ts), Shell (.sh, .bash),
  HTML (.html), PHP (.php), Java (.java)

Usage (from stackguard.py):
    scanner = CodeScanner(target_path, config)
    findings = scanner.scan()
"""

import os
import re
from pathlib import Path
from typing import List, Dict, Any, Optional
import logging

from rules.secrets_patterns import SECRET_PATTERNS
from rules.code_patterns import CODE_PATTERNS

logger = logging.getLogger("stackguard.code_scanner")

# File extensions to scan and their language label
SUPPORTED_EXTENSIONS = {
    ".py": "Python",
    ".js": "JavaScript",
    ".ts": "TypeScript",
    ".jsx": "JavaScript",
    ".tsx": "TypeScript",
    ".sh": "Shell",
    ".bash": "Bash",
    ".php": "PHP",
    ".java": "Java",
    ".html": "HTML",
    ".htm": "HTML",
    ".rb": "Ruby",
    ".go": "Go",
    ".tf": "Terraform",
    ".yaml": "YAML",
    ".yml": "YAML",
    ".json": "JSON",
    ".env": "EnvFile",
}

# Directories to always skip
SKIP_DIRS = {
    ".git", "node_modules", "__pycache__", ".venv", "venv", "env",
    ".tox", "dist", "build", ".cache", ".pytest_cache", "coverage",
    ".idea", ".vscode", "vendor",
}

# Max file size to scan (bytes) — skip binary-like large files
MAX_FILE_SIZE = 512 * 1024  # 512 KB


class Finding:
    """Represents a single security finding from code scanning."""

    def __init__(
        self,
        scanner: str,
        finding_type: str,
        name: str,
        severity: str,
        file_path: str,
        line_number: int,
        line_content: str,
        description: str,
        remediation: str,
        cwe: str = "",
        matched_value: str = "",
    ):
        self.scanner = scanner
        self.finding_type = finding_type
        self.name = name
        self.severity = severity
        self.file_path = file_path
        self.line_number = line_number
        self.line_content = line_content.strip()
        self.description = description
        self.remediation = remediation
        self.cwe = cwe
        # Redact matched secret values for safety
        self.matched_value = self._redact(matched_value)

    def _redact(self, value: str) -> str:
        """Partially redact sensitive values before storing/reporting."""
        if not value or len(value) < 4:
            return "***"
        keep = max(4, len(value) // 4)
        return value[:keep] + "*" * (len(value) - keep)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "scanner": self.scanner,
            "finding_type": self.finding_type,
            "name": self.name,
            "severity": self.severity,
            "file_path": self.file_path,
            "line_number": self.line_number,
            "line_content": self.line_content[:200],  # truncate for report safety
            "description": self.description,
            "remediation": self.remediation,
            "cwe": self.cwe,
            "matched_value": self.matched_value,
        }


class CodeScanner:
    """
    Scans a directory (or single file) for secrets and insecure code patterns.

    Parameters
    ----------
    target_path : str
        Path to directory or file to scan.
    skip_tests : bool
        If True, skip test files/directories (default False for security scans).
    extensions : list, optional
        Override the default set of file extensions to scan.
    """

    def __init__(
        self,
        target_path: str,
        skip_tests: bool = False,
        extensions: Optional[List[str]] = None,
    ):
        self.target_path = Path(target_path)
        self.skip_tests = skip_tests
        self.extensions = extensions or list(SUPPORTED_EXTENSIONS.keys())
        self.findings: List[Finding] = []
        self._scanned_files = 0
        self._skipped_files = 0

    # ── Public API ────────────────────────────────────────────────────────

    def scan(self) -> List[Finding]:
        """Entry point. Returns list of Finding objects."""
        logger.info(f"[CodeScanner] Starting scan of: {self.target_path}")
        self.findings = []
        self._scanned_files = 0
        self._skipped_files = 0

        if self.target_path.is_file():
            self._scan_file(self.target_path)
        elif self.target_path.is_dir():
            self._scan_directory(self.target_path)
        else:
            logger.error(f"Path not found: {self.target_path}")

        logger.info(
            f"[CodeScanner] Done. Scanned {self._scanned_files} files, "
            f"skipped {self._skipped_files}. "
            f"Found {len(self.findings)} issues."
        )
        return self.findings

    @property
    def stats(self) -> Dict[str, int]:
        return {
            "scanned_files": self._scanned_files,
            "skipped_files": self._skipped_files,
            "total_findings": len(self.findings),
            "critical": sum(1 for f in self.findings if f.severity == "CRITICAL"),
            "high": sum(1 for f in self.findings if f.severity == "HIGH"),
            "medium": sum(1 for f in self.findings if f.severity == "MEDIUM"),
            "low": sum(1 for f in self.findings if f.severity == "LOW"),
        }

    # ── Internal Methods ──────────────────────────────────────────────────

    def _scan_directory(self, directory: Path):
        """Recursively walk directory, scanning supported files."""
        for root, dirs, files in os.walk(directory, followlinks=False):  # L-21: never follow symlinks
            # Prune ignored directories in-place (modifies dirs list)
            dirs[:] = [
                d for d in dirs
                if d not in SKIP_DIRS
                and not (self.skip_tests and d in {"tests", "test", "spec"})
            ]
            for filename in files:
                filepath = Path(root) / filename
                if filepath.suffix.lower() in self.extensions:
                    self._scan_file(filepath)

    def _scan_file(self, filepath: Path):
        """Scan a single file for all patterns."""
        # Skip large or binary files
        try:
            if filepath.stat().st_size > MAX_FILE_SIZE:
                logger.debug(f"Skipping large file: {filepath}")
                self._skipped_files += 1
                return
            with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                lines = f.readlines()
        except (PermissionError, OSError) as e:
            logger.warning(f"Cannot read {filepath}: {e}")
            self._skipped_files += 1
            return

        self._scanned_files += 1
        lang_ext = filepath.suffix.lower()

        for line_num, line in enumerate(lines, start=1):
            # L-19 fix: skip pathologically long lines to prevent ReDoS
            if len(line) > 1000:
                continue
            self._check_secrets(line, line_num, str(filepath))
            self._check_code_patterns(line, line_num, str(filepath), lang_ext)

    def _check_secrets(self, line: str, line_num: int, filepath: str):
        """Apply all secret patterns to a single line."""
        for pattern in SECRET_PATTERNS:
            match = pattern["regex"].search(line)
            if match:
                self.findings.append(
                    Finding(
                        scanner="CodeScanner",
                        finding_type="secret",
                        name=pattern["name"],
                        severity=pattern["severity"],
                        file_path=filepath,
                        line_number=line_num,
                        line_content=line,
                        description=pattern["description"],
                        remediation=pattern["remediation"],
                        cwe=pattern.get("cwe", ""),
                        matched_value=match.group(0),
                    )
                )

    def _check_code_patterns(self, line: str, line_num: int, filepath: str, ext: str):
        """Apply insecure code patterns relevant to this file's language."""
        ext_clean = ext.lstrip(".")
        for pattern in CODE_PATTERNS:
            # Only run if pattern is relevant to this language (or if no language filter)
            if "languages" in pattern and ext_clean not in pattern["languages"]:
                continue
            match = pattern["regex"].search(line)
            if match:
                self.findings.append(
                    Finding(
                        scanner="CodeScanner",
                        finding_type="insecure_code",
                        name=pattern["name"],
                        severity=pattern["severity"],
                        file_path=filepath,
                        line_number=line_num,
                        line_content=line,
                        description=pattern["description"],
                        remediation=pattern["remediation"],
                        cwe=pattern.get("cwe", ""),
                        matched_value=match.group(0),
                    )
                )
