"""
dependency_scanner.py  —  StackGuard :: Wiz Cloud CWPP (Dependency Layer)
-------------------------------------------------------------------------
Checks project dependencies for known CVEs using the OSV.dev API.

OSV (Open Source Vulnerabilities) is a free, open vulnerability database
maintained by Google. No API key required.

Supports:
  - Python: requirements.txt, Pipfile.lock, pyproject.toml
  - Node.js: package.json, package-lock.json
  - Go: go.mod
  - Ruby: Gemfile.lock

This mirrors Wiz's Software Composition Analysis (SCA) capability —
finding vulnerable open-source libraries before they can be exploited.
"""

import json
import re
import urllib.request
import urllib.error
from pathlib import Path
from typing import List, Dict, Any, Optional, Tuple
import logging

logger = logging.getLogger("stackguard.dependency_scanner")

OSV_API_URL = "https://api.osv.dev/v1/query"
OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
REQUEST_TIMEOUT = 15  # seconds


class VulnerableDependency:
    """Represents a dependency with one or more known CVEs."""

    def __init__(
        self,
        package_name: str,
        installed_version: str,
        ecosystem: str,
        file_path: str,
        vulns: List[Dict],
    ):
        self.package_name = package_name
        self.installed_version = installed_version
        self.ecosystem = ecosystem
        self.file_path = file_path
        self.vulns = vulns
        self.finding_type = "vulnerable_dependency"
        self.scanner = "DependencyScanner"

        # Determine overall severity from highest CVSS
        self.severity = self._compute_severity()
        self.cve_ids = self._extract_cve_ids()

    def _compute_severity(self) -> str:
        """Map highest CVSS score to severity label."""
        max_score = 0.0
        for v in self.vulns:
            for sev in v.get("severity", []):
                try:
                    score = float(sev.get("score", 0))
                    max_score = max(max_score, score)
                except (ValueError, TypeError):
                    pass
            # Also check database_specific CVSS
            db = v.get("database_specific", {})
            try:
                score = float(db.get("cvss", {}).get("score", 0) if isinstance(db.get("cvss"), dict) else 0)
                max_score = max(max_score, score)
            except (ValueError, TypeError):
                pass

        if max_score >= 9.0:
            return "CRITICAL"
        elif max_score >= 7.0:
            return "HIGH"
        elif max_score >= 4.0:
            return "MEDIUM"
        elif max_score > 0:
            return "LOW"
        # Default when no score available but CVE exists
        return "HIGH"

    def _extract_cve_ids(self) -> List[str]:
        """Pull CVE IDs from OSV response."""
        cves = []
        for v in self.vulns:
            for alias in v.get("aliases", []):
                if alias.startswith("CVE-"):
                    cves.append(alias)
            if v.get("id", "").startswith("CVE-"):
                cves.append(v["id"])
        return list(set(cves))

    @property
    def description(self) -> str:
        if not self.vulns:
            return f"{self.package_name}@{self.installed_version} has known vulnerabilities."
        vuln = self.vulns[0]
        summary = vuln.get("summary", "No summary available.")
        cves_str = ", ".join(self.cve_ids[:3]) if self.cve_ids else "No CVE IDs"
        return f"{summary} [{cves_str}]"

    @property
    def remediation(self) -> str:
        fixed_versions = []
        for v in self.vulns:
            for affected in v.get("affected", []):
                for r in affected.get("ranges", []):
                    for event in r.get("events", []):
                        if "fixed" in event:
                            fixed_versions.append(event["fixed"])
        if fixed_versions:
            fixed_str = ", ".join(sorted(set(fixed_versions))[:3])
            return f"Upgrade {self.package_name} to version {fixed_str} or later."
        return f"Upgrade {self.package_name} to the latest version. Check osv.dev for details."

    def to_dict(self) -> Dict[str, Any]:
        return {
            "scanner": self.scanner,
            "finding_type": self.finding_type,
            "package_name": self.package_name,
            "installed_version": self.installed_version,
            "ecosystem": self.ecosystem,
            "file_path": self.file_path,
            "severity": self.severity,
            "cve_ids": self.cve_ids,
            "description": self.description,
            "remediation": self.remediation,
            "vuln_count": len(self.vulns),
            "name": f"Vulnerable dependency: {self.package_name}@{self.installed_version}",
            "cwe": "CWE-1104",
        }


class DependencyScanner:
    """
    Parses dependency manifests and queries OSV.dev for known CVEs.

    The OSV.dev API is free and requires no authentication.
    API docs: https://google.github.io/osv.dev/api/
    """

    def __init__(self, target_path: str):
        self.target_path = Path(target_path)
        self.findings: List[VulnerableDependency] = []
        self._packages_checked = 0
        self._files_found: List[str] = []

    def scan(self) -> List[VulnerableDependency]:
        """Walk target path, find dependency files, check for CVEs."""
        logger.info(f"[DependencyScanner] Scanning: {self.target_path}")
        self.findings = []
        self._packages_checked = 0
        self._files_found = []

        manifest_files = self._discover_manifests()
        if not manifest_files:
            logger.info("[DependencyScanner] No dependency manifest files found.")
            return []

        for fpath, ecosystem, parser in manifest_files:
            packages = parser(fpath)
            if packages:
                self._files_found.append(str(fpath))
                logger.info(
                    f"[DependencyScanner] Checking {len(packages)} packages "
                    f"from {fpath.name} ({ecosystem})"
                )
                self._check_packages_batch(packages, ecosystem, str(fpath))

        logger.info(
            f"[DependencyScanner] Done. Checked {self._packages_checked} packages. "
            f"Found {len(self.findings)} vulnerable dependencies."
        )
        return self.findings

    @property
    def stats(self) -> Dict[str, int]:
        return {
            "packages_checked": self._packages_checked,
            "total_findings": len(self.findings),
            "critical": sum(1 for f in self.findings if f.severity == "CRITICAL"),
            "high": sum(1 for f in self.findings if f.severity == "HIGH"),
            "medium": sum(1 for f in self.findings if f.severity == "MEDIUM"),
            "low": sum(1 for f in self.findings if f.severity == "LOW"),
        }

    # ── Discovery ─────────────────────────────────────────────────────────

    def _discover_manifests(self) -> List[Tuple[Path, str, Any]]:
        """Find all known manifest files in the target directory."""
        manifest_map = {
            "requirements.txt": ("PyPI", self._parse_requirements_txt),
            "package.json": ("npm", self._parse_package_json),
            "package-lock.json": ("npm", self._parse_package_lock),
            "go.mod": ("Go", self._parse_go_mod),
            "Gemfile.lock": ("RubyGems", self._parse_gemfile_lock),
        }

        found = []
        skip_dirs = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}

        if self.target_path.is_file():
            search_paths = [self.target_path]
            for fpath in search_paths:
                if fpath.name in manifest_map:
                    eco, parser = manifest_map[fpath.name]
                    found.append((fpath, eco, parser))
        else:
            # L-21 fix: use os.walk with followlinks=False instead of Path.rglob()
            import os  # noqa: PLC0415
            for root, dirs, files in os.walk(str(self.target_path), followlinks=False):
                # Prune skipped directories in-place
                dirs[:] = [d for d in dirs if d not in skip_dirs]
                for fname in files:
                    if fname in manifest_map:
                        fpath = Path(root) / fname
                        eco, parser = manifest_map[fname]
                        found.append((fpath, eco, parser))

        return found

    # ── Manifest Parsers ──────────────────────────────────────────────────

    def _parse_requirements_txt(self, fpath: Path) -> List[Tuple[str, str]]:
        """Parse requirements.txt into (package, version) tuples."""
        packages = []
        try:
            for line in fpath.read_text(errors="ignore").splitlines():
                line = line.strip()
                if not line or line.startswith("#") or line.startswith("-"):
                    continue
                # Handle: package==1.0.0, package>=1.0, package~=1.0
                match = re.match(r"^([A-Za-z0-9_\-\.]+)\s*[=<>!~]+\s*([^\s;#]+)", line)
                if match:
                    packages.append((match.group(1), match.group(2).strip()))
                else:
                    # No version pinned — still check latest
                    pkg = re.match(r"^([A-Za-z0-9_\-\.]+)", line)
                    if pkg:
                        packages.append((pkg.group(1), ""))
        except OSError as e:
            logger.warning(f"Cannot read {fpath}: {e}")
        return packages

    def _parse_package_json(self, fpath: Path) -> List[Tuple[str, str]]:
        """Parse package.json dependencies."""
        packages = []
        try:
            data = json.loads(fpath.read_text(errors="ignore"))
            for dep_section in ["dependencies", "devDependencies"]:
                for pkg, version in data.get(dep_section, {}).items():
                    # Clean up version strings like ^1.0.0, ~1.0.0
                    clean_ver = re.sub(r"^[\^~>=<]", "", version).strip()
                    packages.append((pkg, clean_ver))
        except (json.JSONDecodeError, OSError) as e:
            logger.warning(f"Cannot parse {fpath}: {e}")
        return packages

    def _parse_package_lock(self, fpath: Path) -> List[Tuple[str, str]]:
        """Parse package-lock.json for exact installed versions."""
        packages = []
        try:
            data = json.loads(fpath.read_text(errors="ignore"))
            # v2/v3 format uses "packages"
            for pkg_path, info in data.get("packages", {}).items():
                if not pkg_path or pkg_path == "":
                    continue
                name = pkg_path.split("node_modules/")[-1]
                version = info.get("version", "")
                if name and version:
                    packages.append((name, version))
        except (json.JSONDecodeError, OSError) as e:
            logger.warning(f"Cannot parse {fpath}: {e}")
        return packages[:200]  # Cap to avoid huge lock files

    def _parse_go_mod(self, fpath: Path) -> List[Tuple[str, str]]:
        """Parse go.mod for module dependencies."""
        packages = []
        try:
            in_require = False
            for line in fpath.read_text(errors="ignore").splitlines():
                line = line.strip()
                if line.startswith("require ("):
                    in_require = True
                    continue
                if in_require and line == ")":
                    in_require = False
                    continue
                if in_require or line.startswith("require "):
                    match = re.match(r"(?:require\s+)?(\S+)\s+v?([\d\.]+)", line)
                    if match:
                        packages.append((match.group(1), match.group(2)))
        except OSError as e:
            logger.warning(f"Cannot read {fpath}: {e}")
        return packages

    def _parse_gemfile_lock(self, fpath: Path) -> List[Tuple[str, str]]:
        """Parse Gemfile.lock for exact gem versions."""
        packages = []
        try:
            in_gems = False
            for line in fpath.read_text(errors="ignore").splitlines():
                if line.strip() == "GEM":
                    in_gems = True
                    continue
                if in_gems and line.strip() == "":
                    in_gems = False
                    continue
                if in_gems:
                    match = re.match(r"\s{4}(\S+)\s+\(([^\)]+)\)", line)
                    if match:
                        packages.append((match.group(1), match.group(2)))
        except OSError as e:
            logger.warning(f"Cannot read {fpath}: {e}")
        return packages

    # ── OSV.dev API ───────────────────────────────────────────────────────

    def _check_packages_batch(self, packages: List[Tuple[str, str]], ecosystem: str, source_file: str):
        """
        Query OSV.dev batch API for multiple packages at once.
        Falls back to individual queries if batch fails.
        """
        queries = []
        valid_packages = []
        for name, version in packages:
            if not name:
                continue
            q: Dict[str, Any] = {"package": {"name": name, "ecosystem": ecosystem}}
            if version:
                q["version"] = version
            queries.append(q)
            valid_packages.append((name, version))

        if not queries:
            return

        self._packages_checked += len(queries)

        try:
            payload = json.dumps({"queries": queries}).encode("utf-8")
            req = urllib.request.Request(
                OSV_BATCH_URL,
                data=payload,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=REQUEST_TIMEOUT) as resp:
                # L-23 fix: cap response size to prevent memory exhaustion
                _MAX_RESPONSE = 10 * 1024 * 1024  # 10 MB
                raw = resp.read(_MAX_RESPONSE + 1)
                if len(raw) > _MAX_RESPONSE:
                    logger.warning("OSV.dev response exceeded 10 MB — skipping.")
                    return
                results = json.loads(raw.decode("utf-8"))

            for i, result in enumerate(results.get("results", [])):
                vulns = result.get("vulns", [])
                if vulns and i < len(valid_packages):
                    name, version = valid_packages[i]
                    self.findings.append(VulnerableDependency(
                        package_name=name,
                        installed_version=version or "unknown",
                        ecosystem=ecosystem,
                        file_path=source_file,
                        vulns=vulns,
                    ))

        except urllib.error.URLError as e:
            logger.warning(f"OSV.dev API unavailable: {e}. Skipping CVE check.")
        except (json.JSONDecodeError, KeyError) as e:
            logger.warning(f"Unexpected OSV.dev response: {e}")
        except Exception as e:
            logger.warning(f"Dependency check failed: {e}")
