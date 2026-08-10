"""
npmscan_client.py  —  StackGuard :: npmscan.com API Client
-------------------------------------------------------------------------
Thin client for the public npmscan.com REST API (operated by BlockHacks.io).

npmscan.com complements StackGuard's existing direct calls to OSV.dev and
registry.npmjs.org with two capabilities those sources don't offer:

  - GitHub maintainer trust signals (account age, followers, contributors)
  - Curated GitHub Security Advisories, reshaped to OSV schema

No API key is required. The service is best-effort enrichment only —
every method here degrades to None/[] on any network or parsing failure
so a scan never fails or blocks because npmscan.com is unreachable.

Docs: https://npmscan.com/docs/mcp , https://npmscan.com/api
"""

import json
import time
import urllib.request
import urllib.parse
import urllib.error
from typing import Any, Dict, List, Optional
import logging

logger = logging.getLogger("stackguard.npmscan_client")

BASE_URL = "https://npmscan.com/api"
REQUEST_TIMEOUT = 15  # seconds
MAX_RESPONSE_BYTES = 5 * 1024 * 1024  # 5 MB

# npmscan.com rate-limits to 30 req/min/IP. Stay comfortably under that.
_RATE_LIMIT_WINDOW = 60.0
_RATE_LIMIT_MAX_REQUESTS = 25


class NpmScanClient:
    """Best-effort client for npmscan.com. Every call returns None on failure."""

    def __init__(self, base_url: str = BASE_URL, timeout: int = REQUEST_TIMEOUT):
        self.base_url = base_url
        self.timeout = timeout
        self._request_times: List[float] = []

    # ── Rate limiting ────────────────────────────────────────────────────

    def _throttle(self):
        now = time.monotonic()
        self._request_times = [t for t in self._request_times if now - t < _RATE_LIMIT_WINDOW]
        if len(self._request_times) >= _RATE_LIMIT_MAX_REQUESTS:
            sleep_for = _RATE_LIMIT_WINDOW - (now - self._request_times[0]) + 0.1
            if sleep_for > 0:
                logger.debug(f"[NpmScanClient] Rate limit guard: sleeping {sleep_for:.1f}s")
                time.sleep(sleep_for)
        self._request_times.append(time.monotonic())

    # ── Low-level request helper ────────────────────────────────────────

    def _request(
        self,
        method: str,
        path: str,
        params: Optional[Dict[str, Any]] = None,
        body: Optional[Dict[str, Any]] = None,
    ) -> Optional[Any]:
        url = f"{self.base_url}{path}"
        if params:
            query = {k: v for k, v in params.items() if v is not None}
            if query:
                url = f"{url}?{urllib.parse.urlencode(query)}"

        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {"Accept": "application/json"}
        if data is not None:
            headers["Content-Type"] = "application/json"

        req = urllib.request.Request(url, data=data, headers=headers, method=method)

        self._throttle()
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                raw = resp.read(MAX_RESPONSE_BYTES + 1)
                if len(raw) > MAX_RESPONSE_BYTES:
                    logger.warning(f"[NpmScanClient] Response too large, discarding: {path}")
                    return None
                return json.loads(raw.decode("utf-8", errors="ignore"))
        except urllib.error.HTTPError as e:
            if e.code != 404:
                logger.debug(f"[NpmScanClient] HTTP {e.code} for {path}")
            return None
        except (urllib.error.URLError, TimeoutError):
            logger.debug(f"[NpmScanClient] Unreachable: {path}")
            return None
        except (json.JSONDecodeError, UnicodeDecodeError):
            logger.debug(f"[NpmScanClient] Bad JSON from: {path}")
            return None
        except Exception as e:
            logger.debug(f"[NpmScanClient] Request failed for {path}: {e}")
            return None

    # ── npm registry ─────────────────────────────────────────────────────

    def search_packages(self, query: str, size: int = 5) -> Optional[List[Dict]]:
        """Each result is shaped like {"package": {"name", ...}, "score": {"detail": {...}}}."""
        result = self._request("GET", "/npm/search", params={"q": query, "size": size})
        return result.get("objects") if isinstance(result, dict) else result

    def get_package(self, name: str) -> Optional[Dict]:
        return self._request("GET", f"/npm/package/{urllib.parse.quote(name, safe='@/')}")

    def get_package_version(self, name: str, version: str) -> Optional[Dict]:
        return self._request(
            "GET",
            f"/npm/package/{urllib.parse.quote(name, safe='@/')}/version/{urllib.parse.quote(version)}",
        )

    # ── Vulnerabilities (OSV.dev wrapper) ───────────────────────────────

    def query_vulnerabilities(self, name: str, version: str = "") -> Optional[List[Dict]]:
        body = {"name": name}
        if version:
            body["version"] = version
        return self._request("POST", "/osv/query", body=body)

    def batch_query_vulnerabilities(self, packages: List[Dict[str, str]]) -> Optional[Dict]:
        return self._request("POST", "/osv/batch", body={"packages": packages[:100]})

    # ── Security advisories ─────────────────────────────────────────────

    def get_latest_advisories(
        self, severity: str = "all", page: int = 1
    ) -> Optional[List[Dict]]:
        result = self._request(
            "GET", "/advisories/latest", params={"severity": severity.lower(), "page": page}
        )
        return result.get("advisories") if isinstance(result, dict) else result

    def get_advisory(self, advisory_id: str) -> Optional[Dict]:
        return self._request("GET", f"/advisories/{urllib.parse.quote(advisory_id)}")

    @staticmethod
    def advisory_url(advisory_id: str) -> str:
        """The REST advisory response has no self-link; the human write-up
        lives at this deterministic path (confirmed against the live site)."""
        return f"https://npmscan.com/vulnerability/{advisory_id}"

    @staticmethod
    def package_url(name: str) -> str:
        return f"https://npmscan.com/package/{name}"

    # ── GitHub repo insights ────────────────────────────────────────────

    def github_stars(self, repo_url: str) -> Optional[int]:
        result = self._request("GET", "/github/stars", params={"url": repo_url})
        return result.get("stars") if isinstance(result, dict) else None

    def github_repo_commits(self, repo_url: str) -> Optional[List[Dict]]:
        result = self._request("GET", "/github/repo/commits", params={"url": repo_url})
        return result.get("commits") if isinstance(result, dict) else result

    def github_repo_contributors(self, repo_url: str) -> Optional[List[Dict]]:
        result = self._request("GET", "/github/repo/contributors", params={"url": repo_url})
        return result.get("contributors") if isinstance(result, dict) else result

    def github_repo_issues(self, repo_url: str) -> Optional[List[Dict]]:
        result = self._request("GET", "/github/repo/issues", params={"url": repo_url})
        return result.get("issues") if isinstance(result, dict) else result

    def github_user(self, username: str = "", repo_url: str = "") -> Optional[Dict]:
        params = {}
        if username:
            params["username"] = username
        elif repo_url:
            params["url"] = repo_url
        else:
            return None
        return self._request("GET", "/github/user", params=params)
