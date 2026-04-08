"""
scan_runner.py — StackGuard Background Scan Orchestration
----------------------------------------------------------
Manages scan sessions and runs scanners in background threads.

Security notes:
  - Results stored only in _sessions (RAM), never written to disk
  - Temp dirs deleted immediately after scan completes
  - No scan findings are logged to stdout/stderr
  - Sessions auto-cleaned by app.py's _auto_cleanup_loop
"""

import shutil
import sys
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

# Ensure project root is on path
sys.path.insert(0, str(Path(__file__).parent.parent))

# ── Session class ─────────────────────────────────────────────────────────────

class ScanSession:
    """Holds all state for one scan run."""

    __slots__ = (
        "scan_id", "target_path", "options", "temp_dir",
        "status", "progress", "log_lines", "results", "error",
        "created_at", "completed_at", "_lock",
    )

    def __init__(
        self,
        scan_id: str,
        target_path: str,
        options: Dict[str, Any],
        temp_dir: Optional[str] = None,
    ):
        self.scan_id = scan_id
        self.target_path = target_path
        self.options = options
        self.temp_dir = temp_dir

        self.status: str = "queued"      # queued | running | complete | error
        self.progress: int = 0           # 0–100
        self.log_lines: List[Dict] = []  # {"msg": ..., "level": ...}
        self.results: Optional[Dict] = None
        self.error: Optional[str] = None

        self.created_at: float = time.time()
        self.completed_at: Optional[float] = None
        self._lock = threading.Lock()

    # ── Logging (thread-safe) ─────────────────────────────────────────────

    def log(self, msg: str, level: str = "info") -> None:
        """Append a log message visible in the web terminal."""
        with self._lock:
            self.log_lines.append({"msg": msg, "level": level})

    # ── Status snapshot (thread-safe) ─────────────────────────────────────

    def to_status_dict(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "scan_id": self.scan_id,
                "status": self.status,
                "progress": self.progress,
                "log_lines": list(self.log_lines),
                "error": self.error,
            }


# ── Global session store ──────────────────────────────────────────────────────
# Exposed to app.py for auto-cleanup; never written to disk.

_sessions: Dict[str, ScanSession] = {}
_sessions_lock = threading.Lock()


def create_session(
    scan_id: str,
    target_path: str,
    options: Dict,
    temp_dir: Optional[str] = None,
) -> ScanSession:
    sess = ScanSession(scan_id, target_path, options, temp_dir)
    with _sessions_lock:
        _sessions[scan_id] = sess
    return sess


def get_session(scan_id: str) -> Optional[ScanSession]:
    with _sessions_lock:
        return _sessions.get(scan_id)


def cleanup_session(scan_id: str) -> None:
    """Remove session from memory and wipe any temp files."""
    with _sessions_lock:
        sess = _sessions.pop(scan_id, None)
    if sess and sess.temp_dir and Path(sess.temp_dir).exists():
        shutil.rmtree(sess.temp_dir, ignore_errors=True)


def run_scan_background(session: ScanSession) -> threading.Thread:
    """Kick off a background thread to run all scanners."""
    t = threading.Thread(
        target=_do_scan, args=(session,), daemon=True, name=f"sg-scan-{session.scan_id[:8]}"
    )
    t.start()
    return t


# ── Scan execution (background thread) ───────────────────────────────────────

def _do_scan(session: ScanSession) -> None:
    """Run all selected scanners, correlate with Security Graph, store results."""
    try:
        session.status = "running"
        opts = session.options
        target = session.target_path
        all_findings: List[Any] = []

        # Count active scanners for accurate progress reporting
        active = [
            opts.get("run_code", True),
            opts.get("run_config", True),
            opts.get("run_deps", True),
            opts.get("run_fs", False),
        ]
        total_steps = sum(active) + 1  # +1 for Security Graph
        step = 0

        # ── 1. Code Scanner ───────────────────────────────────────────────
        if opts.get("run_code", True):
            session.log("Running Code Scanner (secrets + SAST)...")
            from scanners.code_scanner import CodeScanner  # noqa: PLC0415

            scanner = CodeScanner(target, skip_tests=opts.get("skip_tests", False))
            findings = scanner.scan()
            all_findings.extend(findings)
            s = scanner.stats
            session.log(
                f"✓ Code Scanner — {s['scanned_files']} files | "
                f"C:{s['critical']} H:{s['high']} M:{s['medium']} L:{s['low']}",
                level="success",
            )
            step += 1
            session.progress = _pct(step, total_steps)

        # ── 2. Config Scanner ─────────────────────────────────────────────
        if opts.get("run_config", True):
            session.log("Running Config Scanner (CSPM / misconfigurations)...")
            from scanners.config_scanner import ConfigScanner  # noqa: PLC0415

            scanner = ConfigScanner(target)
            findings = scanner.scan()
            all_findings.extend(findings)
            s = scanner.stats
            session.log(
                f"✓ Config Scanner — {s['scanned_files']} files | "
                f"C:{s['critical']} H:{s['high']} M:{s['medium']} L:{s['low']}",
                level="success",
            )
            step += 1
            session.progress = _pct(step, total_steps)

        # ── 3. Dependency Scanner ─────────────────────────────────────────
        if opts.get("run_deps", True):
            session.log("Running Dependency Scanner (CVE check via OSV.dev)...")
            from scanners.dependency_scanner import DependencyScanner  # noqa: PLC0415

            scanner = DependencyScanner(target)
            findings = scanner.scan()
            all_findings.extend(findings)
            s = scanner.stats
            session.log(
                f"✓ Dependency Scanner — {s['packages_checked']} packages | "
                f"C:{s['critical']} H:{s['high']} M:{s['medium']} L:{s['low']}",
                level="success",
            )
            step += 1
            session.progress = _pct(step, total_steps)

        # ── 4. Filesystem Scanner ─────────────────────────────────────────
        if opts.get("run_fs", False):
            session.log("Running Filesystem Scanner (host security posture)...")
            from scanners.filesystem_scanner import FilesystemScanner  # noqa: PLC0415

            scanner = FilesystemScanner(target_paths=[target])
            findings = scanner.scan()
            all_findings.extend(findings)
            s = scanner.stats
            session.log(
                f"✓ Filesystem Scanner — {s['files_checked']} files | "
                f"C:{s['critical']} H:{s['high']} M:{s['medium']} L:{s['low']}",
                level="success",
            )
            step += 1
            session.progress = _pct(step, total_steps)

        # ── 5. Security Graph ─────────────────────────────────────────────
        session.log("Building Security Graph — correlating attack chains...")
        session.progress = 90
        from graph.security_graph import SecurityGraph  # noqa: PLC0415

        graph = SecurityGraph(all_findings)
        analysis = graph.analyze()

        counts = analysis.get("severity_counts", {})
        session.log(
            f"✓ Analysis complete — {analysis['total_findings']} findings | "
            f"Grade: {analysis['risk_grade']} | Score: {analysis['risk_score']:.1f}/100",
            level="success",
        )

        # Store results in RAM only — no disk write
        session.results = analysis
        session.status = "complete"
        session.progress = 100
        session.completed_at = time.time()

    except Exception as exc:
        import traceback  # noqa: PLC0415

        session.status = "error"
        session.error = str(exc)
        session.log(f"Scan error: {exc}", level="error")
        # Silently swallow traceback from logs to avoid leaking path info
        _ = traceback.format_exc()

    finally:
        # Wipe temp dir regardless of success/failure
        if session.temp_dir and Path(session.temp_dir).exists():
            shutil.rmtree(session.temp_dir, ignore_errors=True)
            session.temp_dir = None


def _pct(step: int, total: int) -> int:
    """Convert step count to a 0–85 percent value (leaving 85–100 for graph)."""
    return min(85, int((step / total) * 85))
