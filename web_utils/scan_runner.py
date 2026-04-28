"""
scan_runner.py — StackGuard Background Scan Orchestration
----------------------------------------------------------
Manages scan sessions and runs scanners in background threads.

Security fixes (v1.2.0):
  - H-7:  Exception messages sanitized — no internal paths returned to client
  - H-6:  owner field added — sessions are bound to the creating Flask session
  - M-13: Session dictionary capped at MAX_SESSIONS; oldest completed scans evicted
  - L-22: cancel_event added — scans can be stopped mid-run
  - M-12: File paths relativized before results stored — no temp dir leakage
  - L-21: os.walk called with followlinks=False explicitly
"""

import logging
import shutil
import sys
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

# Ensure project root is on path
sys.path.insert(0, str(Path(__file__).parent.parent))

log = logging.getLogger("stackguard.scan_runner")

MAX_SESSIONS = 10  # M-13: global cap on in-memory sessions

# ══════════════════════════════════════════════════════════════════════════════
#  SESSION CLASS
# ══════════════════════════════════════════════════════════════════════════════

class ScanSession:
    """Holds all state for one scan run."""

    __slots__ = (
        "scan_id", "target_path", "base_path", "options", "temp_dir",
        "owner",          # H-6: flask session owner token
        "cancel_event",   # L-22: set this to request cancellation
        "status", "progress", "log_lines", "results", "error",
        "created_at", "completed_at", "_lock",
    )

    def __init__(
        self,
        scan_id:     str,
        target_path: str,
        options:     Dict[str, Any],
        temp_dir:    Optional[str] = None,
        owner:       str           = "",
        base_path:   Optional[str] = None,
    ):
        self.scan_id     = scan_id
        self.target_path = target_path
        self.base_path   = base_path   # M-12: used to strip temp dir from file paths
        self.options     = options
        self.temp_dir    = temp_dir
        self.owner       = owner       # H-6: ownership binding

        self.status:   str            = "queued"
        self.progress: int            = 0
        self.log_lines: List[Dict]    = []
        self.results:   Optional[Dict] = None
        self.error:     Optional[str]  = None

        self.cancel_event  = threading.Event()  # L-22
        self.created_at    = time.time()
        self.completed_at: Optional[float] = None
        self._lock         = threading.Lock()

    # ── Thread-safe logging ────────────────────────────────────────────────

    def log(self, msg: str, level: str = "info") -> None:
        with self._lock:
            self.log_lines.append({"msg": msg, "level": level})

    # ── Thread-safe status snapshot ────────────────────────────────────────

    def to_status_dict(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "scan_id":   self.scan_id,
                "status":    self.status,
                "progress":  self.progress,
                "log_lines": list(self.log_lines),
                "error":     self.error,
            }


# ══════════════════════════════════════════════════════════════════════════════
#  GLOBAL SESSION STORE
# ══════════════════════════════════════════════════════════════════════════════

_sessions:      Dict[str, ScanSession] = {}
_sessions_lock: threading.Lock         = threading.Lock()


def session_count() -> int:
    with _sessions_lock:
        return len(_sessions)


def create_session(
    scan_id:    str,
    target_path: str,
    options:    Dict,
    temp_dir:   Optional[str] = None,
    owner:      str           = "",
    base_path:  Optional[str] = None,
) -> ScanSession:
    """
    Create and register a new scan session.
    M-13 fix: If at capacity, evict the oldest completed session before adding.
    """
    sess = ScanSession(scan_id, target_path, options, temp_dir, owner, base_path)
    with _sessions_lock:
        # Evict oldest completed/error session if at cap
        if len(_sessions) >= MAX_SESSIONS:
            done = sorted(
                [s for s in _sessions.values() if s.status in ("complete", "error", "cancelled")],
                key=lambda s: s.completed_at or s.created_at,
            )
            if done:
                evict_id = done[0].scan_id
                evicted = _sessions.pop(evict_id, None)
                if evicted and evicted.temp_dir and Path(evicted.temp_dir).exists():
                    shutil.rmtree(evicted.temp_dir, ignore_errors=True)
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
        target=_do_scan,
        args=(session,),
        daemon=True,
        name=f"sg-scan-{session.scan_id[:8]}",
    )
    t.start()
    return t


# ══════════════════════════════════════════════════════════════════════════════
#  SCAN EXECUTION (background thread)
# ══════════════════════════════════════════════════════════════════════════════

def _do_scan(session: ScanSession) -> None:
    """Run all selected scanners, correlate with Security Graph, store results."""
    try:
        session.status = "running"
        opts   = session.options
        target = session.target_path
        all_findings: List[Any] = []

        active = [
            opts.get("run_code",   True),
            opts.get("run_config", True),
            opts.get("run_deps",   True),
            opts.get("run_fs",     False),
        ]
        total_steps = sum(active) + 1  # +1 for Security Graph
        step = 0

        def _cancelled() -> bool:
            """L-22: Check if cancellation was requested between steps."""
            if session.cancel_event.is_set():
                session.status  = "cancelled"
                session.error   = "Scan cancelled by user."
                session.log("Scan cancelled.", level="warning")
                return True
            return False

        # ── 1. Code Scanner ───────────────────────────────────────────────
        if opts.get("run_code", True):
            if _cancelled(): return
            session.log("Running Code Scanner (secrets + SAST)...")
            from scanners.code_scanner import CodeScanner  # noqa: PLC0415

            scanner  = CodeScanner(target, skip_tests=opts.get("skip_tests", False))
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
            if _cancelled(): return
            session.log("Running Config Scanner (CSPM / misconfigurations)...")
            from scanners.config_scanner import ConfigScanner  # noqa: PLC0415

            scanner  = ConfigScanner(target)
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
            if _cancelled(): return
            session.log("Running Dependency Scanner (CVE check via OSV.dev)...")
            session.log(
                "ℹ️  Note: package names are sent to api.osv.dev (Google) for CVE lookup.",
                level="info",
            )
            from scanners.dependency_scanner import DependencyScanner  # noqa: PLC0415

            scanner  = DependencyScanner(target)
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
            if _cancelled(): return
            session.log("Running Filesystem Scanner (host security posture)...")
            from scanners.filesystem_scanner import FilesystemScanner  # noqa: PLC0415

            scanner  = FilesystemScanner(target_paths=[target])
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

        if _cancelled(): return

        # ── 5. Security Graph ─────────────────────────────────────────────
        session.log("Building Security Graph — correlating attack chains...")
        session.progress = 90
        from graph.security_graph import SecurityGraph  # noqa: PLC0415

        graph    = SecurityGraph(all_findings)
        analysis = graph.analyze()

        session.log(
            f"✓ Analysis complete — {analysis['total_findings']} findings | "
            f"Grade: {analysis['risk_grade']} | Score: {analysis['risk_score']:.1f}/100",
            level="success",
        )

        # M-12 fix: relativize file paths so no temp dir structure leaks to client
        if session.base_path:
            _relativize_paths(analysis, session.base_path)
            # Set a clean scan target name for display (no /tmp/stackguard_xxx)
            analysis["scan_target"] = Path(session.base_path).name
        else:
            analysis["scan_target"] = Path(session.target_path).name

        # Store results in RAM only — no disk write
        session.results      = analysis
        session.status       = "complete"
        session.progress     = 100
        session.completed_at = time.time()

    except Exception as exc:
        # H-7 fix: log full details server-side; return only a generic message to client
        log.exception("Scan error for session %s", session.scan_id)
        session.status = "error"
        session.error  = "Scan failed due to an internal error. Check server logs for details."
        session.log("Scan failed — see server logs for details.", level="error")

    finally:
        # Wipe temp dir regardless of outcome
        if session.temp_dir and Path(session.temp_dir).exists():
            shutil.rmtree(session.temp_dir, ignore_errors=True)
            session.temp_dir = None


# ══════════════════════════════════════════════════════════════════════════════
#  HELPERS
# ══════════════════════════════════════════════════════════════════════════════

def _pct(step: int, total: int) -> int:
    """Convert step count to a 0–85 percent value (85–100 reserved for graph)."""
    return min(85, int((step / total) * 85))


def _relativize_paths(analysis: Dict, base_path: str) -> None:
    """
    M-12 fix: Strip base_path prefix from all file_path fields in findings.
    Prevents leaking temp directory structure (e.g., /tmp/stackguard_abc123/project/...).
    """
    base = base_path.rstrip("/") + "/"
    for finding in analysis.get("all_findings", []):
        fp = finding.get("file_path", "")
        if fp.startswith(base):
            finding["file_path"] = fp[len(base):]
        elif fp == base_path:
            finding["file_path"] = Path(base_path).name
