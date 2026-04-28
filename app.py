"""
app.py — StackGuard Web GUI
============================
Secure local web interface for the StackGuard CNAPP scanner.

Security architecture (v1.2.0 — post-audit hardened):
  ✅  Binds to 127.0.0.1 ONLY — never network-accessible
  ✅  Host header validation — DNS rebinding blocked (C-1)
  ✅  CSRF token on every state-changing request
  ✅  Strict Content-Security-Policy incl. form-action, base-uri, object-src (M-8)
  ✅  Uploaded files isolated to temp dirs, wiped immediately after scan
  ✅  Findings stored in server RAM only — never written to disk
  ✅  Secret values already redacted by scanners before reaching here
  ✅  Line content truncated to 200 chars — no full file contents sent
  ✅  Sessions auto-expire after 30 minutes
  ✅  No server-side logging of scan findings
  ✅  Zip-slip prevention + post-extraction symlink rejection (C-2)
  ✅  ZIP magic-byte validation (L-18)
  ✅  Max upload: 50 MB
  ✅  No CDN dependencies — all assets served from localhost
  ✅  Rate limiting — 5 scans/min, 10 concurrent max (H-4)
  ✅  Scan session ownership binding — IDOR prevented (H-6)
  ✅  Local path restricted to safe directories only (H-5)
  ✅  Exception messages sanitized before client (H-7, in scan_runner.py)
  ✅  Persistent secret key — survives restarts, no CSRF invalidation on reload (L-17)
  ✅  SESSION_COOKIE_SECURE conditional on debug flag (L-16)
  ✅  CSRF token in <meta> tag — not a global JS variable (L-15)
  ✅  File paths relativized in results — no temp dir leakage (M-12)
  ✅  Scan cancellation endpoint (L-22)
"""

import io
import json
import logging
import os
import secrets
import shutil
import sys
import tempfile
import threading
import time
import uuid
import zipfile
from pathlib import Path

# ── Ensure project root is on path so scanner imports work ────────────────────
sys.path.insert(0, str(Path(__file__).parent))

from flask import (
    Flask,
    abort,
    jsonify,
    render_template,
    request,
    send_file,
    session as flask_session,
)

from web_utils.scan_runner import (
    cleanup_session,
    create_session,
    get_session,
    run_scan_background,
    session_count,
)

log = logging.getLogger("stackguard.app")

# ── Persistent secret key (L-17: survives restarts, won't invalidate CSRF) ───
_KEY_DIR  = Path.home() / ".stackguard"
_KEY_FILE = _KEY_DIR / "secret_key"


def _load_or_create_secret_key() -> bytes:
    """Load key from disk, or generate+save a new one."""
    try:
        _KEY_DIR.mkdir(exist_ok=True, mode=0o700)
        if _KEY_FILE.exists():
            return _KEY_FILE.read_bytes()
        key = secrets.token_bytes(32)
        _KEY_FILE.write_bytes(key)
        _KEY_FILE.chmod(0o600)
        return key
    except OSError:
        # Fallback: ephemeral key (read-only FS, CI, etc.)
        return secrets.token_bytes(32)


# ── App setup ─────────────────────────────────────────────────────────────────
app = Flask(__name__)
app.secret_key = _load_or_create_secret_key()
app.config.update(
    MAX_CONTENT_LENGTH=50 * 1024 * 1024,  # 50 MB upload cap
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Strict",
    SESSION_COOKIE_SECURE=not app.debug,  # L-16: True in prod, False for localhost HTTP
)

# ── Rate limiting (H-4) ───────────────────────────────────────────────────────
try:
    from flask_limiter import Limiter
    from flask_limiter.util import get_remote_address

    _limiter = Limiter(
        key_func=get_remote_address,
        default_limits=["300 per minute"],
        storage_uri="memory://",
        app=app,
    )
    _RATE_LIMIT = "5 per minute"
    _LIMITER_OK = True
except ImportError:
    _limiter = None
    _RATE_LIMIT = None
    _LIMITER_OK = False
    log.warning(
        "flask-limiter not installed — rate limiting disabled. "
        "Run: pip install flask-limiter"
    )

MAX_CONCURRENT_SCANS = 10  # global concurrent scan cap

# ── Allowed scan roots (H-5: restrict local path to safe directories) ─────────
ALLOWED_SCAN_ROOTS = [
    Path.home(),
    Path("/tmp"),
    Path("/opt"),
    Path("/srv"),
    Path("/var/www"),
    Path("/home"),
    Path("/Users"),       # macOS
    Path("/workspace"),   # Docker / CI
    Path("/app"),         # Docker
    Path("/code"),        # Docker
]

# ── Allowed Host headers (C-1: DNS rebinding prevention) ──────────────────────
# Only the hostname is checked (port stripped) so the app works on any port.
ALLOWED_HOSTNAMES = {"127.0.0.1", "localhost"}

# ── ZIP magic bytes (L-18) ────────────────────────────────────────────────────
_ZIP_MAGIC = b"PK\x03\x04"


# ══════════════════════════════════════════════════════════════════════════════
#  REQUEST HOOKS
# ══════════════════════════════════════════════════════════════════════════════

@app.before_request
def validate_host():
    """C-1 fix: Reject requests with unexpected Host headers (blocks DNS rebinding)."""
    # Strip port: '127.0.0.1:5000' -> '127.0.0.1'
    hostname = request.host.split(":")[0]
    if hostname not in ALLOWED_HOSTNAMES:
        abort(400, "Invalid Host header")


@app.after_request
def add_security_headers(response):
    """Apply strict security headers to every response."""
    response.headers.update(
        {
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "no-referrer",
            "Cache-Control": "no-store, max-age=0",
            # M-8 fix: added form-action, base-uri, object-src
            "Content-Security-Policy": (
                "default-src 'self'; "
                "script-src 'self'; "
                "style-src 'self' 'unsafe-inline'; "
                "img-src 'self' data:; "
                "connect-src 'self'; "
                "font-src 'self'; "
                "form-action 'self'; "        # Prevent form POST to external URLs
                "base-uri 'self'; "           # Block <base> tag injection
                "object-src 'none'; "         # Block plugins (Flash etc.)
                "frame-ancestors 'none';"
            ),
            "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
        }
    )
    return response


# ══════════════════════════════════════════════════════════════════════════════
#  SESSION / CSRF HELPERS
# ══════════════════════════════════════════════════════════════════════════════

def _csrf_token() -> str:
    """Return (creating if needed) the CSRF token for the current browser session."""
    if "csrf" not in flask_session:
        flask_session["csrf"] = secrets.token_hex(32)
    return flask_session["csrf"]


def _owner_token() -> str:
    """
    H-6 fix: Return a stable per-browser-session ownership token.
    Every scan is bound to this token; other sessions cannot access it.
    """
    if "owner_token" not in flask_session:
        flask_session["owner_token"] = secrets.token_hex(32)
    return flask_session["owner_token"]


def _verify_csrf():
    """Abort 403 if CSRF token is missing or doesn't match."""
    token = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token")
    if not token or not secrets.compare_digest(token, flask_session.get("csrf", "")):
        abort(403, "Invalid or missing CSRF token")


def _verify_ownership(sess):
    """H-6 fix: Abort 403 if the current session does not own this scan."""
    if sess.owner != _owner_token():
        abort(403, "Access denied")


# ══════════════════════════════════════════════════════════════════════════════
#  ROUTES
# ══════════════════════════════════════════════════════════════════════════════

@app.route("/")
def index():
    """Serve the single-page application."""
    return render_template("index.html", csrf_token=_csrf_token())


def _scan_route():
    """
    Accept a scan request (file upload or local path) and start background scan.
    Returns: {"scan_id": "..."} or {"error": "..."}
    """
    _verify_csrf()

    # H-4 fix: concurrent scan cap
    if session_count() >= MAX_CONCURRENT_SCANS:
        return (
            jsonify({"error": "Too many concurrent scans. Please wait for one to finish."}),
            429,
        )

    scan_id    = uuid.uuid4().hex
    temp_dir   = None
    target_path = None
    base_path  = None  # used to strip temp-dir prefix from reported file paths

    # Parse scanner options
    opts = {
        "run_code":   request.form.get("run_code",   "true")  == "true",
        "run_config": request.form.get("run_config", "true")  == "true",
        "run_deps":   request.form.get("run_deps",   "true")  == "true",
        "run_fs":     request.form.get("run_fs",     "false") == "true",
        "skip_tests": request.form.get("skip_tests", "false") == "true",
    }

    # ── Option A: File upload ──────────────────────────────────────────────
    uploaded = request.files.getlist("files")
    if uploaded and uploaded[0].filename:
        temp_dir = tempfile.mkdtemp(prefix="stackguard_")
        try:
            target_path = _handle_uploads(uploaded, Path(temp_dir))
            base_path   = target_path  # strip this prefix from findings
        except (ValueError, zipfile.BadZipFile) as exc:
            shutil.rmtree(temp_dir, ignore_errors=True)
            return jsonify({"error": str(exc)}), 400

    # ── Option B: Local path ───────────────────────────────────────────────
    elif request.form.get("local_path"):
        raw = request.form["local_path"].strip()
        try:
            resolved = _validate_local_path(raw)
        except (ValueError, PermissionError) as exc:
            return jsonify({"error": str(exc)}), 400
        target_path = str(resolved)
        base_path   = target_path

    else:
        return jsonify({"error": "No target provided. Upload files or enter a local path."}), 400

    owner = _owner_token()
    sess  = create_session(scan_id, target_path, opts, temp_dir, owner, base_path)
    run_scan_background(sess)
    return jsonify({"scan_id": scan_id})


# Apply rate limit decorator only when flask-limiter is available
if _LIMITER_OK:
    api_start_scan = app.route("/api/scan", methods=["POST"])(
        _limiter.limit(_RATE_LIMIT)(_scan_route)
    )
else:
    api_start_scan = app.route("/api/scan", methods=["POST"])(_scan_route)


@app.route("/api/status/<scan_id>")
def api_status(scan_id):
    """Poll scan progress and log stream."""
    sess = get_session(scan_id)
    if not sess:
        return jsonify({"error": "Session not found or expired"}), 404
    _verify_ownership(sess)
    return jsonify(sess.to_status_dict())


@app.route("/api/results/<scan_id>")
def api_results(scan_id):
    """Return full scan results JSON (findings already redacted + paths relativized)."""
    sess = get_session(scan_id)
    if not sess:
        return jsonify({"error": "Session not found or expired"}), 404
    _verify_ownership(sess)
    if sess.status not in ("complete", "cancelled"):
        return jsonify({"error": "Scan not complete yet"}), 400
    return jsonify(sess.results)


@app.route("/api/report/<scan_id>")
def api_download_html(scan_id):
    """Generate and stream the HTML report for download."""
    sess = get_session(scan_id)
    if not sess or sess.status != "complete":
        abort(404)
    _verify_ownership(sess)
    from reporters.html_reporter import HTMLReporter

    # M-12/L-20 fix: use clean display target (no temp dir path)
    display_target = (
        sess.results.get("scan_target") or
        Path(sess.target_path).name
    )
    html = HTMLReporter(sess.results, display_target).generate()
    return send_file(
        io.BytesIO(html.encode("utf-8")),
        mimetype="text/html",
        as_attachment=True,
        download_name="stackguard_report.html",
    )


@app.route("/api/report-json/<scan_id>")
def api_download_json(scan_id):
    """Stream the JSON results for download."""
    sess = get_session(scan_id)
    if not sess or sess.status != "complete":
        abort(404)
    _verify_ownership(sess)
    data = json.dumps(sess.results, indent=2, default=str).encode("utf-8")
    return send_file(
        io.BytesIO(data),
        mimetype="application/json",
        as_attachment=True,
        download_name="stackguard_results.json",
    )


@app.route("/api/cancel/<scan_id>", methods=["POST"])
def api_cancel(scan_id):
    """L-22 fix: Request cancellation of a running scan."""
    _verify_csrf()
    sess = get_session(scan_id)
    if not sess:
        return jsonify({"error": "Session not found"}), 404
    _verify_ownership(sess)
    sess.cancel_event.set()
    return jsonify({"status": "cancellation_requested"})


@app.route("/api/cleanup/<scan_id>", methods=["POST"])
def api_cleanup(scan_id):
    """Explicitly delete a scan session and its temp files."""
    _verify_csrf()
    sess = get_session(scan_id)
    if sess:
        _verify_ownership(sess)
    cleanup_session(scan_id)
    return jsonify({"ok": True})


# ══════════════════════════════════════════════════════════════════════════════
#  VALIDATION HELPERS
# ══════════════════════════════════════════════════════════════════════════════

def _validate_local_path(raw: str) -> Path:
    """
    H-5 fix: Resolve and validate a local path.
    Restricts scanning to safe directories — blocks /etc/, /root/, /proc/, etc.
    """
    p = Path(raw).expanduser().resolve()
    if not p.exists():
        raise ValueError(f"Path does not exist: {raw}")
    # Allowlist check: path must be under one of the approved roots
    allowed = [r for r in ALLOWED_SCAN_ROOTS if r.exists()]
    if not any(
        str(p) == str(root) or str(p).startswith(str(root) + os.sep)
        for root in allowed
    ):
        raise PermissionError(
            "Path is outside allowed scan directories. "
            "Allowed roots: home directory, /tmp, /opt, /srv, /var/www"
        )
    return p


# ══════════════════════════════════════════════════════════════════════════════
#  FILE UPLOAD HANDLER
# ══════════════════════════════════════════════════════════════════════════════

def _handle_uploads(files, base_dir: Path) -> str:
    """
    Process uploaded files into base_dir and return the scan target path.
    Supports: single .zip, multiple individual files.
    Defences: zip-slip check, post-extraction symlink rejection, magic-byte validation.
    """
    extract_dir = base_dir / "project"
    extract_dir.mkdir(parents=True)

    for f in files:
        if not f or not f.filename:
            continue

        safe_name = Path(f.filename).name  # strip directory components
        if not safe_name:
            continue

        dest = base_dir / safe_name
        f.save(str(dest))

        if safe_name.lower().endswith(".zip"):
            _check_zip_magic(dest)           # L-18: reject non-ZIP files
            _safe_extract_zip(dest, extract_dir)
            dest.unlink()                    # discard zip immediately
        else:
            dest.rename(extract_dir / safe_name)

    if not any(extract_dir.iterdir()):
        raise ValueError("No usable files found in upload")

    return str(extract_dir)


def _check_zip_magic(zip_path: Path) -> None:
    """L-18 fix: Reject files that don't start with the ZIP magic bytes PK\\x03\\x04."""
    with open(zip_path, "rb") as fh:
        header = fh.read(4)
    if header[:4] != _ZIP_MAGIC:
        raise ValueError(
            "Uploaded file is not a valid ZIP archive. "
            "Only .zip files are accepted."
        )


def _safe_extract_zip(zip_path: Path, extract_to: Path) -> None:
    """
    C-2 fix: Extract zip with zip-slip prevention AND post-extraction symlink rejection.
    The zip-slip check alone is insufficient — symlinks bypass it because
    Path.resolve() runs before the symlink is written to disk.
    This function also walks the extracted tree and rejects any symlinks found.
    """
    extract_to.mkdir(parents=True, exist_ok=True)
    canonical_dest = str(extract_to.resolve())

    with zipfile.ZipFile(zip_path, "r") as zf:
        if len(zf.namelist()) > 20_000:
            raise ValueError("Zip contains too many files (>20,000). Aborting.")
        for member in zf.namelist():
            member_path = (extract_to / member).resolve()
            if (
                not str(member_path).startswith(canonical_dest + os.sep)
                and str(member_path) != canonical_dest
            ):
                raise ValueError(f"Zip-slip detected in member: {member}")
            zf.extract(member, extract_to)

    # Post-extraction symlink scan — catches symlinks that slipped past resolve()
    for root, dirs, files in os.walk(extract_to):
        for name in dirs + files:
            full_path = os.path.join(root, name)
            if os.path.islink(full_path):
                raise ValueError(
                    f"ZIP contained a symbolic link ({name}). "
                    "Symbolic links in uploaded archives are not permitted."
                )


# ══════════════════════════════════════════════════════════════════════════════
#  SESSION AUTO-CLEANUP (30-minute TTL)
# ══════════════════════════════════════════════════════════════════════════════

_SESSION_TTL = 30 * 60  # seconds


def _auto_cleanup_loop():
    from web_utils.scan_runner import _sessions, _sessions_lock  # noqa: PLC0415

    while True:
        time.sleep(60)
        now = time.time()
        expired = []
        with _sessions_lock:
            for sid, sess in _sessions.items():
                if now - sess.created_at > _SESSION_TTL:
                    expired.append(sid)
        for sid in expired:
            cleanup_session(sid)


threading.Thread(target=_auto_cleanup_loop, daemon=True, name="sg-cleanup").start()


# ══════════════════════════════════════════════════════════════════════════════
#  ENTRY POINT
# ══════════════════════════════════════════════════════════════════════════════

if __name__ == "__main__":
    print()
    print("  ╔══════════════════════════════════════════════╗")
    print("  ║  StackGuard Web GUI  v1.2.0  (hardened)      ║")
    print("  ║  http://127.0.0.1:5000                        ║")
    print("  ║  Bound to localhost — not network-accessible  ║")
    print("  ║  Press Ctrl+C to stop                         ║")
    print("  ╚══════════════════════════════════════════════╝")
    print()
    app.run(host="127.0.0.1", port=5000, debug=False, threaded=True)
