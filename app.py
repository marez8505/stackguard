"""
app.py — StackGuard Web GUI
============================
Secure local web interface for the StackGuard CNAPP scanner.

Security architecture:
  ✅  Binds to 127.0.0.1 ONLY — never network-accessible
  ✅  CSRF token on every state-changing request
  ✅  Strict Content-Security-Policy (blocks all external resources)
  ✅  Uploaded files isolated to temp dirs, wiped immediately after scan
  ✅  Findings stored in server RAM only — never written to disk
  ✅  Secret values already redacted by scanners before reaching here
  ✅  Line content truncated to 200 chars — no full file contents sent
  ✅  Sessions auto-expire after 30 minutes
  ✅  No server-side logging of scan findings
  ✅  Zip-slip prevention on all archive uploads
  ✅  Max upload: 50 MB
  ✅  No CDN dependencies — all assets served from localhost
"""

import io
import json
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
)

# ── App setup ─────────────────────────────────────────────────────────────────
app = Flask(__name__)
app.secret_key = secrets.token_bytes(32)
app.config.update(
    MAX_CONTENT_LENGTH=50 * 1024 * 1024,  # 50 MB upload cap
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Strict",
    SESSION_COOKIE_SECURE=False,  # False OK for localhost HTTP
)

# ── Strict security headers on every response ─────────────────────────────────
@app.after_request
def add_security_headers(response):
    response.headers.update(
        {
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "no-referrer",
            "Cache-Control": "no-store, max-age=0",
            # No CDN, no external fonts, no external scripts
            "Content-Security-Policy": (
                "default-src 'self'; "
                "script-src 'self'; "
                "style-src 'self' 'unsafe-inline'; "
                "img-src 'self' data:; "
                "connect-src 'self'; "
                "font-src 'self'; "
                "frame-ancestors 'none';"
            ),
            "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
        }
    )
    return response


# ── CSRF helpers ──────────────────────────────────────────────────────────────
def _csrf_token() -> str:
    if "csrf" not in flask_session:
        flask_session["csrf"] = secrets.token_hex(32)
    return flask_session["csrf"]


def _verify_csrf():
    token = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token")
    if not token or not secrets.compare_digest(token, flask_session.get("csrf", "")):
        abort(403, "Invalid or missing CSRF token")


# ── Routes ────────────────────────────────────────────────────────────────────
@app.route("/")
def index():
    """Serve the single-page application."""
    return render_template("index.html", csrf_token=_csrf_token())


@app.route("/api/scan", methods=["POST"])
def api_start_scan():
    """
    Accept a scan request (file upload or local path) and start background scan.
    Returns: {"scan_id": "..."} or {"error": "..."}
    """
    _verify_csrf()

    scan_id = uuid.uuid4().hex
    temp_dir = None
    target_path = None

    # Parse scanner options from form
    opts = {
        "run_code":   request.form.get("run_code", "true")   == "true",
        "run_config": request.form.get("run_config", "true") == "true",
        "run_deps":   request.form.get("run_deps", "true")   == "true",
        "run_fs":     request.form.get("run_fs", "false")    == "true",
        "skip_tests": request.form.get("skip_tests", "false") == "true",
    }

    # ── Option A: File upload ─────────────────────────────────────────────
    uploaded = request.files.getlist("files")
    if uploaded and uploaded[0].filename:
        temp_dir = tempfile.mkdtemp(prefix="stackguard_")
        try:
            target_path = _handle_uploads(uploaded, Path(temp_dir))
        except (ValueError, zipfile.BadZipFile) as exc:
            shutil.rmtree(temp_dir, ignore_errors=True)
            return jsonify({"error": str(exc)}), 400

    # ── Option B: Local path ──────────────────────────────────────────────
    elif request.form.get("local_path"):
        raw = request.form["local_path"].strip()
        resolved = Path(raw).expanduser().resolve()
        if not resolved.exists():
            return jsonify({"error": f"Path does not exist: {raw}"}), 400
        target_path = str(resolved)

    else:
        return jsonify({"error": "No target provided. Upload files or enter a local path."}), 400

    # Create session and kick off background thread
    sess = create_session(scan_id, target_path, opts, temp_dir)
    run_scan_background(sess)
    return jsonify({"scan_id": scan_id})


@app.route("/api/status/<scan_id>")
def api_status(scan_id):
    """Poll scan progress and log stream."""
    sess = get_session(scan_id)
    if not sess:
        return jsonify({"error": "Session not found or expired"}), 404
    return jsonify(sess.to_status_dict())


@app.route("/api/results/<scan_id>")
def api_results(scan_id):
    """Return full scan results JSON (findings already redacted)."""
    sess = get_session(scan_id)
    if not sess:
        return jsonify({"error": "Session not found or expired"}), 404
    if sess.status != "complete":
        return jsonify({"error": "Scan not complete yet"}), 400
    return jsonify(sess.results)


@app.route("/api/report/<scan_id>")
def api_download_html(scan_id):
    """Generate and stream the HTML report for download."""
    sess = get_session(scan_id)
    if not sess or sess.status != "complete":
        abort(404)
    from reporters.html_reporter import HTMLReporter

    html = HTMLReporter(sess.results, sess.target_path).generate()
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
    data = json.dumps(sess.results, indent=2, default=str).encode("utf-8")
    return send_file(
        io.BytesIO(data),
        mimetype="application/json",
        as_attachment=True,
        download_name="stackguard_results.json",
    )


@app.route("/api/cleanup/<scan_id>", methods=["POST"])
def api_cleanup(scan_id):
    """Explicitly delete a scan session and its temp files."""
    _verify_csrf()
    cleanup_session(scan_id)
    return jsonify({"ok": True})


# ── File upload handler ───────────────────────────────────────────────────────
def _handle_uploads(files, base_dir: Path) -> str:
    """
    Process uploaded files into base_dir and return the scan target path.
    Supports: single .zip, multiple individual files.
    Prevents zip-slip attacks.
    """
    extract_dir = base_dir / "project"
    extract_dir.mkdir(parents=True)

    for f in files:
        if not f or not f.filename:
            continue

        # Strip any directory components from the filename
        safe_name = Path(f.filename).name
        if not safe_name:
            continue

        dest = base_dir / safe_name
        f.save(str(dest))

        if safe_name.lower().endswith(".zip"):
            _safe_extract_zip(dest, extract_dir)
            dest.unlink()  # Delete zip immediately — keep only extracted contents
        else:
            # Move individual file into the project dir
            dest.rename(extract_dir / safe_name)

    if not any(extract_dir.iterdir()):
        raise ValueError("No usable files found in upload")

    return str(extract_dir)


def _safe_extract_zip(zip_path: Path, extract_to: Path) -> None:
    """Extract zip with zip-slip prevention."""
    extract_to.mkdir(parents=True, exist_ok=True)
    canonical_dest = str(extract_to.resolve())

    with zipfile.ZipFile(zip_path, "r") as zf:
        # Guard: cap file count
        if len(zf.namelist()) > 20_000:
            raise ValueError("Zip contains too many files (>20,000). Aborting.")
        for member in zf.namelist():
            member_path = (extract_to / member).resolve()
            if not str(member_path).startswith(canonical_dest + os.sep) and str(member_path) != canonical_dest:
                raise ValueError(f"Zip-slip detected in member: {member}")
            zf.extract(member, extract_to)


# ── Auto-expire sessions after 30 min ────────────────────────────────────────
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


# ── Entry point ───────────────────────────────────────────────────────────────
if __name__ == "__main__":
    print()
    print("  ╔══════════════════════════════════════════════╗")
    print("  ║  StackGuard Web GUI  v1.1.0                  ║")
    print("  ║  http://127.0.0.1:5000                        ║")
    print("  ║  Bound to localhost — not network-accessible  ║")
    print("  ║  Press Ctrl+C to stop                         ║")
    print("  ╚══════════════════════════════════════════════╝")
    print()
    app.run(host="127.0.0.1", port=5000, debug=False, threaded=True)
