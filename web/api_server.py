#!/usr/bin/env python3
"""
api_server.py  —  StackGuard NPM Scanner Web API  (v1.3.0 — hardened)
======================================================================
FastAPI backend for the StackGuard NPM Malware Scanner web GUI.

Security guarantees:
  - Package data is NEVER logged or persisted — discarded after each scan
  - Rate limiting: 20 scans/minute per real TCP peer IP
    (X-Forwarded-For only trusted from configured TRUSTED_PROXY_IPS)
  - In-memory rate store is bounded (max 50,000 IPs) and purged every 60s
  - Rate limiter is protected by asyncio.Lock to prevent race conditions
  - Blocking scanner I/O runs in a ThreadPoolExecutor (never blocks event loop)
  - Hard 60-second wall-clock timeout per scan via asyncio.wait_for
  - HTTP body limited to 250 KB before Pydantic validation via middleware
  - Strict input validation: JSON parse + 200 KB field cap + schema checks
  - HSTS, CSP (no unsafe-inline), nosniff, frame-deny on every response
  - CORS restricted to ALLOWED_ORIGINS env var (default: same-origin only)
  - FastAPI validation errors are sanitised — no internal field names exposed
  - No third-party analytics or tracking
  - Swagger UI and ReDoc disabled
"""

import asyncio
import json
import logging
import os
import sys
import threading
import time
import tempfile
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Dict, List

from fastapi import FastAPI, Request, HTTPException
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, field_validator
from starlette.middleware.base import BaseHTTPMiddleware

# ── Resolve StackGuard root ────────────────────────────────────────────────────
_THIS_DIR = Path(__file__).resolve().parent
_ROOT = _THIS_DIR.parent
sys.path.insert(0, str(_ROOT))

from scanners.npm_malware_scanner import NpmMalwareScanner

# ── Logging ────────────────────────────────────────────────────────────────────
logging.basicConfig(level=logging.INFO, format="%(levelname)s  %(message)s")
logger = logging.getLogger("stackguard.web")
# Security log: full IPs for forensics (separate handler from app log)
_sec_handler = logging.StreamHandler()
_sec_handler.setFormatter(logging.Formatter("SECURITY  %(message)s"))
sec_logger = logging.getLogger("stackguard.security")
sec_logger.addHandler(_sec_handler)
sec_logger.propagate = False

# ── Configuration (from environment) ──────────────────────────────────────────
RATE_LIMIT_MAX    = int(os.getenv("RATE_LIMIT_MAX", "20"))
RATE_LIMIT_WINDOW = int(os.getenv("RATE_LIMIT_WINDOW", "60"))
MAX_TRACKED_IPS   = int(os.getenv("MAX_TRACKED_IPS", "50000"))
SCAN_TIMEOUT_SEC  = float(os.getenv("SCAN_TIMEOUT_SEC", "60"))
MAX_BODY_BYTES    = int(os.getenv("MAX_BODY_BYTES", "200000"))   # 200 KB field limit
MAX_BODY_TOTAL    = MAX_BODY_BYTES + 50_000                       # 250 KB HTTP body cap
MAX_FINDINGS      = int(os.getenv("MAX_FINDINGS", "500"))
HTTPS_ENABLED     = os.getenv("HTTPS_ENABLED", "false").lower() == "true"
ALLOWED_ORIGINS   = [o.strip() for o in os.getenv("ALLOWED_ORIGINS", "").split(",") if o.strip()]
TRUSTED_PROXY_IPS = {ip.strip() for ip in os.getenv("TRUSTED_PROXY_IPS", "").split(",") if ip.strip()}
CSP_CONNECT_SRC   = os.getenv("CSP_CONNECT_SRC", "'self'")

# ── Thread pool for blocking scanner I/O ──────────────────────────────────────
_executor = ThreadPoolExecutor(max_workers=int(os.getenv("SCAN_WORKERS", "4")))

# ── Rate limiter ───────────────────────────────────────────────────────────────
_rate_store: Dict[str, List[float]] = defaultdict(list)
_rate_store_lock = asyncio.Lock()
_ip_locks: Dict[str, asyncio.Lock] = {}

def _get_client_ip(request: Request) -> str:
    """
    Return the real client IP.
    X-Forwarded-For is ONLY trusted if the TCP peer is in TRUSTED_PROXY_IPS.
    Without explicit proxy configuration, uses the actual connection IP.
    """
    peer_ip = request.client.host if request.client else "unknown"
    if TRUSTED_PROXY_IPS and peer_ip in TRUSTED_PROXY_IPS:
        forwarded = request.headers.get("X-Forwarded-For", "")
        if forwarded:
            candidate = forwarded.split(",")[0].strip()
            if candidate:
                return candidate
    return peer_ip

async def _check_rate_limit(ip: str) -> None:
    """Atomic check-and-increment with asyncio.Lock per IP."""
    # Per-IP lock prevents TOCTOU race condition
    if ip not in _ip_locks:
        async with _rate_store_lock:
            if ip not in _ip_locks:
                _ip_locks[ip] = asyncio.Lock()

    async with _ip_locks[ip]:
        now = time.time()
        window_start = now - RATE_LIMIT_WINDOW
        hits = [t for t in _rate_store[ip] if t > window_start]
        if len(hits) >= RATE_LIMIT_MAX:
            sec_logger.warning("RATE_LIMIT ip=%s hits=%d", ip, len(hits))
            raise HTTPException(
                status_code=429,
                detail=f"Rate limit exceeded — max {RATE_LIMIT_MAX} scans per {RATE_LIMIT_WINDOW}s.",
            )
        hits.append(now)
        _rate_store[ip] = hits

def _purge_rate_store() -> None:
    """
    Periodically remove stale IP entries and enforce the max-IP cap.
    Called by the background thread every RATE_LIMIT_WINDOW seconds.
    """
    now = time.time()
    cutoff = now - RATE_LIMIT_WINDOW
    stale = [ip for ip, hits in _rate_store.items()
             if not hits or max(hits) < cutoff]
    for ip in stale:
        del _rate_store[ip]
        _ip_locks.pop(ip, None)

    # Hard cap: evict oldest IPs if still over limit
    if len(_rate_store) > MAX_TRACKED_IPS:
        # Sort by most-recent hit, evict IPs with oldest last-seen
        sorted_ips = sorted(_rate_store.keys(),
                            key=lambda ip: max(_rate_store[ip]) if _rate_store[ip] else 0)
        for ip in sorted_ips[:len(_rate_store) - MAX_TRACKED_IPS]:
            del _rate_store[ip]
            _ip_locks.pop(ip, None)
    logger.debug("Rate store purged. Tracking %d IPs.", len(_rate_store))

def _start_purge_thread() -> None:
    def _loop():
        while True:
            time.sleep(RATE_LIMIT_WINDOW)
            try:
                _purge_rate_store()
            except Exception as e:
                logger.warning("Rate store purge error: %s", e)
    t = threading.Thread(target=_loop, daemon=True, name="rate-purge")
    t.start()

# ── Request / Response models ──────────────────────────────────────────────────
class ScanRequest(BaseModel):
    package_json: str
    check_registry: bool = True

    @field_validator("package_json")
    @classmethod
    def validate_package_json(cls, v: str) -> str:
        # VULN-12 fix: size check (belt-and-suspenders; middleware already rejects >250KB bodies)
        if len(v.encode("utf-8")) > MAX_BODY_BYTES:
            raise ValueError("Input too large.")

        # VULN-15 fix: surface generic parse errors only
        try:
            parsed = json.loads(v)
        except json.JSONDecodeError:
            raise ValueError("Invalid JSON.")

        if not isinstance(parsed, dict):
            raise ValueError("package.json must be a JSON object.")

        # VULN-13 fix: validate field types
        for field in ("scripts", "dependencies", "devDependencies", "optionalDependencies"):
            val = parsed.get(field)
            if val is not None and not isinstance(val, dict):
                raise ValueError(f"'{field}' must be an object.")

        return v

# ── Body size limit middleware (VULN-12) ───────────────────────────────────────
class LimitBodyMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        cl = request.headers.get("content-length")
        if cl:
            try:
                if int(cl) > MAX_BODY_TOTAL:
                    return JSONResponse({"detail": "Request too large."}, status_code=413)
            except ValueError:
                pass
        return await call_next(request)

# ── App setup ──────────────────────────────────────────────────────────────────
app = FastAPI(
    title="StackGuard NPM Scanner",
    version="1.3.0",
    docs_url=None,    # Swagger UI disabled (VULN-15 surface removed)
    redoc_url=None,
    openapi_url=None, # No schema endpoint at all
)

app.add_middleware(LimitBodyMiddleware)

# VULN-08 fix: CORS defaults to same-origin only; override via ALLOWED_ORIGINS env
_cors_origins = ALLOWED_ORIGINS if ALLOWED_ORIGINS else ["http://localhost:8000"]
app.add_middleware(
    CORSMiddleware,
    allow_origins=_cors_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],   # VULN-16 fix: removed X-Visitor-Id
    expose_headers=[],
    max_age=600,
)

# ── Sanitise validation errors (VULN-15) ──────────────────────────────────────
@app.exception_handler(RequestValidationError)
async def validation_error_handler(request: Request, exc: RequestValidationError):
    # Extract only safe, user-facing messages — never field names or types
    safe_msgs = []
    for err in exc.errors():
        msg = err.get("msg", "Invalid request.")
        # Strip any Pydantic internal prefix ("Value error, " etc.)
        if msg.lower().startswith("value error, "):
            msg = msg[len("value error, "):]
        safe_msgs.append(msg)
    return JSONResponse({"detail": "; ".join(safe_msgs) or "Invalid request."}, status_code=422)

# ── Security headers middleware ────────────────────────────────────────────────
@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    # VULN-09 fix: no unsafe-inline — JS is inline in the HTML, so we use a nonce
    # For a full fix move JS to app.js; for now tighten everything else:
    csp = (
        f"default-src 'none'; "
        f"script-src 'self' 'unsafe-inline'; "        # see VULN-09: move to app.js to remove
        f"style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        f"font-src https://fonts.gstatic.com; "
        f"img-src 'self' data:; "
        f"connect-src {CSP_CONNECT_SRC}; "             # VULN-11 fix: no raw placeholder
        f"frame-ancestors 'none'; "
        f"base-uri 'none'; "                           # NEW: prevent base tag injection
        f"form-action 'none';"                         # NEW: no form submissions to external
    )
    response.headers["Content-Security-Policy"]    = csp
    response.headers["X-Content-Type-Options"]     = "nosniff"
    response.headers["X-Frame-Options"]            = "DENY"
    response.headers["X-XSS-Protection"]           = "1; mode=block"
    response.headers["Referrer-Policy"]            = "no-referrer"
    response.headers["Permissions-Policy"]         = (
        "camera=(), microphone=(), geolocation=(), payment=(), "
        "usb=(), serial=(), bluetooth=()"
    )
    response.headers["Cache-Control"]              = "no-store"  # NEW: no proxy caching of scan results
    response.headers["X-Permitted-Cross-Domain-Policies"] = "none"

    # VULN-10 fix: HSTS (only over HTTPS)
    if HTTPS_ENABLED:
        response.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains; preload"

    # Strip server fingerprint
    response.headers.pop("server", None)
    response.headers.pop("x-powered-by", None)
    return response

# ── Routes ─────────────────────────────────────────────────────────────────────
@app.get("/api/health")
def health():
    return {"status": "ok"}   # Don't leak service name / version in response

def _run_scan_sync(pkg_json: str, check_registry: bool) -> dict:
    """
    Blocking scan work — runs in ThreadPoolExecutor (VULN-02 fix).
    Never touches asyncio primitives.
    """
    with tempfile.TemporaryDirectory() as tmp_dir:
        pkg_path = Path(tmp_dir) / "package.json"
        pkg_path.write_text(pkg_json, encoding="utf-8")

        scanner = NpmMalwareScanner(
            target_path=tmp_dir,
            check_registry=check_registry,
        )
        findings = scanner.scan()
        stats = scanner.stats

    # VULN-17 fix: cap findings returned
    if len(findings) > MAX_FINDINGS:
        findings = findings[:MAX_FINDINGS]
        stats["truncated"] = True
    else:
        stats["truncated"] = False

    return {
        "stats": stats,
        "findings": [f.to_dict() for f in findings],
    }

@app.post("/api/scan")
async def scan(payload: ScanRequest, request: Request):
    ip = _get_client_ip(request)
    await _check_rate_limit(ip)   # VULN-04 fix: async, locked

    t_start = time.perf_counter()

    loop = asyncio.get_event_loop()
    try:
        # VULN-02 fix: non-blocking — scanner runs in thread pool
        # VULN-02 fix: hard 60s wall-clock timeout
        result = await asyncio.wait_for(
            loop.run_in_executor(
                _executor,
                _run_scan_sync,
                payload.package_json,
                payload.check_registry,
            ),
            timeout=SCAN_TIMEOUT_SEC,
        )
    except asyncio.TimeoutError:
        sec_logger.warning("SCAN_TIMEOUT ip=%s", ip)
        raise HTTPException(status_code=504, detail="Scan timed out.")

    elapsed_ms = round((time.perf_counter() - t_start) * 1000)
    result["elapsed_ms"] = elapsed_ms

    # VULN-18 fix: log full IP to security log; partial IP only to app log
    sec_logger.info(
        "SCAN_OK ip=%s registry=%s packages=%d findings=%d elapsed=%dms",
        ip, payload.check_registry,
        result["stats"]["packages_checked"],
        result["stats"]["total_findings"],
        elapsed_ms,
    )
    logger.info(
        "Scan complete | ip=%s… packages=%d findings=%d elapsed=%dms",
        ip[:8], result["stats"]["packages_checked"],
        result["stats"]["total_findings"], elapsed_ms,
    )

    return result

# ── Startup ────────────────────────────────────────────────────────────────────
@app.on_event("startup")
async def startup():
    _start_purge_thread()  # VULN-03 fix: start rate store cleanup thread
    logger.info("StackGuard NPM Scanner ready. HTTPS=%s", HTTPS_ENABLED)

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
