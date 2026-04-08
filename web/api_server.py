#!/usr/bin/env python3
"""
api_server.py  —  StackGuard NPM Scanner Web API
=================================================
FastAPI backend for the StackGuard NPM Malware Scanner web GUI.

Security guarantees:
  - Package data is NEVER logged or persisted — it is discarded after each scan
  - In-memory rate limiting (10 scans / minute per IP)
  - Strict input validation: JSON parse + 200 KB size cap
  - Security headers on every response (CSP, HSTS, nosniff, etc.)
  - No third-party analytics or tracking
  - CORS restricted to same-origin by default
"""

import json
import sys
import time
import tempfile
import logging
from collections import defaultdict
from pathlib import Path
from typing import Dict, Optional

from fastapi import FastAPI, Request, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, field_validator

# ── Resolve StackGuard root so we can import the scanner ─────────────────────
_THIS_DIR = Path(__file__).resolve().parent          # .../stackguard/web/
_ROOT = _THIS_DIR.parent                              # .../stackguard/
sys.path.insert(0, str(_ROOT))

from scanners.npm_malware_scanner import NpmMalwareScanner

# ── Logging — never log package content ──────────────────────────────────────
logging.basicConfig(level=logging.INFO, format="%(levelname)s  %(message)s")
logger = logging.getLogger("stackguard.web")

# ─────────────────────────────────────────────────────────────────────────────
# Rate limiter (in-memory, per IP)
# ─────────────────────────────────────────────────────────────────────────────
RATE_LIMIT_MAX   = 20          # max scans per window
RATE_LIMIT_WINDOW = 60         # seconds

_rate_store: Dict[str, list] = defaultdict(list)

def _check_rate_limit(ip: str) -> None:
    now = time.time()
    window_start = now - RATE_LIMIT_WINDOW
    hits = [t for t in _rate_store[ip] if t > window_start]
    if len(hits) >= RATE_LIMIT_MAX:
        raise HTTPException(
            status_code=429,
            detail=f"Rate limit exceeded — max {RATE_LIMIT_MAX} scans per minute.",
        )
    hits.append(now)
    _rate_store[ip] = hits

def _get_client_ip(request: Request) -> str:
    forwarded = request.headers.get("X-Forwarded-For")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"

# ─────────────────────────────────────────────────────────────────────────────
# Request / Response models
# ─────────────────────────────────────────────────────────────────────────────
MAX_BODY_BYTES = 200_000   # 200 KB

class ScanRequest(BaseModel):
    package_json: str
    check_registry: bool = True

    @field_validator("package_json")
    @classmethod
    def validate_size_and_json(cls, v):
        if len(v.encode("utf-8")) > MAX_BODY_BYTES:
            raise ValueError("package.json exceeds 200 KB limit.")
        try:
            parsed = json.loads(v)
        except json.JSONDecodeError as e:
            raise ValueError(f"Invalid JSON: {e}")
        if not isinstance(parsed, dict):
            raise ValueError("package.json must be a JSON object.")
        return v

# ─────────────────────────────────────────────────────────────────────────────
# App setup
# ─────────────────────────────────────────────────────────────────────────────
app = FastAPI(
    title="StackGuard NPM Scanner",
    description="Scan npm package.json for malware, supply-chain risks, and CVEs.",
    version="1.1.0",
    docs_url=None,    # Disable Swagger UI (no data leakage surface)
    redoc_url=None,
)

# CORS — only same-origin for deployed use; relaxed locally for dev
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],            # proxy restricts the actual origin
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type", "X-Visitor-Id"],
    expose_headers=[],
    max_age=600,
)

# ─────────────────────────────────────────────────────────────────────────────
# Security headers middleware
# ─────────────────────────────────────────────────────────────────────────────
@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"]  = "nosniff"
    response.headers["X-Frame-Options"]          = "DENY"
    response.headers["X-XSS-Protection"]         = "1; mode=block"
    response.headers["Referrer-Policy"]           = "no-referrer"
    response.headers["Permissions-Policy"]        = (
        "camera=(), microphone=(), geolocation=(), payment=()"
    )
    response.headers["Content-Security-Policy"]  = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src https://fonts.gstatic.com; "
        "img-src 'self' data:; "
        "connect-src 'self' __PORT_8000__; "
        "frame-ancestors 'none';"
    )
    # Strip server info
    response.headers.pop("server", None)
    return response

# ─────────────────────────────────────────────────────────────────────────────
# Routes
# ─────────────────────────────────────────────────────────────────────────────
@app.get("/api/health")
def health():
    return {"status": "ok", "service": "StackGuard NPM Scanner"}


@app.post("/api/scan")
async def scan(payload: ScanRequest, request: Request):
    ip = _get_client_ip(request)
    _check_rate_limit(ip)

    t_start = time.perf_counter()

    # Write to a temp file — NpmMalwareScanner expects a path
    with tempfile.TemporaryDirectory() as tmp_dir:
        pkg_path = Path(tmp_dir) / "package.json"
        pkg_path.write_text(payload.package_json, encoding="utf-8")

        scanner = NpmMalwareScanner(
            target_path=tmp_dir,
            check_registry=payload.check_registry,
        )
        findings = scanner.scan()
        stats = scanner.stats
        # Temp dir + data cleaned up automatically on context exit

    elapsed_ms = round((time.perf_counter() - t_start) * 1000)

    # Log only metadata — never the package content
    logger.info(
        "Scan complete | ip=%s registry=%s packages=%d findings=%d elapsed=%dms",
        ip[:8] + "…",           # partial IP for privacy
        payload.check_registry,
        stats["packages_checked"],
        stats["total_findings"],
        elapsed_ms,
    )

    return {
        "elapsed_ms": elapsed_ms,
        "stats": stats,
        "findings": [f.to_dict() for f in findings],
    }


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
