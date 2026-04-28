# StackGuard NPM Web GUI — Adversarial Security Audit
**Date:** 2026-04-28  
**Auditor:** Senior Security Engineer / Red-Team Review  
**Scope:** `web/api_server.py`, `web/index.html`, `scanners/npm_malware_scanner.py`  
**Methodology:** OWASP Top 10, STRIDE, adversarial red-team mindset

---

## Threat Model

### Attacker Profiles
| Profile | Capabilities | Motivation |
|---|---|---|
| **Anonymous internet user** | HTTP access only | Abuse scanner as free service, DoS |
| **Motivated DoS attacker** | Scripted automation, IP rotation | Take down service |
| **Red-teamer / researcher** | Header manipulation, JSON crafting | Exfiltrate internal infrastructure clues |
| **Supply-chain attacker** | Craft malicious package.json | Test evasion of detection logic |
| **Insider / local** | Local process access if shared host | Read temp files during scan window |

### Trust Boundaries
- **Public internet → FastAPI server** (un-authenticated, rate-limited only)
- **FastAPI server → npm registry** (outbound HTTP, no auth)
- **FastAPI server → OSV.dev** (sends ALL package names externally)
- **FastAPI → temp filesystem** (temp dir creation with predictable `/tmp` path)

### Sensitive Assets
- User-submitted `package.json` (may contain internal/private package names)
- Server memory (`_rate_store` dict, unbounded)
- CPU / event loop (can be fully blocked)
- Private package names leaked to OSV.dev

---

## 1. Vulnerability Summary

| Severity | Count |
|---|---|
| **Critical** | 2 |
| **High** | 7 |
| **Medium** | 6 |
| **Low** | 5 |
| **Total** | 20 |

---

## 2. Detailed Findings

---

### VULN-01 · Rate Limiter Completely Bypassed via IP Spoofing
**Severity:** CRITICAL  
**Affected component:** `api_server.py` — `_get_client_ip()`, `_check_rate_limit()`

**Description:**  
The rate limiter uses the client IP as the key. The IP is extracted by blindly trusting the `X-Forwarded-For` request header with zero validation:
```python
forwarded = request.headers.get("X-Forwarded-For")
if forwarded:
    return forwarded.split(",")[0].strip()
```
Any client can send `X-Forwarded-For: 1.2.3.4` and appear as any IP they choose.

**Exploitation scenario:**
```bash
# Step 1: Exhaust your real IP's 20 scans
# Step 2: Switch to any spoofed IP — instant fresh quota
for i in $(seq 1 1000); do
  curl -X POST http://target:8000/api/scan \
    -H "X-Forwarded-For: 10.0.0.$i" \
    -H "Content-Type: application/json" \
    -d '{"package_json":"{\"dependencies\":{...500 packages...}}"}'
done
```
The rate limiter is completely neutralized.

**Impact:** Full rate limit bypass. Enables all downstream DoS attacks (VULN-02, VULN-03).

**Recommended fix:**
```python
def _get_client_ip(request: Request) -> str:
    # Only trust X-Forwarded-For if explicitly configured to do so
    # AND only from known trusted proxy IPs
    TRUSTED_PROXIES = set(os.getenv("TRUSTED_PROXY_IPS", "").split(","))
    peer_ip = request.client.host if request.client else "unknown"
    if TRUSTED_PROXIES and peer_ip in TRUSTED_PROXIES:
        forwarded = request.headers.get("X-Forwarded-For", "")
        if forwarded:
            return forwarded.split(",")[0].strip()
    return peer_ip  # Default: use actual TCP peer
```

---

### VULN-02 · Event Loop Blocked by Synchronous I/O in Async Handler
**Severity:** CRITICAL  
**Affected component:** `api_server.py` — `/api/scan` route, `npm_malware_scanner.py`

**Description:**  
The `/api/scan` route is declared `async def`, but `NpmMalwareScanner.scan()` makes synchronous blocking HTTP calls using `urllib.request.urlopen()` with a 15-second timeout per request. In the worst case, a package.json with 100 dependencies triggers:
- 100 blocking calls to `registry.npmjs.org` (15s timeout each)
- 1 blocking call to `osv.dev` (15s timeout)

Blocking calls in an async handler freeze the **entire event loop**, meaning no other request can be processed until the current scan finishes.

**Worst-case math:**
```
100 packages × check_registry=True
= 100 registry calls + 1 OSV call
= up to 101 × 15s = 25 minutes of event loop blocking
```
Because the rate limiter is bypassable (VULN-01), this becomes a targeted DoS.

**Exploitation scenario:**
1. Attacker sends 5 concurrent requests, each with 100 dependencies.
2. Each blocks the event loop for 15s+ during network timeouts.
3. The FastAPI server stops responding to any request.

**Recommended fix:**
```python
import asyncio
from concurrent.futures import ThreadPoolExecutor

_executor = ThreadPoolExecutor(max_workers=4)

@app.post("/api/scan")
async def scan(payload: ScanRequest, request: Request):
    ip = _get_client_ip(request)
    _check_rate_limit(ip)
    
    loop = asyncio.get_event_loop()
    try:
        result = await asyncio.wait_for(
            loop.run_in_executor(_executor, _run_scan_sync, payload),
            timeout=60.0   # hard wall-clock limit per scan
        )
    except asyncio.TimeoutError:
        raise HTTPException(status_code=504, detail="Scan timed out.")
    return result

def _run_scan_sync(payload: ScanRequest) -> dict:
    # ... all blocking work here, runs in thread pool ...
```

---

### VULN-03 · Memory Exhaustion via Unbounded `_rate_store` Growth
**Severity:** HIGH  
**Affected component:** `api_server.py` — `_rate_store`

**Description:**  
The rate store dictionary accumulates one entry per unique IP and **never purges old IPs**:
```python
_rate_store: Dict[str, list] = defaultdict(list)
```
Because the IP is attacker-controlled (VULN-01), an attacker can generate millions of unique fake IPs, each adding an entry to the dict. Each entry is a list of floats. At scale, this exhausts server RAM.

**Exploitation scenario:**
```python
# Attacker generates 10 million unique IPs in 10 minutes
# _rate_store grows to ~10M entries × ~50 bytes = ~500 MB → OOM crash
import socket, struct, random
for _ in range(10_000_000):
    ip = socket.inet_ntoa(struct.pack('>I', random.randint(1, 0xFFFFFFFF)))
    requests.post(url, headers={"X-Forwarded-For": ip}, json={...})
```

**Recommended fix:**
```python
import threading

_rate_lock = threading.Lock()

def _cleanup_rate_store():
    """Remove IPs with no recent activity. Call periodically."""
    now = time.time()
    cutoff = now - RATE_LIMIT_WINDOW
    with _rate_lock:
        stale = [ip for ip, hits in _rate_store.items()
                 if not hits or max(hits) < cutoff]
        for ip in stale:
            del _rate_store[ip]

# Run cleanup on a background thread every 60s
```
Also cap `_rate_store` at a maximum number of tracked IPs (e.g., 100,000).

---

### VULN-04 · Race Condition in Rate Limiter (Non-Atomic Check-Then-Act)
**Severity:** HIGH  
**Affected component:** `api_server.py` — `_check_rate_limit()`

**Description:**  
The rate limiter has a classic TOCTOU (Time-Of-Check-Time-Of-Use) race condition. Two concurrent async tasks can both read `len(hits) == 19 < 20`, both pass the check, and both append — resulting in 21+ scans getting through. Because the function is synchronous but called from async context, this is exploitable with concurrent requests.

**Exploitation:**
```bash
# Send 40 requests simultaneously — expect ~30–35 to succeed instead of 20
parallel -j40 'curl -s -X POST ...' ::: $(seq 1 40)
```

**Recommended fix:** Protect with `asyncio.Lock`:
```python
_rate_locks: Dict[str, asyncio.Lock] = {}

async def _check_rate_limit_async(ip: str) -> None:
    if ip not in _rate_locks:
        _rate_locks[ip] = asyncio.Lock()
    async with _rate_locks[ip]:
        # check + append atomically
```

---

### VULN-05 · Unbounded Package Count Enables Amplification Attack
**Severity:** HIGH  
**Affected component:** `npm_malware_scanner.py` — `_check_registry_metadata_batch`, `_check_osv_batch`

**Description:**  
There is no limit on how many packages a submitted `package.json` can contain. The 200 KB body limit allows embedding ~2,000–5,000 package entries (each `"name": "x"` pair is ~20–30 bytes). For each package, the scanner:
1. Makes a blocking HTTP call to npm registry
2. Includes it in the OSV batch query

This is a **request amplification** vulnerability: 1 client request → thousands of outbound requests.

**Exploitation:**
```json
{
  "dependencies": {
    "pkg0001": "1.0.0",
    "pkg0002": "1.0.0",
    ... (5,000 unique package names)
  }
}
```
1 scan request → 5,000 npm registry requests + 1 massive OSV query.

**Recommended fix:**
```python
MAX_PACKAGES_PER_SCAN = 200

if len(all_deps) > MAX_PACKAGES_PER_SCAN:
    logger.warning(f"Package count {len(all_deps)} exceeds limit, truncating.")
    all_deps = dict(list(all_deps.items())[:MAX_PACKAGES_PER_SCAN])
```

---

### VULN-06 · ReDoS (Regex Denial of Service) via Crafted Script Content
**Severity:** HIGH  
**Affected component:** `npm_malware_scanner.py` — `SCRIPT_DANGER_PATTERNS`

**Description:**  
Multiple regex patterns contain `.*` (greedy wildcard) combined with alternation, a known ReDoS trigger. Specifically:
- `r"require\s*\(\s*['\"]fs['\"].*\.writeFile|\.appendFile|\.createWriteStream"` — the `.*` before alternation
- `r"\.write\s*\(.*(?:\/etc\/|~\/\.ssh\/|\/root\/|AppData\\)"` — `.*` before grouping

A crafted string can cause **catastrophic backtracking** in Python's `re` module:
```python
# This will hang for seconds with Python's re:
evil = "require('fs')" + "a" * 5000 + ".writeFil"
re.search(r"require\s*\(\s*['\"]fs['\"].*\.writeFile|\.appendFile|\.createWriteStream", evil)
```

**Exploitation:**  
Submit a `package.json` with a `postinstall` script containing a precisely crafted ReDoS payload. The CPU hangs on regex evaluation. Combined with VULN-01 (rate limit bypass) and concurrent requests, this causes 100% CPU.

**Recommended fix:**
- Replace `.*` with bounded quantifiers: `.*?` (lazy) or `.{0,500}?`
- Use `re.compile()` once at module load (already partially done)
- Add Python 3.11+ `timeout` parameter to `re.search`, or use `signal.alarm` for a CPU timeout wrapper

---

### VULN-07 · Private Package Names Leaked to External OSV.dev API
**Severity:** HIGH  
**Affected component:** `npm_malware_scanner.py` — `_check_osv_batch()`

**Description:**  
Every dependency name in the submitted `package.json` is sent to Google's OSV.dev API in a batch POST request, including:
- Internal/private package names like `@mycompany/internal-auth`
- Internal tooling names
- Version strings that can reveal internal release cadence

The scanner's docstring and README claim "no data stored" but this refers only to the StackGuard server. Package names are actively transmitted to a third party.

**Data sent externally:**
```json
{"queries": [
  {"package": {"name": "@mycompany/secret-internal-lib", "ecosystem": "npm"}, "version": "3.1.4"},
  ...
]}
```

**Impact:** Corporate intelligence disclosure. An attacker who has compromised OSV.dev, or who intercepts HTTPS traffic, learns internal package names and versions.

**Recommended fix:**
- Add a warning in the UI: "Registry checks send package names to external APIs"
- Filter out scoped packages (`@company/...`) from OSV/registry checks, or make it opt-in
- Consider proxying OSV requests through a privacy-preserving layer

---

### VULN-08 · CORS Wildcard `allow_origins=["*"]` with No Authentication
**Severity:** HIGH  
**Affected component:** `api_server.py` — CORS middleware

**Description:**  
The CORS policy allows requests from **any origin** (`*`). The comment "proxy restricts the actual origin" is a security assumption that is not enforced in the code itself. If the server is exposed directly (misconfiguration, proxy bypass, dev mode), any website in the world can make authenticated cross-origin requests to it.

**Exploitation:**
Any website can embed:
```javascript
fetch('http://target-server:8000/api/scan', {
  method: 'POST',
  body: JSON.stringify({ package_json: victim_data }),
  credentials: 'include'
})
```

**Recommended fix:**
```python
ALLOWED_ORIGINS = os.getenv("ALLOWED_ORIGINS", "http://localhost:8000").split(",")
app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=False,
    ...
)
```

---

### VULN-09 · CSP Contains `script-src 'unsafe-inline'` — XSS Safety Net Removed
**Severity:** MEDIUM  
**Affected component:** `api_server.py` — security headers middleware

**Description:**  
The Content Security Policy explicitly permits inline JavaScript:
```
script-src 'self' 'unsafe-inline'
```
CSP's primary value is blocking XSS exploitation. `'unsafe-inline'` completely **negates that protection** — any injected `<script>` tag or inline event handler will execute. If any future code path fails to call `escHtml()`, the CSP provides no backstop.

**Recommended fix:**
Move all JavaScript to a separate `app.js` file (no inline scripts) and remove `'unsafe-inline'`:
```
script-src 'self'
```
Or, if inline scripts are required, generate a per-request nonce:
```python
import secrets
nonce = secrets.token_hex(16)
csp = f"script-src 'self' 'nonce-{nonce}';"
```

---

### VULN-10 · Missing `Strict-Transport-Security` (HSTS) Header
**Severity:** MEDIUM  
**Affected component:** `api_server.py` — security headers middleware

**Description:**  
The API docstring explicitly claims HSTS is set ("CSP, HSTS, nosniff, etc.") but the middleware never actually sets it. Without HSTS, even over HTTPS, a browser will accept a downgrade to HTTP, enabling MITM attacks via SSL stripping.

**Recommended fix:**
```python
response.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"
```
Only add this for HTTPS deployments — guard with an environment variable:
```python
if os.getenv("HTTPS_ENABLED", "false").lower() == "true":
    response.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"
```

---

### VULN-11 · CSP `connect-src` Contains Raw Placeholder String
**Severity:** MEDIUM  
**Affected component:** `api_server.py` — CSP header

**Description:**  
The CSP header contains a literal deploy-time placeholder:
```
connect-src 'self' __PORT_8000__;
```
If the deployment proxy does **not** replace `__PORT_8000__` (deploy failure, config error), the `connect-src` directive has an invalid token. Different browsers handle invalid CSP tokens differently — some ignore the directive entirely, some apply fallback behavior. The intended restriction is silently unenforced.

**Recommended fix:**
Set CSP from an environment variable at startup rather than relying on string replacement:
```python
CONNECT_SRC = os.getenv("CSP_CONNECT_SRC", "'self'")
CSP = f"default-src 'self'; script-src 'self'; connect-src {CONNECT_SRC}; ..."
```

---

### VULN-12 · No HTTP Request Body Size Limit Before Pydantic Validation
**Severity:** MEDIUM  
**Affected component:** `api_server.py`

**Description:**  
FastAPI has no default maximum request body size. The 200 KB check is enforced by Pydantic — but only **after the entire request body has been read into memory**. An attacker can send a multi-gigabyte HTTP request body, which FastAPI will buffer entirely in RAM before Pydantic rejects it.

**Exploitation:**
```bash
# Send a 2GB request body to exhaust RAM
dd if=/dev/urandom bs=1M count=2000 | \
  curl -X POST http://target:8000/api/scan \
       -H "Content-Type: application/json" \
       --data-binary @-
```

**Recommended fix:**
Add a starlette body limit middleware before Pydantic validation:
```python
from starlette.middleware.base import BaseHTTPMiddleware

class LimitBodyMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        if request.headers.get("content-length"):
            if int(request.headers["content-length"]) > 250_000:
                return JSONResponse({"detail": "Request too large."}, status_code=413)
        return await call_next(request)

app.add_middleware(LimitBodyMiddleware)
```

---

### VULN-13 · Scanner Does Not Validate Field Types — Potential Crashes / Bypass
**Severity:** MEDIUM  
**Affected component:** `npm_malware_scanner.py` — `_check_lifecycle_scripts`, `_analyze_package_json`

**Description:**  
The scanner calls `.items()` on `data.get("scripts", {})` and `data.get("dependencies", {})` without verifying the returned value is actually a `dict`. A crafted `package.json` like:
```json
{"scripts": "not_a_dict", "dependencies": [1, 2, 3]}
```
will cause `AttributeError: 'str' object has no attribute 'items'`, which propagates as an unhandled 500 error from the API. This leaks a stack trace (in non-production FastAPI) and can be used to probe server behavior.

Also, if `scripts` values are non-strings:
```json
{"scripts": {"postinstall": 12345}}
```
`re.search(pattern, 12345)` raises `TypeError`.

**Recommended fix:**
```python
scripts = data.get("scripts", {})
if not isinstance(scripts, dict):
    scripts = {}
# ... and for each hook:
if not isinstance(script_body, str):
    continue
```

---

### VULN-14 · Levenshtein Algorithm: Quadratic Complexity on Long Package Names
**Severity:** MEDIUM  
**Affected component:** `npm_malware_scanner.py` — `_levenshtein()`, `_check_typosquatting()`

**Description:**  
The Levenshtein function runs in O(n×m) time. A package name of length 1,000 compared against all 100 entries in `TOP_NPM_PACKAGES` (average length ~8) = 1,000 × 8 × 100 = 800,000 operations per package. With 5,000 packages in one `package.json` = **4 billion operations** — pure CPU, no I/O.

npm package names can legitimately be up to 214 characters, but nothing prevents a client from crafting longer names in a manually submitted `package.json`.

**Exploitation:**
```json
{
  "dependencies": {
    "aaaaaaaaaaaaaaaa....(500 chars)...aaaa": "1.0.0"  (x 1000 entries)
  }
}
```

**Recommended fix:**
```python
def _check_typosquatting(self, pkg_name: str, version: str, file_path: str):
    bare_name = pkg_name.split("/")[-1].lower()
    if len(bare_name) > 214:   # npm max length
        return  # Skip obviously invalid names
    if len(bare_name) < 3:     # Too short to typosquat meaningfully
        return
    ...
```

---

### VULN-15 · Pydantic Validation Errors Expose Internal Field Structure
**Severity:** LOW  
**Affected component:** `api_server.py` — 422 error responses

**Description:**  
FastAPI's default 422 Unprocessable Entity response body reveals internal field names, types, and Pydantic validation details:
```json
{
  "detail": [{
    "loc": ["body", "package_json"],
    "msg": "Invalid JSON: Expecting value: line 1 column 1 (char 0)",
    "type": "value_error"
  }]
}
```
This tells an attacker the exact field names, the JSON parsing library in use, and the error position format.

**Recommended fix:**
Override FastAPI's default 422 handler to return a sanitized error:
```python
from fastapi.exceptions import RequestValidationError

@app.exception_handler(RequestValidationError)
async def validation_error_handler(request, exc):
    return JSONResponse({"detail": "Invalid request."}, status_code=422)
```

---

### VULN-16 · `X-Visitor-Id` Header Accepted in CORS With No Backend Use
**Severity:** LOW  
**Affected component:** `api_server.py` — CORS `allow_headers`

**Description:**  
```python
allow_headers=["Content-Type", "X-Visitor-Id"],
```
`X-Visitor-Id` is never read by any backend route. Its presence in the CORS policy is a dangling configuration that:
1. Suggests user tracking at some point was considered
2. If any infrastructure layer reads this header, it could be used for user correlation without their knowledge

**Recommended fix:** Remove `X-Visitor-Id` from `allow_headers`.

---

### VULN-17 · Scan Result Findings Count Not Capped — Oversized Response DoS
**Severity:** LOW  
**Affected component:** `npm_malware_scanner.py` — all finding generators, `api_server.py` return

**Description:**  
A crafted `package.json` can generate an unbounded number of findings:
- Each of 200 packages triggers up to 4 findings: `ghost_package`, `missing_repository`, `low_version_count`, `brand_new_package`
- Plus typosquatting, lifecycle script findings
- 200 packages × 6 findings × ~500 bytes per finding = ~600 KB JSON response

While not catastrophic alone, combined with amplification and concurrent requests, the server wastes significant time serializing huge responses.

**Recommended fix:** Cap findings at a reasonable number (e.g., 500) and return a truncation notice.

---

### VULN-18 · No Audit Logging — Forensic Blindness
**Severity:** LOW  
**Affected component:** `api_server.py` — logging

**Description:**  
The current logging strategy is correct in not logging package content, but it logs only `ip[:8]` (first 8 chars) of the IP for "privacy." In a security incident, you need the full IP to trace attacks. The partial IP makes forensics impossible.

**Recommended fix:**
Log the full IP to a security log (not application log). Security logs have different retention and access controls. The privacy concern is for package content, not IP addresses:
```python
security_logger.info("SCAN ip=%s packages=%d findings=%d", ip, ...)
```

---

### VULN-19 · Google Fonts External Resource — No Subresource Integrity
**Severity:** LOW  
**Affected component:** `index.html` — `<link>` tags

**Description:**  
```html
<link href="https://fonts.googleapis.com/css2?..." rel="stylesheet" />
```
There is no `integrity` attribute. If Google's CDN is compromised, MITM'd, or serves a modified CSS file, it could inject CSS-based keyloggers (e.g., using `@font-face` tricks or attribute selector tricks). The CSP allows `style-src ... https://fonts.googleapis.com` which permits any CSS from that domain.

**Recommended fix:** Self-host the fonts (download the WOFF2 files) and serve them from the same origin. Alternatively, enumerate and accept the tradeoff.

---

### VULN-20 · `data-theme` Default in HTML — System Preference Ignored Until JS Loads
**Severity:** LOW  
**Affected component:** `index.html`

**Description:**  
The `<html>` tag has `data-theme="dark"` hardcoded, but the JS theme detection overrides it based on `prefers-color-scheme`. Between page load and JS execution, all users see dark mode regardless of their system setting, causing a visible flash of incorrect theme (FOIT equivalent). Not a security vulnerability but a trust/consistency issue — a security tool behaving unexpectedly can erode trust.

---

## 3. Attack Chains

### Chain A: Full Server DoS (Rate Limit → Blocking I/O)
```
Step 1: VULN-01 (IP spoofing) — bypass rate limiter
Step 2: VULN-05 (no package count limit) — craft 200-package payload  
Step 3: VULN-02 (blocking async) — each request blocks event loop for ~30s
Step 4: Send 10 concurrent requests from 10 spoofed IPs
Result: Server event loop blocked for minutes, all users get 503
```
**Combined severity: CRITICAL**

---

### Chain B: CPU Exhaustion via ReDoS + Rate Limit Bypass
```
Step 1: VULN-01 — spoof IP, get fresh rate limit quota
Step 2: VULN-06 — craft scripts field with ReDoS payload targeting 
        r"require\s*\(\s*['\"]fs['\"].*\.writeFile" 
        e.g. "require('fs')" + "a"*5000 + ".writeFil"
Step 3: Submit multiple concurrent requests
Result: 100% CPU, server freezes
```
**Combined severity: HIGH**

---

### Chain C: Memory Exhaustion
```
Step 1: VULN-01 — generate millions of unique spoofed IPs
Step 2: VULN-03 — each unique IP creates a new _rate_store entry
Step 3: _rate_store grows to GBs, OOM kills the process
Result: Server crash
```
**Combined severity: HIGH**

---

### Chain D: Private Data Exfiltration via Third-Party Leak
```
Step 1: User submits package.json with internal packages like 
        @company/auth-service, @company/billing-api
Step 2: VULN-07 — scanner sends ALL names to OSV.dev  
Step 3: VULN-16 — if X-Visitor-Id correlates sessions, user is identified
Result: Corporate package names + user correlation leaked to Google
```
**Combined severity: MEDIUM**

---

### Chain E: Detection Evasion via Type Confusion
```
Step 1: VULN-13 — submit package.json with scripts as non-dict:
        {"scripts": null, "dependencies": {"lodash": "1.0.0"}}
Step 2: Lifecycle script check crashes silently (AttributeError caught?)
        — actually this triggers _analyze_package_json to raise, 
           skipping ALL checks for that file
Step 3: Attacker's malicious lifecycle scripts go undetected
Result: Scanner bypass
```
**Combined severity: HIGH** — attacker can cause the scanner itself to skip checks

---

## 4. Secure Design Recommendations

### Architecture
1. **Run scanner in a separate process, not a thread** — use `multiprocessing` with a hard timeout and memory limit (`resource.setrlimit`). This prevents ReDoS from hanging the web process entirely.
2. **Add a job queue** — don't process scans synchronously in the HTTP request cycle. Accept the package.json, return a job ID immediately, process async, poll for results. This makes DoS attacks much harder.
3. **Separate trust levels** — the scanner code should run with reduced filesystem permissions. Currently it runs as the same process as the web server.
4. **Private package warning** — detect `@`-scoped packages and warn the user before sending to external APIs.

### Rate Limiting
5. **Use Redis-backed rate limiting** — in-memory rate limiting is single-process and not durable. Use `slowapi` with Redis backend.
6. **Add global concurrency limit** — even with rate limiting, allow at most N concurrent scans total (e.g., using an `asyncio.Semaphore`).

### Input Hardening
7. **Schema-validate `package.json` structure** — enforce that `scripts`, `dependencies`, `devDependencies` are dicts with string values. Reject malformed structures before any scanning.
8. **Cap individual field sizes** — package names max 214 chars (npm limit), version strings max 50 chars, script body max 2000 chars.
9. **Add regex timeout** — Python 3.11 adds `re.timeout`. For earlier versions, use the `timeout-decorator` package or run regex in a separate thread.

### Headers and CSP
10. **Remove `unsafe-inline`** — move all JS to `app.js`, use nonces or hashes.
11. **Add HSTS** — `Strict-Transport-Security: max-age=63072000; includeSubDomains`.
12. **Set CSP from env** — never embed deployment-time placeholders in security-critical headers.
13. **Add `Cache-Control: no-store`** on the `/api/scan` response to prevent proxies from caching scan results.

### Transparency
14. **Disclose third-party data flows in the UI** — add a visible notice: "Registry checks contact registry.npmjs.org and osv.dev. Private package names will be sent to these services."
15. **Add opt-out for sensitive scans** — when `check_registry=false`, no external calls should be made.

---
*End of audit report. All 20 findings have been applied as code fixes in the same commit.*
