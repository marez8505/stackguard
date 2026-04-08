# StackGuard — NPM Scanner Web GUI

A secure, browser-based interface for the StackGuard NPM Malware Scanner.

## Running Locally

```bash
# From the stackguard/ root directory
pip install fastapi uvicorn pydantic
python web/api_server.py
```

Then open `web/index.html` in your browser, or visit `http://localhost:8000`.

## Security Design

| Property | Implementation |
|---|---|
| **Zero data retention** | package.json is written to a `tempfile.TemporaryDirectory()` and auto-deleted after each scan — never written to permanent disk or logs |
| **No logging of content** | Only scan metadata is logged (timing, counts, partial IP) — never the package content |
| **Input validation** | JSON parse + 200 KB size cap enforced server-side via Pydantic |
| **Rate limiting** | 20 scans/minute per IP (in-memory) |
| **Security headers** | `X-Content-Type-Options`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, strict `Content-Security-Policy` |
| **No third parties** | Zero analytics, tracking scripts, or external JS (fonts only from Google Fonts) |
| **Docs disabled** | Swagger UI and ReDoc are disabled (`docs_url=None`) to reduce attack surface |

## API

### `POST /api/scan`

```json
{
  "package_json": "{ \"dependencies\": { ... } }",
  "check_registry": true
}
```

Returns:
```json
{
  "elapsed_ms": 842,
  "stats": { "packages_checked": 5, "total_findings": 4, "critical": 1, "high": 2, "medium": 1, "low": 0 },
  "findings": [ ... ]
}
```

### `GET /api/health`
Returns `{ "status": "ok" }`.

## Frontend Features

- Paste or drag-and-drop `package.json`
- Load file from disk
- "Try demo" with a pre-built dangerous example
- Toggle registry metadata checks on/off
- Severity summary cards (Critical / High / Medium / Low) with filter
- Expandable finding cards with description + remediation
- Export full scan report as JSON
- Dark / light mode toggle
- Keyboard shortcut: `Ctrl+Enter` to scan

## Architecture

```
web/
  api_server.py   — FastAPI backend (port 8000)
  index.html      — Self-contained SPA frontend (vanilla JS, no build step)
  README.md       — This file
```

The frontend uses `__PORT_8000__` as the API base URL, which is replaced with
the correct proxy path when deployed via `deploy_website()`.
