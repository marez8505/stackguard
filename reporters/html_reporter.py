"""
html_reporter.py  —  StackGuard HTML Dashboard Reporter
--------------------------------------------------------
Generates a beautiful, self-contained HTML security report
inspired by Wiz's security dashboard.

Features:
  - Risk score gauge and grade
  - Severity breakdown donut chart (SVG-based, no JS dependencies)
  - Attack chains panel
  - Sortable findings table
  - Remediation guidance per finding
  - Fully self-contained (one HTML file, no CDN required)
"""

import json
import html
from datetime import datetime, timezone
from typing import Dict, Any


SEVERITY_COLORS = {
    "CRITICAL": "#dc2626",  # red-600
    "HIGH": "#ea580c",      # orange-600
    "MEDIUM": "#ca8a04",    # yellow-600
    "LOW": "#2563eb",       # blue-600
}

SEVERITY_BG = {
    "CRITICAL": "#fef2f2",
    "HIGH": "#fff7ed",
    "MEDIUM": "#fefce8",
    "LOW": "#eff6ff",
}

GRADE_COLORS = {
    "A": "#16a34a",
    "B": "#65a30d",
    "C": "#ca8a04",
    "D": "#ea580c",
    "F": "#dc2626",
}


class HTMLReporter:
    """Generates a self-contained HTML security report."""

    def __init__(self, analysis: Dict[str, Any], scan_target: str):
        self.analysis = analysis
        self.scan_target = scan_target
        self.generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    def generate(self) -> str:
        """Return complete HTML string."""
        grade = self.analysis.get("risk_grade", "A")
        score = self.analysis.get("risk_score", 0.0)
        counts = self.analysis.get("severity_counts", {})
        total = self.analysis.get("total_findings", 0)
        chains = self.analysis.get("attack_chains", [])
        findings = self.analysis.get("all_findings", [])
        by_scanner = self.analysis.get("findings_by_scanner", {})

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>StackGuard Security Report — {html.escape(self.scan_target)}</title>
<style>
  :root {{
    --bg: #0f172a; --surface: #1e293b; --surface2: #334155;
    --text: #f1f5f9; --muted: #94a3b8; --border: #334155;
    --critical: #dc2626; --high: #ea580c; --medium: #ca8a04; --low: #2563eb;
    --grade-a: #16a34a; --grade-b: #65a30d; --grade-c: #ca8a04;
    --grade-d: #ea580c; --grade-f: #dc2626;
  }}
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
         background: var(--bg); color: var(--text); min-height: 100vh; }}
  .header {{ background: var(--surface); border-bottom: 1px solid var(--border);
             padding: 24px 40px; display: flex; justify-content: space-between; align-items: center; }}
  .logo {{ font-size: 22px; font-weight: 700; color: #6366f1; letter-spacing: -0.5px; }}
  .logo span {{ color: var(--muted); font-weight: 400; }}
  .scan-meta {{ text-align: right; color: var(--muted); font-size: 13px; }}
  .scan-meta strong {{ color: var(--text); }}
  .container {{ max-width: 1200px; margin: 0 auto; padding: 32px 24px; }}
  .grid-3 {{ display: grid; grid-template-columns: repeat(3, 1fr); gap: 20px; margin-bottom: 24px; }}
  .grid-2 {{ display: grid; grid-template-columns: 1fr 1fr; gap: 20px; margin-bottom: 24px; }}
  .card {{ background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 24px; }}
  .card-title {{ font-size: 12px; font-weight: 600; text-transform: uppercase;
                 letter-spacing: 0.08em; color: var(--muted); margin-bottom: 12px; }}
  .grade-display {{ text-align: center; }}
  .grade-circle {{ width: 100px; height: 100px; border-radius: 50%; margin: 0 auto 12px;
                   display: flex; align-items: center; justify-content: center;
                   font-size: 48px; font-weight: 900; border: 6px solid; }}
  .score-num {{ font-size: 48px; font-weight: 800; line-height: 1; }}
  .score-label {{ color: var(--muted); font-size: 13px; margin-top: 4px; }}
  .sev-row {{ display: flex; justify-content: space-between; align-items: center;
              padding: 8px 0; border-bottom: 1px solid var(--border); }}
  .sev-row:last-child {{ border-bottom: none; }}
  .sev-badge {{ padding: 2px 10px; border-radius: 99px; font-size: 12px;
                font-weight: 700; letter-spacing: 0.04em; }}
  .sev-critical {{ background: #fef2f2; color: var(--critical); }}
  .sev-high {{ background: #fff7ed; color: var(--high); }}
  .sev-medium {{ background: #fefce8; color: var(--medium); }}
  .sev-low {{ background: #eff6ff; color: var(--low); }}
  .count-big {{ font-size: 28px; font-weight: 800; }}
  .bar-track {{ background: var(--surface2); border-radius: 4px; height: 6px; flex: 1; margin: 0 12px; }}
  .bar-fill {{ height: 6px; border-radius: 4px; }}
  .chain-card {{ border-left: 4px solid var(--critical); background: #1a0a0a;
                 border-radius: 8px; padding: 16px; margin-bottom: 12px; }}
  .chain-card.HIGH {{ border-color: var(--high); background: #1a0d06; }}
  .chain-card.MEDIUM {{ border-color: var(--medium); background: #181400; }}
  .chain-name {{ font-weight: 700; font-size: 15px; margin-bottom: 4px; }}
  .chain-tactic {{ font-size: 12px; color: var(--muted); margin-bottom: 8px;
                   font-family: monospace; }}
  .chain-desc {{ font-size: 13px; color: #cbd5e1; line-height: 1.5; }}
  .chain-count {{ font-size: 12px; color: var(--muted); margin-top: 8px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  thead tr {{ background: var(--surface2); }}
  th {{ text-align: left; padding: 10px 14px; color: var(--muted);
        font-size: 11px; text-transform: uppercase; letter-spacing: 0.06em;
        font-weight: 600; white-space: nowrap; }}
  td {{ padding: 10px 14px; border-bottom: 1px solid var(--border); vertical-align: top; }}
  tr:hover td {{ background: #1e293b88; }}
  .filepath {{ font-family: monospace; font-size: 11px; color: var(--muted);
               word-break: break-all; max-width: 220px; }}
  .finding-name {{ font-weight: 600; color: var(--text); }}
  .cwe {{ font-family: monospace; font-size: 11px; color: #818cf8; }}
  .remediation {{ color: #86efac; font-size: 12px; max-width: 240px; line-height: 1.4; }}
  .scanner-tag {{ font-size: 11px; padding: 2px 8px; border-radius: 4px;
                  background: var(--surface2); color: var(--muted); }}
  .section-title {{ font-size: 18px; font-weight: 700; margin-bottom: 16px; color: var(--text); }}
  .no-findings {{ text-align: center; padding: 40px; color: var(--muted); font-size: 14px; }}
  .green-grade {{ color: var(--grade-a); border-color: var(--grade-a); }}
  .yellow-grade {{ color: var(--grade-c); border-color: var(--grade-c); }}
  .red-grade {{ color: var(--grade-f); border-color: var(--grade-f); }}
  .footer {{ text-align: center; padding: 32px; color: var(--muted); font-size: 12px;
             border-top: 1px solid var(--border); margin-top: 40px; }}
</style>
</head>
<body>

<div class="header">
  <div>
    <div class="logo">Stack<span>Guard</span></div>
    <div style="font-size:12px; color: var(--muted); margin-top:4px;">
      Personal CNAPP Security Scanner — Inspired by Wiz
    </div>
  </div>
  <div class="scan-meta">
    <div>Scan target: <strong>{html.escape(self.scan_target)}</strong></div>
    <div>Generated: <strong>{self.generated_at}</strong></div>
    <div>Total findings: <strong>{total}</strong></div>
  </div>
</div>

<div class="container">

  <!-- Risk Summary Row -->
  <div class="grid-3">
    <!-- Grade -->
    <div class="card grade-display">
      <div class="card-title">Security Grade</div>
      <div class="grade-circle {self._grade_class(grade)}" style="color:{GRADE_COLORS.get(grade,'#999')}; border-color:{GRADE_COLORS.get(grade,'#999')}">
        {grade}
      </div>
      <div class="score-label">Posture Rating</div>
    </div>

    <!-- Risk Score -->
    <div class="card grade-display">
      <div class="card-title">Risk Score</div>
      <div class="score-num" style="color:{GRADE_COLORS.get(grade,'#999')}">{score:.0f}</div>
      <div class="score-label">out of 100</div>
      {self._risk_bar(score)}
    </div>

    <!-- Attack Chains -->
    <div class="card grade-display">
      <div class="card-title">Attack Chains Detected</div>
      <div class="score-num" style="color:{'#dc2626' if chains else '#16a34a'}">{len(chains)}</div>
      <div class="score-label">correlated risk paths</div>
    </div>
  </div>

  <!-- Severity Breakdown -->
  <div class="grid-2">
    <div class="card">
      <div class="card-title">Findings by Severity</div>
      {self._severity_rows(counts, total)}
    </div>
    <div class="card">
      <div class="card-title">Findings by Scanner</div>
      {self._scanner_rows(by_scanner, total)}
    </div>
  </div>

  <!-- Attack Chains -->
  {self._attack_chains_section(chains)}

  <!-- All Findings Table -->
  <div class="card">
    <div class="section-title">All Findings ({total})</div>
    {self._findings_table(findings)}
  </div>

</div>

<div class="footer">
  StackGuard — Personal CNAPP Security Scanner &nbsp;|&nbsp;
  Inspired by <a href="https://wiz.io" style="color:#6366f1">Wiz.io</a> &nbsp;|&nbsp;
  CVE data from <a href="https://osv.dev" style="color:#6366f1">OSV.dev</a>
</div>

<script>
// Simple client-side column filter
document.querySelectorAll('th[data-col]').forEach(th => {{
  th.style.cursor = 'pointer';
  th.addEventListener('click', () => {{
    const col = parseInt(th.getAttribute('data-col'));
    const tbody = document.querySelector('#findings-tbody');
    const rows = Array.from(tbody.querySelectorAll('tr'));
    const order = th.dataset.order === 'asc' ? -1 : 1;
    th.dataset.order = order === 1 ? 'asc' : 'desc';
    rows.sort((a, b) => {{
      const at = a.cells[col]?.textContent.trim() || '';
      const bt = b.cells[col]?.textContent.trim() || '';
      return at.localeCompare(bt) * order;
    }});
    rows.forEach(r => tbody.appendChild(r));
  }});
}});
</script>
</body>
</html>"""

    # ── Private Helpers ───────────────────────────────────────────────────

    def _grade_class(self, grade: str) -> str:
        if grade == "A":
            return "green-grade"
        elif grade in ("B", "C"):
            return "yellow-grade"
        return "red-grade"

    def _risk_bar(self, score: float) -> str:
        color = GRADE_COLORS.get(self.analysis.get("risk_grade", "A"), "#999")
        width = min(100, score)
        return f"""
        <div style="margin-top:16px; background:#334155; border-radius:6px; height:8px; overflow:hidden">
          <div style="width:{width}%; height:100%; background:{color}; border-radius:6px; transition:width 1s"></div>
        </div>"""

    def _severity_rows(self, counts: Dict, total: int) -> str:
        rows = ""
        order = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
        for sev in order:
            count = counts.get(sev, 0)
            pct = (count / total * 100) if total > 0 else 0
            color = SEVERITY_COLORS.get(sev, "#999")
            rows += f"""
            <div class="sev-row">
              <span class="sev-badge sev-{html.escape(sev.lower())}">{html.escape(sev)}</span>
              <div class="bar-track"><div class="bar-fill" style="width:{pct:.0f}%;background:{color}"></div></div>
              <span class="count-big" style="color:{color}">{count}</span>
            </div>"""
        return rows

    def _scanner_rows(self, by_scanner: Dict, total: int) -> str:
        if not by_scanner:
            return '<div class="no-findings">No scanner data</div>'
        rows = ""
        scanner_labels = {
            "CodeScanner": "Wiz Code (Secrets + SAST)",
            "ConfigScanner": "Wiz Cloud (CSPM)",
            "DependencyScanner": "Dependency SCA",
            "FilesystemScanner": "Wiz Defend (Host)",
        }
        for scanner, count in sorted(by_scanner.items(), key=lambda x: x[1], reverse=True):
            pct = (count / total * 100) if total > 0 else 0
            label = scanner_labels.get(scanner, scanner)
            rows += f"""
            <div class="sev-row">
              <span style="font-size:13px; min-width:200px">{html.escape(label)}</span>
              <div class="bar-track"><div class="bar-fill" style="width:{pct:.0f}%;background:#6366f1"></div></div>
              <span style="font-size:20px; font-weight:800; color:#6366f1">{count}</span>
            </div>"""
        return rows

    def _attack_chains_section(self, chains: list) -> str:
        if not chains:
            return """
            <div class="card" style="margin-bottom:24px">
              <div class="section-title">Attack Chains</div>
              <div class="no-findings" style="color:#16a34a">
                ✓ No correlated attack chains detected
              </div>
            </div>"""
        items = ""
        for chain in chains:
            sev = chain.get("severity", "HIGH")
            items += f"""
            <div class="chain-card {sev}">
              <div style="display:flex; justify-content:space-between; align-items:start">
                <div class="chain-name">{html.escape(chain['name'])}</div>
                <span class="sev-badge sev-{html.escape(sev.lower())}">{html.escape(sev)}</span>
              </div>
              <div class="chain-tactic">{html.escape(chain.get('mitre_tactic',''))}</div>
              <div class="chain-desc">{html.escape(chain['description'])}</div>
              <div class="chain-count">
                Risk score: <strong>{chain['risk_score']}</strong> &nbsp;|&nbsp;
                Contributing findings: <strong>{chain['contributing_finding_count']}</strong>
              </div>
            </div>"""
        return f"""
        <div class="card" style="margin-bottom:24px">
          <div class="section-title">Attack Chains ({len(chains)})</div>
          <p style="font-size:13px; color:var(--muted); margin-bottom:16px">
            Attack chains are correlated findings that together create exploitable attack paths —
            the same concept as Wiz's Security Graph "toxic combinations."
          </p>
          {items}
        </div>"""

    def _findings_table(self, findings: list) -> str:
        if not findings:
            return '<div class="no-findings" style="color:#16a34a">✓ No findings — clean scan!</div>'

        rows = ""
        for f in findings:
            sev = f.get("severity", "LOW")
            name = html.escape(f.get("name", ""))
            fpath = html.escape(f.get("file_path", ""))
            line = f.get("line_number", 0)
            desc = html.escape(f.get("description", "")[:120])
            rem = html.escape(f.get("remediation", "")[:120])
            cwe = html.escape(f.get("cwe", ""))
            scanner = f.get("scanner", "")
            lc = html.escape(str(f.get("line_content", ""))[:80])
            npmscan_url = f.get("npmscan_url", "")
            npmscan_link = (
                f'<div style="font-size:11px;margin-top:4px">'
                f'<a href="{html.escape(npmscan_url)}" target="_blank" rel="noopener noreferrer">'
                f'npmscan write-up &rarr;</a></div>'
                if npmscan_url else ""
            )

            rows += f"""
            <tr>
              <td><span class="sev-badge sev-{html.escape(sev.lower())}">{html.escape(sev)}</span></td>
              <td><div class="finding-name">{name}</div>
                  <div style="font-size:11px;color:var(--muted);margin-top:3px">{desc}</div></td>
              <td><div class="filepath">{fpath}</div>
                  {'<div style="font-size:11px;color:var(--muted)">' + f'L{line}' + '</div>' if line else ''}
                  {'<div style="font-family:monospace;font-size:10px;color:#475569;margin-top:3px">' + lc + '</div>' if lc else ''}
              </td>
              <td><div class="remediation">{rem}</div>{npmscan_link}</td>
              <td><div class="cwe">{cwe}</div></td>
              <td><span class="scanner-tag">{html.escape(scanner)}</span></td>
            </tr>"""

        return f"""
        <table>
          <thead>
            <tr>
              <th data-col="0">Severity</th>
              <th data-col="1">Finding</th>
              <th data-col="2">Location</th>
              <th>Remediation</th>
              <th data-col="4">CWE</th>
              <th data-col="5">Scanner</th>
            </tr>
          </thead>
          <tbody id="findings-tbody">{rows}</tbody>
        </table>"""
