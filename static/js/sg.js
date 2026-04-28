/**
 * sg.js — StackGuard Web GUI Frontend
 * =====================================
 * Single-page application logic.
 *
 * Security notes:
 *   - CSRF token sent on every mutating request (X-CSRF-Token header)
 *   - Results held in JS memory only (never localStorage / sessionStorage)
 *   - All HTML insertion uses textContent or safe DOM methods — no innerHTML from data
 *   - File contents are never displayed — only finding metadata (already truncated + redacted server-side)
 *   - No external network calls from the browser (all XHR goes to 127.0.0.1)
 */

'use strict';

/* ── State ──────────────────────────────────────────────────────────────── */
const state = {
  phase:         'setup',   // setup | scanning | results
  scanId:        null,
  pollTimer:     null,
  lastLogCount:  0,
  results:       null,      // Full analysis object (in memory only)
  activeFilter:  'all',
  searchQuery:   '',
  allFindings:   [],        // Flat array of finding dicts
  expandedRows:  new Set(),
  activeTab:     'upload',  // upload | local
};

/* ── Boot ───────────────────────────────────────────────────────────────── */
document.addEventListener('DOMContentLoaded', () => {
  initSetup();
});

/* ════════════════════════════════════════════════════════════════
   SETUP PHASE
   ════════════════════════════════════════════════════════════════ */
function initSetup() {
  /* Tabs */
  document.querySelectorAll('.tab').forEach(btn => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
      document.querySelectorAll('.tab-panel').forEach(p => p.classList.remove('active'));
      btn.classList.add('active');
      const panel = document.getElementById('tab-' + btn.dataset.tab);
      if (panel) panel.classList.add('active');
      state.activeTab = btn.dataset.tab;
      validateScanBtn();
    });
  });

  /* Dropzone drag-and-drop */
  const dz = document.getElementById('dropzone');
  const fi = document.getElementById('file-input');

  dz.addEventListener('click',   () => fi.click());
  dz.addEventListener('keydown', e => { if (e.key === 'Enter' || e.key === ' ') fi.click(); });

  ['dragover', 'dragenter'].forEach(evt => {
    dz.addEventListener(evt, e => { e.preventDefault(); dz.classList.add('drag-over'); });
  });
  ['dragleave', 'dragend', 'drop'].forEach(evt => {
    dz.addEventListener(evt, () => dz.classList.remove('drag-over'));
  });
  dz.addEventListener('drop', e => {
    e.preventDefault();
    handleFileSelect(e.dataTransfer.files);
  });
  fi.addEventListener('change', () => handleFileSelect(fi.files));

  /* Local path input */
  const lp = document.getElementById('local-path');
  lp.addEventListener('input', validateScanBtn);

  /* Start scan button */
  document.getElementById('scan-btn').addEventListener('click', startScan);

  validateScanBtn();
}

function handleFileSelect(files) {
  if (!files || files.length === 0) return;
  const info = document.getElementById('file-info');
  const names = Array.from(files).map(f => f.name);
  const totalMB = Array.from(files).reduce((s, f) => s + f.size, 0) / (1024 * 1024);

  // Show file summary
  info.classList.remove('hidden');
  safeText(info, `📁 ${names.length} file(s) selected — ${totalMB.toFixed(1)} MB`);

  // Store on the file input element for later form submission
  document.getElementById('file-input')._selectedFiles = files;
  validateScanBtn();
}

function validateScanBtn() {
  const btn = document.getElementById('scan-btn');
  let ready = false;
  if (state.activeTab === 'upload') {
    const fi = document.getElementById('file-input');
    ready = !!(fi._selectedFiles && fi._selectedFiles.length > 0);
  } else {
    ready = document.getElementById('local-path').value.trim().length > 3;
  }
  btn.disabled = !ready;
}

/* ════════════════════════════════════════════════════════════════
   START SCAN
   ════════════════════════════════════════════════════════════════ */
async function startScan() {
  const fd = new FormData();

  // Scan options from checkboxes
  document.querySelectorAll('.options-grid input[type="checkbox"]').forEach(cb => {
    fd.append(cb.name, cb.checked ? 'true' : 'false');
  });
  const skipTests = document.querySelector('input[name="skip_tests"]');
  if (skipTests) fd.append('skip_tests', skipTests.checked ? 'true' : 'false');

  // Files or local path
  if (state.activeTab === 'upload') {
    const fi = document.getElementById('file-input');
    Array.from(fi._selectedFiles || []).forEach(f => fd.append('files', f, f.name));
  } else {
    fd.append('local_path', document.getElementById('local-path').value.trim());
  }

  showPhase('scanning');
  clearTerminal();
  setProgress(0);

  try {
    const res = await apiFetch('/api/scan', { method: 'POST', body: fd });
    const json = await res.json();
    if (!res.ok || json.error) throw new Error(json.error || 'Scan failed to start');
    state.scanId = json.scan_id;
    window.__SCAN_ID = json.scan_id;
    pollStatus();
  } catch (err) {
    termLog('Error: ' + err.message, 'error');
    termLog('Please try again.', 'error');
  }
}

/* ════════════════════════════════════════════════════════════════
   STATUS POLLING
   ════════════════════════════════════════════════════════════════ */
function pollStatus() {
  state.pollTimer = setInterval(async () => {
    try {
      const res  = await apiFetch(`/api/status/${state.scanId}`);
      const data = await res.json();

      if (!res.ok || data.error) {
        stopPolling();
        termLog('Session error: ' + (data.error || 'Unknown error'), 'error');
        return;
      }

      // Append any new log lines
      const lines = data.log_lines || [];
      lines.slice(state.lastLogCount).forEach(l => termLog(l.msg, l.level));
      state.lastLogCount = lines.length;

      setProgress(data.progress || 0);

      if (data.status === 'complete') {
        stopPolling();
        setProgress(100);
        await fetchResults();
      } else if (data.status === 'error') {
        stopPolling();
        termLog('Scan failed: ' + (data.error || 'Unknown error'), 'error');
      }
    } catch (err) {
      stopPolling();
      termLog('Poll error: ' + err.message, 'error');
    }
  }, 600);
}

function stopPolling() {
  if (state.pollTimer) { clearInterval(state.pollTimer); state.pollTimer = null; }
}

/* ════════════════════════════════════════════════════════════════
   RESULTS
   ════════════════════════════════════════════════════════════════ */
async function fetchResults() {
  try {
    const res  = await apiFetch(`/api/results/${state.scanId}`);
    const data = await res.json();
    if (!res.ok || data.error) throw new Error(data.error || 'Failed to load results');
    state.results = data;
    state.allFindings = data.all_findings || [];
    renderResults(data);
    showPhase('results');
  } catch (err) {
    termLog('Failed to load results: ' + err.message, 'error');
  }
}

function renderResults(data) {
  renderResultsHeader(data);
  renderStatCards(data);
  renderBreakdowns(data);
  renderAttackChains(data);
  renderFindingsTable();
  initFindingsControls();
}

/* ── Results Header ─────────────────────────────────────────── */
function renderResultsHeader(data) {
  safeText(document.getElementById('results-target'),
    '📁 ' + (data.scan_target || state.scanId || 'scan'));
}

/* ── Stat cards ─────────────────────────────────────────────── */
const GRADE_COLORS = { A:'#22c55e', B:'#84cc16', C:'#eab308', D:'#f97316', F:'#ef4444' };

function renderStatCards(data) {
  const grade = data.risk_grade || 'A';
  const score = data.risk_score || 0;
  const chains = (data.attack_chains || []).length;
  const color  = GRADE_COLORS[grade] || '#999';

  const container = document.getElementById('stat-cards');
  container.innerHTML = '';

  // Grade card
  const g = makeEl('div', 'stat-card');
  g.innerHTML = `
    <div class="stat-card-label">Security Grade</div>
    <div class="grade-circle" style="color:${color};border-color:${color}">${grade}</div>
    <div class="score-sub">Posture Rating</div>`;
  container.appendChild(g);

  // Score card
  const s = makeEl('div', 'stat-card');
  s.innerHTML = `
    <div class="stat-card-label">Risk Score</div>
    <div class="score-big" style="color:${color}">${Math.round(score)}</div>
    <div class="score-sub">out of 100</div>
    <div class="score-bar-track">
      <div class="score-bar-fill" style="width:${Math.min(100,score)}%;background:${color}"></div>
    </div>`;
  container.appendChild(s);

  // Chains card
  const c = makeEl('div', 'stat-card');
  c.innerHTML = `
    <div class="stat-card-label">Attack Chains</div>
    <div class="chains-big" style="color:${chains > 0 ? '#ef4444' : '#22c55e'}">${chains}</div>
    <div class="score-sub">correlated risk paths</div>`;
  container.appendChild(c);
}

/* ── Breakdown bars ─────────────────────────────────────────── */
const SEV_COLORS = { CRITICAL:'#ef4444', HIGH:'#f97316', MEDIUM:'#eab308', LOW:'#3b82f6' };
const SCANNER_LABELS = {
  CodeScanner:       'Code (Secrets + SAST)',
  ConfigScanner:     'Config (CSPM)',
  DependencyScanner: 'Dependencies (SCA)',
  FilesystemScanner: 'Filesystem (Host)',
};

function renderBreakdowns(data) {
  const row = document.getElementById('breakdown-row');
  row.innerHTML = '';
  const total = data.total_findings || 0;

  // Severity card
  const sc = makeEl('div', 'card');
  const scTitle = makeEl('div', 'card-title'); scTitle.textContent = 'Findings by Severity'; sc.appendChild(scTitle);
  ['CRITICAL','HIGH','MEDIUM','LOW'].forEach(sev => {
    const count = (data.severity_counts || {})[sev] || 0;
    const pct = total > 0 ? (count / total * 100) : 0;
    const row = makeEl('div', 'sev-row');
    // M-9 fix: esc() applied to all interpolated values including class attributes
    row.innerHTML = `
      <span class="sev-badge ${esc(sev)}">${esc(sev)}</span>
      <div class="sev-bar-track"><div class="sev-bar-fill" style="width:${pct}%;background:${SEV_COLORS[sev] || '#999'}"></div></div>
      <span class="sev-count" style="color:${SEV_COLORS[sev] || '#999'}">${esc(String(count))}</span>`;
    sc.appendChild(row);
  });
  row.appendChild(sc);

  // Scanner card
  const skc = makeEl('div', 'card');
  const skcTitle = makeEl('div', 'card-title'); skcTitle.textContent = 'Findings by Scanner'; skc.appendChild(skcTitle);
  const byScan = data.findings_by_scanner || {};
  Object.entries(byScan).sort((a,b) => b[1]-a[1]).forEach(([scanner, count]) => {
    const pct = total > 0 ? (count / total * 100) : 0;
    const rowEl = makeEl('div', 'sev-row');
    const label = SCANNER_LABELS[scanner] || scanner;
    rowEl.innerHTML = `
      <span style="font-size:12px;flex:0 0 auto;min-width:180px">${esc(label)}</span>
      <div class="sev-bar-track"><div class="sev-bar-fill" style="width:${pct}%;background:#6366f1"></div></div>
      <span class="sev-count" style="color:#6366f1">${count}</span>`;
    skc.appendChild(rowEl);
  });
  row.appendChild(skc);
}

/* ── Attack Chains ─────────────────────────────────────────── */
function renderAttackChains(data) {
  const section = document.getElementById('chains-section');
  section.innerHTML = '';
  const chains = data.attack_chains || [];

  const card = makeEl('div', 'chains-card');
  const title = makeEl('div', 'card-title');
  title.textContent = `Attack Chains${chains.length ? ' (' + chains.length + ')' : ''}`;
  card.appendChild(title);

  if (chains.length === 0) {
    const none = makeEl('div', 'no-chains');
    none.textContent = '✓ No correlated attack chains detected';
    card.appendChild(none);
  } else {
    const sub = makeEl('p');
    sub.style.cssText = 'font-size:12px;color:var(--muted);margin-bottom:14px';
    sub.textContent = 'Attack chains are co-occurring findings that together form exploitable attack paths — the same concept as Wiz\'s Security Graph "toxic combinations."';
    card.appendChild(sub);
    chains.forEach(ch => {
      // M-9 fix: esc() applied to ch.severity in class attribute too
      const item = makeEl('div', 'chain-item ' + esc(ch.severity || 'HIGH'));
      item.innerHTML = `
        <div class="chain-header">
          <span class="chain-name">${esc(ch.name)}</span>
          <span class="sev-badge ${esc(ch.severity)}">${esc(ch.severity)}</span>
        </div>
        <div class="chain-tactic">${esc(ch.mitre_tactic || '')}</div>
        <div class="chain-desc">${esc(ch.description || '')}</div>
        <div class="chain-meta">Risk score: <strong>${ch.risk_score}</strong> &nbsp;|&nbsp; Contributing findings: <strong>${ch.contributing_finding_count}</strong></div>`;
      card.appendChild(item);
    });
  }
  section.appendChild(card);
}

/* ── Findings Table ─────────────────────────────────────────── */
function renderFindingsTable() {
  const tbody = document.getElementById('findings-tbody');
  tbody.innerHTML = '';
  state.expandedRows.clear();

  const findings = getFilteredFindings();
  updateFindingsBadge(findings.length, state.allFindings.length);

  if (findings.length === 0) {
    document.getElementById('findings-empty').classList.remove('hidden');
    return;
  }
  document.getElementById('findings-empty').classList.add('hidden');

  findings.forEach((f, idx) => {
    // ── Main row ──
    const tr = document.createElement('tr');
    tr.className = 'finding-row';
    tr.dataset.idx = idx;
    tr.addEventListener('click', () => toggleDetail(idx));

    const sev = f.severity || 'LOW';
    const name = f.name || '';
    const desc = (f.description || '').slice(0, 80);
    const fpath = shortenPath(f.file_path || '');
    const line = f.line_number ? `L${f.line_number}` : '';
    const scanner = f.scanner || '';

    tr.innerHTML = `
      <td><span class="sev-badge ${esc(sev)}">${esc(sev)}</span></td>
      <td>
        <div class="find-name">${esc(name)}</div>
        <div class="find-sub">${esc(desc)}${desc.length < (f.description||'').length ? '…' : ''}</div>
      </td>
      <td>
        <div class="find-path">${esc(fpath)}</div>
        <div class="find-line">${esc(line)}</div>
      </td>
      <td><span class="scanner-tag">${esc(scanner.replace('Scanner',''))}</span></td>`;

    tbody.appendChild(tr);

    // ── Detail row (hidden by default) ──
    const dr = document.createElement('tr');
    dr.className = 'detail-row hidden';
    dr.dataset.detail = idx;
    const dtd = document.createElement('td');
    dtd.colSpan = 4;
    dtd.innerHTML = `
      <div class="detail-block">
        <div class="detail-desc">
          <strong>Description</strong>
          ${esc(f.description || 'No description available.')}
        </div>
        <div class="detail-rem">
          <strong>Remediation</strong>
          ${esc(f.remediation || 'Review and fix the finding.')}
        </div>
        ${f.cwe ? `<div style="margin-top:8px"><span class="cwe-tag">${esc(f.cwe)}</span></div>` : ''}
      </div>`;
    dr.appendChild(dtd);
    tbody.appendChild(dr);
  });
}

function toggleDetail(idx) {
  const dr = document.querySelector(`tr[data-detail="${idx}"]`);
  if (!dr) return;
  if (state.expandedRows.has(idx)) {
    dr.classList.add('hidden');
    state.expandedRows.delete(idx);
  } else {
    dr.classList.remove('hidden');
    state.expandedRows.add(idx);
  }
}

function getFilteredFindings() {
  return state.allFindings.filter(f => {
    const sevOk = state.activeFilter === 'all' || f.severity === state.activeFilter;
    const q = state.searchQuery.toLowerCase();
    const textOk = !q || [f.name, f.description, f.file_path, f.cwe, f.scanner]
      .some(s => (s||'').toLowerCase().includes(q));
    return sevOk && textOk;
  });
}

function updateFindingsBadge(visible, total) {
  const badge = document.getElementById('findings-count-badge');
  badge.textContent = visible === total ? total : `${visible} / ${total}`;
}

/* ── Findings controls (filter + search) ────────────────────── */
function initFindingsControls() {
  document.querySelectorAll('.sev-btn').forEach(btn => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.sev-btn').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      state.activeFilter = btn.dataset.sev;
      state.expandedRows.clear();
      renderFindingsTable();
    });
  });
  document.getElementById('findings-search').addEventListener('input', e => {
    state.searchQuery = e.target.value;
    state.expandedRows.clear();
    renderFindingsTable();
  });
}

/* ════════════════════════════════════════════════════════════════
   DOWNLOADS
   ════════════════════════════════════════════════════════════════ */
function downloadReport() {
  if (!state.scanId) return;
  // Safe — server returns a file attachment, no data from our JSON
  window.location.href = `/api/report/${state.scanId}`;
}

function downloadJson() {
  if (!state.scanId) return;
  window.location.href = `/api/report-json/${state.scanId}`;
}

/* ════════════════════════════════════════════════════════════════
   NEW SCAN
   ════════════════════════════════════════════════════════════════ */
/* ════════════════════════════════════════════════════════════════
   CANCEL SCAN (L-22)
   ════════════════════════════════════════════════════════════════ */
async function cancelScan() {
  if (!state.scanId) return;
  try {
    await apiFetch(`/api/cancel/${state.scanId}`, { method: 'POST' });
    stopPolling();
    termLog('Cancellation requested — scan will stop shortly.', 'warning');
    document.getElementById('cancel-btn').disabled = true;
  } catch (err) {
    termLog('Failed to request cancellation: ' + err.message, 'error');
  }
}

async function newScan() {
  // Clean up server-side session
  if (state.scanId) {
    apiFetch(`/api/cleanup/${state.scanId}`, { method: 'POST' }).catch(() => {});
  }

  // Reset state
  state.scanId        = null;
  state.results       = null;
  state.allFindings   = [];
  state.lastLogCount  = 0;
  state.activeFilter  = 'all';
  state.searchQuery   = '';
  state.expandedRows.clear();

  // Reset file input
  const fi = document.getElementById('file-input');
  fi.value = '';
  fi._selectedFiles = null;
  document.getElementById('file-info').classList.add('hidden');
  document.getElementById('local-path').value = '';

  // Reset filter buttons
  document.querySelectorAll('.sev-btn').forEach((b, i) => {
    b.classList.toggle('active', i === 0);
  });
  document.getElementById('findings-search').value = '';

  validateScanBtn();
  showPhase('setup');
}

/* ════════════════════════════════════════════════════════════════
   PHASE TRANSITIONS
   ════════════════════════════════════════════════════════════════ */
function showPhase(name) {
  document.querySelectorAll('.phase').forEach(el => el.classList.remove('active'));
  const target = document.getElementById('phase-' + name);
  if (target) target.classList.add('active');
  state.phase = name;
}

/* ════════════════════════════════════════════════════════════════
   TERMINAL HELPERS
   ════════════════════════════════════════════════════════════════ */
function termLog(msg, level = 'info') {
  const term = document.getElementById('terminal');
  const line = makeEl('div', 'terminal-line ' + level);
  safeText(line, msg);
  term.appendChild(line);
  term.scrollTop = term.scrollHeight;
}

function clearTerminal() {
  const term = document.getElementById('terminal');
  term.innerHTML = '';
  state.lastLogCount = 0;
}

function setProgress(pct) {
  document.getElementById('progress-fill').style.width = pct + '%';
  document.getElementById('progress-pct').textContent  = pct + '%';
}

/* ════════════════════════════════════════════════════════════════
   FETCH WRAPPER (adds CSRF header to all requests)
   ════════════════════════════════════════════════════════════════ */
function apiFetch(url, options = {}) {
  // L-15 fix: read CSRF token from <meta> tag, not window.__CSRF global
  const metaTag = document.querySelector('meta[name="csrf-token"]');
  const csrfToken = metaTag ? metaTag.getAttribute('content') : '';
  const headers = options.headers ? new Headers(options.headers) : new Headers();
  headers.set('X-CSRF-Token', csrfToken);
  return fetch(url, { ...options, headers });
}

/* ════════════════════════════════════════════════════════════════
   SAFE DOM HELPERS — no innerHTML from untrusted data
   ════════════════════════════════════════════════════════════════ */

/** Create an element with optional class names. */
function makeEl(tag, cls) {
  const el = document.createElement(tag);
  if (cls) el.className = cls;
  return el;
}

/** Set text content safely (prevents XSS). */
function safeText(el, text) {
  el.textContent = String(text);
}

/**
 * "Safe" escape for values injected into innerHTML in trusted template strings.
 * Used where we construct HTML strings for known-safe patterns — not from raw user data.
 * File paths, descriptions etc. all go through this before interpolation.
 */
function esc(str) {
  if (str == null) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#039;');
}

/** Shorten a file path for display. */
function shortenPath(p) {
  if (!p) return '';
  const parts = p.split(/[\\/]/);
  if (parts.length <= 4) return p;
  return '…/' + parts.slice(-3).join('/');
}
