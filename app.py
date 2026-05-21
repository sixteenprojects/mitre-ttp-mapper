#!/usr/bin/env python3
"""
MITRE TTP Mapper — Web GUI
Jalankan: python app.py
Buka browser: http://localhost:5000
"""

import json
import os
import sys
import threading
import webbrowser
from http.server import HTTPServer, BaseHTTPRequestHandler
from pathlib import Path
from urllib.parse import parse_qs, urlparse

# Import mapper functions
sys.path.insert(0, str(Path(__file__).parent))
from mitre_ttp_mapper import (download_mitre_data, parse_stix,
                               compute_overlap, normalize_ttp,
                               export_csv, export_excel, export_html)

OUTPUT_DIR = Path(__file__).parent / "output"
OUTPUT_DIR.mkdir(exist_ok=True)

# Preload data
_mitre_data = None
_groups = None
_group_ttps = None


def ensure_data():
    global _mitre_data, _groups, _group_ttps
    if _groups is None:
        _mitre_data = download_mitre_data()
        _groups, _group_ttps = parse_stix(_mitre_data)
    return _groups, _group_ttps


HTML_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>MITRE ATT&CK TTP Overlap Mapper</title>
<style>
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;background:#0d1117;color:#e6edf3;min-height:100vh}
.top{background:#161b22;border-bottom:1px solid #21262d;padding:16px 24px;display:flex;align-items:center;gap:12px}
.top h1{font-size:16px;font-weight:500}
.top .ver{font-size:11px;color:#7d8590;background:#21262d;padding:2px 8px;border-radius:4px}
.main{display:grid;grid-template-columns:320px 1fr;height:calc(100vh - 57px)}
.sidebar{background:#161b22;border-right:1px solid #21262d;padding:16px;overflow-y:auto}
.content{padding:16px;overflow-y:auto}
.field-label{font-size:11px;font-weight:500;color:#7d8590;text-transform:uppercase;letter-spacing:.5px;margin-bottom:6px}
textarea{width:100%;background:#0d1117;border:1px solid #21262d;color:#e6edf3;padding:10px;border-radius:6px;font-family:monospace;font-size:12px;resize:vertical;min-height:200px;line-height:1.6}
textarea:focus{outline:none;border-color:#388bfd}
.presets{margin:10px 0}
.preset-btn{display:block;width:100%;text-align:left;background:#21262d;border:none;color:#c9d1d9;padding:7px 10px;border-radius:5px;font-size:11px;cursor:pointer;margin-bottom:4px;transition:background .15s}
.preset-btn:hover{background:#30363d}
.run-btn{width:100%;background:#238636;border:none;color:#fff;padding:10px;border-radius:6px;font-size:13px;font-weight:500;cursor:pointer;margin-top:10px;transition:background .15s}
.run-btn:hover{background:#2ea043}
.run-btn:disabled{background:#21262d;color:#7d8590;cursor:not-allowed}
.export-row{display:flex;gap:6px;margin-top:10px}
.exp-btn{flex:1;background:#21262d;border:none;color:#c9d1d9;padding:7px;border-radius:5px;font-size:11px;cursor:pointer;transition:background .15s}
.exp-btn:hover{background:#30363d;color:#e6edf3}
.divider{height:1px;background:#21262d;margin:14px 0}
.stat-row{display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-bottom:14px}
.stat{background:#161b22;border:1px solid #21262d;border-radius:6px;padding:10px;text-align:center}
.stat-n{font-size:22px;font-weight:500}
.stat-l{font-size:10px;color:#7d8590;margin-top:2px}
.search-row{display:flex;gap:8px;margin-bottom:12px;align-items:center}
.search-row input,.search-row select{background:#161b22;border:1px solid #21262d;color:#e6edf3;padding:6px 10px;border-radius:5px;font-size:12px}
.search-row input{flex:1}
table{width:100%;border-collapse:collapse;font-size:12px}
th{background:#161b22;color:#7d8590;font-weight:500;font-size:11px;padding:8px 10px;text-align:left;border-bottom:1px solid #21262d;position:sticky;top:0;cursor:pointer;user-select:none;white-space:nowrap}
th:hover{color:#e6edf3}
td{padding:7px 10px;border-bottom:1px solid #161b22;vertical-align:middle}
tr:hover td{background:#161b22}
.gid{font-family:monospace;color:#79c0ff;font-size:11px}
.gname{font-weight:500;font-size:12px}
.galias{font-size:10px;color:#7d8590}
.bar-wrap{display:flex;align-items:center;gap:8px}
.bar{height:8px;border-radius:4px;background:#21262d;width:72px;overflow:hidden;flex-shrink:0}
.bar-fill{height:100%;border-radius:4px}
.s-high{background:#238636}
.s-mid{background:#9e6a03}
.s-low{background:#da3633}
.s-none{background:#21262d}
.score-num{font-size:12px;font-weight:500;min-width:38px;color:#c9d1d9}
.pill{display:inline-block;font-size:10px;padding:1px 5px;border-radius:3px;margin:1px;border:1px solid #30363d;color:#8b949e;font-family:monospace}
.pill.hit{background:#0d2a0d;border-color:#238636;color:#3fb950}
.loading{text-align:center;padding:40px;color:#7d8590}
.spinner{display:inline-block;width:20px;height:20px;border:2px solid #21262d;border-top-color:#238636;border-radius:50%;animation:spin .8s linear infinite;margin-right:8px;vertical-align:middle}
@keyframes spin{to{transform:rotate(360deg)}}
.empty{text-align:center;padding:60px;color:#7d8590}
.tag{display:inline-block;background:#1f2d3d;color:#79c0ff;font-size:10px;padding:1px 6px;border-radius:3px;margin:2px;font-family:monospace}
.alert{background:#1a2332;border:1px solid #1d4b8a;border-radius:6px;padding:10px;font-size:11px;color:#7db8f7;margin-bottom:10px}
</style>
</head>
<body>
<div class="top">
  <h1>🛡 MITRE ATT&amp;CK TTP Overlap Mapper</h1>
  <span class="ver">v2.0</span>
  <span class="ver" id="data-ver">Loading data...</span>
</div>
<div class="main">
  <div class="sidebar">
    <div class="field-label">Target TTPs</div>
    <textarea id="ttp-input" placeholder="T1595.002&#10;T1190&#10;T1059.004&#10;T1505.003&#10;T1078&#10;T1070&#10;T1539&#10;T1552&#10;T1021&#10;T1005&#10;T1486&#10;T1657"></textarea>

    <div class="presets" style="margin-top:10px">
      <div class="field-label" style="margin-bottom:6px">Presets</div>
      <button class="preset-btn" onclick="loadPreset('cve41940')">📋 CVE-2026-41940 (cPanel)</button>
      <button class="preset-btn" onclick="loadPreset('ransomware')">🔒 Ransomware TTPs</button>
      <button class="preset-btn" onclick="loadPreset('espionage')">🕵 Espionage TTPs</button>
      <button class="preset-btn" onclick="loadPreset('webshell')">🌐 Web Shell TTPs</button>
    </div>

    <button class="run-btn" id="run-btn" onclick="runAnalysis()">▶ Run Analysis</button>

    <div class="divider"></div>
    <div class="field-label">Export</div>
    <div class="export-row">
      <button class="exp-btn" onclick="exportFile('csv')">📄 CSV</button>
      <button class="exp-btn" onclick="exportFile('xlsx')">📊 Excel</button>
      <button class="exp-btn" onclick="exportFile('html')">🌐 HTML</button>
    </div>

    <div class="divider"></div>
    <div class="alert" id="status-box">Siap. Masukkan TTPs dan klik Run.</div>
  </div>

  <div class="content">
    <div id="results-area">
      <div class="empty">
        <div style="font-size:32px;margin-bottom:8px">🔍</div>
        <div>Masukkan TTPs di panel kiri dan klik <b>Run Analysis</b></div>
        <div style="margin-top:8px;font-size:11px">Data akan dianalisis terhadap semua 178+ grup di MITRE ATT&CK</div>
      </div>
    </div>
  </div>
</div>

<script>
const PRESETS = {
  cve41940: `T1595.002
T1190
T1059.004
T1505.003
T1078
T1070
T1539
T1552
T1021
T1005
T1486
T1657`,
  ransomware: `T1486
T1490
T1489
T1485
T1078
T1021
T1047
T1059.001
T1562`,
  espionage: `T1595
T1190
T1133
T1078
T1059
T1505
T1070
T1027
T1005
T1041
T1071`,
  webshell: `T1190
T1505.003
T1059.004
T1059.001
T1078
T1070
T1071
T1041`,
};

function loadPreset(key) {
  document.getElementById('ttp-input').value = PRESETS[key];
}

let allResults = [];
let sortCol = 3, sortDir = -1;

function runAnalysis() {
  const raw = document.getElementById('ttp-input').value;
  const ttps = raw.split('\\n').map(l => l.split('#')[0].trim()).filter(Boolean);
  if (!ttps.length) { alert('Masukkan minimal satu TTP!'); return; }

  document.getElementById('run-btn').disabled = true;
  document.getElementById('run-btn').textContent = '⏳ Analyzing...';
  document.getElementById('status-box').textContent = `Menganalisis ${ttps.length} TTPs...`;
  document.getElementById('results-area').innerHTML = '<div class="loading"><span class="spinner"></span>Memproses semua grup MITRE ATT&CK...</div>';

  fetch('/analyze', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({ttps})
  })
  .then(r => r.json())
  .then(data => {
    allResults = data.results;
    renderResults(data.target_ttps, data.total_groups);
    document.getElementById('status-box').textContent = `Selesai! ${data.total_groups} grup dianalisis.`;
    document.getElementById('data-ver').textContent = `ATT&CK ${data.attack_version || 'v14'}`;
  })
  .catch(e => {
    document.getElementById('results-area').innerHTML = `<div class="empty" style="color:#f87171">Error: ${e.message}</div>`;
    document.getElementById('status-box').textContent = 'Error. Cek console.';
  })
  .finally(() => {
    document.getElementById('run-btn').disabled = false;
    document.getElementById('run-btn').textContent = '▶ Run Analysis';
  });
}

function renderResults(targetTtps, totalGroups) {
  const filtered = getFiltered();
  const pct50 = allResults.filter(r => r.score / targetTtps.length >= 0.5).length;
  const pct75 = allResults.filter(r => r.score / targetTtps.length >= 0.75).length;

  document.getElementById('results-area').innerHTML = `
    <div class="stat-row">
      <div class="stat"><div class="stat-n">${targetTtps.length}</div><div class="stat-l">Target TTPs</div></div>
      <div class="stat"><div class="stat-n">${totalGroups}</div><div class="stat-l">Groups analyzed</div></div>
      <div class="stat"><div class="stat-n" style="color:#fbbf24">${pct50}</div><div class="stat-l">≥ 50% overlap</div></div>
      <div class="stat"><div class="stat-n" style="color:#f87171">${pct75}</div><div class="stat-l">≥ 75% overlap</div></div>
    </div>
    <div style="margin-bottom:10px">
      ${targetTtps.map(t => `<span class="tag">${t}</span>`).join('')}
    </div>
    <div class="search-row">
      <input type="text" id="search-box" placeholder="Cari nama / ID / alias / TTP..." oninput="filterTable()" />
      <select id="min-score" onchange="filterTable()">
        <option value="0">Semua</option>
        <option value="1">≥ 1</option>
        <option value="3">≥ 3</option>
        <option value="5">≥ 5</option>
        <option value="7">≥ 7</option>
        <option value="9">≥ 9</option>
      </select>
    </div>
    <div style="overflow-x:auto">
    <table>
      <thead><tr>
        <th onclick="sortTable(0)"># ↕</th>
        <th onclick="sortTable(1)">ID ↕</th>
        <th onclick="sortTable(2)">Group ↕</th>
        <th onclick="sortTable(3)">Score ↕</th>
        <th>Matched TTPs</th>
        <th>Missing TTPs</th>
      </tr></thead>
      <tbody id="tbody"></tbody>
    </table>
    </div>
  `;
  renderRows(filtered, targetTtps.length);
}

function barClass(score, total) {
  const p = score / total;
  if (p >= 0.75) return 's-high';
  if (p >= 0.4)  return 's-mid';
  if (p > 0)     return 's-low';
  return 's-none';
}

function renderRows(rows, total) {
  const tbody = document.getElementById('tbody');
  if (!tbody) return;
  tbody.innerHTML = rows.map(r => `
    <tr>
      <td style="color:#7d8590;text-align:center;width:40px">${r.rank}</td>
      <td><span class="gid">${r.group_id}</span></td>
      <td>
        <div class="gname">${r.group_name}</div>
        <div class="galias">${r.aliases}</div>
      </td>
      <td>
        <div class="bar-wrap">
          <div class="bar"><div class="bar-fill ${barClass(r.score,total)}" style="width:${Math.round(r.score/total*100)}%"></div></div>
          <span class="score-num">${r.score}/${total}</span>
        </div>
      </td>
      <td>${r.matched_ttps ? r.matched_ttps.split(', ').map(t=>`<span class="pill hit">${t}</span>`).join('') : '<span style="color:#7d8590">—</span>'}</td>
      <td>${r.missing_ttps ? r.missing_ttps.split(', ').map(t=>`<span class="pill">${t}</span>`).join('') : ''}</td>
    </tr>
  `).join('');
}

function getFiltered() {
  const q = (document.getElementById('search-box')?.value || '').toLowerCase();
  const minScore = parseInt(document.getElementById('min-score')?.value || '0');
  return allResults.filter(r =>
    r.score >= minScore &&
    (r.group_name.toLowerCase().includes(q) ||
     r.group_id.toLowerCase().includes(q) ||
     r.aliases.toLowerCase().includes(q) ||
     r.matched_ttps.toLowerCase().includes(q))
  );
}

function filterTable() {
  if (!allResults.length) return;
  const total = allResults[0]?.total || 12;
  renderRows(getFiltered(), total);
}

function sortTable(col) {
  if (sortCol === col) sortDir *= -1; else { sortCol = col; sortDir = -1; }
  const keys = ['rank','group_id','group_name','score'];
  allResults.sort((a,b) => {
    let av = a[keys[col]], bv = b[keys[col]];
    return typeof av === 'number' ? (av-bv)*sortDir : String(av).localeCompare(String(bv))*sortDir;
  });
  filterTable();
}

function exportFile(fmt) {
  if (!allResults.length) { alert('Jalankan analisis dulu!'); return; }
  const raw = document.getElementById('ttp-input').value;
  const ttps = raw.split('\\n').map(l => l.split('#')[0].trim()).filter(Boolean);
  fetch('/export', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({ttps, format: fmt})
  })
  .then(r => r.blob())
  .then(blob => {
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `mitre_overlap.${fmt}`;
    a.click();
  })
  .catch(e => alert('Export gagal: ' + e.message));
}

// Auto-load data saat halaman dibuka
fetch('/status').then(r => r.json()).then(d => {
  document.getElementById('data-ver').textContent = `ATT&CK ${d.version || 'loading...'}`;
  document.getElementById('status-box').textContent = `${d.groups} groups loaded. Siap.`;
}).catch(() => {
  document.getElementById('status-box').textContent = 'Menginisialisasi data...';
});

// Load preset default
loadPreset('cve41940');
</script>
</body>
</html>"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass  # Silent logging

    def send_json(self, data, status=200):
        body = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", len(body))
        self.end_headers()
        self.wfile.write(body)

    def send_bytes(self, data, content_type, filename):
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Disposition", f"attachment; filename={filename}")
        self.send_header("Content-Length", len(data))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/" or path == "/index.html":
            body = HTML_PAGE.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", len(body))
            self.end_headers()
            self.wfile.write(body)

        elif path == "/status":
            try:
                groups, _ = ensure_data()
                # Cek versi
                ver = "v14"
                if (_mitre_data and "spec_version" in _mitre_data):
                    ver = f"STIX {_mitre_data['spec_version']}"
                self.send_json({"groups": len(groups), "version": ver, "ok": True})
            except Exception as e:
                self.send_json({"error": str(e), "ok": False}, 500)
        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self):
        path = urlparse(self.path).path
        length = int(self.headers.get("Content-Length", 0))
        body = json.loads(self.rfile.read(length).decode())

        if path == "/analyze":
            try:
                ttps = [normalize_ttp(t) for t in body.get("ttps", [])]
                groups, group_ttps = ensure_data()
                results = compute_overlap(groups, group_ttps, ttps)

                # Cek versi
                ver = "v14"
                if _mitre_data:
                    objects = _mitre_data.get("objects", [])
                    for o in objects:
                        if o.get("type") == "x-mitre-collection":
                            ver = o.get("x_mitre_version", ver)
                            break

                self.send_json({
                    "results": results,
                    "target_ttps": ttps,
                    "total_groups": len(groups),
                    "attack_version": ver,
                })
            except Exception as e:
                self.send_json({"error": str(e)}, 500)

        elif path == "/export":
            try:
                ttps = [normalize_ttp(t) for t in body.get("ttps", [])]
                fmt = body.get("format", "csv")
                groups, group_ttps = ensure_data()
                results = compute_overlap(groups, group_ttps, ttps)

                import tempfile
                with tempfile.TemporaryDirectory() as tmp:
                    out = Path(tmp) / f"mitre_overlap.{fmt}"
                    if fmt == "csv":
                        export_csv(results, ttps, str(out))
                        ct = "text/csv"
                    elif fmt == "xlsx":
                        export_excel(results, ttps, str(out))
                        ct = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
                    elif fmt == "html":
                        export_html(results, ttps, str(out))
                        ct = "text/html"
                    else:
                        self.send_json({"error": "Unknown format"}, 400)
                        return

                    data_bytes = out.read_bytes()
                    self.send_bytes(data_bytes, ct, out.name)
            except Exception as e:
                self.send_json({"error": str(e)}, 500)


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    port = int(os.environ.get("PORT", 5000))
    print(f"\n  🛡  MITRE ATT&CK TTP Overlap Mapper")
    print(f"  ─────────────────────────────────────")
    print(f"  Menginisialisasi data MITRE ATT&CK...")

    try:
        ensure_data()
        print(f"  ✓ Data loaded: {len(_groups)} groups")
    except Exception as e:
        print(f"  ⚠ Data belum tersedia: {e}")
        print(f"  → Download manual: https://github.com/mitre-attack/attack-stix-data")
        print(f"  → Simpan ke: .mitre_cache/enterprise-attack.json")

    server = HTTPServer(("localhost", port), Handler)
    url = f"http://localhost:{port}"
    print(f"\n  ✓ Server berjalan di: {url}")
    print(f"  → Buka browser dan akses URL di atas")
    print(f"  → Tekan Ctrl+C untuk berhenti\n")

    # Auto-buka browser
    threading.Timer(1.0, lambda: webbrowser.open(url)).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n  Server dihentikan.")


if __name__ == "__main__":
    main()
