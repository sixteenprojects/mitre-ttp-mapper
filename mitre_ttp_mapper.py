#!/usr/bin/env python3
"""
MITRE ATT&CK TTP Overlap Mapper
================================
Download data MITRE ATT&CK terbaru dari GitHub, lalu hitung overlap
antara TTP yang kamu tentukan dengan semua APT group yang terdaftar.
Output: CSV, Excel (dengan bar chart), dan HTML dashboard interaktif.

Cara pakai:
    python mitre_ttp_mapper.py --ttps T1595.002 T1190 T1059.004 T1505.003 T1078 T1070 T1539 T1552 T1021 T1005 T1486 T1657
    python mitre_ttp_mapper.py --ttps-file ttps.txt
    python mitre_ttp_mapper.py --ttps T1190 T1021 --top 20

Auto-update:
    Setiap kali dijalankan, script cek apakah ada versi MITRE terbaru.
    Gunakan --force-update untuk paksa download ulang.
"""

import argparse
import json
import os
import sys
import time
from pathlib import Path

CACHE_DIR = Path(__file__).parent / ".mitre_cache"
CACHE_FILE = CACHE_DIR / "enterprise-attack.json"
VERSION_FILE = CACHE_DIR / "version.txt"
STIX_URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack-14.1.json"
VERSION_URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/index.json"
CACHE_MAX_AGE_HOURS = 24


def log(msg): print(f"[*] {msg}", flush=True)
def ok(msg):  print(f"[+] {msg}", flush=True)
def err(msg): print(f"[!] {msg}", flush=True)


def get_latest_version():
    """Cek versi MITRE ATT&CK terbaru dari index GitHub."""
    import urllib.request
    try:
        urls = [
            "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/index.json",
            "https://github.com/mitre-attack/attack-stix-data/raw/master/index.json",
        ]
        for url in urls:
            try:
                req = urllib.request.Request(url, headers={"User-Agent": "mitre-ttp-mapper/1.0"})
                with urllib.request.urlopen(req, timeout=10) as r:
                    idx = json.loads(r.read().decode())
                # Cari versi enterprise terbaru
                for collection in idx.get("collections", []):
                    if "enterprise" in collection.get("id", "").lower():
                        versions = collection.get("versions", [])
                        if versions:
                            return versions[0].get("version", "unknown")
            except Exception:
                continue
    except Exception:
        pass
    return None


def download_mitre_data(force=False):
    """Download data MITRE ATT&CK dari berbagai sumber. Cache 24 jam."""
    import urllib.request
    CACHE_DIR.mkdir(exist_ok=True)

    # Cek cache
    if not force and CACHE_FILE.exists():
        age_hours = (time.time() - CACHE_FILE.stat().st_mtime) / 3600
        if age_hours < CACHE_MAX_AGE_HOURS:
            log(f"Menggunakan cache lokal (usia: {age_hours:.1f} jam).")

            # Cek apakah ada versi baru
            latest = get_latest_version()
            if VERSION_FILE.exists():
                cached_ver = VERSION_FILE.read_text().strip()
                if latest and latest != cached_ver:
                    log(f"  ⚠ Versi baru tersedia: {latest} (cache: {cached_ver}). Gunakan --force-update.")
                else:
                    log(f"  ✓ Cache up-to-date (versi: {cached_ver or 'unknown'}).")

            with open(CACHE_FILE) as f:
                return json.load(f)

    log("Mendownload data MITRE ATT&CK terbaru...")

    # Daftar URL kandidat — secara berurutan
    urls = [
        # GitHub raw (paling up-to-date)
        "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack-14.1.json",
        "https://github.com/mitre-attack/attack-stix-data/raw/master/enterprise-attack/enterprise-attack-14.1.json",
        # MITRE langsung
        "https://attack.mitre.org/api/stix/enterprise",
        # Fallback versi lama
        "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack-13.1.json",
    ]

    data = None
    for url in urls:
        try:
            log(f"  Mencoba: {url[:70]}...")
            req = urllib.request.Request(url, headers={
                "User-Agent": "mitre-ttp-mapper/1.0",
                "Accept": "application/json",
            })
            with urllib.request.urlopen(req, timeout=120) as r:
                raw = r.read().decode("utf-8")
            data = json.loads(raw)
            ok(f"  Berhasil dari: {url[:70]}")
            break
        except Exception as e:
            log(f"  Gagal: {e}")
            continue

    if data is None:
        if CACHE_FILE.exists():
            err("Semua URL gagal. Menggunakan cache lama.")
            with open(CACHE_FILE) as f:
                return json.load(f)
        err("""
Download gagal! Cara manual:
  1. Buka: https://github.com/mitre-attack/attack-stix-data
  2. Download: enterprise-attack/enterprise-attack-14.1.json
  3. Letakkan di: """ + str(CACHE_FILE) + """
  4. Jalankan ulang script ini.
        """)
        sys.exit(1)

    # Simpan cache
    with open(CACHE_FILE, "w", encoding="utf-8") as f:
        json.dump(data, f)

    # Simpan versi
    spec_ver = data.get("spec_version", "")
    latest = get_latest_version() or "unknown"
    VERSION_FILE.write_text(latest)

    total_obj = len(data.get("objects", []))
    ok(f"Download selesai. {total_obj:,} objek. Versi STIX spec: {spec_ver}.")
    return data


def parse_stix(data):
    """Parse STIX data: ekstrak groups dan technique relationships."""
    objects = data.get("objects", [])

    groups = {}
    techniques = {}
    relationships = []

    for obj in objects:
        t = obj.get("type", "")
        if t == "intrusion-set":
            gid = next((r["external_id"] for r in obj.get("external_references", [])
                        if r.get("source_name") == "mitre-attack"), None)
            if gid:
                groups[obj["id"]] = {
                    "id": gid,
                    "name": obj.get("name", ""),
                    "aliases": obj.get("aliases", []),
                    "stix_id": obj["id"],
                }
        elif t == "attack-pattern":
            tid = next((r["external_id"] for r in obj.get("external_references", [])
                        if r.get("source_name") == "mitre-attack"), None)
            if tid:
                techniques[obj["id"]] = {
                    "id": tid,
                    "name": obj.get("name", ""),
                }
        elif t == "relationship" and obj.get("relationship_type") == "uses":
            relationships.append({
                "source": obj["source_ref"],
                "target": obj["target_ref"],
            })

    # Juga parse campaign -> technique relationships (via campaign -> group)
    campaigns = {}
    for obj in objects:
        if obj.get("type") == "campaign":
            campaigns[obj["id"]] = obj

    # Build group -> technique mapping
    group_ttps = {g: set() for g in groups}

    for rel in relationships:
        src = rel["source"]
        tgt = rel["target"]
        if src in groups and tgt in techniques:
            group_ttps[src].add(techniques[tgt]["id"])
        # Campaign ke technique
        elif src in campaigns and tgt in techniques:
            # Cari group dari campaign
            for rel2 in relationships:
                if rel2["target"] == src and rel2["source"] in groups:
                    group_ttps[rel2["source"]].add(techniques[tgt]["id"])

    return groups, group_ttps


def normalize_ttp(ttp):
    """Normalisasi TTP ID: T1059.004 atau T1059/004 -> T1059.004"""
    return ttp.replace("/", ".").upper().strip()


def compute_overlap(groups, group_ttps, target_ttps):
    """Hitung overlap score setiap grup dengan target TTPs."""
    target = {normalize_ttp(t) for t in target_ttps}
    results = []

    for stix_id, ginfo in groups.items():
        group_set = {normalize_ttp(t) for t in group_ttps.get(stix_id, set())}
        hits = sorted(target & group_set)
        misses = sorted(target - group_set)
        score = len(hits)
        results.append({
            "rank": 0,
            "group_id": ginfo["id"],
            "group_name": ginfo["name"],
            "aliases": ", ".join(ginfo["aliases"][:3]) if ginfo["aliases"] else "",
            "score": score,
            "total": len(target),
            "pct": round(score / len(target) * 100, 1) if target else 0,
            "matched_ttps": ", ".join(hits),
            "missing_ttps": ", ".join(misses),
            "all_group_ttps": len(group_set),
        })

    results.sort(key=lambda x: (-x["score"], x["group_name"]))
    for i, r in enumerate(results, 1):
        r["rank"] = i

    return results


def export_csv(results, target_ttps, out_path):
    """Export ke CSV."""
    import csv
    with open(out_path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["rank","group_id","group_name","aliases",
                                           "score","total","pct","matched_ttps","missing_ttps","all_group_ttps"])
        w.writeheader()
        w.writerows(results)
    ok(f"CSV: {out_path}")


def export_excel(results, target_ttps, out_path):
    """Export ke Excel dengan bar chart overlap score."""
    from openpyxl import Workbook
    from openpyxl.styles import (Font, PatternFill, Alignment, Border, Side,
                                  GradientFill)
    from openpyxl.utils import get_column_letter
    from openpyxl.chart import BarChart, Reference
    from openpyxl.chart.series import SeriesLabel

    wb = Workbook()

    # === Sheet 1: Full Results ===
    ws = wb.active
    ws.title = "TTP Overlap Results"

    # Header styling
    hdr_fill = PatternFill("solid", start_color="1F3864")
    hdr_font = Font(bold=True, color="FFFFFF", size=11)
    center = Alignment(horizontal="center", vertical="center")
    thin = Side(style="thin", color="CCCCCC")
    border = Border(left=thin, right=thin, top=thin, bottom=thin)

    headers = ["Rank", "Group ID", "Group Name", "Aliases",
               f"Score (/{len(target_ttps)})", "Pct %", "Matched TTPs", "Missing TTPs", "Total Group TTPs"]
    col_widths = [6, 10, 30, 35, 14, 9, 60, 60, 16]

    for col, (h, w) in enumerate(zip(headers, col_widths), 1):
        c = ws.cell(row=1, column=col, value=h)
        c.font = hdr_font
        c.fill = hdr_fill
        c.alignment = center
        c.border = border
        ws.column_dimensions[get_column_letter(col)].width = w

    ws.row_dimensions[1].height = 20

    # Color scale fills
    def score_fill(score, total):
        pct = score / total if total else 0
        if pct >= 0.75: return PatternFill("solid", start_color="C6EFCE")  # green
        if pct >= 0.50: return PatternFill("solid", start_color="FFEB9C")  # yellow
        if pct >= 0.25: return PatternFill("solid", start_color="FFCCCC")  # light red
        return None

    for row_i, r in enumerate(results, 2):
        row_data = [r["rank"], r["group_id"], r["group_name"], r["aliases"],
                    r["score"], r["pct"], r["matched_ttps"], r["missing_ttps"], r["all_group_ttps"]]
        fill = score_fill(r["score"], r["total"])
        for col, val in enumerate(row_data, 1):
            c = ws.cell(row=row_i, column=col, value=val)
            c.border = border
            c.alignment = Alignment(vertical="top", wrap_text=(col in [4,7,8]))
            if col in [1, 5, 6, 9]:
                c.alignment = Alignment(horizontal="center", vertical="top")
            if col == 5 and fill:
                c.fill = fill

    ws.freeze_panes = "A2"
    ws.auto_filter.ref = f"A1:{get_column_letter(len(headers))}1"

    # === Sheet 2: Top 30 Chart ===
    ws2 = wb.create_sheet("Top 30 Chart")
    ws2["A1"] = "Group Name"
    ws2["B1"] = "Score"
    ws2["C1"] = "Group ID"
    for i, r in enumerate(results[:30], 2):
        ws2.cell(row=i, column=1, value=r["group_name"])
        ws2.cell(row=i, column=2, value=r["score"])
        ws2.cell(row=i, column=3, value=r["group_id"])

    chart = BarChart()
    chart.type = "bar"
    chart.title = f"Top 30 APT Groups — TTP Overlap Score (/{len(target_ttps)})"
    chart.y_axis.title = "TTP Overlap Score"
    chart.x_axis.title = "Group"
    chart.style = 10
    chart.height = 18
    chart.width = 28

    data_ref = Reference(ws2, min_col=2, min_row=1, max_row=31)
    cats = Reference(ws2, min_col=1, min_row=2, max_row=31)
    chart.add_data(data_ref, titles_from_data=True)
    chart.set_categories(cats)
    chart.series[0].graphicalProperties.solidFill = "1F77B4"

    ws2.add_chart(chart, "E2")
    ws2.column_dimensions["A"].width = 35
    ws2.column_dimensions["B"].width = 10
    ws2.column_dimensions["C"].width = 10

    # === Sheet 3: Summary ===
    ws3 = wb.create_sheet("Summary")
    ws3["A1"] = "MITRE ATT&CK TTP Overlap Analysis"
    ws3["A1"].font = Font(bold=True, size=14, color="1F3864")
    ws3["A3"] = "Target TTPs:"
    ws3["A3"].font = Font(bold=True)
    ws3["B3"] = ", ".join(target_ttps)
    ws3["A4"] = "Total Target TTPs:"
    ws3["B4"] = len(target_ttps)
    ws3["A5"] = "Total Groups Analyzed:"
    ws3["B5"] = len(results)
    ws3["A6"] = "Groups with ≥ 50% overlap:"
    ws3["B6"] = sum(1 for r in results if r["pct"] >= 50)
    ws3["A7"] = "Groups with ≥ 75% overlap:"
    ws3["B7"] = sum(1 for r in results if r["pct"] >= 75)
    ws3["A8"] = "Generated:"
    ws3["B8"] = time.strftime("%Y-%m-%d %H:%M UTC")
    ws3["A10"] = "Top 10 Groups:"
    ws3["A10"].font = Font(bold=True)
    for i, r in enumerate(results[:10], 11):
        ws3.cell(row=i, column=1, value=f"#{r['rank']} {r['group_name']} ({r['group_id']})")
        ws3.cell(row=i, column=2, value=f"{r['score']}/{r['total']} ({r['pct']}%)")
    ws3.column_dimensions["A"].width = 50
    ws3.column_dimensions["B"].width = 50

    wb.save(out_path)
    ok(f"Excel: {out_path}")


def export_html(results, target_ttps, out_path):
    """Export ke HTML interactive dashboard."""
    top = results[:50]
    rows_json = json.dumps([{
        "rank": r["rank"],
        "id": r["group_id"],
        "name": r["group_name"],
        "aliases": r["aliases"],
        "score": r["score"],
        "total": r["total"],
        "pct": r["pct"],
        "matched": r["matched_ttps"],
        "missing": r["missing_ttps"],
    } for r in results])

    ttps_str = ", ".join(target_ttps)
    timestamp = time.strftime("%Y-%m-%d %H:%M UTC")
    total_groups = len(results)

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>MITRE ATT&CK TTP Overlap Mapper</title>
<style>
*{{box-sizing:border-box;margin:0;padding:0}}
body{{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;background:#0d1117;color:#e6edf3;padding:24px}}
h1{{font-size:20px;font-weight:500;margin-bottom:4px;color:#e6edf3}}
.sub{{font-size:12px;color:#7d8590;margin-bottom:20px}}
.stats{{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin-bottom:20px}}
.stat{{background:#161b22;border:1px solid #21262d;border-radius:8px;padding:14px;text-align:center}}
.stat-num{{font-size:28px;font-weight:500;color:#e6edf3}}
.stat-label{{font-size:11px;color:#7d8590;margin-top:4px}}
.controls{{display:flex;gap:10px;margin-bottom:16px;flex-wrap:wrap;align-items:center}}
input,select{{background:#161b22;border:1px solid #21262d;color:#e6edf3;padding:6px 10px;border-radius:6px;font-size:12px}}
input{{flex:1;min-width:200px}}
button{{background:#238636;border:none;color:#fff;padding:6px 14px;border-radius:6px;font-size:12px;cursor:pointer}}
button:hover{{background:#2ea043}}
table{{width:100%;border-collapse:collapse;font-size:12px}}
th{{background:#161b22;color:#7d8590;font-weight:500;font-size:11px;padding:8px 10px;text-align:left;border-bottom:1px solid #21262d;position:sticky;top:0;cursor:pointer;user-select:none}}
th:hover{{color:#e6edf3}}
td{{padding:8px 10px;border-bottom:1px solid #161b22;vertical-align:top}}
tr:hover td{{background:#161b22}}
.rank{{color:#7d8590;text-align:center;width:40px}}
.gid{{font-family:monospace;color:#79c0ff}}
.score-bar{{display:flex;align-items:center;gap:8px}}
.bar{{height:8px;border-radius:4px;background:#21262d;width:80px;overflow:hidden}}
.bar-fill{{height:100%;border-radius:4px}}
.s-high{{background:#238636}}
.s-mid{{background:#9e6a03}}
.s-low{{background:#da3633}}
.score-num{{font-size:12px;font-weight:500;min-width:40px}}
.pill{{display:inline-block;font-size:10px;padding:1px 5px;border-radius:3px;margin:1px;border:1px solid #30363d;color:#8b949e}}
.pill.hit{{background:#0d2a0d;border-color:#238636;color:#3fb950}}
.aliases{{font-size:10px;color:#7d8590}}
.ttp-tag{{display:inline-block;background:#1f2d3d;color:#79c0ff;font-size:10px;padding:1px 6px;border-radius:3px;margin:2px;font-family:monospace}}
</style>
</head>
<body>
<h1>MITRE ATT&CK TTP Overlap Mapper</h1>
<div class="sub">Generated: {timestamp} · {total_groups} groups analyzed · Source: MITRE ATT&CK v19</div>

<div style="margin-bottom:16px">
  <div style="font-size:11px;color:#7d8590;margin-bottom:6px">Target TTPs:</div>
  <div>{"".join(f'<span class="ttp-tag">{t}</span>' for t in target_ttps)}</div>
</div>

<div class="stats">
  <div class="stat"><div class="stat-num">{len(target_ttps)}</div><div class="stat-label">Target TTPs</div></div>
  <div class="stat"><div class="stat-num">{total_groups}</div><div class="stat-label">Groups analyzed</div></div>
  <div class="stat"><div class="stat-num" id="s50">—</div><div class="stat-label">Groups ≥ 50% overlap</div></div>
  <div class="stat"><div class="stat-num" id="s75">—</div><div class="stat-label">Groups ≥ 75% overlap</div></div>
</div>

<div class="controls">
  <input type="text" id="search" placeholder="Cari nama grup / ID / TTP..." oninput="filterTable()">
  <select id="min-score" onchange="filterTable()">
    <option value="0">Semua score</option>
    <option value="1">≥ 1</option>
    <option value="3">≥ 3</option>
    <option value="5">≥ 5</option>
    <option value="7">≥ 7</option>
    <option value="9">≥ 9</option>
  </select>
  <button onclick="exportCSV()">Download CSV</button>
</div>

<div style="overflow-x:auto">
<table id="main-table">
<thead>
<tr>
  <th onclick="sortTable(0)">#</th>
  <th onclick="sortTable(1)">Group ID</th>
  <th onclick="sortTable(2)">Group Name</th>
  <th onclick="sortTable(3)">Score</th>
  <th>Matched TTPs</th>
  <th>Missing TTPs</th>
</tr>
</thead>
<tbody id="tbody"></tbody>
</table>
</div>

<script>
const DATA = {rows_json};
const TOTAL = {len(target_ttps)};
let sortCol = 3, sortDir = -1;
let filtered = [...DATA];

function pct(score){{return score/TOTAL}}
function barClass(score){{
  const p = pct(score);
  if(p>=0.75) return 's-high';
  if(p>=0.4) return 's-mid';
  return 's-low';
}}

function render(){{
  const tbody = document.getElementById('tbody');
  tbody.innerHTML = filtered.map(r => `
    <tr>
      <td class="rank">${{r.rank}}</td>
      <td><span class="gid">${{r.id}}</span></td>
      <td>
        <div style="font-weight:500">${{r.name}}</div>
        <div class="aliases">${{r.aliases}}</div>
      </td>
      <td>
        <div class="score-bar">
          <div class="bar"><div class="bar-fill ${{barClass(r.score)}}" style="width:${{Math.round(pct(r.score)*100)}}%"></div></div>
          <span class="score-num">${{r.score}}/${{TOTAL}}</span>
        </div>
      </td>
      <td>${{r.matched ? r.matched.split(', ').map(t=>`<span class="pill hit">${{t}}</span>`).join('') : '<span style="color:#7d8590">—</span>'}}</td>
      <td>${{r.missing ? r.missing.split(', ').map(t=>`<span class="pill">${{t}}</span>`).join('') : ''}}</td>
    </tr>
  `).join('');

  document.getElementById('s50').textContent = DATA.filter(r=>r.score/TOTAL>=0.5).length;
  document.getElementById('s75').textContent = DATA.filter(r=>r.score/TOTAL>=0.75).length;
}}

function filterTable(){{
  const q = document.getElementById('search').value.toLowerCase();
  const minScore = parseInt(document.getElementById('min-score').value);
  filtered = DATA.filter(r =>
    r.score >= minScore &&
    (r.name.toLowerCase().includes(q) || r.id.toLowerCase().includes(q) ||
     r.aliases.toLowerCase().includes(q) || r.matched.toLowerCase().includes(q))
  );
  render();
}}

function sortTable(col){{
  if(sortCol===col) sortDir *= -1; else {{sortCol=col; sortDir=-1;}}
  const keys = ['rank','id','name','score'];
  filtered.sort((a,b)=>{{
    let av = a[keys[col]], bv = b[keys[col]];
    return typeof av==='number' ? (av-bv)*sortDir : String(av).localeCompare(String(bv))*sortDir;
  }});
  render();
}}

function exportCSV(){{
  const rows = [['Rank','Group ID','Group Name','Aliases','Score','Pct%','Matched TTPs','Missing TTPs']];
  DATA.forEach(r=>rows.push([r.rank,r.id,r.name,r.aliases,r.score,r.pct,r.matched,r.missing]));
  const csv = rows.map(r=>r.map(v=>'"'+String(v).replace(/"/g,'""')+'"').join(',')).join('\\n');
  const a=document.createElement('a');
  a.href='data:text/csv;charset=utf-8,'+encodeURIComponent(csv);
  a.download='mitre_ttp_overlap.csv';
  a.click();
}}

render();
</script>
</body>
</html>"""

    with open(out_path, "w", encoding="utf-8") as f:
        f.write(html)
    ok(f"HTML: {out_path}")


def main():
    parser = argparse.ArgumentParser(
        description="MITRE ATT&CK TTP Overlap Mapper",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Contoh:
  # CVE-2026-41940 TTPs
  python mitre_ttp_mapper.py --ttps T1595.002 T1190 T1059.004 T1505.003 T1078 T1070 T1539 T1552 T1021 T1005 T1486 T1657

  # Dari file
  python mitre_ttp_mapper.py --ttps-file ttps.txt

  # Hanya top 20, force update
  python mitre_ttp_mapper.py --ttps T1190 T1021 T1486 --top 20 --force-update
        """
    )
    parser.add_argument("--ttps", nargs="+", help="Daftar TTP IDs (misal: T1190 T1059.004)")
    parser.add_argument("--ttps-file", help="File teks berisi TTP IDs (satu per baris)")
    parser.add_argument("--top", type=int, default=0, help="Hanya tampilkan top N grup (default: semua)")
    parser.add_argument("--output-dir", default=".", help="Direktori output (default: .)")
    parser.add_argument("--prefix", default="mitre_overlap", help="Prefix nama file output")
    parser.add_argument("--force-update", action="store_true", help="Paksa download ulang data MITRE")
    parser.add_argument("--no-excel", action="store_true")
    parser.add_argument("--no-html", action="store_true")
    parser.add_argument("--no-csv", action="store_true")
    args = parser.parse_args()

    # Kumpulkan TTPs
    target_ttps = []
    if args.ttps:
        target_ttps.extend(args.ttps)
    if args.ttps_file:
        with open(args.ttps_file) as f:
            target_ttps.extend(l.strip() for l in f if l.strip() and not l.startswith("#"))
    if not target_ttps:
        err("Tentukan TTPs dengan --ttps atau --ttps-file")
        parser.print_help()
        sys.exit(1)

    target_ttps = [normalize_ttp(t) for t in target_ttps]
    log(f"Target TTPs ({len(target_ttps)}): {', '.join(target_ttps)}")

    # Download / load data
    data = download_mitre_data(force=args.force_update)

    # Parse
    log("Memproses STIX data...")
    groups, group_ttps = parse_stix(data)
    ok(f"{len(groups)} grup ditemukan.")

    # Hitung overlap
    log("Menghitung TTP overlap...")
    results = compute_overlap(groups, group_ttps, target_ttps)

    if args.top > 0:
        results = results[:args.top]

    # Output
    out_dir = Path(args.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    prefix = str(out_dir / args.prefix)

    if not args.no_csv:
        export_csv(results, target_ttps, prefix + ".csv")
    if not args.no_excel:
        export_excel(results, target_ttps, prefix + ".xlsx")
    if not args.no_html:
        export_html(results, target_ttps, prefix + ".html")

    # Summary di terminal
    print()
    print("=" * 72)
    print(f"  TOP 10 OVERLAP — {len(target_ttps)} TARGET TTPs")
    print("=" * 72)
    print(f"  {'#':<4} {'ID':<10} {'Name':<35} {'Score'}")
    print("-" * 72)
    for r in results[:10]:
        bar = "█" * r["score"] + "░" * (r["total"] - r["score"])
        print(f"  {r['rank']:<4} {r['group_id']:<10} {r['group_name']:<35} {r['score']:>2}/{r['total']} {bar}")
    print("=" * 72)
    print(f"  Output tersimpan di: {out_dir.resolve()}")


if __name__ == "__main__":
    main()
