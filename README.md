# MITRE ATT&CK TTP Overlap Mapper

Tool otomatis untuk menghitung berapa banyak TTP yang overlap antara
TTPs yang kamu tentukan dengan semua APT group di MITRE ATT&CK.

## Cara Install

```bash
pip install requests openpyxl pandas mitreattack-python
```

## Cara Pakai

### 1. Input langsung dari command line
```bash
python mitre_ttp_mapper.py --ttps T1595.002 T1190 T1059.004 T1505.003 T1078 T1070 T1539 T1552 T1021 T1005 T1486 T1657
```

### 2. Input dari file TTP (lebih praktis)
```bash
python mitre_ttp_mapper.py --ttps-file ttps_cve-2026-41940.txt
```

### 3. Hanya top 20 grup
```bash
python mitre_ttp_mapper.py --ttps-file ttps_cve-2026-41940.txt --top 20
```

### 4. Paksa update data MITRE terbaru
```bash
python mitre_ttp_mapper.py --ttps-file ttps_cve-2026-41940.txt --force-update
```

### 5. Custom output directory
```bash
python mitre_ttp_mapper.py --ttps-file ttps_cve-2026-41940.txt --output-dir ./hasil --prefix laporan_apt
```

## Output

| File | Deskripsi |
|------|-----------|
| `*.csv` | Data mentah semua grup, bisa dibuka Excel/Python |
| `*.xlsx` | Excel dengan bar chart top 30, color coding score |
| `*.html` | Dashboard interaktif — filter, search, sort, export |

## Auto-Update

Data MITRE di-cache selama 24 jam di folder `.mitre_cache/`.
Setiap kali dijalankan, script otomatis cek apakah cache sudah expired.
Gunakan `--force-update` untuk paksa download ulang kapan saja.

## Format File TTP

```
# Komentar diawali #, diabaikan
T1595.002   # Bisa pakai komentar inline
T1190
T1059.004
T1505.003
```

Mendukung format:
- `T1059.004` (titik)
- `T1059/004` (slash — otomatis dikonversi)
- `t1190` (lowercase — otomatis uppercase)

## Cara Download Data MITRE Manual (jika network terbatas)

1. Buka: https://github.com/mitre-attack/attack-stix-data
2. Download file: `enterprise-attack/enterprise-attack-14.1.json`
3. Letakkan di: `.mitre_cache/enterprise-attack.json`
4. Jalankan script tanpa `--force-update`

## Update MITRE Versi Baru

MITRE biasanya release update 2-3x/tahun. Untuk update:
```bash
python mitre_ttp_mapper.py --ttps-file ttps.txt --force-update
```

Atau hapus folder `.mitre_cache/` lalu jalankan ulang.
