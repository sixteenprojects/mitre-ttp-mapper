#!/usr/bin/env python3
"""
update_mitre.py — Cek dan update data MITRE ATT&CK ke versi terbaru.
Jalankan: python update_mitre.py
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))
from mitre_ttp_mapper import download_mitre_data, get_latest_version, VERSION_FILE, CACHE_FILE

def main():
    print("MITRE ATT&CK Data Updater")
    print("=" * 40)

    latest = get_latest_version()
    if latest:
        print(f"Versi terbaru di GitHub : {latest}")
    else:
        print("Versi terbaru           : (tidak dapat dicek — mungkin offline)")

    if CACHE_FILE.exists():
        import time
        age = (time.time() - CACHE_FILE.stat().st_mtime) / 3600
        cached_ver = VERSION_FILE.read_text().strip() if VERSION_FILE.exists() else "unknown"
        print(f"Cache lokal             : {cached_ver} (usia: {age:.1f} jam)")

        if latest and latest == cached_ver:
            print("\n✓ Cache sudah up-to-date!")
            yn = input("Paksa download ulang? (y/N): ").strip().lower()
            if yn != 'y':
                return
    else:
        print("Cache lokal             : tidak ada")

    print("\nDownloading...")
    try:
        data = download_mitre_data(force=True)
        groups = [o for o in data.get("objects", []) if o.get("type") == "intrusion-set"]
        techniques = [o for o in data.get("objects", []) if o.get("type") == "attack-pattern"]
        print(f"\n✓ Berhasil!")
        print(f"  Jumlah groups     : {len(groups)}")
        print(f"  Jumlah techniques : {len(techniques)}")
        print(f"  File cache        : {CACHE_FILE}")
    except Exception as e:
        print(f"\n✗ Gagal: {e}")
        print("\nCara manual:")
        print("  1. Buka: https://github.com/mitre-attack/attack-stix-data")
        print("  2. Download: enterprise-attack/enterprise-attack-14.1.json")
        print(f"  3. Simpan ke: {CACHE_FILE}")

if __name__ == "__main__":
    main()
