"""Run the whole pipeline: python -m radar.pipeline [--skip-nvd] [--skip-epss] [--kev-file PATH]"""
import argparse
import json
from datetime import date
from pathlib import Path

from . import db, epss, export, kev, nvd, quality
from .config import DB_PATH, SITE_DATA_DIR


def main(argv=None):
    p = argparse.ArgumentParser(description="Refresh the Patch Priority Radar data")
    p.add_argument("--kev-file", type=Path, help="use a downloaded KEV JSON instead of the internet")
    p.add_argument("--skip-epss", action="store_true", help="do not call the EPSS API")
    p.add_argument("--skip-nvd", action="store_true", help="do not call the NVD API")
    p.add_argument("--db", type=Path, default=DB_PATH)
    p.add_argument("--out", type=Path, default=SITE_DATA_DIR)
    args = p.parse_args(argv)

    conn = db.connect(args.db)
    previous = conn.execute("SELECT COUNT(*) FROM kev").fetchone()[0]

    print("1/4 Downloading CISA KEV catalog...")
    raw = json.loads(args.kev_file.read_text(encoding="utf-8")) if args.kev_file else kev.fetch_catalog()
    rows, meta = kev.parse_catalog(raw)
    quality.check_kev(rows, previous)
    new_ids = db.upsert_kev(conn, rows)
    print(f"    {len(rows)} entries (catalog {meta['catalog_version']}), {len(new_ids)} new to this database")

    epss_count = 0
    if not args.skip_epss:
        print("2/4 Fetching EPSS scores...")
        scores = epss.fetch_scores([r["cve_id"] for r in rows])
        coverage = quality.check_epss(scores, len(rows))
        db.save_epss(conn, scores)
        epss_count = len(scores)
        print(f"    scored {epss_count} CVEs ({coverage:.0%} coverage)")
    else:
        print("2/4 Skipping EPSS")

    nvd_count = 0
    if not args.skip_nvd:
        print("3/4 Fetching NVD severity scores for the whole catalog...")
        try:
            results = nvd.fetch_kev_cves()
        except RuntimeError as err:
            # NVD has outages. Keep yesterday's scores rather than failing the whole run.
            print(f"    NVD unavailable, keeping saved scores: {err}")
            results = {}
        kev_ids = {r["cve_id"] for r in rows}
        db.save_nvd_many(conn, {c: i for c, i in results.items() if c in kev_ids})
        nvd_count = len(results)
        print(f"    {nvd_count} CVEs from NVD, {len(kev_ids - set(results))} KEV entries not in NVD's list yet")
    else:
        print("3/4 Skipping NVD")

    print("4/4 Exporting site data...")
    summary = export.export_site_data(conn, args.out, meta)
    db.log_run(conn, run_date=date.today().isoformat(), catalog_version=meta["catalog_version"],
               kev_count=len(rows), new_kev=len(new_ids), epss_scored=epss_count, nvd_scored=nvd_count)
    print(f"    wrote {args.out} ({summary['total']} rows, {summary['new_this_week']} added in the last 7 days)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
