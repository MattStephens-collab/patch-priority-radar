"""Star-schema CSVs for the Power BI report.

The website reads one wide table (the `radar` view). Power BI works better with a
star schema: one fact table of flaws in the middle, small lookup tables around it.
This module reshapes the same database into that layout. Nothing is rescored; every
number is the one CISA, FIRST or NIST published.

    python -m radar.powerbi                      # write powerbi/data/ from data/radar.db
    python -m radar.powerbi --epss-months 12     # also pull 12 monthly EPSS snapshots from FIRST

The daily pipeline also writes these files to site/data/powerbi/, so a report built on
the web addresses refreshes from the live site.
"""
import argparse
import csv
import sqlite3
from datetime import date, timedelta
from pathlib import Path

from .config import DB_PATH, ROOT

OUT_DIR = ROOT / "powerbi" / "data"
CWE_NAMES = ROOT / "powerbi" / "reference" / "cwe_names.csv"

# Order matters for sorting in Power BI ("Sort by column").
SEVERITIES = [
    # label, sort, low, high, CVSS range as NVD defines it
    ("CRITICAL", 1, 9.0, 10.0, "9.0 to 10.0"),
    ("HIGH", 2, 7.0, 8.9, "7.0 to 8.9"),
    ("MEDIUM", 3, 4.0, 6.9, "4.0 to 6.9"),
    ("LOW", 4, 0.1, 3.9, "0.1 to 3.9"),
    ("NOT SCORED", 5, None, None, "No CVSS score from NVD"),
]

# EPSS bands. Cut points are ours, chosen to be easy to say out loud; the scores are FIRST's.
EPSS_BANDS = [
    ("90% or more", 1, 0.90, 1.0001),
    ("50% to 90%", 2, 0.50, 0.90),
    ("10% to 50%", 3, 0.10, 0.50),
    ("1% to 10%", 4, 0.01, 0.10),
    ("Under 1%", 5, 0.0, 0.01),
    ("No EPSS score", 6, None, None),
]


def epss_band(epss):
    if epss is None:
        return "No EPSS score"
    for label, _, lo, hi in EPSS_BANDS:
        if lo is not None and lo <= epss < hi:
            return label
    return "No EPSS score"


def _days(a, b):
    """Whole days from date string a to date string b, or None."""
    if not a or not b:
        return None
    return (date.fromisoformat(b[:10]) - date.fromisoformat(a[:10])).days


def build_tables(conn, today=None, cwe_names=None):
    """Return {table_name: (columns, rows)} for the star schema."""
    today = today or date.today()
    conn.row_factory = sqlite3.Row
    flaws = [dict(r) for r in conn.execute(
        "SELECT cve_id, vendor, product, name, date_added, due_date, ransomware, cwes, "
        "epss, percentile, epss_date, cvss_score, cvss_severity, cvss_version, published "
        "FROM radar ORDER BY cve_id")]

    # dim_product: one row per vendor + product. Vendor lives here too (a star, not a snowflake).
    pairs = sorted({(f["vendor"], f["product"]) for f in flaws}, key=lambda p: (p[0].lower(), p[1].lower()))
    product_key = {p: i + 1 for i, p in enumerate(pairs)}
    # vendor_product is a chart label. Always "vendor product", even when that repeats a word
    # ("7-Zip 7-Zip"): CISA sometimes names one product two ways ("Backup" and "Acronis Backup"),
    # and shortening would make two different rows share a label and merge in charts.
    dim_product = [(product_key[p], p[0], p[1], f"{p[0]} {p[1]}") for p in pairs]

    fact_flaw, bridge = [], []
    for f in flaws:
        sev = f["cvss_severity"] or "NOT SCORED"
        cwes = [c for c in (f["cwes"] or "").split(",") if c]
        for c in cwes:
            bridge.append((f["cve_id"], c))
        fact_flaw.append((
            f["cve_id"],
            product_key[(f["vendor"], f["product"])],
            f["name"],
            f["date_added"],
            f["due_date"],
            f["published"] or None,
            _days(f["date_added"], f["due_date"]),       # federal fix window
            _days(f["published"], f["date_added"]),      # how old the CVE was when CISA listed it
            1 if f["ransomware"] == "Known" else 0,
            f["epss"],
            f["percentile"],
            epss_band(f["epss"]),
            f["epss_date"],
            f["cvss_score"],
            sev,
            f["cvss_version"] or None,
            cwes[0] if cwes else None,
            len(cwes),
        ))

    # dim_date covers every date any role uses (published, added, due) through year end.
    all_dates = [f[k] for f in flaws for k in ("published", "date_added", "due_date") if f[k]]
    start = date(date.fromisoformat(min(all_dates)[:10]).year, 1, 1)
    end = date(max(date.fromisoformat(max(all_dates)[:10]), today).year, 12, 31)
    dim_date, d = [], start
    while d <= end:
        dim_date.append((
            d.isoformat(), d.year, (d.month - 1) // 3 + 1, f"Q{(d.month - 1) // 3 + 1}",
            d.month, d.strftime("%b"), d.strftime("%Y-%m"), d.year * 100 + d.month,
            d.isoweekday(), d.strftime("%a"), 1 if d <= today else 0,
        ))
        d += timedelta(days=1)

    used_cwes = sorted({c for _, c in bridge}, key=lambda c: int(c.split("-")[1]) if c[4:].isdigit() else 0)
    names = cwe_names or {}
    dim_cwe = [(c, names.get(c, ("", ""))[0], names.get(c, ("", ""))[1]) for c in used_cwes]

    history = [tuple(r) for r in conn.execute(
        "SELECT h.cve_id, h.score_date, h.epss, h.percentile, "
        "CASE WHEN k.date_added <= h.score_date THEN 1 ELSE 0 END "
        "FROM epss_history h JOIN kev k ON k.cve_id = h.cve_id ORDER BY h.cve_id, h.score_date")]

    return {
        "fact_flaw": (["cve_id", "product_key", "flaw_name", "date_added", "due_date", "published_date",
                       "fix_window_days", "days_published_to_added", "ransomware_known", "epss",
                       "epss_percentile", "epss_band", "epss_date", "cvss_score", "cvss_severity",
                       "cvss_version", "primary_cwe", "cwe_count"], fact_flaw),
        "dim_product": (["product_key", "vendor", "product", "vendor_product"], dim_product),
        "dim_date": (["date", "year", "quarter_num", "quarter", "month_num", "month_name", "year_month",
                      "year_month_sort", "weekday_num", "weekday_name", "is_past"], dim_date),
        "dim_severity": (["cvss_severity", "severity_sort", "cvss_low", "cvss_high", "cvss_range"],
                         [s for s in SEVERITIES]),
        "dim_epss_band": (["epss_band", "band_sort", "epss_low", "epss_high"],
                          [(b[0], b[1], b[2], None if b[3] is None else min(b[3], 1.0)) for b in EPSS_BANDS]),
        "dim_cwe": (["cwe_id", "cwe_name", "cwe_type"], dim_cwe),
        "bridge_flaw_cwe": (["cve_id", "cwe_id"], bridge),
        "fact_epss_history": (["cve_id", "score_date", "epss", "epss_percentile", "in_kev_on_date"], history),
    }


def load_cwe_names(path=CWE_NAMES):
    if not path.exists():
        return {}
    with path.open(encoding="utf-8") as f:
        return {r["cwe_id"]: (r["cwe_name"], r["cwe_type"]) for r in csv.DictReader(f)}


def write_tables(tables, out_dir):
    out_dir.mkdir(parents=True, exist_ok=True)
    for name, (cols, rows) in tables.items():
        with (out_dir / f"{name}.csv").open("w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(cols)
            w.writerows(rows)


def export(conn, out_dir, today=None):
    tables = build_tables(conn, today=today, cwe_names=load_cwe_names())
    write_tables(tables, out_dir)
    return {name: len(rows) for name, (_, rows) in tables.items()}


def backfill_epss(conn, months, today=None):
    """Add FIRST's published EPSS for the 1st of each of the last `months` months.

    FIRST keeps every past day's scores and serves them with ?date=. These rows go into
    epss_history like any daily run, so the trend chart starts a year back instead of today.
    """
    from . import db, epss
    from .config import EPSS_URL
    from .http import get_json

    today = today or date.today()
    ids = sorted(r[0] for r in conn.execute("SELECT cve_id FROM kev"))
    y, m = today.year, today.month
    snapshots = []
    for _ in range(months):
        snapshots.append(date(y, m, 1))
        y, m = (y, m - 1) if m > 1 else (y - 1, 12)
    for day in sorted(snapshots):
        scores = {}
        for start in range(0, len(ids), epss.BATCH):
            chunk = ids[start:start + epss.BATCH]
            payload = get_json(EPSS_URL, params={"cve": ",".join(chunk), "date": day.isoformat(),
                                                 "limit": epss.BATCH})
            scores.update(epss.parse_response(payload))
        for s in scores.values():
            s["date"] = s["date"] or day.isoformat()
        db.save_epss(conn, scores)
        print(f"    {day}: {len(scores)} scores")


def main(argv=None):
    p = argparse.ArgumentParser(description="Write star-schema CSVs for Power BI")
    p.add_argument("--db", type=Path, default=DB_PATH)
    p.add_argument("--out", type=Path, default=OUT_DIR)
    p.add_argument("--epss-months", type=int, default=0,
                   help="first pull this many monthly EPSS snapshots from FIRST into the database")
    args = p.parse_args(argv)
    if not args.db.exists():
        raise SystemExit(f"No database at {args.db}. Run python -m radar.pipeline first.")
    conn = sqlite3.connect(args.db)
    if args.epss_months:
        print(f"Pulling {args.epss_months} monthly EPSS snapshots from FIRST...")
        backfill_epss(conn, args.epss_months)
    counts = export(conn, args.out)
    for name, n in counts.items():
        print(f"    {name}.csv  {n:,} rows")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
