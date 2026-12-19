"""Write the files the static website reads: JSON for the page, CSV for spreadsheets."""
import csv
import json
from datetime import date, timedelta

from . import cve_pages, pages, powerbi

COLUMNS = ["cve_id", "vendor", "product", "name", "date_added", "due_date", "ransomware",
           "epss", "percentile", "cvss_score", "cvss_severity", "description"]


def export_site_data(conn, out_dir, meta, today=None):
    today = today or date.today()
    out_dir.mkdir(parents=True, exist_ok=True)
    rows = [dict(r) for r in conn.execute(
        f"SELECT {', '.join(COLUMNS)} FROM radar ORDER BY epss DESC NULLS LAST, date_added DESC")]

    week_ago = (today - timedelta(days=7)).isoformat()
    new_this_week = [r for r in rows if r["date_added"] >= week_ago]
    new_this_week.sort(key=lambda r: r["date_added"], reverse=True)

    by_vendor = {}
    for r in rows:
        by_vendor[r["vendor"]] = by_vendor.get(r["vendor"], 0) + 1
    top_vendors = sorted(by_vendor.items(), key=lambda kv: kv[1], reverse=True)[:25]

    by_month = {}
    for r in rows:
        month = (r["date_added"] or "")[:7]
        if month:
            by_month[month] = by_month.get(month, 0) + 1

    summary = {
        "generated": today.isoformat(),
        "catalog_version": meta.get("catalog_version", ""),
        "total": len(rows),
        "with_epss": sum(1 for r in rows if r["epss"] is not None),
        "with_cvss": sum(1 for r in rows if r["cvss_score"] is not None),
        "ransomware_known": sum(1 for r in rows if r["ransomware"] == "Known"),
        "new_this_week": len(new_this_week),
        # Flaws a severity-only patch plan would put near the back of the line,
        # even though FIRST gives them at least even odds of exploitation in 30 days.
        "low_severity_high_odds": sum(1 for r in rows if r["cvss_severity"] in ("MEDIUM", "LOW")
                                      and (r["epss"] or 0) >= 0.5),
        "odds_50_plus": sum(1 for r in rows if (r["epss"] or 0) >= 0.5),
        "top_vendors": top_vendors,
        "added_by_month": sorted(by_month.items()),
    }
    changes = what_changed(conn, rows)
    summary["latest_added_date"] = changes["latest_added_date"]
    _write(out_dir / "radar.json", rows)
    _write(out_dir / "changes.json", changes)
    write_csv(out_dir / "radar.csv", rows)
    # Star-schema copies for the Power BI report (powerbi/BUILD-GUIDE.md), refreshed with the site
    powerbi.export(conn, out_dir / "powerbi", today=today)
    # Vendor pages, analysis page, RSS feed and sitemap live one folder up, in site/
    built = pages.build_pages(rows, summary, out_dir.parent, today, changes)
    sitemap_urls = built.pop("sitemap_urls")
    summary.update(built)
    # One page per flaw, with its EPSS history chart; then a sitemap that includes them
    site_dir = out_dir.parent
    cve_urls = cve_pages.build_cve_pages(conn, rows, summary, site_dir, summary["vendor_pages"], today)
    (site_dir / "cve" / "index.html").write_text(pages.cve_index(rows, summary), encoding="utf-8")
    (site_dir / "sitemap.xml").write_text(
        pages.sitemap(sitemap_urls + ["cve/"] + cve_urls, summary["generated"]), encoding="utf-8")
    _write(out_dir / "new_this_week.json", new_this_week)
    _write(out_dir / "summary.json", summary)  # written last so it includes vendor_pages
    return summary


def _write(path, obj):
    path.write_text(json.dumps(obj, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")


def what_changed(conn, rows, limit=15):
    """What an IT team checks each morning: the newest CISA additions, and the flaws whose
    EPSS rose the most since the previous EPSS score we stored. Both are plain differences
    in published numbers, not a new score."""
    latest = max((r["date_added"] for r in rows if r["date_added"]), default="")
    added = [r for r in rows if r["date_added"] == latest]
    movers = []
    q = """
    WITH ranked AS (
        SELECT cve_id, score_date, epss,
               ROW_NUMBER() OVER (PARTITION BY cve_id ORDER BY score_date DESC) AS n
        FROM epss_history
    )
    SELECT a.cve_id, b.epss AS before, a.epss AS after, b.score_date AS before_date, a.score_date AS after_date
    FROM ranked a JOIN ranked b ON a.cve_id = b.cve_id AND a.n = 1 AND b.n = 2
    WHERE a.epss > b.epss
    ORDER BY a.epss - b.epss DESC
    LIMIT ?"""
    info = {r["cve_id"]: r for r in rows}
    for m in conn.execute(q, (limit,)):
        r = info.get(m["cve_id"])
        if r:
            movers.append({"cve_id": m["cve_id"], "vendor": r["vendor"], "product": r["product"],
                           "before": m["before"], "after": m["after"],
                           "before_date": m["before_date"], "after_date": m["after_date"]})
    return {"latest_added_date": latest, "latest_added": added, "epss_risers": movers}


CSV_COLUMNS = ["cve_id", "vendor", "product", "name", "date_added", "due_date", "ransomware",
               "epss", "percentile", "cvss_score", "cvss_severity"]


def write_csv(path, rows):
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=CSV_COLUMNS, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)
