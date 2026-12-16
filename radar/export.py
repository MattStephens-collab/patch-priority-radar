"""Write the JSON files the static website reads."""
import json
from datetime import date, timedelta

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
    _write(out_dir / "radar.json", rows)
    _write(out_dir / "new_this_week.json", new_this_week)
    _write(out_dir / "summary.json", summary)
    return summary


def _write(path, obj):
    path.write_text(json.dumps(obj, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
