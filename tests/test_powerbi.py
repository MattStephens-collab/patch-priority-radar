import csv
from datetime import date

from radar import db, export, kev, powerbi


def test_star_schema_keys_line_up(tmp_path, kev_sample):
    """Every key in the fact tables must exist in its lookup table, or Power BI shows (Blank) rows."""
    conn = db.connect(tmp_path / "t.db")
    rows, meta = kev.parse_catalog(kev_sample)
    db.upsert_kev(conn, rows, run_date="2026-12-16")
    first = rows[0]["cve_id"]
    db.save_epss(conn, {first: {"epss": 0.62, "percentile": 0.99, "date": "2026-12-15"}})
    db.save_nvd(conn, first, {"cvss_score": 5.3, "cvss_severity": "MEDIUM", "cvss_version": "3.1",
                              "published": "2026-12-01"})

    t = powerbi.build_tables(conn, today=date(2026, 12, 16))
    fact = [dict(zip(t["fact_flaw"][0], r)) for r in t["fact_flaw"][1]]
    assert len(fact) == len(rows)
    products = {r[0] for r in t["dim_product"][1]}
    labels = [r[3] for r in t["dim_product"][1]]
    assert len(labels) == len(set(labels))  # chart labels must not merge two products
    dates = {r[0] for r in t["dim_date"][1]}
    severities = {r[0] for r in t["dim_severity"][1]}
    bands = {r[0] for r in t["dim_epss_band"][1]}
    for f in fact:
        assert f["product_key"] in products
        assert f["date_added"] in dates and f["due_date"] in dates
        assert f["cvss_severity"] in severities and f["epss_band"] in bands
    scored = next(f for f in fact if f["cve_id"] == first)
    assert scored["epss_band"] == "50% to 90%" and scored["cvss_severity"] == "MEDIUM"
    assert scored["fix_window_days"] == (date.fromisoformat(scored["due_date"])
                                         - date.fromisoformat(scored["date_added"])).days
    assert all(f["cvss_severity"] == "NOT SCORED" for f in fact if f["cve_id"] != first)
    cwes = {r[0] for r in t["dim_cwe"][1]}
    assert all(c in cwes for _, c in t["bridge_flaw_cwe"][1])

    # The site export writes the same tables next to radar.csv
    export.export_site_data(conn, tmp_path / "site" / "data", meta, today=date(2026, 12, 16))
    with (tmp_path / "site" / "data" / "powerbi" / "fact_flaw.csv").open() as f:
        assert len(list(csv.DictReader(f))) == len(rows)


def test_epss_bands_edges():
    assert powerbi.epss_band(None) == "No EPSS score"
    assert powerbi.epss_band(0.0) == "Under 1%"
    assert powerbi.epss_band(0.01) == "1% to 10%"
    assert powerbi.epss_band(0.5) == "50% to 90%"
    assert powerbi.epss_band(0.9) == "90% or more"
    assert powerbi.epss_band(1.0) == "90% or more"
