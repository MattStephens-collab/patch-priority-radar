import json
from datetime import date

import pytest

from radar import db, export, kev, quality


def test_end_to_end_offline(tmp_path, kev_sample):
    conn = db.connect(tmp_path / "t.db")
    rows, meta = kev.parse_catalog(kev_sample)
    new = db.upsert_kev(conn, rows, run_date="2026-12-16")
    assert len(new) == 3
    assert db.upsert_kev(conn, rows) == []  # second run: nothing new

    first = rows[0]["cve_id"]
    db.save_epss(conn, {first: {"epss": 0.5, "percentile": 0.99, "date": "2026-12-15"}})
    db.save_nvd(conn, first, {"cvss_score": 9.8, "cvss_severity": "CRITICAL", "cvss_version": "3.1", "published": "2026-12-01"})

    out = tmp_path / "site"
    summary = export.export_site_data(conn, out, meta, today=date(2026, 12, 16))
    data = json.loads((out / "radar.json").read_text())
    assert summary["total"] == 3 and summary["with_epss"] == 1 and summary["with_cvss"] == 1
    assert data[0]["cve_id"] == first  # highest EPSS sorts first; unscored rows go last
    assert all(r["epss"] is None for r in data[1:])


def test_quality_blocks_shrinking_catalog(kev_sample):
    rows, _ = kev.parse_catalog(kev_sample)
    with pytest.raises(quality.QualityError):
        quality.check_kev(rows, previous_count=1800)


def test_quality_rejects_bad_epss():
    with pytest.raises(quality.QualityError):
        quality.check_epss({"CVE-1": {"epss": 3.0, "percentile": 0.5, "date": ""}}, 1)


def test_what_changed_and_extra_pages(tmp_path, kev_sample):
    """Newest additions, EPSS risers, CSV, vendor pages, RSS and sitemap all come out of one export."""
    import xml.etree.ElementTree as ET
    conn = db.connect(tmp_path / "t.db")
    rows, meta = kev.parse_catalog(kev_sample)
    db.upsert_kev(conn, rows, run_date="2026-12-16")
    ids = [r["cve_id"] for r in rows]
    db.save_epss(conn, {ids[0]: {"epss": 0.10, "percentile": 0.9, "date": "2026-12-15"},
                        ids[1]: {"epss": 0.50, "percentile": 0.9, "date": "2026-12-15"}})
    db.save_epss(conn, {ids[0]: {"epss": 0.40, "percentile": 0.95, "date": "2026-12-16"},
                        ids[1]: {"epss": 0.45, "percentile": 0.9, "date": "2026-12-16"}})

    site = tmp_path / "site"
    summary = export.export_site_data(conn, site / "data", meta, today=date(2026, 12, 16))
    changes = json.loads((site / "data" / "changes.json").read_text())
    assert [m["cve_id"] for m in changes["epss_risers"]] == [ids[0]]  # only the one that rose
    assert changes["epss_risers"][0]["before"] == 0.10 and changes["epss_risers"][0]["after"] == 0.40
    assert changes["latest_added"] and all(r["date_added"] == changes["latest_added_date"] for r in changes["latest_added"])

    csv_lines = (site / "data" / "radar.csv").read_text().splitlines()
    assert csv_lines[0].startswith("cve_id,vendor") and len(csv_lines) == 4

    ET.fromstring((site / "feed.xml").read_text())      # valid XML
    ET.fromstring((site / "sitemap.xml").read_text())
    assert (site / "analysis" / "index.html").exists()
    assert (site / "vendor" / "index.html").exists()
    for slug in summary["vendor_pages"].values():
        assert (site / "vendor" / slug / "index.html").exists()


def test_weekly_digest(tmp_path, kev_sample):
    """The digest page and email draft list only this week's additions, highest exploit odds first."""
    conn = db.connect(tmp_path / "t.db")
    rows, meta = kev.parse_catalog(kev_sample)
    db.upsert_kev(conn, rows, run_date="2026-12-16")
    newest = max(r["date_added"] for r in rows)
    today = date.fromisoformat(newest)
    site = tmp_path / "site"
    export.export_site_data(conn, site / "data", meta, today=today)
    text = (site / "digest" / "email.txt").read_text()
    assert text.startswith("SUBJECT: ")
    week = [r for r in rows if r["date_added"] >= (today.fromordinal(today.toordinal() - 7)).isoformat()]
    for r in week:
        assert r["cve_id"] in text
    for r in rows:
        if r not in week:
            assert r["cve_id"] not in text
    page = (site / "digest" / "index.html").read_text()
    assert "This week's newly exploited vulnerabilities" in page and "data-paid-links" in page
    assert "digest/" in (site / "sitemap.xml").read_text()


def test_support_settings_ship_off():
    from pathlib import Path
    cfg = json.loads((Path(__file__).resolve().parents[1] / "site" / "support.json").read_text())
    assert cfg["disclosure"].strip()
    assert not cfg["newsletter_url"] and not cfg["sponsor_url"]
    for link in cfg["paid_links"]:
        assert link["enabled"] is False or link["url"].startswith("https://")



def test_pages_have_valid_structured_data_and_canonicals(tmp_path, kev_sample):
    """Every generated page carries a canonical link, and its breadcrumb data parses as JSON."""
    import re
    conn = db.connect(tmp_path / "t.db")
    rows, meta = kev.parse_catalog(kev_sample)
    db.upsert_kev(conn, rows, run_date="2026-12-16")
    site = tmp_path / "site"
    export.export_site_data(conn, site / "data", meta, today=date(2026, 12, 16))
    built = list(site.rglob("index.html"))
    assert built
    for f in built:
        text = f.read_text()
        assert 'rel="canonical"' in text, f
        blocks = re.findall(r'<script type="application/ld\+json">(.*?)</script>', text, re.S)
        assert blocks, f
        for block in blocks:
            json.loads(block)


def test_cve_pages_and_sitemap(tmp_path, kev_sample):
    """Every flaw gets /cve/<id>/ with its EPSS history chart, and the sitemap lists them all."""
    conn = db.connect(tmp_path / "t.db")
    rows, meta = kev.parse_catalog(kev_sample)
    db.upsert_kev(conn, rows, run_date="2026-12-16")
    first = rows[0]["cve_id"]
    db.save_epss(conn, {first: {"epss": 0.20, "percentile": 0.9, "date": "2026-12-14"}})
    db.save_epss(conn, {first: {"epss": 0.60, "percentile": 0.97, "date": "2026-12-16"}})
    site = tmp_path / "site"
    export.export_site_data(conn, site / "data", meta, today=date(2026, 12, 16))
    for r in rows:
        assert (site / "cve" / r["cve_id"] / "index.html").exists()
    page = (site / "cve" / first / "index.html").read_text()
    assert "<polyline" in page and "20.0% to 60.0%" in page   # chart drawn from the stored history
    other = (site / "cve" / rows[1]["cve_id"] / "index.html").read_text()
    assert "<polyline" not in other                          # no history yet: no fake chart
    sitemap = (site / "sitemap.xml").read_text()
    assert all(f"cve/{r['cve_id']}/" in sitemap for r in rows) and "/cve/</loc>" in sitemap
