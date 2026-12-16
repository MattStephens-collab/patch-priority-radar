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
