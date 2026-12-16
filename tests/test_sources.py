"""Parser tests use small saved responses, so they run offline and never hit rate limits.
The EPSS and NVD payloads below copy each API's response SHAPE; the numbers are test values only."""
import pytest

from radar import epss, kev, nvd


def test_kev_parse(kev_sample):
    rows, meta = kev.parse_catalog(kev_sample)
    assert len(rows) == 3
    assert meta["count"] == 3
    assert all(r["cve_id"].startswith("CVE-") for r in rows)
    assert set(rows[0]) >= {"vendor", "product", "date_added", "due_date", "ransomware", "cwes"}


def test_kev_empty_is_rejected():
    with pytest.raises(ValueError):
        kev.parse_catalog({"vulnerabilities": []})


def test_kev_skips_malformed_ids(kev_sample):
    kev_sample["vulnerabilities"][0]["cveID"] = "not-a-cve"
    rows, _ = kev.parse_catalog(kev_sample)
    assert len(rows) == 2


def test_epss_parse():
    payload = {"status": "OK", "data": [
        {"cve": "CVE-2000-0001", "epss": "0.12345", "percentile": "0.95", "date": "2026-12-15"},
        {"cve": "CVE-2000-0002", "epss": "bad", "percentile": "0.5", "date": "2026-12-15"},
    ]}
    out = epss.parse_response(payload)
    assert out == {"CVE-2000-0001": {"epss": 0.12345, "percentile": 0.95, "date": "2026-12-15"}}


def test_nvd_prefers_newest_cvss_and_primary_source():
    payload = {"vulnerabilities": [{"cve": {
        "id": "CVE-2000-0001", "published": "2000-01-01T00:00:00.000",
        "metrics": {
            "cvssMetricV31": [
                {"type": "Secondary", "cvssData": {"version": "3.1", "baseScore": 5.0, "baseSeverity": "MEDIUM"}},
                {"type": "Primary", "cvssData": {"version": "3.1", "baseScore": 9.8, "baseSeverity": "CRITICAL"}},
            ],
            "cvssMetricV2": [{"type": "Primary", "cvssData": {"version": "2.0", "baseScore": 7.5}, "baseSeverity": "HIGH"}],
        }}}]}
    info = nvd.parse_response(payload)
    assert info == {"cvss_score": 9.8, "cvss_severity": "CRITICAL", "cvss_version": "3.1", "published": "2000-01-01"}


def test_nvd_no_metrics():
    payload = {"vulnerabilities": [{"cve": {"id": "CVE-2000-0001", "published": "2000-01-01T00:00:00", "metrics": {}}}]}
    assert nvd.parse_response(payload)["cvss_score"] is None
    assert nvd.parse_response({"vulnerabilities": []}) is None


def test_nvd_bulk_fetch_follows_pages(monkeypatch):
    """The hasKev query pages through results; make sure we collect every page and stop."""
    def cve(i, score):
        return {"cve": {"id": f"CVE-2000-000{i}", "published": "2000-01-01T00:00:00",
                        "metrics": {"cvssMetricV31": [{"type": "Primary",
                                    "cvssData": {"version": "3.1", "baseScore": score, "baseSeverity": "HIGH"}}]}}}
    pages = {0: [cve(1, 7.0), cve(2, 7.5)], 2: [cve(3, 8.0)]}
    calls = []

    def fake_get_json(url, params=None, headers=None, **kw):
        calls.append(params["startIndex"])
        assert "hasKev" in params
        return {"totalResults": 3, "vulnerabilities": pages[params["startIndex"]]}

    monkeypatch.setattr(nvd, "get_json", fake_get_json)
    monkeypatch.setattr(nvd, "NVD_WAIT_SECONDS", 0)
    out = nvd.fetch_kev_cves()
    assert calls == [0, 2]
    assert sorted(out) == ["CVE-2000-0001", "CVE-2000-0002", "CVE-2000-0003"]
    assert out["CVE-2000-0003"]["cvss_score"] == 8.0
