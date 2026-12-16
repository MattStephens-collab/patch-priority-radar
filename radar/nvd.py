"""NIST National Vulnerability Database (NVD) CVE API 2.0: severity scores.

NVD's API has a `hasKev` filter that returns only CVEs in CISA's catalog. With up to
2,000 results per page, the whole catalog (about 1,800 CVEs) comes back in one or two
calls, so no API key is needed and every run refreshes every severity score.
"""
import time

from .config import NVD_API_KEY, NVD_URL, NVD_WAIT_SECONDS
from .http import get_json

PAGE_SIZE = 2000  # NVD's maximum
# Newest CVSS version first; older CVEs often only have v3.0 or v2.
METRIC_KEYS = ["cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]


def fetch_kev_cves():
    """Return {cve_id: info} for every CVE NVD marks as being in CISA's KEV catalog."""
    headers = {"apiKey": NVD_API_KEY} if NVD_API_KEY else {}
    results, start, total = {}, 0, None
    while total is None or start < total:
        if start:
            time.sleep(NVD_WAIT_SECONDS)  # NVD asks clients to pace requests
        payload = get_json(NVD_URL, params={"hasKev": "", "resultsPerPage": PAGE_SIZE, "startIndex": start},
                           headers=headers, backoff=10)
        total = payload.get("totalResults", 0)
        page = payload.get("vulnerabilities") or []
        if not page:
            break
        for item in page:
            cve = item.get("cve", {})
            if cve.get("id"):
                results[cve["id"]] = parse_cve(cve)
        start += len(page)
    return results


def parse_response(payload):
    """Pull the best available CVSS score out of a single-CVE NVD response."""
    vulns = payload.get("vulnerabilities") or []
    if not vulns:
        return None
    return parse_cve(vulns[0].get("cve", {}))


def parse_cve(cve):
    metrics = cve.get("metrics", {})
    published = (cve.get("published") or "")[:10]
    for key in METRIC_KEYS:
        entries = metrics.get(key) or []
        if not entries:
            continue
        # Prefer NIST's own "Primary" score when there are several.
        entry = next((e for e in entries if e.get("type") == "Primary"), entries[0])
        data = entry.get("cvssData", {})
        severity = data.get("baseSeverity") or entry.get("baseSeverity") or ""
        return {
            "cvss_score": data.get("baseScore"),
            "cvss_severity": severity.upper(),
            "cvss_version": data.get("version", key.replace("cvssMetricV", "")),
            "published": published,
        }
    return {"cvss_score": None, "cvss_severity": "", "cvss_version": "", "published": published}
