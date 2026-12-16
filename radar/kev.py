"""CISA Known Exploited Vulnerabilities (KEV) catalog."""
from .config import KEV_URLS
from .http import get_json

# Fields we keep, mapped from CISA's names to our column names.
FIELDS = {
    "cveID": "cve_id",
    "vendorProject": "vendor",
    "product": "product",
    "vulnerabilityName": "name",
    "dateAdded": "date_added",
    "shortDescription": "description",
    "requiredAction": "required_action",
    "dueDate": "due_date",
    "knownRansomwareCampaignUse": "ransomware",
    "notes": "notes",
}


def fetch_catalog():
    """Download the catalog, trying each official URL in turn."""
    errors = []
    for url in KEV_URLS:
        try:
            return get_json(url, retries=2)
        except RuntimeError as err:
            errors.append(str(err))
    raise RuntimeError("Could not download KEV: " + " | ".join(errors))


def parse_catalog(catalog):
    """Turn CISA's JSON into a list of flat rows plus catalog metadata."""
    vulns = catalog.get("vulnerabilities")
    if not vulns:
        raise ValueError("KEV catalog has no vulnerabilities; refusing to continue")
    rows = []
    for v in vulns:
        row = {ours: (v.get(theirs) or "").strip() for theirs, ours in FIELDS.items()}
        row["cwes"] = ",".join(v.get("cwes") or [])
        if not row["cve_id"].startswith("CVE-"):
            continue  # skip anything malformed rather than crash
        rows.append(row)
    meta = {
        "catalog_version": catalog.get("catalogVersion", ""),
        "date_released": catalog.get("dateReleased", ""),
        "count": len(rows),
    }
    return rows, meta
