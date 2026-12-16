"""FIRST Exploit Prediction Scoring System (EPSS): odds a CVE is exploited in the next 30 days."""
from .config import EPSS_URL
from .http import get_json

BATCH = 100  # the API accepts a comma-separated list; 100 IDs stays under its length limit


def fetch_scores(cve_ids):
    """Return {cve_id: {"epss": float, "percentile": float, "date": str}}."""
    scores = {}
    ids = sorted(set(cve_ids))
    for start in range(0, len(ids), BATCH):
        chunk = ids[start:start + BATCH]
        payload = get_json(EPSS_URL, params={"cve": ",".join(chunk), "limit": BATCH})
        scores.update(parse_response(payload))
    return scores


def parse_response(payload):
    out = {}
    for item in payload.get("data", []):
        try:
            out[item["cve"]] = {
                "epss": float(item["epss"]),
                "percentile": float(item["percentile"]),
                "date": item.get("date", ""),
            }
        except (KeyError, TypeError, ValueError):
            continue
    return out
