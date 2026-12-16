"""Settings in one place, so URLs and paths are never hard-coded twice."""
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT / "data"
DB_PATH = DATA_DIR / "radar.db"
SITE_DATA_DIR = ROOT / "site" / "data"

# CISA publishes the KEV catalog on cisa.gov and mirrors it on GitHub.
# We try cisa.gov first and fall back to the GitHub mirror.
KEV_URLS = [
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json",
]
EPSS_URL = "https://api.first.org/data/v1/epss"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# Optional (not needed: the whole catalog is one or two calls). Free key from https://nvd.nist.gov/developers/request-an-api-key
# Read from an environment variable so it never ends up in git.
NVD_API_KEY = os.environ.get("NVD_API_KEY", "").strip()

# NVD asks clients to pace requests. Only matters if the catalog ever passes 2,000 (two pages).
NVD_WAIT_SECONDS = 1.0 if NVD_API_KEY else 6.5

# Public address of the site, used in the sitemap, RSS feed and canonical links.
SITE_URL = os.environ.get("SITE_URL", "https://mattstephens-collab.github.io/patch-priority-radar").rstrip("/")

USER_AGENT = "patch-priority-radar/0.1 (portfolio project)"
TIMEOUT = 60
