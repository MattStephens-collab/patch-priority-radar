"""SQLite storage. One file, no server: easy to open in DB Browser for SQLite or Power BI."""
import sqlite3
from datetime import date

SCHEMA = """
CREATE TABLE IF NOT EXISTS kev (
    cve_id          TEXT PRIMARY KEY,
    vendor          TEXT,
    product         TEXT,
    name            TEXT,
    date_added      TEXT,
    description     TEXT,
    required_action TEXT,
    due_date        TEXT,
    ransomware      TEXT,
    notes           TEXT,
    cwes            TEXT,
    first_seen_run  TEXT            -- the day OUR pipeline first saw it
);

-- One row per CVE per day, so EPSS changes over time can be charted.
CREATE TABLE IF NOT EXISTS epss_history (
    cve_id      TEXT,
    score_date  TEXT,
    epss        REAL,
    percentile  REAL,
    PRIMARY KEY (cve_id, score_date)
);

-- Latest NVD severity per CVE (refreshed every run; NVD sometimes re-scores old CVEs).
CREATE TABLE IF NOT EXISTS nvd (
    cve_id        TEXT PRIMARY KEY,
    cvss_score    REAL,
    cvss_severity TEXT,
    cvss_version  TEXT,
    published     TEXT,
    fetched_on    TEXT
);

CREATE TABLE IF NOT EXISTS runs (
    run_date        TEXT,
    catalog_version TEXT,
    kev_count       INTEGER,
    new_kev         INTEGER,
    epss_scored     INTEGER,
    nvd_scored      INTEGER
);

-- The view the website and Power BI read: latest EPSS + NVD joined onto KEV.
DROP VIEW IF EXISTS radar;
CREATE VIEW radar AS
WITH latest AS (
    SELECT e.*
    FROM epss_history e
    JOIN (SELECT cve_id, MAX(score_date) AS d FROM epss_history GROUP BY cve_id) m
      ON m.cve_id = e.cve_id AND m.d = e.score_date
)
SELECT k.cve_id, k.vendor, k.product, k.name, k.date_added, k.due_date,
       k.ransomware, k.description, k.required_action, k.cwes,
       l.epss, l.percentile, l.score_date AS epss_date,
       n.cvss_score, n.cvss_severity, n.cvss_version, n.published
FROM kev k
LEFT JOIN latest l ON l.cve_id = k.cve_id
LEFT JOIN nvd n    ON n.cve_id = k.cve_id;
"""


def connect(path):
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA)
    return conn


def upsert_kev(conn, rows, run_date=None):
    """Insert or update KEV rows. Returns the CVE IDs that are new to our database."""
    run_date = run_date or date.today().isoformat()
    existing = {r[0] for r in conn.execute("SELECT cve_id FROM kev")}
    new_ids = []
    for row in rows:
        if row["cve_id"] not in existing:
            new_ids.append(row["cve_id"])
        conn.execute(
            """INSERT INTO kev (cve_id, vendor, product, name, date_added, description,
                                required_action, due_date, ransomware, notes, cwes, first_seen_run)
               VALUES (:cve_id, :vendor, :product, :name, :date_added, :description,
                       :required_action, :due_date, :ransomware, :notes, :cwes, :run_date)
               ON CONFLICT(cve_id) DO UPDATE SET
                 vendor=excluded.vendor, product=excluded.product, name=excluded.name,
                 date_added=excluded.date_added, description=excluded.description,
                 required_action=excluded.required_action, due_date=excluded.due_date,
                 ransomware=excluded.ransomware, notes=excluded.notes, cwes=excluded.cwes""",
            {**row, "run_date": run_date},
        )
    conn.commit()
    return new_ids


def save_epss(conn, scores):
    for cve_id, s in scores.items():
        conn.execute(
            "INSERT OR REPLACE INTO epss_history VALUES (?, ?, ?, ?)",
            (cve_id, s["date"] or date.today().isoformat(), s["epss"], s["percentile"]),
        )
    conn.commit()


def save_nvd_many(conn, results):
    for cve_id, info in results.items():
        save_nvd(conn, cve_id, info, commit=False)
    conn.commit()


def save_nvd(conn, cve_id, info, commit=True):
    conn.execute(
        "INSERT OR REPLACE INTO nvd VALUES (?, ?, ?, ?, ?, ?)",
        (cve_id, info["cvss_score"], info["cvss_severity"], info["cvss_version"],
         info["published"], date.today().isoformat()),
    )
    if commit:
        conn.commit()


def log_run(conn, **fields):
    conn.execute(
        "INSERT INTO runs VALUES (:run_date, :catalog_version, :kev_count, :new_kev, :epss_scored, :nvd_scored)",
        fields,
    )
    conn.commit()
