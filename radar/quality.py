"""Data-quality checks. A failed check stops the pipeline so bad data never reaches the site."""


class QualityError(Exception):
    pass


def check_kev(rows, previous_count):
    problems = []
    if len(rows) < 1000:
        problems.append(f"KEV has only {len(rows)} rows; expected well over 1,000")
    if previous_count and len(rows) < previous_count * 0.95:
        problems.append(f"KEV shrank from {previous_count} to {len(rows)} rows (over 5%)")
    ids = [r["cve_id"] for r in rows]
    if len(ids) != len(set(ids)):
        problems.append("KEV contains duplicate CVE IDs")
    missing_dates = sum(1 for r in rows if not r["date_added"])
    if missing_dates:
        problems.append(f"{missing_dates} KEV rows have no date_added")
    if problems:
        raise QualityError("; ".join(problems))


def check_epss(scores, expected):
    """EPSS should cover nearly every KEV CVE. Warn (not fail) on small gaps; very new CVEs lag."""
    if expected and not scores:
        raise QualityError("EPSS returned no scores at all")
    bad = [c for c, s in scores.items() if not 0 <= s["epss"] <= 1]
    if bad:
        raise QualityError(f"EPSS scores out of range for {bad[:5]}")
    coverage = len(scores) / expected if expected else 1
    return coverage
