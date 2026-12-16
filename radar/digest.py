"""The weekly digest: what CISA added to its exploited list in the last 7 days, plus the flaws
whose exploit odds (EPSS) rose most. Written twice from the same numbers:

  site/digest/index.html  a public page (also good for search: "new exploited vulnerabilities this week")
  site/digest/email.txt   a plain-text draft to paste into an email tool (Kit, beehiiv) each week

Only published figures appear: CISA's dates, FIRST's EPSS, NIST's CVSS. No new score is made up.
"""
from datetime import date, timedelta

from .config import SITE_URL


def pct(x):
    if x is None:
        return "not scored yet"
    if x >= 0.9995:
        return ">99.9%"
    return f"{x * 100:.{2 if x < 0.01 else 1}f}%"


def sev(r):
    return f"{r['cvss_score']} {r['cvss_severity'].lower()}" if r.get("cvss_score") is not None else "not rated yet"


def week_rows(rows, today):
    start = (today - timedelta(days=7)).isoformat()
    picked = [r for r in rows if (r["date_added"] or "") >= start]
    return sorted(picked, key=lambda r: (r["epss"] if r["epss"] is not None else -1), reverse=True)


def email_text(rows, risers, today, vendor_slugs, limit_risers=5):
    start = today - timedelta(days=7)
    period = f"{start:%b %-d} to {today:%b %-d, %Y}"
    n = len(rows)
    lines = [
        f"SUBJECT: {n} newly exploited {'vulnerability' if n == 1 else 'vulnerabilities'} this week ({period})",
        "",
        f"CISA added {n} {'flaw' if n == 1 else 'flaws'} to its Known Exploited Vulnerabilities list from {period}."
        + (" Highest exploit odds first:" if n else ""),
        "",
    ]
    for r in rows:
        ransom = " Used in ransomware." if r["ransomware"] == "Known" else ""
        vend = vendor_slugs.get(r["vendor"])
        lines += [
            f"- {r['cve_id']}: {r['name']}",
            f"  Exploit odds (next 30 days, FIRST EPSS): {pct(r['epss'])}. Severity (NIST CVSS): {sev(r)}.{ransom}",
            f"  Added {r['date_added']}; U.S. federal agencies must fix by {r['due_date']}.",
            f"  {SITE_URL}/vendor/{vend}/" if vend else f"  https://nvd.nist.gov/vuln/detail/{r['cve_id']}",
            "",
        ]
    if risers:
        lines += ["Exploit odds that rose most since the previous EPSS update:", ""]
        for m in risers[:limit_risers]:
            lines.append(f"- {m['cve_id']} ({m['vendor']} {m['product']}): {pct(m['before'])} to {pct(m['after'])}")
        lines.append("")
    lines += [
        f"Full ranked list, filters and CSV: {SITE_URL}/",
        "Sources: CISA KEV catalog, FIRST EPSS, NIST NVD. Not security advice; confirm fixes with each vendor.",
        "",
    ]
    return "\n".join(lines)


def page_body(rows, risers, today, vendor_slugs, esc, table):
    start = today - timedelta(days=7)
    n = len(rows)
    rise = ""
    if risers:
        items = "".join(
            f"<li><a href=\"https://nvd.nist.gov/vuln/detail/{esc(m['cve_id'])}\">{esc(m['cve_id'])}</a> "
            f"({esc(m['vendor'])} {esc(m['product'])}): {esc(pct(m['before']))} to {esc(pct(m['after']))}</li>"
            for m in risers[:10])
        rise = f"<h2>Exploit odds that rose most</h2><p>Since the previous EPSS update.</p><ul>{items}</ul>"
    return f"""
  <main class="page prose">
    <h1>This week's newly exploited vulnerabilities</h1>
    <p>CISA added <b>{n}</b> {'flaw' if n == 1 else 'flaws'} to its Known Exploited Vulnerabilities list from {start:%B %-d} to {today:%B %-d, %Y}, listed below with the highest exploit odds first. Updated every weekday.</p>
    {table(rows, "../") if rows else "<p>No additions in the last 7 days.</p>"}
    {rise}
    <div data-paid-links hidden></div>
  </main>"""


def build_digest(rows, changes, summary, site_dir, today, shell, esc, table):
    today = today or date.today()
    picked = week_rows(rows, today)
    risers = (changes or {}).get("epss_risers", [])
    slugs = summary.get("vendor_pages", {})
    out = site_dir / "digest"
    out.mkdir(parents=True, exist_ok=True)
    (out / "email.txt").write_text(email_text(picked, risers, today, slugs), encoding="utf-8")
    title = "Newly exploited vulnerabilities this week (CISA KEV), ranked by exploit odds"
    desc = f"{len(picked)} flaws CISA added to its exploited list in the last 7 days, with FIRST EPSS odds and NIST severity."
    (out / "index.html").write_text(shell(title, desc, page_body(picked, risers, today, slugs, esc, table), 1, "digest/"),
                                    encoding="utf-8")
    return len(picked)
