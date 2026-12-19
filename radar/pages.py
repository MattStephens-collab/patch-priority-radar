"""Build the static extra pages: one page per vendor, the analysis write-up, an RSS feed,
a sitemap and robots.txt. Plain HTML strings, no template engine, so there is nothing to install.

Why per-vendor pages: an admin searching "Fortinet exploited vulnerabilities" can land on a page
that answers exactly that, and search engines can index each one.
"""
import html
import json
import re
from datetime import date, datetime, timezone
from email.utils import format_datetime

from . import digest
from .config import SITE_URL

MIN_FLAWS_FOR_PAGE = 3  # vendors with fewer entries don't get a page (too thin to be useful)
esc = html.escape


def slug(vendor):
    return re.sub(r"[^a-z0-9]+", "-", vendor.lower()).strip("-") or "vendor"


def pct(x):
    if x is None:
        return "n/a"
    if x >= 0.9995:
        return "&gt;99.9%"
    return f"{x * 100:.{2 if x < 0.01 else 1}f}%"


def build_pages(rows, summary, site_dir, today=None, changes=None):
    today = today or date.today()
    vendors = {}
    for r in rows:
        vendors.setdefault(r["vendor"], []).append(r)
    paged = {v: rs for v, rs in vendors.items() if len(rs) >= MIN_FLAWS_FOR_PAGE}

    for vendor, rs in paged.items():
        out = site_dir / "vendor" / slug(vendor)
        out.mkdir(parents=True, exist_ok=True)
        (out / "index.html").write_text(vendor_page(vendor, rs, summary), encoding="utf-8")
    index = site_dir / "vendor"
    index.mkdir(parents=True, exist_ok=True)
    (index / "index.html").write_text(vendor_index(paged, summary), encoding="utf-8")

    (site_dir / "analysis").mkdir(parents=True, exist_ok=True)
    (site_dir / "analysis" / "index.html").write_text(analysis_page(rows, summary), encoding="utf-8")
    (site_dir / "feed.xml").write_text(rss_feed(rows, today), encoding="utf-8")
    vendor_slugs = {v: slug(v) for v in paged}
    digest_count = digest.build_digest(rows, changes, {"vendor_pages": vendor_slugs}, site_dir, today, shell, esc, table)
    urls = ["", "analysis/", "vendor/", "digest/"] + [f"vendor/{slug(v)}/" for v in sorted(paged)]
    (site_dir / "sitemap.xml").write_text(sitemap(urls, summary["generated"]), encoding="utf-8")
    (site_dir / "robots.txt").write_text(f"User-agent: *\nAllow: /\nSitemap: {SITE_URL}/sitemap.xml\n", encoding="utf-8")
    return {"vendor_pages": vendor_slugs, "digest_count": digest_count, "sitemap_urls": urls}


# ---------- shared pieces ----------

SECTIONS = {"vendor": "Vendors", "analysis": "Analysis", "digest": "This week", "cve": "All flaws"}


def breadcrumbs(canonical, title):
    """schema.org BreadcrumbList, so search results can show Home > Section > Page."""
    items = [("Patch Priority Radar", f"{SITE_URL}/")]
    parts = [p for p in canonical.split("/") if p]
    if parts:
        items.append((SECTIONS.get(parts[0], parts[0]), f"{SITE_URL}/{parts[0]}/"))
    if len(parts) > 1:
        items.append((title, f"{SITE_URL}/{canonical}"))
    data = {"@context": "https://schema.org", "@type": "BreadcrumbList", "itemListElement": [
        {"@type": "ListItem", "position": i, "name": n, "item": u} for i, (n, u) in enumerate(items, 1)]}
    return json.dumps(data, separators=(",", ":")).replace("</", "<\\/")


def shell(title, description, body, depth, canonical):
    up = "../" * depth
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
  <title>{esc(title)}</title>
  <meta name="description" content="{esc(description)}">
  <link rel="canonical" href="{SITE_URL}/{canonical}">
  <meta property="og:title" content="{esc(title)}">
  <meta property="og:description" content="{esc(description)}">
  <meta property="og:url" content="{SITE_URL}/{canonical}">
  <meta property="og:type" content="article">
  <meta property="og:site_name" content="Patch Priority Radar">
  <meta name="twitter:card" content="summary">
  <script type="application/ld+json">{breadcrumbs(canonical, title)}</script>
  <link rel="alternate" type="application/rss+xml" title="New known-exploited flaws" href="{up}feed.xml">
  <meta name="theme-color" content="#171a1f">
  <meta name="ppr-analytics" content="goatcounter:patchradar">
  <link rel="preconnect" href="https://fonts.googleapis.com">
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
  <!-- Web fonts load without blocking the first paint: the page shows in system fonts at once,
       then switches when Inter and IBM Plex Mono arrive. -->
  <link rel="preload" as="style" href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=IBM+Plex+Mono:wght@400;500&display=swap" onload="this.onload=null;this.rel='stylesheet'">
  <noscript><link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=IBM+Plex+Mono:wght@400;500&display=swap"></noscript>
  <link rel="stylesheet" href="{up}styles.css">
</head>
<body class="sub">
  <header class="top">
    <a class="brand" href="{up}">Patch Priority Radar</a>
    <a href="{up}vendor/">Vendors</a>
    <a href="{up}analysis/">Analysis</a>
    <a href="{up}digest/">This week</a>
    <a href="{up}feed.xml">RSS</a>
  </header>
{body}
  <footer>
    Data: <a href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog">CISA KEV</a> ·
    <a href="https://www.first.org/epss/">FIRST EPSS</a> · <a href="https://nvd.nist.gov/">NIST NVD</a>.
    This product uses the NVD API but is not endorsed or certified by the NVD. Not security advice; confirm fixes with each vendor.
    <span data-support-links hidden></span>
  </footer>
  <script src="{up}analytics.js"></script>
  <script src="{up}support.js"></script>
</body>
</html>
"""


def table(rows, up):
    body = []
    for r in rows:
        sev = r["cvss_severity"] or ""
        sev_html = (f'<span class="sev {esc(sev)}">{r["cvss_score"]} {esc(sev.lower())}</span>'
                    if r["cvss_score"] is not None else '<span class="sev">Not rated yet</span>')
        rw = '<span class="rw">Known</span>' if r["ransomware"] == "Known" else '<span class="na">Not known</span>'
        width = (r["epss"] or 0) * 100
        body.append(f"""<tr>
      <td class="c-cve cve"><a href="{up}cve/{esc(r['cve_id'])}/">{esc(r['cve_id'])}</a></td>
      <td class="c-prod prod"><b>{esc(r['vendor'])} {esc(r['product'])}</b><div>{esc(r['name'])}</div></td>
      <td class="c-ep"><div class="ep"><span class="t"><i style="width:{width:.1f}%"></i></span><b>{pct(r['epss'])}</b></div></td>
      <td class="c-sev">{sev_html}</td>
      <td class="c-add date">{esc(r['date_added'])}</td>
      <td class="c-due date">{esc(r['due_date'])}</td>
      <td class="c-rw">{rw}</td>
    </tr>""")
    return f"""<div class="table-wrap"><table>
    <thead><tr><th>CVE</th><th>Vendor and product</th><th class="r">Exploit odds, 30 days</th><th>Severity</th><th>Added</th><th>Fed. due</th><th>Ransomware</th></tr></thead>
    <tbody>{''.join(body)}</tbody></table></div>"""


def kpis(items):
    return '<section class="kpis static">' + "".join(
        f'<div class="kpi {c}"><b>{b}</b><span>{esc(l)}</span></div>' for b, l, c in items) + "</section>"


# ---------- pages ----------

def vendor_page(vendor, rs, summary):
    rs = sorted(rs, key=lambda r: (r["epss"] if r["epss"] is not None else -1, r["date_added"]), reverse=True)
    odds50 = sum(1 for r in rs if (r["epss"] or 0) >= 0.5)
    ransom = sum(1 for r in rs if r["ransomware"] == "Known")
    latest = max(r["date_added"] for r in rs)
    products = {}
    for r in rs:
        products[r["product"]] = products.get(r["product"], 0) + 1
    top_products = ", ".join(f"{esc(p)} ({n})" for p, n in sorted(products.items(), key=lambda kv: -kv[1])[:6])
    title = f"{vendor} known exploited vulnerabilities, ranked by exploit odds"
    desc = (f"All {len(rs)} {vendor} flaws on CISA's Known Exploited Vulnerabilities list, ranked by FIRST EPSS "
            f"exploit odds with NIST severity. Updated {summary['generated']}.")
    body = f"""
  {kpis([(len(rs), f"{vendor} flaws on CISA's list", ""), (odds50, "Exploit odds 50% or more", "hot"),
         (ransom, "Known ransomware use", ""), (esc(latest), "Most recent addition", "")])}
  <main class="page">
    <h1>{esc(vendor)}: known exploited vulnerabilities</h1>
    <p class="lead">Every {esc(vendor)} flaw that CISA has confirmed attackers are using, sorted by FIRST's published odds of
      exploitation in the next 30 days. Updated {esc(summary['generated'])}. Most listed products: {top_products}.</p>
    {table(rs, "../../")}
    <p class="back"><a href="../../?vendor={esc(vendor)}">Filter the full list to {esc(vendor)}</a> · <a href="../">All vendors</a></p>
  </main>"""
    return shell(title, desc, body, 2, f"vendor/{slug(vendor)}/")


def vendor_index(paged, summary):
    items = sorted(paged.items(), key=lambda kv: (-len(kv[1]), kv[0]))
    lis = "".join(
        f'<li><a href="{slug(v)}/">{esc(v)}</a><em>{len(rs)}</em></li>' for v, rs in items)
    body = f"""
  <main class="page">
    <h1>Vendors with known exploited vulnerabilities</h1>
    <p class="lead">{len(items)} vendors with at least {MIN_FLAWS_FOR_PAGE} flaws on CISA's Known Exploited Vulnerabilities list,
      by number of entries. Updated {esc(summary['generated'])}.</p>
    <ul class="vendor-grid">{lis}</ul>
  </main>"""
    return shell("Vendors with known exploited vulnerabilities", "Every vendor on CISA's Known Exploited "
                 "Vulnerabilities list with a page of its flaws ranked by exploit odds.", body, 1, "vendor/")


ANALYSIS_SQL = """-- Average exploit odds and share with 50%+ odds, by NIST severity
SELECT cvss_severity,
       COUNT(*)                                       AS flaws,
       ROUND(AVG(epss) * 100, 1)                      AS avg_epss_pct,
       SUM(epss >= 0.5)                               AS odds_50_plus,
       ROUND(100.0 * SUM(epss >= 0.5) / COUNT(*), 1)  AS pct_50_plus
FROM radar
WHERE cvss_severity <> ''
GROUP BY cvss_severity
ORDER BY avg_epss_pct DESC;

-- The flaws a "critical first" plan would reach last
SELECT cve_id, vendor, product, cvss_score, cvss_severity, ROUND(epss * 100, 1) AS epss_pct
FROM radar
WHERE cvss_severity IN ('MEDIUM', 'LOW') AND epss >= 0.5
ORDER BY epss DESC;"""


def analysis_page(rows, summary):
    bands = []
    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
        rs = [r for r in rows if r["cvss_severity"] == sev]
        if not rs:
            continue
        avg = sum(r["epss"] or 0 for r in rs) / len(rs)
        hi = sum(1 for r in rs if (r["epss"] or 0) >= 0.5)
        bands.append((sev, len(rs), avg, hi))
    max_avg = max((b[2] for b in bands), default=1) or 1
    band_rows = "".join(
        f"""<tr><td>{sev.title()}</td><td class="num">{n:,}</td>
        <td><div class="ep left"><span class="t wide"><i style="width:{avg / max_avg * 100:.1f}%"></i></span><b>{avg * 100:.1f}%</b></div></td>
        <td class="num">{hi:,} ({hi / n * 100:.0f}%)</td></tr>""" for sev, n, avg, hi in bands)
    hidden = sorted([r for r in rows if r["cvss_severity"] in ("MEDIUM", "LOW") and (r["epss"] or 0) >= 0.5],
                    key=lambda r: -(r["epss"] or 0))
    vendors = {}
    for r in hidden:
        vendors[r["vendor"]] = vendors.get(r["vendor"], 0) + 1
    top_v = ", ".join(f"{esc(v)} ({n})" for v, n in sorted(vendors.items(), key=lambda kv: -kv[1])[:5])
    crit = next((b for b in bands if b[0] == "CRITICAL"), None)
    med = next((b for b in bands if b[0] == "MEDIUM"), None)
    n_hidden = len(hidden)
    body = f"""
  <main class="page prose">
    <p class="eyebrow-date">Analysis · numbers as of {esc(summary['generated'])}, CISA catalog {esc(summary['catalog_version'])}</p>
    <h1>{n_hidden} medium- or low-severity flaws have even or better odds of being exploited</h1>
    <p class="lead">Many IT teams patch "critical first." Among the {summary['total']:,} flaws CISA has confirmed attackers are using,
      severity and exploit odds do move together, but not tightly enough to rank by severity alone.</p>

    <h2>Exploit odds by severity rating</h2>
    <div class="table-wrap"><table class="plain">
      <thead><tr><th>NIST severity</th><th class="num">Flaws</th><th>Average odds (EPSS)</th><th class="num">Odds 50%+</th></tr></thead>
      <tbody>{band_rows}</tbody></table></div>

    <h2>What it shows</h2>
    <ul>
      <li>Critical flaws do have the highest average odds{f" ({crit[2] * 100:.0f}%, against {med[2] * 100:.0f}% for medium)" if crit and med else ""}. Severity is a useful signal.</li>
      <li>But <b>{n_hidden} flaws rated only medium or low</b> have exploit odds of 50% or more. A team working strictly
        down a severity list would reach them after every critical and high flaw: more than {sum(b[1] for b in bands if b[0] in ("CRITICAL", "HIGH")):,} items.</li>
      <li>The vendors with the most of these: {top_v}.</li>
      <li>This is why the site sorts by exploit odds and shows severity beside it, instead of blending the two into one score.</li>
    </ul>

    <h2>Limits</h2>
    <ul>
      <li>Every flaw here is already known to be exploited, so odds are high across the board. The gap between severity and odds is the point, not the absolute level.</li>
      <li>EPSS is a model's estimate, updated daily. It can change quickly, which is why the site refreshes every weekday.</li>
      <li>Correlation only. This does not say why a medium flaw is attacked; often it is an easy step in a larger attack chain.</li>
    </ul>

    <h2>The {n_hidden} flaws</h2>
    {table(hidden, "../")}

    <h2>Reproduce it</h2>
    <p>Download the <a href="../data/radar.db">SQLite database</a>, open it in DB Browser for SQLite, and run:</p>
    <pre><code>{esc(ANALYSIS_SQL)}</code></pre>
  </main>"""
    return shell(f"{n_hidden} medium or low severity flaws with high exploit odds",
                 "How well NIST severity ratings predict FIRST EPSS exploit odds across CISA's Known Exploited "
                 "Vulnerabilities, with the SQL to reproduce it.", body, 1, "analysis/")


def rss_feed(rows, today, limit=50):
    """New CISA additions, newest first. Lets a team get the list in Outlook, Slack or Teams."""
    recent = sorted([r for r in rows if r["date_added"]], key=lambda r: (r["date_added"], r["cve_id"]), reverse=True)[:limit]
    items = []
    for r in recent:
        when = datetime.fromisoformat(r["date_added"]).replace(hour=12, tzinfo=timezone.utc)
        desc = (f"{r['vendor']} {r['product']}: {r['name']}. Exploit odds (FIRST EPSS, 30 days): "
                f"{html.unescape(pct(r['epss']))}. Severity (NIST CVSS): {r['cvss_score'] if r['cvss_score'] is not None else 'not rated yet'}. "
                f"Federal due date: {r['due_date']}. Ransomware use: {r['ransomware']}.")
        items.append(f"""  <item>
    <title>{esc(r['cve_id'])}: {esc(r['vendor'])} {esc(r['product'])}</title>
    <link>https://nvd.nist.gov/vuln/detail/{esc(r['cve_id'])}</link>
    <guid isPermaLink="false">{esc(r['cve_id'])}</guid>
    <pubDate>{format_datetime(when)}</pubDate>
    <description>{esc(desc)}</description>
  </item>""")
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0">
<channel>
  <title>Patch Priority Radar: new known exploited vulnerabilities</title>
  <link>{SITE_URL}/</link>
  <description>Flaws newly added to CISA's Known Exploited Vulnerabilities list, with FIRST EPSS exploit odds and NIST severity.</description>
  <language>en-us</language>
  <lastBuildDate>{format_datetime(datetime.combine(today, datetime.min.time(), timezone.utc))}</lastBuildDate>
{chr(10).join(items)}
</channel>
</rss>
"""


def cve_index(rows, summary):
    """A plain list of every flaw, so each /cve/ page is one link from somewhere crawlable."""
    rs = sorted(rows, key=lambda r: r["cve_id"], reverse=True)
    lis = "".join(f'<li><a href="{esc(r["cve_id"])}/">{esc(r["cve_id"])}</a><em>{esc(r["vendor"])} {esc(r["product"])}</em></li>' for r in rs)
    body = f"""
  <main class="page">
    <h1>Every known exploited vulnerability</h1>
    <p class="lead">All {len(rs):,} flaws on CISA's Known Exploited Vulnerabilities list, newest CVE IDs first.
      Each page shows the exploit odds over time, severity, federal due date and what CISA says to do. Updated {esc(summary['generated'])}.</p>
    <ul class="vendor-grid cve-list">{lis}</ul>
  </main>"""
    return shell("Every known exploited vulnerability (CISA KEV), one page each",
                 "All flaws on CISA's Known Exploited Vulnerabilities list, each with FIRST EPSS exploit odds over time, "
                 "NIST severity and the federal due date.", body, 1, "cve/")


def sitemap(urls, lastmod):
    body = "".join(f"  <url><loc>{SITE_URL}/{u}</loc><lastmod>{lastmod}</lastmod></url>\n" for u in urls)
    return f'<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n{body}</urlset>\n'
