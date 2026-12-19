"""One page per flaw: /cve/<CVE-ID>/.

Each page shows CISA's description and required action, the current exploit odds (FIRST EPSS)
with a chart of every daily score the pipeline has stored, NIST's severity, the federal due date,
and other listed flaws in the same product. People search for CVE IDs directly, so these pages
are what a search engine can send them to.
"""
from datetime import date

from . import pages

esc = pages.esc
pct = pages.pct


def load_details(conn):
    """Fields the main JSON leaves out (to keep the main page light), plus the EPSS history."""
    details = {r["cve_id"]: dict(r) for r in conn.execute(
        """SELECT r.cve_id, r.required_action, k.notes, r.cwes, r.published, r.cvss_version
           FROM radar r JOIN kev k ON k.cve_id = r.cve_id""")}
    history = {}
    for r in conn.execute("SELECT cve_id, score_date, epss, percentile FROM epss_history ORDER BY score_date"):
        history.setdefault(r["cve_id"], []).append((r["score_date"], r["epss"], r["percentile"]))
    return details, history


def build_cve_pages(conn, rows, summary, site_dir, vendor_slugs, today=None):
    today = today or date.today()
    details, history = load_details(conn)
    by_product = {}
    for r in rows:
        by_product.setdefault((r["vendor"], r["product"]), []).append(r)
    urls = []
    for r in rows:
        out = site_dir / "cve" / r["cve_id"]
        out.mkdir(parents=True, exist_ok=True)
        html = cve_page(r, details.get(r["cve_id"], {}), history.get(r["cve_id"], []),
                        by_product[(r["vendor"], r["product"])], vendor_slugs, summary, today)
        (out / "index.html").write_text(html, encoding="utf-8")
        urls.append(f"cve/{r['cve_id']}/")
    return urls


def trend_svg(points):
    """A small line chart of EPSS over time, drawn as inline SVG (no chart library)."""
    w, h, pad_l, pad_b, pad_t = 480, 190, 46, 26, 12
    if len(points) < 2:
        return ""
    xs = [date.fromisoformat(d).toordinal() for d, _, _ in points]
    x0, x1 = xs[0], max(xs[-1], xs[0] + 1)
    sx = lambda x: pad_l + (x - x0) / (x1 - x0) * (w - pad_l - 8)
    sy = lambda v: pad_t + (1 - v) * (h - pad_t - pad_b)
    line = " ".join(f"{sx(x):.1f},{sy(e or 0):.1f}" for x, (_, e, _) in zip(xs, points))
    grid = "".join(
        f'<line x1="{pad_l}" x2="{w - 8}" y1="{sy(v):.1f}" y2="{sy(v):.1f}" class="g"/>'
        f'<text x="{pad_l - 6}" y="{sy(v) + 4:.1f}" text-anchor="end">{int(v * 100)}%</text>'
        for v in (0, 0.5, 1))
    last_x, last_y = sx(xs[-1]), sy(points[-1][1] or 0)
    first, last = points[0][0], points[-1][0]
    return f"""<svg class="trend" viewBox="0 0 {w} {h}" role="img"
      aria-label="Exploit odds from {first} to {last}: {html_pct(points[0][1])} to {html_pct(points[-1][1])}">
      {grid}
      <polyline points="{line}" class="l"/>
      <circle cx="{last_x:.1f}" cy="{last_y:.1f}" r="4" class="d"/>
      <text x="{pad_l}" y="{h - 4}">{esc(first)}</text>
      <text x="{w - 8}" y="{h - 4}" text-anchor="end">{esc(last)}</text>
    </svg>"""


def notes_html(notes):
    """CISA's notes field is mostly links (vendor advisories, CISA guidance), separated by ' ; '."""
    from urllib.parse import urlparse
    parts = [p.strip() for p in notes.split(";") if p.strip()]
    links = [p for p in parts if p.startswith("http")]
    text = [p for p in parts if not p.startswith("http") and not p.startswith("https://nvd.nist.gov")]
    out = ""
    if links:
        out += '<p class="note">Sources CISA lists: ' + " · ".join(
            f'<a href="{esc(u)}" rel="nofollow">{esc(urlparse(u).netloc.replace("www.", ""))}</a>' for u in links[:8]) + "</p>"
    if text:
        out += f'<p class="note">{esc("; ".join(text))}</p>'
    return out


def html_pct(x):
    return pages.pct(x).replace("&gt;", ">")


def due_text(due, today):
    if not due:
        return "None set", ""
    n = (date.fromisoformat(due) - today).days
    if n > 0:
        return esc(due), f"{n} day{'s' if n != 1 else ''} left"
    if n == 0:
        return esc(due), "Due today"
    return esc(due), "Deadline passed"


def cve_page(r, d, hist, same_product, vendor_slugs, summary, today):
    cid = r["cve_id"]
    vendor, product = r["vendor"], r["product"]
    vslug = vendor_slugs.get(vendor)
    vendor_link = f'<a href="../../vendor/{vslug}/">{esc(vendor)}</a>' if vslug else esc(vendor)
    sev = r["cvss_severity"] or ""
    sev_val = f'{r["cvss_score"]} {sev.lower()}' if r["cvss_score"] is not None else "Not rated yet"
    due, due_note = due_text(r["due_date"], today)
    top = f"top {max(0.1, 100 - r['percentile'] * 100):.1f}% of all flaws" if r["percentile"] is not None else ""

    if len(hist) >= 2:
        first, last = hist[0], hist[-1]
        change = (last[1] or 0) - (first[1] or 0)
        word = "up" if change > 0.0005 else "down" if change < -0.0005 else "unchanged"
        chart = f"""{trend_svg(hist)}
      <p class="note">{len(hist)} daily scores from {esc(first[0])} to {esc(last[0])}:
        {html_pct(first[1])} to {html_pct(last[1])} ({word}{f", {abs(change) * 100:.1f} points" if word != "unchanged" else ""}).</p>"""
    else:
        chart = ('<p class="note">This site started storing daily scores on 2026-12-15. '
                 "The chart fills in as each weekday's update adds a point.</p>")

    cwes = [c for c in (d.get("cwes") or "").split(",") if c]
    cwe_html = ", ".join(
        f'<a href="https://cwe.mitre.org/data/definitions/{esc(c.split("-")[-1])}.html">{esc(c)}</a>' for c in cwes) or "Not given"
    others = sorted([o for o in same_product if o["cve_id"] != cid],
                    key=lambda o: -(o["epss"] if o["epss"] is not None else -1))[:10]
    others_html = (f"<h2>Other listed flaws in {esc(vendor)} {esc(product)}</h2>{pages.table(others, '../../')}"
                   if others else "")
    published = d.get("published") or ""

    kpi_items = [
        (pct(r["epss"]), f"Exploit odds, next 30 days{(' · ' + top) if top else ''}", "hot" if (r["epss"] or 0) >= 0.5 else ""),
        (esc(sev_val), f"Severity (NIST CVSS {esc(d.get('cvss_version') or '')})".replace(" )", ")"), ""),
        (esc(r["date_added"]), "Added to CISA's list", ""),
        (due, f"Federal due date{(' · ' + due_note) if due_note else ''}", ""),
        ("Known" if r["ransomware"] == "Known" else "Not known", "Use in ransomware campaigns", "hot" if r["ransomware"] == "Known" else ""),
    ]
    body = f"""
  {pages.kpis(kpi_items)}
  <main class="page cve-page">
    <p class="eyebrow-date">{vendor_link} · {esc(product)}</p>
    <h1><span class="mono">{esc(cid)}</span>: {esc(r['name'])}</h1>
    <p class="lead">{esc(r['description'] or '')}</p>

    <div class="cols">
      <section>
        <h2>Exploit odds over time</h2>
        {chart}
      </section>
      <section>
        <h2>What CISA says to do</h2>
        <p>{esc(d.get('required_action') or 'See the vendor advisory.')}</p>
        {notes_html(d.get('notes') or '')}
        <dl class="facts">
          <div><dt>Weakness type</dt><dd>{cwe_html}</dd></div>
          <div><dt>Published in NVD</dt><dd>{esc(published) or 'Not yet'}</dd></div>
          <div><dt>Records</dt><dd><a href="https://nvd.nist.gov/vuln/detail/{esc(cid)}">NIST NVD</a> ·
            <a href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext={esc(cid)}">CISA catalog</a> ·
            <a href="https://api.first.org/data/v1/epss?cve={esc(cid)}">FIRST EPSS</a></dd></div>
        </dl>
      </section>
    </div>
    {others_html}
    <p class="back"><a href="../../?q={esc(cid)}">Find it in the full list</a>{f' · <a href="../../vendor/{vslug}/">All {esc(vendor)} flaws</a>' if vslug else ''}</p>
  </main>"""
    title = f"{cid}: {vendor} {product} exploit odds and CISA due date"
    desc = (f"{cid} ({vendor} {product}) is on CISA's Known Exploited Vulnerabilities list. Exploit odds "
            f"{html_pct(r['epss'])} (FIRST EPSS), severity {sev_val} (NIST), federal due date {r['due_date']}. "
            f"Updated {summary['generated']}.")
    return pages.shell(title, desc, body, 2, f"cve/{cid}/")
