# Patch Priority Radar

**Which software flaws should a small IT team patch first this week?**

Live site: **https://mattstephens-collab.github.io/patch-priority-radar/** (refreshes every weekday morning)

A free website that lists every flaw the US government (CISA) has confirmed attackers are using,
ranked by the measured odds each one is exploited in the next 30 days. It is built by an automated
Python pipeline that joins three public data sources and republishes the site on a schedule.

---

## 1. The problem

Small businesses and help desks get far more security alerts than they can patch. The usual shortcut
is to patch by severity score (CVSS), "critical first." But severity measures how bad the damage
*could* be, not how *likely* an attack is. A team working down a severity list can leave a heavily
attacked "medium" flaw unpatched for weeks.

| | |
|---|---|
| **Users** | IT staff at small businesses, help-desk technicians, managed service providers |
| **Goal** | A free, always-current list ranked by real exploitation evidence, filterable to the vendors a business actually runs |
| **Out of scope** | Scanning anyone's network, accounts, paid features |
| **Success measures** | Runs every weekday with no manual work; bad feeds are stopped before they reach the site; loads fast on a phone |

## 2. The data

| Source | What it adds | How it's pulled |
|---|---|---|
| [CISA Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | The list itself: vendor, product, date added, federal due date, ransomware use | One JSON download; falls back to CISA's official [GitHub mirror](https://github.com/cisagov/kev-data) |
| [FIRST EPSS](https://www.first.org/epss/) | Probability of exploitation in the next 30 days, and percentile | API, 100 CVEs per call (19 calls) |
| [NIST NVD CVE API 2.0](https://nvd.nist.gov/developers/vulnerabilities) | CVSS severity score and publish date | One call using NVD's `hasKev` filter |

All three are free, public and official. Every number on the site is shown exactly as its source publishes it.

```
CISA KEV ──┐
FIRST EPSS ┼─> Python pipeline ─> SQLite ─> JSON ─> static website (GitHub Pages)
NIST NVD ──┘   (GitHub Actions, weekdays 9 AM ET, about 10 seconds)
```

## 3. Decisions and why

| Decision | Why |
|---|---|
| **Rank by EPSS, show CVSS beside it, no combined score** | A blended "risk score" hides its assumptions. Showing the two real numbers side by side lets the reader see *why* something is near the top. Users can re-sort by severity, date added or federal due date. |
| **Use NVD's `hasKev` filter instead of one call per CVE** | The starter version looked up each CVE separately: about 1,800 calls paced 6.5 seconds apart, over 3 hours without an API key. One filtered call returns the whole catalog in about 2 seconds, so no key is needed and every run refreshes every score. |
| **Data-quality gates that stop the run** | If the catalog shrinks by more than 5%, has duplicate IDs, or EPSS returns scores outside 0 to 1, the pipeline stops and yesterday's site stays up. Bad data never reaches users. |
| **Keep going if NVD is down** | NVD has outages. Severity is secondary to the ranking, so the run keeps the last saved scores and logs a warning rather than failing. |
| **Don't commit the database to git** | A daily 2 MB binary commit would bloat the repo and clash with pull requests. Each run downloads yesterday's database from the live site instead, so EPSS history keeps growing, and the same file is offered as a download. |
| **Plain HTML, CSS and JavaScript** | No build step, nothing to break, loads quickly on a phone. Cards replace the table on small screens. |
| **Ops-console layout** | Dark, dense, list-first, with a filter rail, like the tools IT teams already use. The key figures double as one-click filters, and a team's vendor picks are remembered on their device. |
| **"What changed" uses plain differences** | The overnight movers are yesterday's EPSS and today's EPSS side by side, from the history the pipeline keeps. Nothing is rescored. |
| **Generated vendor pages and sitemap** | An admin searching for "Fortinet exploited vulnerabilities" can land on a page that answers exactly that. Built as static HTML in the same run, so there's still no server. |
| **CSV and RSS** | CSV opens in Excel or Power BI; RSS drops new additions into Outlook, Teams or Slack. Both are standard formats any IT team already uses. |
| **A page for every flaw** | People search for CVE IDs directly. Each `/cve/<ID>/` page shows CISA's description and required action, the exploit odds with a chart of every daily score stored so far, severity, due date, and other listed flaws in the same product. No chart is drawn until there are two real data points. |
| **Filters in the address bar** | A filtered view (for example Microsoft, odds 50%+, medium or low severity) is a link an admin can bookmark or send to a colleague. |
| **Two-job deploy (build, then deploy)** | Same pattern as GitHub's own template. A single job sometimes failed with "No artifacts named github-pages" on my first project. |

## 4. Results (first run, 2026-12-16)

From 1,828 flaws in CISA catalog version 2026.12.15:

| CVSS severity | Flaws | Average EPSS | Share with EPSS of 10% or more |
|---|---:|---:|---:|
| Critical | 674 | 73.5% | 90.2% |
| High | 941 | 43.1% | 70.7% |
| Medium | 206 | 30.5% | 57.8% |
| Low | 7 | 37.0% | 57.1% |

- Severity and exploit odds are related, but loosely: **59 flaws rated only medium or low have exploit odds of 50% or more.** A critical-first plan would reach them last.
- 963 of 1,828 (53%) have exploit odds of 50% or more.
- Full write-up with the SQL, updated every weekday: [Analysis page](https://mattstephens-collab.github.io/patch-priority-radar/analysis/).
- 366 are known to have been used in ransomware campaigns; their average EPSS is 69.2%, against 48.8% for the rest.
- Microsoft has the most entries (395), then Cisco (105), Apple (96), Adobe (83) and Google (77).

These figures change daily. The site always shows the current ones; queries to reproduce them are in [`sql/analysis.sql`](sql/analysis.sql).

## 5. Roadmap

- [x] v0.1 Pipeline, database, quality checks, mobile-friendly site, tests, weekday refresh and deploy
- [x] v0.2 Ops-console redesign
- [x] v0.3 "What changed" panel (newest CISA additions, biggest overnight EPSS rises), federal deadline countdown,
  a page per vendor with a sitemap, CSV download, RSS feed of new additions, analysis page
- [ ] Power BI report: star-schema data model, DAX measures, theme and build guide done ([`powerbi/`](powerbi/)); report file next
- [ ] EPSS trend line for each flaw, from the stored daily history
- [ ] Cloud stretch: run the job on AWS Lambda or Azure Functions free tier with a budget alert

## 6. Lessons learned

- **Read the API docs before writing loops.** The slowest part of the starter (one NVD call per CVE) had a built-in filter that turned hours into seconds.
- **Design for the source being down.** Each source failing was handled on purpose: the catalog stops the run, NVD falls back to saved scores, EPSS warns on small gaps.

---

## How it's built

| Path | What it is |
|---|---|
| `radar/kev.py`, `epss.py`, `nvd.py` | One module per data source: download and parse |
| `radar/db.py` | SQLite schema, including the `radar` view that joins everything |
| `radar/quality.py` | Checks that stop a bad feed from reaching the site |
| `radar/export.py` | Writes `site/data/` (JSON, CSV, "what changed") for the website |
| `radar/pages.py` | Builds the vendor pages, analysis page, RSS feed, sitemap and robots.txt |
| `radar/powerbi.py` | Reshapes the database into star-schema CSVs for the Power BI report |
| `powerbi/` | Power BI data model, DAX measures, theme, page mockups and [build guide](powerbi/BUILD-GUIDE.md) |
| `radar/pipeline.py` | Runs all steps in order |
| `site/` | The website |
| `sql/analysis.sql` | Analysis queries |
| `tests/` | 16 offline tests using saved sample responses |
| `.github/workflows/` | `refresh.yml`: weekday refresh and deploy. `ci.yml`: tests on every pull request |

Run it yourself: see [SETUP.md](SETUP.md).

### Data dictionary (the `radar` view)

| Column | Meaning | Source |
|---|---|---|
| `cve_id` | Common Vulnerabilities and Exposures ID | CISA |
| `vendor`, `product`, `name` | Who makes it and what the flaw is | CISA |
| `date_added` | Date CISA added it to the catalog | CISA |
| `due_date` | Deadline for US federal agencies to fix it | CISA |
| `ransomware` | `Known` if used in ransomware campaigns, else `Unknown` | CISA |
| `epss` | Probability (0 to 1) of exploitation in the next 30 days | FIRST |
| `percentile` | Share of all scored CVEs with a lower EPSS | FIRST |
| `cvss_score`, `cvss_severity`, `cvss_version` | Base severity, newest CVSS version available, NIST's own score preferred | NVD |
| `published` | Date the CVE was published in NVD | NVD |

---
This product uses the NVD API but is not endorsed or certified by the NVD. Not security advice.
