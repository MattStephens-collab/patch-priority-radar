# Patch Priority Radar: Power BI report

A five-page Power BI report on the flaws CISA says attackers are actively using, built on the
same public data as the [Patch Priority Radar site](https://mattstephens-collab.github.io/patch-priority-radar/).

**The question it answers:** if a small IT team patches by severity score alone, what does it miss?

**Short answer, from the December 17, 2026 data:** of 1,853 exploited flaws, 59 are rated only
medium or low severity yet FIRST gives them 50% or higher odds of being exploited in the next
30 days. A "critical first" plan reaches those last.

![Overview page](mockups/page1-overview.png)

*Pictures in `mockups/` are layout drafts drawn in Python from the report's data files, used as
the target while building in Power BI Desktop.*

## Pages

| Page | What it shows |
|---|---|
| Overview | Catalog size over time, severity against odds of attack, top vendors |
| Severity vs odds | Every flaw plotted by CVSS score and EPSS odds; the 59 that a severity-first plan misses |
| Vendors | Rank, share, average odds and ransomware use per vendor, driven by a vendor slicer |
| Timing | How old a CVE is when CISA lists it, federal fix windows, deadlines in the next 30 days |
| Odds over time | FIRST's EPSS on the 1st of each month in 2026 for every flaw on today's list |

## Data model

A star schema built by [`radar/powerbi.py`](../radar/powerbi.py) from the pipeline's SQLite database:

| Table | Rows | Grain |
|---|---:|---|
| `fact_flaw` | 1,853 | one flaw on CISA's list |
| `fact_epss_history` | 22,137 | one flaw on one scoring day |
| `dim_product` | 778 | one vendor and product |
| `dim_date` | 9,131 | one calendar day (role-playing: added, due, published) |
| `dim_severity`, `dim_epss_band` | 5, 6 | labels with a sort order |
| `dim_cwe` + `bridge_flaw_cwe` | 208, 1,819 | weakness types, many-to-many with flaws |

Design choices:

- **Star schema, not one wide table.** Vendor and product names are stored once; filters flow
  one way from the lookups to the facts, which keeps every number traceable.
- **One date table with three roles.** `date_added` is the active relationship; due date and
  publish date are inactive and switched on per measure with `USERELATIONSHIP`.
- **Single-direction filters everywhere.** The one many-to-many (flaws to weakness types) uses
  `CROSSFILTER` inside a single measure instead of a two-way relationship on the model.
- **Every measure has a checked value.** [`measures.dax`](measures.dax) lists what each one
  should show on this snapshot, computed separately in Python, so a wrong relationship or data
  type gets caught right away.
- **No blended risk score.** Same rule as the site: show CVSS and EPSS as published, side by side.

## Sources

| Source | Used for |
|---|---|
| [CISA Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), catalog 2026.12.17 | The flaws, dates, ransomware flag, CWE codes |
| [FIRST EPSS API](https://www.first.org/epss/api) | Odds of exploitation, current and the 1st of each month in 2026 |
| [NIST NVD CVE API 2.0](https://nvd.nist.gov/developers/vulnerabilities) | CVSS score, severity, publish date |
| [MITRE CWE list](https://cwe.mitre.org/) v4.14 | Names for the CWE codes (`reference/cwe_names.csv`) |

## Rebuild the data

```
python -m radar.pipeline                     # refresh the database from the three sources
python -m radar.powerbi --epss-months 12     # write powerbi/data/, with 12 monthly EPSS snapshots
```

The daily pipeline also publishes these tables at `site/data/powerbi/` on the live site, so a
report pointed at those web addresses refreshes on its own.

Building the report yourself: [BUILD-GUIDE.md](BUILD-GUIDE.md).
