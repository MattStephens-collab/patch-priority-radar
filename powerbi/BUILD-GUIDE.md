# Building the Power BI report, step by step

This builds a five-page Power BI report on the Patch Priority Radar data. Plan on two or
three evenings. Each step says what to click and why it's done that way, because the
"why" is what an interviewer will ask about.

The pictures in [`mockups/`](mockups/) show what each page should look like when you're
done. They were drawn in Python from the same files you'll load, so the numbers match.

**What you need:** Power BI Desktop (free, Windows only) from the Microsoft Store or
[microsoft.com/power-bi/desktop](https://www.microsoft.com/power-bi/desktop). A personal PC is
best; a work laptop may block the install.

**Files you need** (all in this `powerbi/` folder; on GitHub use Code > Download ZIP):

| File | What it is |
|---|---|
| `data/*.csv` | The 8 tables of the data model |
| `measures.dax` | Every measure and calculated column, with the value you should see |
| `patch-radar-theme.json` | Colors and fonts for the report |
| `mockups/page1-5*.png` | What each page should look like |

---

## Step 1. Understand the model before you load it

The website reads one wide table. For Power BI the same data is split into a **star schema**:
one fact table of events in the middle, small lookup ("dimension") tables around it.

```
                     dim_date ─ ─ ─ ─ ─ (3 roles: added, due, published)
                        │
 dim_product ──── fact_flaw ──── dim_severity
                   │  │  │
       dim_epss_band  │  └──── bridge_flaw_cwe ──── dim_cwe
                      │
               fact_epss_history
```

| Table | Rows | One row is | Why it exists |
|---|---:|---|---|
| `fact_flaw` | 1,853 | one flaw on CISA's list | The facts: dates, EPSS odds, CVSS score, ransomware flag |
| `dim_product` | 778 | one vendor + product | Vendor and product names live here once instead of 1,853 times |
| `dim_date` | 9,131 | one calendar day, 2002 to 2026 | Lets you slice by year, quarter, month; needed for time intelligence |
| `dim_severity` | 5 | a CVSS severity label | Gives Critical > High > Medium > Low a sort order |
| `dim_epss_band` | 6 | a range of EPSS odds | Groups odds into bands with a sort order |
| `dim_cwe` | 208 | a weakness type (CWE) | Names for the CWE codes, from MITRE's CWE list v4.14 |
| `bridge_flaw_cwe` | 1,819 | one flaw + one weakness | A flaw can have several CWEs; a bridge table handles many-to-many |
| `fact_epss_history` | 22,137 | one flaw on one day | FIRST's EPSS on the 1st of each month in 2026, plus Dec 17 |

Where the numbers come from: CISA's Known Exploited Vulnerabilities catalog (version
2026.12.17), FIRST's EPSS API, and NIST's NVD API, all pulled by `radar/powerbi.py`. Nothing
is estimated or rescored.

Things in the data worth knowing (and worth mentioning in an interview):

- **69 flaws have negative "days published to added".** CISA listed them before NIST's NVD
  published the CVE. That's real, not a bug, so the report shows it instead of hiding it.
- **CVSS versions are mixed** (1,711 scored with v3.1, 137 with v4.0, 5 with v3.0). The severity
  labels use the same ranges in all three, so grouping by label is fair.
- **2 flaws have no EPSS score yet** (just added). They show up as "No EPSS score".
- **CISA sometimes names one product two ways** ("Acronis Backup" and "Acronis Acronis Backup").
  The data keeps CISA's names as published.

---

## Step 2. Load the CSVs (Power Query)

1. Open Power BI Desktop. **File > Options and settings > Options > Current file > Data Load**,
   untick **Autodetect new relationships after data is loaded**. *Why: you'll build the
   relationships yourself in Step 3, and autodetect guesses some of them wrong.*
2. **Home > Get data > Text/CSV**, pick `fact_flaw.csv`, click **Transform Data** (not Load).
3. In Power Query, **Home > New Source > Text/CSV** for each of the other seven files.
4. Check the data type icon at the top of each column and fix any that are off:

| Table | Column(s) | Type |
|---|---|---|
| `fact_flaw` | `date_added`, `due_date`, `published_date`, `epss_date` | Date |
| `fact_flaw` | `product_key`, `fix_window_days`, `days_published_to_added`, `ransomware_known`, `cwe_count` | Whole number |
| `fact_flaw` | `epss`, `epss_percentile`, `cvss_score` | Decimal number |
| `fact_flaw` | everything else | Text |
| `dim_product` | `product_key` | Whole number |
| `dim_date` | `date` | Date |
| `dim_date` | `year`, `quarter_num`, `month_num`, `year_month_sort`, `weekday_num`, `is_past` | Whole number |
| `dim_severity` | `severity_sort` | Whole number; `cvss_low`, `cvss_high` Decimal |
| `dim_epss_band` | `band_sort` | Whole number; `epss_low`, `epss_high` Decimal |
| `fact_epss_history` | `score_date` | Date |
| `fact_epss_history` | `epss`, `epss_percentile` | Decimal number; `in_kev_on_date` Whole number |

   *Why: Power BI guesses types from the first 200 rows. A date left as text can't connect to
   the date table, and a number left as text can't be averaged.*

5. If your Windows region isn't US English and dates come out wrong, right-click the column >
   **Change Type > Using Locale > Date, English (United States)**.
6. **Home > Close & Apply.**

**Optional: refresh from the live site.** The site republishes these same files every weekday
at `https://mattstephens-collab.github.io/patch-priority-radar/data/powerbi/<table>.csv`. Use
**Get data > Web** with those addresses instead of local files and **Home > Refresh** pulls the
latest catalog. One difference: the live `fact_epss_history` only holds the daily scores the
pipeline has stored since December 16, 2026, while the copy in this folder also has the 2026
monthly snapshots. Use the local file for page 5.

---

## Step 3. Build the relationships (Model view)

Click the **Model view** icon on the left. Drag one column onto the other to make each
relationship, then double-click the line to check the settings.

| From (many side) | To (one side) | Cardinality | Cross-filter | Active |
|---|---|---|---|---|
| `fact_flaw[product_key]` | `dim_product[product_key]` | Many to one | Single | Yes |
| `fact_flaw[date_added]` | `dim_date[date]` | Many to one | Single | **Yes** |
| `fact_flaw[due_date]` | `dim_date[date]` | Many to one | Single | **No** |
| `fact_flaw[published_date]` | `dim_date[date]` | Many to one | Single | **No** |
| `fact_flaw[cvss_severity]` | `dim_severity[cvss_severity]` | Many to one | Single | Yes |
| `fact_flaw[epss_band]` | `dim_epss_band[epss_band]` | Many to one | Single | Yes |
| `bridge_flaw_cwe[cve_id]` | `fact_flaw[cve_id]` | Many to one | Single | Yes |
| `bridge_flaw_cwe[cwe_id]` | `dim_cwe[cwe_id]` | Many to one | Single | Yes |
| `fact_epss_history[cve_id]` | `fact_flaw[cve_id]` | Many to one | Single | Yes |

Why it's set up this way:

- **One date table, three relationships.** A flaw has three dates. Power BI allows only one
  active path between two tables, so `date_added` is active and the other two are switched on
  inside a measure with `USERELATIONSHIP`. This is called a *role-playing dimension*.
- **Every cross-filter is Single.** Two-way filters can make numbers change in ways that are
  hard to trace. The one place two-way is needed (weaknesses) turns it on inside one measure
  with `CROSSFILTER`.
- **`fact_epss_history` is not connected to `dim_date`.** It already reaches `dim_date` through
  `fact_flaw`; a second path would be ambiguous and Power BI would refuse it. Page 5 uses
  `score_date` from the history table directly.

Then, still in Model view:

1. Select `dim_date` > **Table tools > Mark as date table** > pick `date`. *Why: DAX time
   functions need a table with one row for every day.*
2. **Sort by column** (select the column, **Column tools > Sort by column**):
   - `dim_date[month_name]` by `month_num`
   - `dim_date[year_month]` by `year_month_sort`
   - `dim_severity[cvss_severity]` by `severity_sort`
   - `dim_epss_band[epss_band]` by `band_sort`
   *Why: otherwise months sort Apr, Aug, Dec and severities sort Critical, High, Low, Medium.*
3. Right-click each key column > **Hide in report view**: `fact_flaw[product_key]`,
   every `*_sort` and `*_num` column, `bridge_flaw_cwe` (whole table),
   `fact_epss_history[cve_id]`. *Why: report builders should pick `vendor`, not a number.*
4. Select `fact_flaw[cvss_score]`, `epss`, `epss_percentile`, `fix_window_days`,
   `days_published_to_added` > **Column tools > Summarization > Don't summarize**.
   *Why: a "sum of CVSS scores" means nothing; the measures do the averaging.*

---

## Step 4. Add the measures

1. **Home > Enter data**, name the table `_Measures`, click **Load**.
2. Open [`measures.dax`](measures.dax). For each measure, select `_Measures`, click
   **Home > New measure**, paste the text from the name down to the blank line, press Enter.
3. Set the format named in the comment above it (**Measure tools > Format**).
4. When all are in, delete `Column1` from `_Measures`. The table icon changes to a calculator,
   and it sorts to the top of the Data pane.
5. The last three items in the file are **calculated columns**, not measures. Select
   `fact_flaw` and use **Table tools > New column** for `Risk Group`, `Listing Delay` and
   `Listing Delay Sort`. Then sort `Listing Delay` by `Listing Delay Sort`.

   *Why a measure vs. a column: a column is worked out once per row when data loads and can go
   on an axis or legend. A measure is worked out on the fly for whatever is filtered, so it
   can't be an axis but responds to slicers.*

### Checkpoint: do your numbers match?

Put a **Card** on a blank page for each of these with no filters. If one is off, the hint
says where to look.

| Measure | Should show | If not, check |
|---|---:|---|
| Flaws | 1,853 | All rows loaded in Power Query |
| Ransomware Flaws | 366 | `ransomware_known` is Whole number |
| Avg EPSS | 52.6% | `epss` is Decimal, format is Percentage |
| Median EPSS | 55.9% | same |
| Flaws Odds 50+ | 970 | |
| Hidden Risk Flaws | 59 | Severity values are upper case (MEDIUM, LOW) |
| Avg CVSS | 8.4 | |
| As Of Date | Dec 17, 2026 | `epss_date` is Date |
| Added Last 30 Days | 71 | `date_added` is Date |
| Due Next 30 Days | 30 | `due_date` is Date |
| Median Days To Listing | 204 | |
| Listed Before Published | 69 | |
| Products Affected | 778 | |
| Odds Rose Since First Snapshot | 894 | `fact_epss_history` relationship to `fact_flaw` |
| Odds Fell Since First Snapshot | 687 | same |
| Scored Both Days | 1,581 | same |

Then a quick table with `dim_product[vendor]`, **Flaws**, **Vendor Rank** and **Share Of
Catalog**: Microsoft should be 396, rank 1, 21.4%. And a table with `dim_cwe[cwe_id]` and
**Flaws By Weakness**: CWE-20 should be 122, CWE-78 118, CWE-787 109.

---

## Step 5. Set up the look

1. **View > Themes > Browse for themes** > `patch-radar-theme.json`. This sets a warm
   off-white page, Georgia for titles and big numbers, greys for most bars, and one dark red
   for the thing each chart is about.
2. Keep the page at 16:9 (**Format page > Canvas settings**).
3. Design rules used on every page, so it reads like a printed report:
   - **Titles are sentences that say the point** ("Severity and odds of attack don't line up"),
     not labels ("CVSS vs EPSS").
   - **Grey by default, red only for the one thing to look at.** If everything is colored,
     nothing stands out.
   - **No borders, shadows or rounded boxes.** Thin rules and white space separate things.
   - **Numbers get labels in plain words** ("used in ransomware campaigns", not "Ransomware %").
4. Add a header on each page: a **Text box** with the page title (Georgia 20), a smaller text
   box under it with the subtitle, and a thin line (**Insert > Shapes > Line**, 1 pt, dark grey)
   across the page. Put a **Card** with `Data As Of Label` at the bottom left, small, grey.
5. Navigation: **Insert > Buttons > Navigator > Page navigator** across the top right. Set the
   selected state text to dark red, the default to grey, no fill.

---

## Step 6. Build the pages

Match each page to its mockup. Positions don't need to be exact.

### Page 1, "Exploited flaws at a glance" ([mockup](mockups/page1-overview.png))

| Visual | Fields | Settings |
|---|---|---|
| 5 Cards across the top | Flaws, Odds 50+ Share, Hidden Risk Flaws, Ransomware Share, Added Last 30 Days | Category label off. Title on, written as a phrase: "flaws on CISA's list", "have 50% or higher odds of attack in the next 30 days", "rated only medium or low, yet odds are 50% or more", "used in ransomware campaigns", "added in the last 30 days". Make the Hidden Risk card's value dark red. |
| Line and clustered column chart | X: `dim_date[year_month]`. Column y: Flaws Added. Line y: Catalog Size | Title: "Flaws added each month, with the running catalog size". Columns grey, line dark red. Turn on secondary y-axis for the line. |
| Matrix | Rows: `dim_severity[cvss_severity]`. Columns: `dim_epss_band[epss_band]`. Values: Flaws | **Cell elements > Background color > fx > Gradient**, white to dark red. Turn off row and column totals. Title: "Severity (rows) against odds of attack (columns)". |
| Clustered bar chart | Y: `dim_product[vendor]`. X: Flaws | Filters pane: vendor > **Top N** > Top 8 by Flaws. Data labels on. Title: "Vendors with the most listed flaws". |

*What it says:* most flaws are critical or high, but 59 medium and low ones sit in the high-odds
columns, and the catalog has grown faster in late 2026 than in 2023 to 2025.

### Page 2, "Severity and odds of attack don't line up" ([mockup](mockups/page2-severity-vs-odds.png))

| Visual | Fields | Settings |
|---|---|---|
| Scatter chart | Values: `fact_flaw[cve_id]`. X: `cvss_score`. Y: `epss`. Legend: `Risk Group` | Each dot is one flaw because `cve_id` is in Values. Legend colors: red for the risk group, light grey for "Everything else". **Analytics pane**: X-axis constant line at 7, Y-axis constant line at 0.5, both dashed grey. Title: "CVSS score against EPSS odds". |
| Table | `cve_id`, `dim_product[vendor]`, `dim_product[product]`, `cvss_score`, `epss` | Visual filter: `Risk Group` is "Medium or low severity, odds 50%+". Sort by `epss` descending. Format `epss` as percentage. Title: "Highest odds among medium and low severity". |
| Clustered bar chart | Y: `dim_severity[cvss_severity]`. X: Avg EPSS | Filter out "NOT SCORED". Data labels on. Title: "Average odds of attack by severity". |

*What it says:* critical flaws average 72.9% odds, medium 30.5%, so severity does matter, but
59 medium and low flaws are above 50%, and a "critical first" plan reaches them last.

### Page 3, "Which vendors carry the most exploited flaws" ([mockup](mockups/page3-vendors.png))

| Visual | Fields | Settings |
|---|---|---|
| Slicer (left column) | `dim_product[vendor]` | Style: Vertical list. Turn on **Search**. Single select off. |
| Card | Vendor Title | Text measure, so it changes with the slicer ("Microsoft: 396 exploited flaws, 118 used in ransomware"). Georgia 16, no title. |
| Table | `dim_product[vendor]`, Vendor Rank, Flaws, Share Of Catalog, Avg EPSS, Ransomware Flaws, Products Affected | Sort by Flaws descending. Title: "Vendors ranked by listed flaws". |
| Clustered bar chart | Y: `dim_product[vendor_product]`. X: Flaws | Top N 10 by Flaws. Title: "Products with the most listed flaws". |
| Clustered column chart | X: `dim_date[year]`. Y: Flaws Added and Ransomware Flaws | Grey and dark red. Title: "Flaws added per year". |

*What it says:* Microsoft is 21% of the list and 118 of its flaws were used in ransomware.
Pick Apple and the page changes: 98 flaws, 13.6% average odds, none tied to ransomware.

### Page 4, "How old flaws are when CISA lists them, and what's due" ([mockup](mockups/page4-timing.png))

| Visual | Fields | Settings |
|---|---|---|
| 3 Cards | Median Days To Listing, Listed Before Published, Due Next 30 Days | Format the first as `0 "days"` or add "days" in the title. Due Next 30 Days value in dark red. |
| Clustered column chart | X: `Listing Delay`. Y: Flaws | Sorted by Listing Delay Sort (from Step 4). Data labels on. Title: "Days from CVE published to CISA listing". |
| Clustered bar chart | Y: `fact_flaw[fix_window_days]`. X: Flaws | In the Data pane set `fix_window_days` to **Don't summarize**; on the visual, X-axis **Type: Categorical**. Top N 5 by Flaws. Title: "Federal fix windows". |
| Table | `due_date`, `dim_product[vendor]`, `dim_product[product]`, `cve_id` | Visual filter: **Due Next 30 Days** is not blank. Sort by `due_date` ascending. Title: "Next federal deadlines". |

*What it says:* half the list is flaws more than about 200 days old when CISA listed them, so
"old" doesn't mean "safe". The federal deadline is usually 21 days (1,025 flaws).

### Page 5, "How the odds moved over the past year" ([mockup](mockups/page5-odds-over-time.png))

| Visual | Fields | Settings |
|---|---|---|
| 3 Cards | Odds Rose Since First Snapshot, Odds Fell Since First Snapshot, Scored Both Days | Titles: "flaws with higher odds than on Jan 1, 2026", "with lower odds", "scored on both days". |
| Line chart | X: `fact_epss_history[score_date]`. Y: History Avg EPSS and History Avg EPSS Listed | X-axis type Continuous. First line dark red with markers, second dashed grey. Title: "Average EPSS odds by snapshot date". |
| Line chart | X: `fact_epss_history[score_date]`. Y: History Avg EPSS. Legend: `dim_product[vendor]` | Filters pane: vendor Top N 6 by Flaws. Title: "Average odds for the six largest vendors". |

*What it says:* average odds dropped about 3 points (54.0% to 50.6%) between June 1 and July 1, 2026 across
nearly every large vendor at once. When everything moves together like that, the likely cause
is a change on FIRST's side rather than attackers. Check FIRST's EPSS model notes before
explaining it, and say that in an interview rather than guessing.

---

## Step 7. Finish and share

1. Save as `powerbi/Patch Priority Radar.pbix`.
2. **File > Export > Export to PDF** for a copy anyone can open.
3. Take a screenshot of each page (Windows key + Shift + S) and save them as
   `powerbi/screenshots/page1.png` and so on.
4. Upload all of it on GitHub: open the repo, go into the `powerbi` folder, **Add file >
   Upload files**, drag them in, commit. Then swap the mockup pictures in `powerbi/README.md`
   for your screenshots.

Publishing to the Power BI web service needs a work or school Microsoft account, and a
personal portfolio shouldn't live in an employer's tenant. The `.pbix`, the PDF and the
screenshots in GitHub are enough for anyone reviewing it.

---

## If something goes wrong

| Symptom | Likely cause |
|---|---|
| A visual shows one big "(Blank)" row | A key doesn't match: check data types on both ends of the relationship |
| Months in the wrong order | Sort by column not set (Step 3) |
| "Can't create relationship because ... ambiguous" | You connected `fact_epss_history` to `dim_date`; delete that one |
| Flaws By Weakness shows 1,853 on every row | The bridge relationships are missing or `cwe_id` came in as a different type |
| Catalog Size is flat or blank | `dim_date` not marked as a date table, or the axis uses `fact_flaw[date_added]` instead of `dim_date[year_month]` |
| Scatter shows one dot | `cve_id` isn't in Values, so Power BI is averaging everything into one point |
