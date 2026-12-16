# Setup

## How the live site runs (nothing to install)

GitHub Actions does all the work. `.github/workflows/refresh.yml` runs every weekday at 14:00 UTC
(9 AM Eastern in winter), on every change to `main`, and from the **Run workflow** button on the Actions tab. It:

1. runs the tests,
2. downloads yesterday's database from the live site (so the daily EPSS history keeps growing),
3. runs the pipeline (about 10 seconds),
4. uploads `site/` to GitHub Pages, then a second job publishes it.

One-time settings on github.com:

- **Settings → Pages → Build and deployment → Source: GitHub Actions.** Required.
- **Settings → Secrets and variables → Actions → `NVD_API_KEY`.** Optional. The run works without it;
  a free key from https://nvd.nist.gov/developers/request-an-api-key only raises NVD's rate limit.

GitHub pauses scheduled jobs in repos with no activity for 60 days. If that happens, press **Run workflow** once.

## Run it on your own computer (optional)

Needs Python 3.12 or newer.

```bash
python -m venv .venv
.venv\Scripts\activate            # Mac/Linux: source .venv/bin/activate
pip install -r requirements.txt
python -m pytest -q               # 11 tests, all offline
python -m radar.pipeline          # about 10 seconds; builds data/radar.db, site/data/, vendor pages, RSS and sitemap
python -m http.server 8000 -d site   # open http://localhost:8000
```

Flags: `--skip-epss`, `--skip-nvd`, `--kev-file path.json` (use a downloaded catalog).

Open `data/radar.db` in [DB Browser for SQLite](https://sqlitebrowser.org/) and try the queries in `sql/analysis.sql`.

## Power BI (optional)

Power BI Desktop → **Get data → Web** →
`https://mattstephens-collab.github.io/patch-priority-radar/data/radar.json` → **To Table**, expand the column,
set `epss` and `cvss_score` to Decimal and the dates to Date. **Refresh** always pulls the latest data.

## Troubleshooting

| What you see | Fix |
|---|---|
| Run fails at the deploy step with a Pages error | Set Settings → Pages → Source to **GitHub Actions**, then re-run |
| `QualityError: KEV shrank…` | CISA's feed came back incomplete. The check kept bad data off the site; the next run usually works |
| `NVD unavailable, keeping saved scores` | NVD outage. Not an error; severity scores catch up on the next run |
| Site shows "Could not load data" locally | Open it through `python -m http.server`, not by double-clicking `index.html` |
