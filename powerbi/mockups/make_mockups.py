"""Draw a picture of each report page from the same CSVs Power BI loads.

These are layout targets to build against, drawn with matplotlib. They are not
Power BI screenshots; replace them with real screenshots once the report is built.

    pip install matplotlib pandas
    python powerbi/mockups/make_mockups.py
"""
from pathlib import Path

import logging
import matplotlib
matplotlib.use("Agg")
logging.getLogger("matplotlib.font_manager").setLevel(logging.ERROR)
import matplotlib.pyplot as plt
import pandas as pd
from matplotlib.patches import Rectangle

HERE = Path(__file__).resolve().parent
DATA = HERE.parent / "data"
RED, INK, MID, LIGHT, PAPER = "#7A1F1F", "#1E1E1E", "#6B6B6B", "#D4D0C8", "#FAF8F4"
SERIF = ["Georgia", "Liberation Serif", "DejaVu Serif"]
SANS = ["Segoe UI", "Liberation Sans", "DejaVu Sans"]
plt.rcParams.update({"font.family": SANS, "font.size": 8.5, "axes.edgecolor": MID, "axes.linewidth": 0.6,
                     "axes.spines.top": False, "axes.spines.right": False, "xtick.color": MID,
                     "ytick.color": MID, "axes.labelcolor": MID, "axes.titlelocation": "left",
                     "axes.titlesize": 10, "axes.titleweight": "normal"})
PAGES = ["Overview", "Severity vs odds", "Vendors", "Timing", "Odds over time"]

f = pd.read_csv(DATA / "fact_flaw.csv").merge(pd.read_csv(DATA / "dim_product.csv"), on="product_key")
h = pd.read_csv(DATA / "fact_epss_history.csv")
asof = pd.to_datetime(f.epss_date.dropna().max())


def page(n, title, sub):
    fig = plt.figure(figsize=(12.8, 7.2), dpi=150, facecolor=PAPER)
    fig.text(0.03, 0.935, title, family=SERIF, size=19, color=INK)
    fig.text(0.03, 0.902, sub, size=9, color=MID)
    x = 0.97
    for i, name in reversed(list(enumerate(PAGES))):
        t = fig.text(x, 0.94, name, ha="right", size=8.5, color=RED if i == n else MID,
                     weight="bold" if i == n else "normal")
        fig.canvas.draw()
        x -= t.get_window_extent().width / fig.bbox.width + 0.015
    fig.add_artist(plt.Line2D([0.03, 0.97], [0.885, 0.885], color=INK, lw=0.8))
    fig.text(0.03, 0.025, "Sources: CISA Known Exploited Vulnerabilities, FIRST EPSS, NIST NVD. "
             f"Odds scored {asof:%B} {asof.day}, {asof.year}. Layout mockup drawn from the report's data files.",
             size=7, color=MID)
    return fig


def kpi(fig, x, y, value, label, w=0.2, red=False):
    fig.text(x, y, value, family=SERIF, size=24, color=RED if red else INK)
    fig.text(x, y - 0.042, label, size=8, color=MID, wrap=True)
    fig.add_artist(plt.Line2D([x, x + w], [y + 0.065, y + 0.065], color=RED if red else LIGHT, lw=1.6 if red else 0.8))


def table(ax, df, widths, title, fmt=None):
    ax.axis("off")
    ax.set_title(title, family=SERIF, color=INK, pad=6)
    cols = list(df.columns)
    xs = [sum(widths[:i]) for i in range(len(widths))]
    rowh = 1 / (len(df) + 1.4)
    for x, c in zip(xs, cols):
        ax.text(x, 1 - rowh * 0.7, c, size=7.5, weight="bold", color=INK, transform=ax.transAxes, va="center")
    ax.plot([0, 1], [1 - rowh * 1.2] * 2, color=INK, lw=0.6, transform=ax.transAxes, clip_on=False)
    for r, (_, row) in enumerate(df.iterrows()):
        y = 1 - rowh * (r + 1.8)
        for x, c in zip(xs, cols):
            v = row[c]
            s = fmt[c](v) if fmt and c in fmt else str(v)
            ax.text(x, y, s if len(s) <= 34 else s[:33] + "\u2026", size=7.5, color=INK, transform=ax.transAxes, va="center")
        ax.plot([0, 1], [y - rowh / 2] * 2, color=LIGHT, lw=0.4, transform=ax.transAxes, clip_on=False)


pct = lambda v: f"{v:.1%}"

# ---------- Page 1: Overview ----------
fig = page(0, "Exploited flaws at a glance",
           f"Every flaw on CISA's list of vulnerabilities attackers are using, {len(f):,} in all.")
n = len(f)
kpi(fig, 0.03, 0.79, f"{n:,}", "flaws on CISA's list")
kpi(fig, 0.225, 0.79, pct((f.epss >= .5).mean()), "have 50% or higher odds of\nattack in the next 30 days", w=0.17)
hidden = ((f.cvss_severity.isin(["MEDIUM", "LOW"])) & (f.epss >= .5)).sum()
kpi(fig, 0.42, 0.79, f"{hidden}", "rated only medium or low,\nyet odds are 50% or more", w=0.17, red=True)
kpi(fig, 0.615, 0.79, pct(f.ransomware_known.mean()), "used in ransomware campaigns", w=0.17)
recent = (pd.to_datetime(f.date_added) > asof - pd.Timedelta(days=30)).sum()
kpi(fig, 0.81, 0.79, f"{recent}", "added in the last 30 days", w=0.16)

ax = fig.add_axes([0.04, 0.09, 0.52, 0.52])
m = pd.to_datetime(f.date_added).dt.to_period("M").value_counts().sort_index()
m = m.reindex(pd.period_range(m.index.min(), m.index.max(), freq="M"), fill_value=0)
ax.bar(range(len(m)), m.values, color=MID, width=0.8)
ax.set_title("Flaws added each month, with the running catalog size", family=SERIF, color=INK)
ticks = [i for i, p in enumerate(m.index) if p.month == 1]
ax.set_xticks(ticks, [str(m.index[i].year) for i in ticks])
ax2 = ax.twinx()
ax2.plot(range(len(m)), m.cumsum().values, color=RED, lw=1.6)
ax2.spines["right"].set_visible(True)
ax2.tick_params(colors=RED)
ax.set_ylabel("added that month")
ax2.set_ylabel("catalog size", color=RED)

ax = fig.add_axes([0.63, 0.40, 0.34, 0.25])
sev = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
bands = ["90% or more", "50% to 90%", "10% to 50%", "1% to 10%", "Under 1%"]
ct = pd.crosstab(f.cvss_severity, f.epss_band).reindex(index=sev, columns=bands, fill_value=0)
ax.imshow(ct.values, cmap=matplotlib.colors.LinearSegmentedColormap.from_list("r", ["#FFFFFF", RED]), aspect="auto")
for i in range(ct.shape[0]):
    for j in range(ct.shape[1]):
        v = ct.values[i, j]
        ax.text(j, i, f"{v}", ha="center", va="center", size=8, color="white" if v > 250 else INK)
ax.set_xticks(range(len(bands)), bands, size=7)
ax.set_yticks(range(len(sev)), [s.title() for s in sev], size=7.5)
ax.tick_params(length=0)
for s in ax.spines.values():
    s.set_visible(False)
ax.set_title("Severity (rows) against odds of attack (columns)", family=SERIF, color=INK)

ax = fig.add_axes([0.70, 0.09, 0.27, 0.24])
top = f.vendor.value_counts().head(8)[::-1]
ax.barh(top.index, top.values, color=[RED if v == "Microsoft" else MID for v in top.index], height=0.65)
for i, v in enumerate(top.values):
    ax.text(v + 4, i, str(v), va="center", size=7.5, color=INK)
ax.set_title("Vendors with the most listed flaws", family=SERIF, color=INK)
ax.spines["bottom"].set_visible(False)
ax.set_xticks([])
fig.savefig(HERE / "page1-overview.png", facecolor=PAPER)
plt.close(fig)

# ---------- Page 2: Severity vs odds ----------
fig = page(1, "Severity and odds of attack don't line up",
           "Each dot is one flaw. Shaded corner: medium or low severity, but 50% or higher odds of attack.")
ax = fig.add_axes([0.05, 0.10, 0.45, 0.70])
ax.add_patch(Rectangle((0, 0.5), 6.95, 0.52, color="#EFE3E1", zorder=0))
hid = f.cvss_severity.isin(["MEDIUM", "LOW"]) & (f.epss >= .5)
ax.scatter(f.cvss_score[~hid], f.epss[~hid], s=6, color=MID, alpha=0.45, lw=0)
ax.scatter(f.cvss_score[hid], f.epss[hid], s=12, color=RED, lw=0)
ax.set_xlim(0, 10.2)
ax.set_ylim(0, 1.02)
ax.set_xlabel("CVSS severity score (NIST)")
ax.set_ylabel("EPSS odds of attack in next 30 days (FIRST)")
ax.yaxis.set_major_formatter(matplotlib.ticker.PercentFormatter(1))
ax.set_title("CVSS score against EPSS odds", family=SERIF, color=INK)
ax.text(0.3, 0.97, f"{hid.sum()} flaws", color=RED, size=9, va="top")

ax = fig.add_axes([0.56, 0.36, 0.41, 0.45])
t = f[hid].sort_values("epss", ascending=False).head(12)[["cve_id", "vendor", "product", "cvss_score", "epss"]]
t.columns = ["CVE", "Vendor", "Product", "CVSS", "EPSS"]
table(ax, t, [0.24, 0.17, 0.39, 0.09, 0.11], "Highest odds among medium and low severity",
      {"EPSS": pct, "CVSS": lambda v: f"{v:.1f}", "Product": lambda v: str(v) if len(str(v)) <= 26 else str(v)[:25] + "\u2026"})

ax = fig.add_axes([0.60, 0.09, 0.37, 0.19])
g = f.groupby("cvss_severity").epss.mean().reindex(sev)
ax.barh([s.title() for s in sev][::-1], g.values[::-1], color=MID, height=0.6)
for i, v in enumerate(g.values[::-1]):
    ax.text(v + 0.01, i, pct(v), va="center", size=7.5)
ax.set_xlim(0, 1)
ax.set_xticks([])
ax.spines["bottom"].set_visible(False)
ax.set_title("Average odds of attack by severity", family=SERIF, color=INK)
fig.savefig(HERE / "page2-severity-vs-odds.png", facecolor=PAPER)
plt.close(fig)

# ---------- Page 3: Vendors ----------
fig = page(2, "Which vendors carry the most exploited flaws",
           "Pick a vendor on the left; every number on the page follows. Shown here with no vendor picked.")
fig.text(0.03, 0.83, "Vendor", size=8.5, weight="bold", color=INK)
for i, v in enumerate(f.vendor.value_counts().head(16).index):
    fig.text(0.03, 0.795 - i * 0.042, "\u25a1  " + v, size=8.5, color=INK)
fig.add_artist(plt.Line2D([0.17, 0.17], [0.1, 0.85], color=LIGHT, lw=0.8))
fig.text(0.2, 0.82, f"All vendors: {len(f):,} exploited flaws", family=SERIF, size=14, color=INK)
ax = fig.add_axes([0.2, 0.30, 0.42, 0.47])
v = f.groupby("vendor").agg(Flaws=("cve_id", "size"), Products=("product", "nunique"),
                            AvgEPSS=("epss", "mean"), Ransomware=("ransomware_known", "sum"))
v["Share"] = v.Flaws / len(f)
v = v.sort_values("Flaws", ascending=False).head(12).reset_index()
v["Rank"] = range(1, len(v) + 1)
v = v[["Rank", "vendor", "Flaws", "Share", "AvgEPSS", "Ransomware", "Products"]]
v.columns = ["Rank", "Vendor", "Flaws", "Share", "Avg EPSS", "Ransomware", "Products"]
table(ax, v, [0.08, 0.22, 0.12, 0.13, 0.15, 0.17, 0.13], "Vendors ranked by listed flaws",
      {"Share": pct, "Avg EPSS": pct})
ax = fig.add_axes([0.80, 0.30, 0.17, 0.47])
p = f.groupby(["vendor", "product"]).size().sort_values(ascending=False).head(10)[::-1]
ax.barh([(f"{a} {b}" if len(f"{a} {b}") <= 24 else f"{a} {b}"[:23] + "\u2026") for a, b in p.index], p.values, color=MID, height=0.65)
for i, val in enumerate(p.values):
    ax.text(val + 1, i, str(val), va="center", size=7.5)
ax.set_xticks([])
ax.spines["bottom"].set_visible(False)
ax.set_title("Products with the most listed flaws", family=SERIF, color=INK)
ax = fig.add_axes([0.2, 0.08, 0.77, 0.15])
y = pd.to_datetime(f.date_added).dt.year.value_counts().sort_index()
yr = f.assign(y=pd.to_datetime(f.date_added).dt.year).groupby("y").ransomware_known.sum()
ax.bar(y.index - 0.2, y.values, width=0.4, color=MID, label="flaws added")
ax.bar(yr.index + 0.2, yr.values, width=0.4, color=RED, label="of those, used in ransomware")
ax.legend(frameon=False, loc="upper right", fontsize=7.5)
ax.set_title("Flaws added per year", family=SERIF, color=INK)
fig.savefig(HERE / "page3-vendors.png", facecolor=PAPER)
plt.close(fig)

# ---------- Page 4: Timing ----------
fig = page(3, "How old flaws are when CISA lists them, and what's due",
           "Days from NIST publishing a CVE to CISA adding it, the federal fix windows, and deadlines coming up.")
med = int(f.days_published_to_added.median())
neg = int((f.days_published_to_added < 0).sum())
kpi(fig, 0.03, 0.79, f"{med} days", "median time from NIST publishing\na CVE to CISA listing it", w=0.2)
kpi(fig, 0.27, 0.79, f"{neg}", "listed by CISA before\nNIST published them", w=0.17)
due = f[(pd.to_datetime(f.due_date) > asof) & (pd.to_datetime(f.due_date) <= asof + pd.Timedelta(days=30))]
kpi(fig, 0.48, 0.79, f"{len(due)}", "federal deadlines in\nthe next 30 days", w=0.17, red=True)
ax = fig.add_axes([0.04, 0.09, 0.40, 0.52])
bins = [-10**6, 0, 7, 30, 90, 365, 1825, 10**6]
labels = ["Before or\nsame day", "1 to 7", "8 to 30", "31 to 90", "91 to 365", "1 to 5\nyears", "Over 5\nyears"]
b = pd.cut(f.days_published_to_added, bins, labels=labels).value_counts().reindex(labels)
ax.bar(labels, b.values, color=MID, width=0.7)
for i, val in enumerate(b.values):
    ax.text(i, val + 6, str(val), ha="center", size=7.5)
ax.tick_params(axis="x", labelsize=7)
ax.set_title("Days from CVE published to CISA listing", family=SERIF, color=INK)
ax = fig.add_axes([0.50, 0.09, 0.14, 0.52])
w = f.fix_window_days.value_counts().head(5).sort_index(ascending=False)
ax.barh([f"{d} days" for d in w.index], w.values, color=MID, height=0.6)
for i, val in enumerate(w.values):
    ax.text(val + 10, i, str(val), va="center", size=7.5)
ax.set_xticks([])
ax.spines["bottom"].set_visible(False)
ax.set_title("Federal fix windows", family=SERIF, color=INK)
ax = fig.add_axes([0.69, 0.09, 0.28, 0.68])
d = due.sort_values("due_date").head(14)[["due_date", "vendor", "product"]]
d.columns = ["Due", "Vendor", "Product"]
table(ax, d, [0.3, 0.3, 0.4], "Next federal deadlines", {"Product": lambda s: str(s) if len(str(s)) <= 20 else str(s)[:19] + "\u2026", "Vendor": lambda s: str(s)[:14]})
fig.savefig(HERE / "page4-timing.png", facecolor=PAPER)
plt.close(fig)

# ---------- Page 5: Odds over time ----------
fig = page(4, "How the odds moved over the past year",
           "FIRST's published EPSS on the 1st of each month in 2026, plus the latest day, for every flaw on today's list.")
first = h.score_date.min()
jan = h[h.score_date == first].set_index("cve_id").epss
both = pd.concat([jan, f.set_index("cve_id").epss], axis=1, keys=["a", "b"]).dropna()
rose, fell = int((both.b > both.a).sum()), int((both.b < both.a).sum())
kpi(fig, 0.03, 0.79, f"{rose:,}", f"flaws with higher odds than on\n{pd.to_datetime(first):%b} 1, {pd.to_datetime(first).year}", w=0.18, red=True)
kpi(fig, 0.25, 0.79, f"{fell:,}", "with lower odds", w=0.15)
kpi(fig, 0.44, 0.79, f"{len(both):,}", "scored on both days", w=0.15)
ax = fig.add_axes([0.05, 0.10, 0.55, 0.52])
s = h.groupby("score_date").epss.mean()
s2 = h[h.in_kev_on_date == 1].groupby("score_date").epss.mean()
x = pd.to_datetime(s.index)
ax.plot(x, s.values, color=RED, lw=1.8, marker="o", ms=3, label="all flaws on today's list")
ax.plot(pd.to_datetime(s2.index), s2.values, color=MID, lw=1.2, ls="--", label="only flaws already listed that day")
ax.yaxis.set_major_formatter(matplotlib.ticker.PercentFormatter(1, decimals=0))
ax.set_ylim(0.45, 0.6)
ax.legend(frameon=False, fontsize=7.5, loc="lower left")
ax.set_title("Average EPSS odds by snapshot date", family=SERIF, color=INK)
ax.xaxis.set_major_formatter(matplotlib.dates.DateFormatter("%b"))
ax = fig.add_axes([0.67, 0.10, 0.30, 0.52])
top = f.vendor.value_counts().head(6).index
for i, vname in enumerate(top):
    ids = f[f.vendor == vname].cve_id
    sv = h[h.cve_id.isin(ids)].groupby("score_date").epss.mean()
    ax.plot(pd.to_datetime(sv.index), sv.values, color=RED if vname == "Microsoft" else MID,
            lw=1.6 if vname == "Microsoft" else 0.9)
    ax.text(pd.to_datetime(sv.index[-1]) + pd.Timedelta(days=4), sv.values[-1], vname, size=7, va="center",
            color=RED if vname == "Microsoft" else MID)
ax.yaxis.set_major_formatter(matplotlib.ticker.PercentFormatter(1, decimals=0))
ax.xaxis.set_major_formatter(matplotlib.dates.DateFormatter("%b"))
ax.set_title("Average odds for the six largest vendors", family=SERIF, color=INK)
fig.savefig(HERE / "page5-odds-over-time.png", facecolor=PAPER)
plt.close(fig)
print("wrote", sorted(p.name for p in HERE.glob("*.png")))
