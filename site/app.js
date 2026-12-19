// Patch Priority Radar front end. Plain JavaScript, no build step.
// Every number shown comes straight from its source (CISA, FIRST, NIST). Nothing is blended.
{
  const PAGE = 100;
  const SEVS = ["CRITICAL", "HIGH", "MEDIUM", "LOW", ""];
  const SEV_LABEL = { CRITICAL: "Critical", HIGH: "High", MEDIUM: "Medium", LOW: "Low", "": "Not rated yet" };
  const $ = (id) => document.getElementById(id);
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const pct = (x) => (x == null ? "n/a" : x >= 0.9995 ? "&gt;99.9%" : (x * 100).toFixed(x < 0.01 ? 2 : 1) + "%");
  const top = (p) => (p == null ? "" : `top ${Math.max(0.1, 100 - p * 100).toFixed(1)}%`);
  // Each flaw has its own page on this site (built by radar/cve_pages.py), with the odds over time.
  const nvdLink = (id) => `cve/${encodeURIComponent(id)}/`;

  let all = [], weekAgo = "", today = "", in14 = "", latestAdded = "", vendorPages = {}, shown = PAGE;
  const iso = (d) => `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
  const daysUntil = (ymd) => Math.round((new Date(ymd + "T12:00:00") - new Date(today + "T12:00:00")) / 864e5);
  const state = {
    view: "all",
    sevs: new Set(SEVS),
    vendors: new Set(JSON.parse(localStorage.getItem("ppr-vendors") || "[]")),
  };

  // Quick views. The key figures at the top switch between these.
  const VIEWS = {
    all: { label: "All flaws", test: () => true },
    odds50: { label: "Exploit odds 50% or more", test: (r) => (r.epss ?? 0) >= 0.5 },
    latest: { label: "Newest CISA additions", test: (r) => r.date_added === latestAdded },
    week: { label: "Added in the last 7 days", test: (r) => r.date_added >= weekAgo },
    due14: { label: "Federal deadline in the next 14 days", test: (r) => r.due_date >= today && r.due_date <= in14 },
    ransom: { label: "Known ransomware use", test: (r) => r.ransomware === "Known" },
    hidden: { label: "Medium or low severity, odds 50%+", test: (r) => ["MEDIUM", "LOW"].includes(r.cvss_severity) && (r.epss ?? 0) >= 0.5 },
  };

  async function load() {
    const [rows, s, changes] = await Promise.all(["data/radar.json", "data/summary.json", "data/changes.json"].map((u) => fetch(u).then((r) => {
      if (!r.ok) throw new Error(`${u} ${r.status}`);
      return r.json();
    })));
    all = rows;
    const gen = new Date(s.generated + "T12:00:00");
    const d = new Date(gen); d.setDate(d.getDate() - 7);
    weekAgo = iso(d);
    today = iso(new Date());
    const d14 = new Date(); d14.setDate(d14.getDate() + 14); in14 = iso(d14);
    latestAdded = s.latest_added_date || "";
    vendorPages = s.vendor_pages || {};
    // Filters live in the address bar, so a filtered view can be bookmarked or sent to a colleague.
    const params = new URLSearchParams(location.search);
    if (params.get("vendor")) state.vendors = new Set(params.get("vendor").split("|").filter(Boolean));
    if (params.get("view") && VIEWS[params.get("view")]) state.view = params.get("view");
    if (params.get("q")) $("q").value = params.get("q");
    if (params.get("sort") && [...$("sort").options].some((o) => o.value === params.get("sort"))) $("sort").value = params.get("sort");
    if (params.get("sev")) state.sevs = new Set(params.get("sev").split("|").map((x) => (x === "NONE" ? "" : x)));
    renderChanges(changes);
    const ageDays = (Date.now() - gen) / 864e5;
    $("dot").className = ageDays < 4 ? "ok" : "stale";
    $("meta").textContent = `Updated ${gen.toLocaleDateString("en-US", { month: "short", day: "numeric", year: "numeric" })} · CISA catalog ${s.catalog_version}`;

    const kpis = [
      ["all", s.total.toLocaleString(), "Known exploited (CISA)"],
      ["odds50", s.odds_50_plus.toLocaleString(), "Exploit odds 50% or more", "hot"],
      ["week", s.new_this_week, "Added last 7 days"],
      ["ransom", s.ransomware_known, "Known ransomware use"],
      ["hidden", s.low_severity_high_odds, "Medium/low severity, odds 50%+"],
    ];
    $("kpis").innerHTML = kpis.map(([v, b, l, c]) =>
      `<button type="button" class="kpi ${c || ""}" data-view="${v}" aria-pressed="false"><b>${esc(b)}</b><span>${esc(l)}</span></button>`).join("");
    $("find").innerHTML = `<b>${s.low_severity_high_odds} flaws</b> rated only medium or low severity by NIST have exploit odds of 50% or more. Sorting by severity alone would patch them last.`;

    $("views").innerHTML = Object.entries(VIEWS).map(([k, v]) =>
      `<label class="opt"><input type="radio" name="view" value="${k}"><span>${esc(v.label)}</span><em>${all.filter(v.test).length.toLocaleString()}</em></label>`).join("");
    $("sev").innerHTML = SEVS.map((k) => {
      const n = all.filter((r) => (r.cvss_severity || "") === k).length;
      return n ? `<label class="opt"><input type="checkbox" value="${k}" ${state.sevs.has(k) ? "checked" : ""}><span>${SEV_LABEL[k]}</span><em>${n.toLocaleString()}</em></label>` : "";
    }).join("");
    renderVendors();
    render();
  }

  function renderChanges(c) {
    if (!c) return;
    const fmt = (ymd) => new Date(ymd + "T12:00:00").toLocaleDateString("en-US", { month: "short", day: "numeric" });
    $("added-title").textContent = `Newest on CISA's list (${fmt(c.latest_added_date)})`;
    $("added").innerHTML = c.latest_added.slice(0, 5).map((r) =>
      `<li><a class="cve" href="${nvdLink(r.cve_id)}">${esc(r.cve_id)}</a><span>${esc(r.vendor)} ${esc(r.product)}</span><em>${pct(r.epss)} odds · due ${esc(fmt(r.due_date))}</em></li>`).join("");
    if (c.epss_risers.length) {
      const r0 = c.epss_risers[0];
      $("risers-title").textContent = `Biggest rises in exploit odds (${fmt(r0.before_date)} to ${fmt(r0.after_date)})`;
      $("risers").innerHTML = c.epss_risers.slice(0, 5).map((r) =>
        `<li><a class="cve" href="${nvdLink(r.cve_id)}">${esc(r.cve_id)}</a><span>${esc(r.vendor)} ${esc(r.product)}</span><em>${pct(r.before)} → <b>${pct(r.after)}</b></em></li>`).join("");
    } else {
      $("risers").innerHTML = '<li><span class="na">Needs two days of history. Check back after the next weekday update.</span></li>';
    }
    $("changes").hidden = false;
  }

  function dueCell(r) {
    const n = r.due_date ? daysUntil(r.due_date) : null;
    let tag = "";
    if (n === 0) tag = '<span class="due-over">Due today</span>';
    else if (n > 0 && n <= 30) tag = `<span class="due-soon">${n} day${n === 1 ? "" : "s"} left</span>`;
    return { cls: n != null && n >= 0 && n <= 30 ? "soon" : "", html: `<span class="date-text">${esc(r.due_date)}</span>${tag}` };
  }

  function renderVendors() {
    const counts = {};
    all.forEach((r) => { counts[r.vendor] = (counts[r.vendor] || 0) + 1; });
    const q = $("vendor-q").value.trim().toLowerCase();
    const list = Object.entries(counts)
      .filter(([v]) => !q || v.toLowerCase().includes(q))
      .sort((a, b) => (state.vendors.has(b[0]) - state.vendors.has(a[0])) || b[1] - a[1])
      .slice(0, q ? 60 : 30);
    $("vendors").innerHTML = list.map(([v, n]) =>
      `<label class="opt"><input type="checkbox" value="${esc(v)}" ${state.vendors.has(v) ? "checked" : ""}><span>${esc(v)}</span><em>${n}</em></label>`).join("")
      || '<p class="na">No vendor matches.</p>';
  }

  function filtered() {
    const q = $("q").value.trim().toLowerCase();
    const view = VIEWS[state.view].test;
    const key = $("sort").value;
    const rows = all.filter((r) =>
      view(r) &&
      state.sevs.has(r.cvss_severity || "") &&
      (!state.vendors.size || state.vendors.has(r.vendor)) &&
      (!q || `${r.cve_id} ${r.vendor} ${r.product} ${r.name} ${r.description}`.toLowerCase().includes(q)));
    const num = { epss: "epss", cvss: "cvss_score" }[key];
    if (key === "due_soon") {
      // Upcoming deadlines first (soonest at the top), then past ones, most recent first.
      return rows.sort((a, b) => {
        const fa = a.due_date >= today, fb = b.due_date >= today;
        if (fa !== fb) return fa ? -1 : 1;
        return fa ? a.due_date.localeCompare(b.due_date) : b.due_date.localeCompare(a.due_date);
      });
    }
    rows.sort((a, b) => num
      ? (b[num] ?? -1) - (a[num] ?? -1) || b.date_added.localeCompare(a.date_added)
      : (b[key] || "").localeCompare(a[key] || ""));
    return rows;
  }

  function row(r) {
    const e = r.epss ?? 0;
    const due = dueCell(r);
    const vp = vendorPages[r.vendor];
    const vendor = vp ? `<a href="vendor/${esc(vp)}/">${esc(r.vendor)}</a>` : esc(r.vendor);
    return `<tr>
      <td class="c-cve cve"><a href="${nvdLink(r.cve_id)}">${esc(r.cve_id)}</a></td>
      <td class="c-prod prod"><b>${vendor} ${esc(r.product)}</b><div title="${esc(r.name)}">${esc(r.name)}</div></td>
      <td class="c-ep"><div class="ep"><span class="t"><i style="width:${(e * 100).toFixed(1)}%"></i></span><b>${pct(r.epss)}<small>${top(r.percentile)}</small></b></div></td>
      <td class="c-sev">${r.cvss_score == null ? '<span class="sev">Not rated yet</span>' : `<span class="sev ${esc(r.cvss_severity)}">${r.cvss_score} ${esc(r.cvss_severity.toLowerCase())}</span>`}</td>
      <td class="c-add date">${esc(r.date_added)}</td>
      <td class="c-due date ${due.cls}">${due.html}</td>
      <td class="c-rw">${r.ransomware === "Known" ? '<span class="rw">Known</span>' : '<span class="na">Not known</span>'}</td>
    </tr>`;
  }

  function syncUrl() {
    const p = new URLSearchParams();
    if (state.view !== "all") p.set("view", state.view);
    if ($("q").value.trim()) p.set("q", $("q").value.trim());
    if ($("sort").value !== "epss") p.set("sort", $("sort").value);
    if (state.vendors.size) p.set("vendor", [...state.vendors].join("|"));
    if (state.sevs.size !== SEVS.length) p.set("sev", [...state.sevs].map((x) => x || "NONE").join("|"));
    const qs = p.toString();
    history.replaceState(null, "", qs ? `?${qs}` : location.pathname);
  }

  function render() {
    syncUrl();
    const rows = filtered();
    const extra = (state.view !== "all") + (state.sevs.size !== SEVS.length) + (state.vendors.size > 0);
    $("fcount").textContent = extra ? `(${extra})` : "";
    $("count").textContent = `${rows.length.toLocaleString()} of ${all.length.toLocaleString()} flaws · showing ${Math.min(shown, rows.length).toLocaleString()}`;
    $("rows").innerHTML = rows.length ? rows.slice(0, shown).map(row).join("")
      : '<tr><td colspan="7" class="empty">No flaws match these filters.</td></tr>';
    $("more").hidden = shown >= rows.length;
    document.querySelectorAll(".kpi").forEach((k) => k.setAttribute("aria-pressed", String(k.dataset.view === state.view && state.view !== "all")));
    document.querySelectorAll('input[name="view"]').forEach((i) => { i.checked = i.value === state.view; });
  }

  const reset = () => { shown = PAGE; render(); };
  const track = (name, detail) => window.track && window.track(name, detail);
  const openRail = (open) => { $("rail").classList.toggle("open", open); $("scrim").hidden = !open; };

  $("kpis").addEventListener("click", (e) => {
    const k = e.target.closest(".kpi"); if (!k) return;
    state.view = state.view === k.dataset.view ? "all" : k.dataset.view;
    track("view", state.view);
    reset();
    $("count").scrollIntoView({ behavior: "smooth", block: "start" });
  });
  $("views").addEventListener("change", (e) => { state.view = e.target.value; track("view", state.view); reset(); });
  $("sev").addEventListener("change", (e) => { e.target.checked ? state.sevs.add(e.target.value) : state.sevs.delete(e.target.value); reset(); });
  $("vendors").addEventListener("change", (e) => {
    e.target.checked ? state.vendors.add(e.target.value) : state.vendors.delete(e.target.value);
    if (e.target.checked) track("vendor", e.target.value);
    localStorage.setItem("ppr-vendors", JSON.stringify([...state.vendors]));
    reset();
  });
  $("clear-vendors").addEventListener("click", () => { state.vendors.clear(); localStorage.removeItem("ppr-vendors"); renderVendors(); reset(); });
  $("vendor-q").addEventListener("input", renderVendors);
  ["q", "sort"].forEach((id) => $(id).addEventListener("input", reset));
  $("more").addEventListener("click", () => { shown += PAGE; render(); });
  $("see-new").addEventListener("click", (e) => { e.preventDefault(); state.view = "latest"; reset(); $("count").scrollIntoView({ behavior: "smooth" }); });
  $("csv").addEventListener("click", () => {
    const cols = ["cve_id", "vendor", "product", "name", "date_added", "due_date", "ransomware", "epss", "percentile", "cvss_score", "cvss_severity"];
    const cell = (v) => { const t = String(v ?? ""); return /[",\n]/.test(t) ? `"${t.replace(/"/g, '""')}"` : t; };
    const text = [cols.join(","), ...filtered().map((r) => cols.map((c) => cell(r[c])).join(","))].join("\r\n");
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([text], { type: "text/csv" }));
    a.download = `patch-priority-radar-${today}.csv`;
    track("csv", `${filtered().length} rows`);
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  });
  $("open-rail").addEventListener("click", () => openRail(true));
  $("close-rail").addEventListener("click", () => openRail(false));
  $("scrim").addEventListener("click", () => openRail(false));
  load().catch((err) => { $("meta").textContent = "Could not load data: " + err.message; });
}
