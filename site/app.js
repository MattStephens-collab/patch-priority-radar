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
  const nvdLink = (id) => `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(id)}`;

  let all = [], weekAgo = "", shown = PAGE;
  const state = {
    view: "all",
    sevs: new Set(SEVS),
    vendors: new Set(JSON.parse(localStorage.getItem("ppr-vendors") || "[]")),
  };

  // Quick views. The key figures at the top switch between these.
  const VIEWS = {
    all: { label: "All flaws", test: () => true },
    odds50: { label: "Exploit odds 50% or more", test: (r) => (r.epss ?? 0) >= 0.5 },
    week: { label: "Added in the last 7 days", test: (r) => r.date_added >= weekAgo },
    ransom: { label: "Known ransomware use", test: (r) => r.ransomware === "Known" },
    hidden: { label: "Medium or low severity, odds 50%+", test: (r) => ["MEDIUM", "LOW"].includes(r.cvss_severity) && (r.epss ?? 0) >= 0.5 },
  };

  async function load() {
    const [rows, s] = await Promise.all(["data/radar.json", "data/summary.json"].map((u) => fetch(u).then((r) => {
      if (!r.ok) throw new Error(`${u} ${r.status}`);
      return r.json();
    })));
    all = rows;
    const gen = new Date(s.generated + "T12:00:00");
    const d = new Date(gen); d.setDate(d.getDate() - 7);
    weekAgo = d.toISOString().slice(0, 10);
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
      return n ? `<label class="opt"><input type="checkbox" value="${k}" checked><span>${SEV_LABEL[k]}</span><em>${n.toLocaleString()}</em></label>` : "";
    }).join("");
    renderVendors();
    render();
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
    rows.sort((a, b) => num
      ? (b[num] ?? -1) - (a[num] ?? -1) || b.date_added.localeCompare(a.date_added)
      : (b[key] || "").localeCompare(a[key] || ""));
    return rows;
  }

  function row(r) {
    const e = r.epss ?? 0;
    return `<tr>
      <td class="c-cve cve"><a href="${nvdLink(r.cve_id)}" target="_blank" rel="noopener">${esc(r.cve_id)}</a></td>
      <td class="c-prod prod"><b>${esc(r.vendor)} ${esc(r.product)}</b><div title="${esc(r.name)}">${esc(r.name)}</div></td>
      <td class="c-ep"><div class="ep"><span class="t"><i style="width:${(e * 100).toFixed(1)}%"></i></span><b>${pct(r.epss)}<small>${top(r.percentile)}</small></b></div></td>
      <td class="c-sev">${r.cvss_score == null ? '<span class="sev">Not rated yet</span>' : `<span class="sev ${esc(r.cvss_severity)}">${r.cvss_score} ${esc(r.cvss_severity.toLowerCase())}</span>`}</td>
      <td class="c-add date">${esc(r.date_added)}</td>
      <td class="c-due date">${esc(r.due_date)}</td>
      <td class="c-rw">${r.ransomware === "Known" ? '<span class="rw">Known</span>' : '<span class="na">Not known</span>'}</td>
    </tr>`;
  }

  function render() {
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
  const openRail = (open) => { $("rail").classList.toggle("open", open); $("scrim").hidden = !open; };

  $("kpis").addEventListener("click", (e) => {
    const k = e.target.closest(".kpi"); if (!k) return;
    state.view = state.view === k.dataset.view ? "all" : k.dataset.view;
    reset();
    $("count").scrollIntoView({ behavior: "smooth", block: "start" });
  });
  $("views").addEventListener("change", (e) => { state.view = e.target.value; reset(); });
  $("sev").addEventListener("change", (e) => { e.target.checked ? state.sevs.add(e.target.value) : state.sevs.delete(e.target.value); reset(); });
  $("vendors").addEventListener("change", (e) => {
    e.target.checked ? state.vendors.add(e.target.value) : state.vendors.delete(e.target.value);
    localStorage.setItem("ppr-vendors", JSON.stringify([...state.vendors]));
    reset();
  });
  $("clear-vendors").addEventListener("click", () => { state.vendors.clear(); localStorage.removeItem("ppr-vendors"); renderVendors(); reset(); });
  $("vendor-q").addEventListener("input", renderVendors);
  ["q", "sort"].forEach((id) => $(id).addEventListener("input", reset));
  $("more").addEventListener("click", () => { shown += PAGE; render(); });
  $("open-rail").addEventListener("click", () => openRail(true));
  $("close-rail").addEventListener("click", () => openRail(false));
  $("scrim").addEventListener("click", () => openRail(false));
  load().catch((err) => { $("meta").textContent = "Could not load data: " + err.message; });
}
