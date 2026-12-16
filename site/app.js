// Patch Priority Radar front end. Plain JavaScript, no build step.
const PAGE = 100;
let all = [], shown = PAGE;

const $ = (id) => document.getElementById(id);
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const pct = (x) => (x == null ? '<span class="na">not scored</span>' : x >= 0.9995 ? "&gt;99.9%" : (x * 100).toFixed(x < 0.01 ? 2 : 1) + "%");
const nvdLink = (id) => `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(id)}`;

async function load() {
  const [rows, summary, fresh] = await Promise.all(
    ["data/radar.json", "data/summary.json", "data/new_this_week.json"].map((u) => fetch(u).then((r) => r.json()))
  );
  all = rows;
  $("meta").textContent = `Updated ${summary.generated} · CISA catalog ${summary.catalog_version} · ${summary.total.toLocaleString()} flaws`;
  tiles(summary);
  if (summary.low_severity_high_odds != null) {
    $("finding").textContent = `Today ${summary.low_severity_high_odds} flaws rated only medium or low severity have exploit odds of 50% or more. A severity-only plan would patch them late.`;
  }
  newList(fresh);
  $("vendor-list").innerHTML = summary.top_vendors.map(([v]) => `<option value="${esc(v)}">`).join("");
  $("vendors").value = localStorage.getItem("ppr-vendors") || "";
  render();
}

function tiles(s) {
  const t = [
    [s.total.toLocaleString(), "known exploited flaws"],
    [s.new_this_week, "added in the last 7 days"],
    [s.ransomware_known.toLocaleString(), "known ransomware use"],
    [s.top_vendors[0] ? s.top_vendors[0][0] : "", `most entries (${s.top_vendors[0] ? s.top_vendors[0][1] : 0})`],
  ];
  $("tiles").innerHTML = t.map(([b, l]) => `<div class="tile"><b>${esc(b)}</b><span>${esc(l)}</span></div>`).join("");
}

function newList(items) {
  $("new-list").innerHTML = items.length
    ? items.map((r) => `<li><a href="${nvdLink(r.cve_id)}">${esc(r.cve_id)}</a> · <b>${esc(r.vendor)} ${esc(r.product)}</b>
        <div class="desc">${esc(r.name)}</div>
        <small>Added ${esc(r.date_added)} · federal due date ${esc(r.due_date)} · exploit odds ${pct(r.epss)}</small></li>`).join("")
    : "<li>Nothing added in the last 7 days.</li>";
}

function filtered() {
  const q = $("q").value.trim().toLowerCase();
  const vendors = $("vendors").value.split(",").map((v) => v.trim().toLowerCase()).filter(Boolean);
  const ransom = $("ransomware").checked;
  const key = $("sort").value;
  const rows = all.filter((r) =>
    (!q || `${r.cve_id} ${r.vendor} ${r.product} ${r.name} ${r.description}`.toLowerCase().includes(q)) &&
    (!vendors.length || vendors.some((v) => r.vendor.toLowerCase().includes(v))) &&
    (!ransom || r.ransomware === "Known"));
  const num = { epss: "epss", cvss: "cvss_score" }[key];
  rows.sort((a, b) => num
    ? (b[num] ?? -1) - (a[num] ?? -1) || b.date_added.localeCompare(a.date_added)
    : (b[key] || "").localeCompare(a[key] || ""));
  return rows;
}

function render() {
  const rows = filtered();
  $("count").textContent = `${rows.length.toLocaleString()} matching · showing ${Math.min(shown, rows.length).toLocaleString()}`;
  $("rows").innerHTML = rows.slice(0, shown).map((r) => `<tr>
      <td data-label="CVE"><a href="${nvdLink(r.cve_id)}">${esc(r.cve_id)}</a></td>
      <td data-label="Product"><b>${esc(r.vendor)} ${esc(r.product)}</b><div class="desc">${esc(r.name)}</div></td>
      <td class="num" data-label="Exploit odds">${pct(r.epss)}${r.percentile != null ? ` <span class="na">(top ${Math.max(0.1, (100 - r.percentile * 100)).toFixed(1)}%)</span>` : ""}</td>
      <td class="num" data-label="Severity">${r.cvss_score == null ? '<span class="na">pending</span>' : `<span class="sev-${esc(r.cvss_severity)}">${r.cvss_score} ${esc(r.cvss_severity.toLowerCase())}</span>`}</td>
      <td class="num" data-label="Added">${esc(r.date_added)}</td>
      <td data-label="Ransomware">${r.ransomware === "Known" ? '<span class="yes">Known</span>' : '<span class="na">Unknown</span>'}</td>
    </tr>`).join("");
  $("more").hidden = shown >= rows.length;
}

["q", "sort", "ransomware"].forEach((id) => $(id).addEventListener("input", () => { shown = PAGE; render(); }));
$("vendors").addEventListener("input", () => { localStorage.setItem("ppr-vendors", $("vendors").value); shown = PAGE; render(); });
$("more").addEventListener("click", () => { shown += PAGE; render(); });
load().catch((err) => { $("meta").textContent = "Could not load data: " + err.message; });
