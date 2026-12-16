// Patch Priority Radar: optional support links (email digest, sponsorship, labeled paid links).
//
// Everything is OFF until site/support.json is filled in (see docs/REVENUE.md):
//   newsletter_url / sponsor_url  -> a line in every footer
//   paid_links (enabled: true)    -> a labeled box on the weekly digest page, with the disclosure
// Paid links use rel="sponsored" and sit below the data, so they never change any ranking.

(function () {
  const here = document.currentScript?.src || location.href;
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (ch) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[ch]));
  const isURL = (u) => typeof u === "string" && /^https:\/\/[^\s"'<>]+$/.test(u);
  const track = (name, props) => { if (typeof window.track === "function") window.track(name, props); };

  fetch(new URL("support.json", here).href, { cache: "no-cache" })
    .then((r) => (r.ok ? r.json() : null))
    .catch(() => null)
    .then((c) => {
      if (!c) return;
      const items = [];
      if (isURL(c.newsletter_url)) items.push(`<a href="${esc(c.newsletter_url)}" target="_blank" rel="noopener" data-support="newsletter">${esc(c.newsletter_label)}</a>`);
      if (isURL(c.sponsor_url)) items.push(`<a href="${esc(c.sponsor_url)}" target="_blank" rel="noopener" data-support="sponsor">${esc(c.sponsor_label)}</a>`);
      document.querySelectorAll("[data-support-links]").forEach((el) => {
        el.innerHTML = items.length ? " " + items.join(" · ") : "";
        el.hidden = !items.length;
      });

      const paid = (c.paid_links || []).filter((l) => l.enabled === true && isURL(l.url));
      document.querySelectorAll("[data-paid-links]").forEach((el) => {
        if (!paid.length) { el.hidden = true; return; }
        el.innerHTML = `<h2>${esc(c.paid_links_heading)}</h2>
          <ul>${paid.map((l) => `<li><a href="${esc(l.url)}" target="_blank" rel="sponsored noopener nofollow" data-partner="${esc(l.id)}">${esc(l.label)}</a></li>`).join("")}</ul>
          <p class="note partner-disclosure">${esc(c.disclosure)}</p>`;
        el.hidden = false;
      });
      document.querySelectorAll("[data-support]").forEach((a) => a.addEventListener("click", () => track("support_click", a.dataset.support)));
      document.querySelectorAll("[data-partner]").forEach((a) => a.addEventListener("click", () => track("partner_click", a.dataset.partner)));
    });
})();
