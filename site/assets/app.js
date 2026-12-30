// GhostBugs page. Loads only this site's own files. Everything from the data is placed as text, never as HTML.
"use strict";
(() => {
  const $ = id => document.getElementById(id), KEY = "ghostbugs-data", PAGE = 30, DAY = 864e5;
  const SEV = {critical: "Critical", high: "High", medium: "Medium", low: "Low"};
  const state = {data: null, scanner: false, filter: "all", shown: PAGE, open: new Set(), allWaiting: false, checked: 0};
  let names = {};

  // el("a", {href}, "text", child, ...)
  function el(tag, props, ...kids) {
    const e = document.createElement(tag);
    for (const [k, v] of Object.entries(props || {})) k in e ? e[k] = v : e.setAttribute(k, v);
    e.append(...kids.filter(k => k !== null && k !== undefined && k !== ""));
    return e;
  }
  const link = (url, text) => /^https:\/\//.test(url) ? el("a", {href: url, rel: "noopener noreferrer", target: "_blank"}, text) : text;
  const day = d => new Date(d + "T00:00:00Z").toLocaleDateString(undefined, {day: "numeric", month: "short", year: "numeric", timeZone: "UTC"});
  const clock = t => new Date(t).toLocaleString(undefined, {day: "numeric", month: "short", hour: "2-digit", minute: "2-digit"});
  const plural = (n, one, many) => `${n.toLocaleString()} ${n === 1 ? one : many || one + "s"}`;

  function ago(t) {
    const h = Math.round((Date.now() - new Date(t)) / 36e5);
    return h < 1 ? "under an hour old" : h < 48 ? plural(h, "hour") + " old" : plural(Math.round(h / 24), "day") + " old";
  }
  // The schedule: 17 minutes past 00, 06, 12 and 18 UTC.
  function nextRun() {
    const d = new Date();
    d.setUTCHours(Math.floor(d.getUTCHours() / 6) * 6, 17, 0, 0);
    if (d <= new Date()) d.setUTCHours(d.getUTCHours() + 6);
    return d;
  }
  function isNew(c) {
    const today = new Date().toISOString().slice(0, 10);
    return c.seen ? !c.base && c.first === today : c.date >= today || (!c.base && c.first === today);
  }
  const FILTERS = {all: () => true, new: isNew, high: c => c.sev === "high" || c.sev === "critical", exploit: c => !!c.exploit, nologin: c => !!c.nologin};
  const terms = () => $("run").value.toLowerCase().split(",").map(s => s.trim()).filter(Boolean);

  function matches(c, words) {
    if (!words.length) return true;
    const product = [c.product, ...c.also].join(" \n ").toLowerCase(), title = " " + c.title.toLowerCase().replace(/[^\p{L}\p{N}.+#-]+/gu, " ") + " ";
    return words.some(w => product.includes(w) || title.includes(" " + w + " "));
  }

  function tags(c) {
    const t = el("span", {className: "tags"}), add = (text, cls) => t.append(el("span", {className: cls || ""}, text));
    if (isNew(c)) add("New today", "gh");
    add(SEV[c.sev] ? SEV[c.sev] + (c.score ? ` ${c.score}` : "") : "Not rated", {critical: "hot", high: "hot", medium: "warm"}[c.sev]);
    if (c.exploit) add("Exploit is public", "hot");
    if (c.nologin) add("No login needed", "warm");
    if (c.flaws) add(`${c.flaws.length} flaws fixed together`);
    if (c.fuzz) add("Found by automated testing");
    if (c.nogh) add("Not in GitHub's database", "gh");
    if (c.pending) add("CVE check pending", "warm");
    return t;
  }

  function card(c) {
    const when = c.seen ? (c.base ? "On Debian's list before " : "First seen by us ") + day(c.date) : day(c.date);
    const facts = el("dl"), row = (k, ...v) => facts.append(el("dt", {}, k), el("dd", {}, ...v));
    const d = el("details", {open: state.open.has(c.id)},
      el("summary", {}, el("span", {className: "p"}, el("b", {}, c.product), el("time", {dateTime: c.date}, when)), el("span", {className: "t"}, c.title), tags(c)), facts);
    const fill = () => {
      if (facts.firstChild) return;
      row("Fixed in", c.fixed);
      if (c.also.length) row("Also", c.also.join(", "));
      if (c.flaws) row("Flaws", el("ul", {}, ...c.flaws.map(f => el("li", {}, link(f[1], f[0]), SEV[f[2]] ? ` (${SEV[f[2]]})` : ""))));
      row("Found at", el("ul", {}, ...c.sources.map(s => el("li", {}, link(s[1], names[s[0]] || s[0])))));
      row("Other IDs", c.ids.length ? c.ids.join(", ") : "None");
      row("First seen", day(c.first));
      if (c.partial) row("Note", "Other flaws in the same advisory do have a CVE. They are not counted here.");
      row("Original", link(c.link, "Open the original"));
    };
    if (d.open) fill();
    d.addEventListener("toggle", () => { d.open ? (fill(), state.open.add(c.id)) : state.open.delete(c.id); });
    return el("li", {}, d);
  }

  function drawList() {
    if (!state.data) return;
    const words = terms(), all = state.data.cards.filter(c => FILTERS[state.filter](c) && matches(c, words)), some = all.slice(0, state.shown);
    $("list").replaceChildren(...some.map(c => state.scanner ? el("li", {className: "empty"}, "No CVE number, nothing to match") : card(c)));
    $("more").hidden = all.length <= state.shown;
    $("shown").textContent = state.scanner ? `The same ${plural(all.length, "entry", "entries")}, as a scanner that only knows CVE numbers sees them.`
      : all.length ? `Showing ${some.length.toLocaleString()} of ${plural(all.length, "entry", "entries")}.`
      : words.length ? "Nothing here matches. That does not mean the software is safe: it only means we have no unnumbered flaw listed for it."
      : "Nothing matches this filter right now.";
  }

  function drawWaiting() {
    const w = state.data.waiting, some = state.allWaiting ? w : w.slice(0, 10);
    $("waitnote").textContent = `${plural(w.length, "flaw")} reported to vendors and not public yet: the newest in the Zero Day Initiative's feed. Details stay secret until there is a fix or time runs out.`;
    $("waiting").tBodies[0].replaceChildren(...some.map(r => el("tr", {}, el("td", {}, r.vendor), el("td", {}, r.score || "–"), el("td", {}, day(r.date)))));
    $("waitmore").hidden = some.length === w.length;
  }

  function drawStatus() {
    const d = state.data;
    if (!d) return;
    const ok = d.sources.filter(s => s.working).length;
    $("statusline").textContent = `Last checked ${clock(d.updated)} · Next check due about ${clock(nextRun())} · Sources working: ${ok} of ${d.sources.length}`;
    $("states").replaceChildren(...d.sources.map(s => el("li", {}, s.working ? `✓ ${s.name}: working` : s.ok_at ? `✗ ${s.name}: not answering, showing our last good copy (${ago(s.ok_at)})` : `✗ ${s.name}: not answering, no copy yet`)),
      ...[["github", "GitHub's advisory database"], ["osv", "OSV"]].map(([k, n]) => el("li", {}, d.checkers[k] ? `✓ CVE check in ${n}: working` : `✗ CVE check in ${n}: not answering`)));
    const old = Date.now() - new Date(d.updated) > DAY;
    const text = [state.saved && "The latest list could not be loaded. This is the copy your browser saved.", old && `This list is ${ago(d.updated)}. Newer flaws may be missing.`].filter(Boolean).join(" ");
    if ($("warn").textContent !== text) $("warn").textContent = text;
    $("warn").hidden = !text;
  }

  function draw() {
    const d = state.data;
    names = Object.fromEntries(d.sources.map(s => [s.id, s.name]));
    $("total").textContent = d.count.toLocaleString();
    drawStatus();
    drawList();
    drawWaiting();
    $("numbered").replaceChildren(...(d.numbered.length ? d.numbered.map(n => el("li", {}, el("b", {}, `${n.product}: ${n.cve}`), el("div", {}, link(n.link, n.title)),
      el("small", {}, `Listed ${day(n.listed)}. Its number was found ${n.days ? plural(n.days, "day") + " later" : "the same day"}.`))) : [el("li", {}, "None yet. When a listed flaw receives a CVE, it moves here.")]));
    $("mail").replaceChildren(...(d.mail.length ? d.mail.map(m => el("li", {}, el("time", {dateTime: m.date}, day(m.date)), link(m.link, m.subject))) : [el("li", {}, "Nothing in the last 14 days.")]));
    $("sources").replaceChildren(...d.sources.map(s => el("li", {}, el("b", {}, s.count.toLocaleString()), link(s.home, s.name), el("p", {}, s.why))));
  }

  const valid = d => d && Array.isArray(d.cards) && d.cards.length > 0 && Array.isArray(d.sources) && !isNaN(new Date(d.updated));
  async function load() {
    state.checked = Date.now();
    try {
      const r = await fetch("data/data.json", {cache: "no-cache"});
      if (!r.ok) throw new Error(r.status);
      const text = await r.text(), d = JSON.parse(text);
      if (!valid(d)) throw new Error("invalid");
      state.saved = false;
      if (!state.data || state.data.updated !== d.updated) { state.data = d; draw(); } else drawStatus();
      try { localStorage.setItem(KEY, text); } catch { /* storage is full or off */ }
    } catch {
      if (!state.data) {
        try { const d = JSON.parse(localStorage.getItem(KEY)); if (valid(d)) state.data = d; } catch { /* nothing saved */ }
        if (state.data) { state.saved = true; draw(); }
        else { $("statusline").textContent = "No data"; $("warn").textContent = "The list could not be loaded. Please try again in a few minutes."; $("warn").hidden = false; }
      } else drawStatus();
    }
  }

  function view(scanner) {
    state.scanner = scanner;
    $("scanner").setAttribute("aria-pressed", scanner);
    $("ghost").setAttribute("aria-pressed", !scanner);
    drawList();
  }
  $("scanner").onclick = () => view(true);
  $("ghost").onclick = () => view(false);
  $("run").oninput = () => { state.shown = PAGE; drawList(); };
  $("filters").onclick = e => {
    const b = e.target.closest("button");
    if (!b) return;
    state.filter = b.dataset.f;
    state.shown = PAGE;
    for (const x of $("filters").children) x.setAttribute("aria-pressed", x === b);
    drawList();
  };
  $("more").onclick = () => { const at = state.shown; state.shown += PAGE; drawList(); ($("list").children[at].querySelector("summary") || $("list")).focus({preventScroll: true}); };
  $("waitmore").onclick = () => { state.allWaiting = true; drawWaiting(); };
  setInterval(load, 30 * 6e4);
  document.addEventListener("visibilitychange", () => { if (!document.hidden && Date.now() - state.checked > 6e4) load(); });
  load();
})();
