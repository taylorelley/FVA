// FVA workbench UI. Status is icon + text everywhere (design-spec §8);
// the review queue is keyboard-first (j/k move, p/r/s decide).
const STATUS = {
  proved: { icon: "✓", label: "Proved" },
  failed: { icon: "✗", label: "Failed" },
  unknown: { icon: "?", label: "Unknown" },
  timeout: { icon: "⏱", label: "Timed out" },
  "not-attempted": { icon: "○", label: "Not attempted" },
  assumed: { icon: "≡", label: "Assumed" },
};

function rowStatus(row) {
  if (row.status === "runtime-error-candidate") return "failed";
  if (row.status === "eva-timeout" || row.status === "eva-failed") return "unknown";
  if (row.level === "unverified") return "not-attempted";
  if (row.status === "no-alarms" || row.status === "partial-no-alarms") return "assumed";
  return "not-attempted";
}

function el(tag, attrs = {}, children = []) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "text") n.textContent = v;
    else if (k === "class") n.className = v;
    else if (k === "aria" ) for (const [ak, av] of Object.entries(v)) n.setAttribute(`aria-${ak}`, av);
    else n.setAttribute(k, v);
  }
  for (const c of children) n.appendChild(typeof c === "string" ? document.createTextNode(c) : c);
  return n;
}

function badge(status) {
  const m = STATUS[status] ?? STATUS["not-attempted"];
  return el("span", { class: `badge ${status}`, aria: { label: m.label } }, [`${m.icon} ${m.label}`]);
}

function renderTrustMap(data) {
  const map = data.trustmap;
  const treemap = document.getElementById("treemap");
  const tbody = document.querySelector("#trustmap-table tbody");
  treemap.textContent = "";
  tbody.textContent = "";
  if (!map || !map.rows || !map.rows.length) {
    treemap.appendChild(el("p", { class: "hint", text: "No Trust Map yet — run `fva assess` first." }));
    return;
  }
  const rows = map.rows;
  rows.forEach((row, i) => {
    const status = rowStatus(row);
    const m = STATUS[status];
    // Simple slice-and-dice: each tile takes an equal share; the label
    // always carries the status in text.
    const w = Math.max(100 / rows.length, 12);
    const tile = el("div", {
      class: `tile ${status}`,
      style: `width:${w}%;min-height:120px`,
      aria: { label: `${row.entryPoint}: ${m.label}. Level: ${row.level.replace(/-/g, " ")}. Coverage: ${row.coverage}` },
      title: `Level: ${row.level}\nCoverage: ${row.coverage}\nEvidence: ${row.evidence}`,
    }, [
      el("div", { class: "status", text: `${m.icon} ${m.label}` }),
      el("div", { text: row.entryPoint }),
      el("div", { class: "meta", text: row.coverage }),
    ]);
    treemap.appendChild(tile);
    tbody.appendChild(el("tr", {}, [
      el("th", { scope: "row", text: `${row.entryPoint} (${row.module})` }),
      el("td", {}, [badge(status)]),
      el("td", { text: row.level.replace(/-/g, " ") }),
      el("td", { text: row.coverage }),
    ]));
  });
}

function renderBoard(data) {
  const board = document.getElementById("board");
  board.textContent = "";
  const ledger = data.ledger;
  const obligations = ledger?.obligations ?? {};
  const cols = { proved: [], "in flight": [], failed: [], unknown: [], "waiting for human": [] };
  for (const [id, ob] of Object.entries(obligations)) {
    const label = ob.triage ? `${id} (${ob.triage})` : id;
    if (ob.status === "proved") cols.proved.push(label);
    else if (ob.status === "failed") {
      cols.failed.push(label);
      if (ob.pendingRepair) cols["waiting for human"].push(`${label} — repair pending`);
    }
    else if (ob.status === "unknown") cols.unknown.push(label);
    else if (ob.status === "blocked-change-request") cols["waiting for human"].push(`${label} — change request ${ob.changeRequest ?? ""}`);
    else cols["in flight"].push(label);
  }
  for (const [name, items] of Object.entries(cols)) {
    const col = el("div", { class: "column" }, [el("h3", { text: `${name} (${items.length})` })]);
    const ul = el("ul");
    for (const item of items) ul.appendChild(el("li", { text: item }));
    if (!items.length) ul.appendChild(el("li", { text: "—", aria: { label: "empty" } }));
    col.appendChild(ul);
    board.appendChild(col);
  }
}

let queueItems = [];
let queueIndex = -1;

function renderQueue(data) {
  const list = document.getElementById("queue");
  list.textContent = "";
  const candidates = data.candidates ?? [];
  // Sorted by impact: falsified/suspicious first (potential defects).
  queueItems = [...candidates].sort((a, b) => {
    const impact = (c) =>
      (c.falsified ? 2 : 0) + (c.decision === "suspicious" ? 3 : 0) + (c.origin === "diff" && !c.decision ? 2 : 0);
    return impact(b) - impact(a) || a.id.localeCompare(b.id);
  });
  if (!queueItems.length) {
    list.appendChild(el("li", { text: "No candidates yet — run `fva assess` first." }));
    return;
  }
  queueItems.forEach((c, i) => {
    const badges = [];
    if (c.falsified) badges.push(el("span", { class: "badge failed", text: "✗ falsified" }));
    if (c.decision) badges.push(el("span", { class: "badge", text: c.decision }));
    const li = el("li", {
      role: "option",
      id: `cand-${c.id}`,
      aria: { selected: i === queueIndex ? "true" : "false", label: `${c.id}: ${c.statement}. ${c.falsified ? "Falsified by fuzzing." : ""} ${c.decision ?? "Awaiting decision."}` },
    }, [
      el("div", {}, [el("strong", { text: `${c.id} [${c.origin}] ` }), ...badges]),
      el("div", { text: c.statement }),
      el("div", { class: "meta", text: `Evidence: ${c.evidence}${c.falsificationEvidence ? ` — ${c.falsificationEvidence}` : ""}` }),
      ...(c.replay ? [el("div", { class: "meta" }, [el("span", { text: "Replay: " }), el("code", { text: c.replay })])] : []),
      ...(c.changeRequest ? [el("div", { class: "meta", text: `Change request: ${c.changeRequest}` })] : []),
    ]);
    list.appendChild(li);
  });
}

function moveQueue(delta) {
  const items = [...document.querySelectorAll("#queue li[role=option]")];
  if (!items.length) return;
  queueIndex = Math.max(0, Math.min(items.length - 1, queueIndex + delta));
  items.forEach((li, i) => li.setAttribute("aria-selected", i === queueIndex ? "true" : "false"));
  items[queueIndex].scrollIntoView({ block: "nearest" });
  items[queueIndex].focus?.();
}

function renderAssumptions(data) {
  const tbody = document.querySelector("#assumptions tbody");
  tbody.textContent = "";
  const ledger = data.ledger;
  const approvals = ledger?.approvals ?? [];
  // Assumptions surface from ledger approvals and (future) result rows;
  // pending is the honest default.
  const rows = approvals.filter((a) => a.action === "accept_assumption" || a.action === "promote_candidate");
  // Supply-chain exceptions are assumptions too (issue #9).
  for (const f of data.supplyChain?.findings ?? []) {
    if (!f.exception) continue;
    rows.push({
      detail: `${f.tool} ${f.id}${f.package ? ` (${f.package})` : ""}: ${f.exception.reason}`,
      decision: f.exception.reviewed_by ? "yes" : undefined,
      decidedAt: f.exception.reviewed_by ? `reviewed by ${f.exception.reviewed_by}` : undefined,
    });
  }
  if (!rows.length) {
    tbody.appendChild(el("tr", {}, [el("td", { colspan: "4", text: "No assumption approvals recorded yet." })]));
    return;
  }
  for (const a of rows) {
    const state = a.decision === "yes" ? "accepted" : a.decision === "no" ? "refused" : "pending";
    tbody.appendChild(el("tr", {}, [
      el("td", { text: a.detail }),
      el("td", {}, [badge(state === "accepted" ? "proved" : state === "refused" ? "failed" : "unknown")]),
      el("td", { text: a.decidedAt ?? "—" }),
      el("td", { text: state === "pending" ? "blocks Proved until decided" : "—" }),
    ]));
  }
}

function renderAssurance(data) {
  const claims = document.getElementById("claims");
  claims.textContent = "";
  const goals = (data.assurance?.gsn?.nodes ?? []).filter((n) => n.type === "goal");
  if (!goals.length) claims.appendChild(el("li", { text: "No assurance case yet: run `fva assurance gsn --bundle <dir>`." }));
  const order = { stale: 0, undeveloped: 1, developed: 2 };
  goals.sort((a, b) => (order[a.status] ?? 1) - (order[b.status] ?? 1) || a.id.localeCompare(b.id));
  for (const g of goals) {
    const st = g.status ?? "undeveloped";
    const label = st === "developed" ? `approved by ${g.approvedBy ?? "?"}` : st === "stale" ? "STALE: evidence changed since approval" : "draft: not approved";
    // Claim states are not verdicts: shown as text, never with verdict badges.
    claims.appendChild(el("li", {}, [el("strong", { text: `[${st}] ` }), el("span", { text: `${g.id}: ${g.text} (${label})` })]));
  }
  const img = document.getElementById("gsn-svg");
  if (goals.length) img.src = `/api/gsn.svg?t=${Date.now()}`;
  else img.removeAttribute("src");

  const mats = document.getElementById("matrices");
  mats.textContent = "";
  for (const m of data.assurance?.matrices ?? []) {
    const rows = m.rows.map((r) =>
      el("tr", {}, [
        el("th", { scope: "row", text: `${r.objective} ${r.title}` }),
        el("td", { text: r.status }),
        el("td", { text: r.status === "n/a" ? `n/a: ${r.reason}` : r.results.map((x) => `${x.ok ? "✓" : "✗"} ${x.selector}: ${x.detail}`).join(" · ") }),
      ]),
    );
    mats.appendChild(el("details", {}, [
      el("summary", { text: `${m.title}: ${m.rows.filter((r) => r.status === "met").length} met, ${m.rows.filter((r) => r.status === "open").length} open` }),
      el("p", { class: "hint", text: m.note }),
      el("table", {}, [el("tbody", {}, rows)]),
    ]));
  }
  if (!(data.assurance?.matrices ?? []).length) mats.appendChild(el("p", { text: "No matrices yet: run `fva assurance matrix --bundle <dir> --profile <id>`." }));

  const tools = document.getElementById("supply-tools");
  tools.textContent = "";
  for (const t of data.supplyChain?.tools ?? []) tools.appendChild(el("li", { text: `${t.tool}: ${t.ran ? "ran" : "NOT RUN"} (${t.detail})` }));
  const tbody = document.querySelector("#supply tbody");
  tbody.textContent = "";
  for (const f of data.supplyChain?.findings ?? []) {
    const st = f.exception?.reviewed_by ? "accepted" : f.exception ? "awaiting review" : f.severity === "warning" ? "warning" : "blocking";
    tbody.appendChild(el("tr", {}, [
      el("td", { text: `${f.tool} ${f.id}${f.package ? ` ${f.package}` : ""}` }),
      el("td", { text: st }),
      el("td", { text: f.message }),
    ]));
  }
}

const VIEWS = {
  trustmap: { render: renderTrustMap, nav: "nav-trustmap", view: "view-trustmap" },
  board: { render: renderBoard, nav: "nav-board", view: "view-board" },
  queue: { render: renderQueue, nav: "nav-queue", view: "view-queue" },
  assumptions: { render: renderAssumptions, nav: "nav-assumptions", view: "view-assumptions" },
  assurance: { render: renderAssurance, nav: "nav-assurance", view: "view-assurance" },
};

let current = "trustmap";
let cachedData = null;

function show(name) {
  current = name;
  for (const [key, v] of Object.entries(VIEWS)) {
    document.getElementById(v.view).hidden = key !== name;
    document.getElementById(v.nav).setAttribute("aria-pressed", key === name ? "true" : "false");
  }
  if (cachedData) VIEWS[name].render(cachedData);
}

async function refresh() {
  try {
    const res = await fetch("/api/data");
    cachedData = await res.json();
    VIEWS[current].render(cachedData);
    const map = cachedData.trustmap;
    document.getElementById("status-line").textContent = map
      ? `Trust Map depth: ${map.depth}; ${map.rows.length} row(s); generated ${map.generatedAt}`
      : "No assessment data yet — run `fva assess`.";
  } catch (e) {
    document.getElementById("status-line").textContent = `Could not load workbench data: ${e}`;
  }
}

for (const [key, v] of Object.entries(VIEWS)) {
  document.getElementById(v.nav).addEventListener("click", () => show(key));
}
document.addEventListener("keydown", (e) => {
  if (current !== "queue") return;
  if (e.key === "j") { moveQueue(1); e.preventDefault(); }
  else if (e.key === "k") { moveQueue(-1); e.preventDefault(); }
  else if (["p", "r", "s"].includes(e.key) && queueIndex >= 0) {
    // Decisions are recorded by the CLI (fva review <id> --promote|...);
    // the workbench shows the queue and focuses the decision.
    const c = queueItems[queueIndex];
    document.getElementById("status-line").textContent =
      `Decide ${c.id} with: fva review ${c.id} --${e.key === "p" ? "promote" : e.key === "r" ? "reject" : "suspicious"}`;
    e.preventDefault();
  }
});

show("trustmap");
refresh();
setInterval(refresh, 15000);
