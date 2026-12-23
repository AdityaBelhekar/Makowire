// Log text is only ever inserted as plain text, never as HTML. Keep it that way:
// anyone who can write to a log would otherwise control this window.
"use strict";

const ask = window.__TAURI__.core.invoke;
const $ = (id) => document.getElementById(id);

/** Makes an element. Strings among its children become plain text. */
function el(tag, props = {}, ...children) {
  const e = document.createElement(tag);
  for (const [name, value] of Object.entries(props)) {
    if (name in e) e[name] = value;
    else if (value != null) e.setAttribute(name, value);
  }
  e.append(...children.filter((c) => c != null));
  return e;
}

/** Replaces what is inside, but keeps the keyboard focus where it was. */
function fill(parent, ...children) {
  const key = parent.contains(document.activeElement) && document.activeElement.dataset.key;
  parent.replaceChildren(...children.filter((c) => c != null));
  if (key) parent.querySelector(`[data-key="${CSS.escape(key)}"]`)?.focus();
}

function button(key, current, onclick, ...children) {
  const b = el("button", { type: "button", onclick }, ...children);
  b.dataset.key = key;
  if (current) b.setAttribute("aria-current", "true");
  return b;
}

const plural = (n, word) => `${n.toLocaleString()} ${word}${n === 1 ? "" : "s"}`;
const facts = (list) =>
  el("dl", {}, ...list.filter(([, v]) => v).flatMap(([k, v]) => [el("dt", {}, k), el("dd", {}, v)]));

// What the timeline shows. The first five have a lane of their own on the wire.
const KINDS = [
  { name: "Prompts", color: "--prompt", of: ["prompt"] },
  { name: "Commands", color: "--shell", of: ["shell"] },
  { name: "File changes", color: "--write", of: ["write"] },
  { name: "Web and MCP", color: "--web", of: ["web", "mcp"] },
  { name: "The rest", color: "--other", of: [] },
];
const kindOf = (kind) => {
  const i = KINDS.findIndex((k) => k.of.includes(kind));
  return i < 0 ? KINDS.length - 1 : i;
};

let data = { alerts: [], sessions: [], silenced: 0 };
let running = new Map();
let place = "alerts"; // alerts, activity or sources
let session = null; // null is all of them
let chosenAlert = null;
let ready = false;

// ---- Side bar and alerts

function show(next, inSession = null) {
  const moved = next === "activity" && (place !== next || session !== inSession);
  place = next;
  session = inSession;
  for (const id of ["alerts", "activity", "sources"]) $(id).hidden = id !== place;
  drawSide();
  if (place === "sources") drawSources();
  if (moved) {
    $("search").value = "";
    return load();
  }
}

function worst(alerts) {
  if (!alerts.length) return null;
  const high = alerts.some((a) => a.severity === "high");
  const label = `${plural(alerts.length, "alert")}, ${high ? "some high" : "none high"}`;
  return el("span", { className: high ? "badge" : "badge medium", title: label, role: "img", "aria-label": label }, `${alerts.length}`);
}

function drawSide() {
  const single = data.alerts.filter((a) => !a.grouped);
  fill(
    $("places"),
    button("alerts", place === "alerts", () => show("alerts"), "Alerts", worst(single)),
    button("all", place === "activity" && session === null, () => show("activity"), "All activity"),
    button("sources", place === "sources", () => show("sources"), "What it can see"),
  );
  const live = (s) => (running.has(s.id) ? 0 : 1);
  const sessions = [...data.sessions].filter((s) => s.id).sort((a, b) => live(a) - live(b));
  fill(
    $("sessions"),
    ...sessions.map((s) => {
      const when = { running: "Running now", suspended: "Suspended" }[running.get(s.id)] ?? s.last.slice(0, 16);
      return button(
        s.id,
        place === "activity" && session === s.id,
        () => show("activity", s.id),
        el("span", { className: "name" }, s.project),
        worst(single.filter((a) => a.session === s.id)),
        el("span", { className: "quiet" }, `${when}, ${s.source}`),
      );
    }),
  );
}

/** Alerts of a rule that is usually normal share one entry, as in `mako scan`. */
function entries() {
  const list = data.alerts.filter((a) => !a.grouped).map((a) => ({ key: a.id, alerts: [a] }));
  for (const rule of new Set(data.alerts.filter((a) => a.grouped).map((a) => a.rule))) {
    list.push({ key: rule, alerts: data.alerts.filter((a) => a.grouped && a.rule === rule) });
  }
  return list;
}

function drawAlerts() {
  const list = entries();
  if (!list.some((e) => e.key === chosenAlert)) chosenAlert = list[0]?.key ?? null;
  fill(
    $("alert-list"),
    ...list.map(({ key, alerts }) => {
      const [a] = alerts;
      const where = alerts.length > 1 ? plural(alerts.length, "session") : a.project;
      const b = button(
        key,
        key === chosenAlert,
        () => { chosenAlert = key; drawAlerts(); $("alert").scrollTop = 0; },
        el("div", { className: "title" }, a.title),
        el("div", { className: "quiet" }, `${where}, ${a.last.slice(0, 16)}`),
      );
      b.className = a.severity;
      return b;
    }),
  );
  $("silenced").textContent = data.silenced ? `${plural(data.silenced, "silenced alert")} hidden.` : "";
  drawAlert(list.find((e) => e.key === chosenAlert)?.alerts);
}

function drawAlert(alerts) {
  if (!alerts) {
    const seen = data.sessions.length > 0;
    return fill(
      $("alert"),
      el("h2", {}, !ready ? "Reading your logs" : seen ? "No alerts in this period" : "No sessions found yet"),
      el("p", {}, !ready ? "Alerts appear here as they are found."
        : seen ? "That means no rule matched. It doesn't prove that nothing went wrong."
        : "Makowire reads the logs of Claude Code and Codex. Use one of them on this computer, and its sessions appear here."),
    );
  }
  const [a] = alerts;
  const severity = el("span", { className: "severity" }, a.severity === "high" ? "High" : "Medium");
  const head = [el("h2", {}, a.title)];
  if (alerts.length > 1) {
    head.push(
      el("p", { className: a.severity }, severity, `, in ${plural(alerts.length, "session")}. Often normal, so they share one entry.`),
      el("h3", {}, "Where"),
      el("div", { className: "rows" }, ...alerts.map((x) =>
        button(x.id, false, () => jump(x, x.events[0]), el("span", {}, x.last.slice(0, 16)), el("span", {}, `${x.project}, ${x.source}`)))),
    );
  } else {
    const times = a.count > 1 ? `, ${a.count.toLocaleString()} times` : "";
    head.push(
      el("p", { className: a.severity }, severity, ` in ${a.project}, ${a.source}${times}`),
      ...a.new.map((c) => el("p", {}, `Not silenced, unlike the rest: ${c}`)),
      el("h3", {}, "What happened"),
      el("ol", {}, ...a.events.map((e, i) => {
        const b = button(`${a.id}-${i}`, false, () => jump(a, e), el("span", { className: "quiet" }, e.time), el("code", {}, e.detail));
        b.disabled = e.n == null;
        b.title = e.n == null ? "This event is no longer stored" : "Show it in the session";
        return el("li", {}, b);
      })),
    );
  }
  const id = a.id.slice(0, 8);
  const commands = [["Save a report", `mako report ${id} --out report.md`], ["Mark as normal here", `mako silence ${id}`]];
  if (running.get(a.session) === "running") commands.unshift(["Freeze this session", `mako suspend ${a.session.slice(0, 8)}`]);
  if (running.get(a.session) === "suspended") commands.unshift(["Let it continue", `mako resume ${a.session.slice(0, 8)}`]);
  fill(
    $("alert"),
    ...head,
    el("h3", {}, "What this doesn't prove"),
    el("p", {}, a.not_proven),
    el("h3", {}, "What to do next"),
    el("p", {}, a.next_step),
    ...(alerts.length > 1 ? [] : [
      el("h3", {}, "In a terminal"),
      el("div", { className: "commands" }, ...commands.flatMap(([what, c]) => [el("span", {}, what), el("code", {}, c)])),
    ]),
  );
}

async function jump(alert, evidence) {
  await show("activity", alert.session);
  if ($("search").value || off.size) {
    $("search").value = "";
    off.clear();
    drawKinds();
    await load();
  }
  const at = evidence ? shown.findIndex((i) => all[i][0] === evidence.n) : -1;
  if (at >= 0) choose(at, "center");
}

// ---- Timeline

const ROW = 28;
const off = new Set(); // kinds that are hidden
let all = []; // [number, kind] of every event that fits the search
let shown = []; // positions in `all` that aren't hidden
let flags = new Map(); // event number -> severity
let cache = new Map(); // event number -> its line, or null while it loads
let chosen = -1; // position in `shown`
let asked = 0; // so that a slow answer can't replace a newer one

async function load() {
  const mine = ++asked;
  const found = await ask("timeline", { session, search: $("search").value.trim(), after: 0 });
  if (mine !== asked) return;
  all = found;
  cache.clear();
  closeEvent();
  sift();
  $("scroll").scrollTop = $("scroll").scrollHeight;
  draw();
}

/** Adds what is new, without moving what the person is looking at. */
async function more() {
  const mine = asked;
  const last = all.reduce((most, [n]) => Math.max(most, n), 0);
  const found = await ask("timeline", { session, search: $("search").value.trim(), after: last });
  if (mine !== asked || !found.length) return;
  const box = $("scroll");
  const atEnd = box.scrollTop + box.clientHeight > box.scrollHeight - ROW;
  all.push(...found);
  sift();
  if (atEnd && chosen < 0) box.scrollTop = box.scrollHeight;
  draw();
}

function sift() {
  const n = chosen >= 0 ? shown[chosen] : -1;
  shown = [];
  all.forEach(([, kind], i) => { if (!off.has(kindOf(kind))) shown.push(i); });
  chosen = n < 0 ? -1 : shown.indexOf(n);
  $("space").style.height = `${shown.length * ROW}px`;
  const s = data.sessions.find((s) => s.id === session);
  $("activity-title").textContent = session === null ? "All activity" : s?.project ?? "Session";
  $("activity-about").textContent =
    (s ? `${s.source}, session ${session.slice(0, 8)}, ` : "") +
    (shown.length === all.length ? plural(all.length, "event") : `${shown.length.toLocaleString()} of ${plural(all.length, "event")}`);
  $("nothing").hidden = shown.length > 0;
  $("nothing").textContent = !ready && !all.length ? "Reading your logs. Events appear here as they are found."
    : $("search").value ? `Nothing here contains “${$("search").value.trim()}”.` : "No events to show.";
}

function draw() {
  const box = $("scroll");
  const from = Math.max(0, Math.floor(box.scrollTop / ROW) - 5);
  const to = Math.min(shown.length, Math.ceil((box.scrollTop + box.clientHeight) / ROW) + 5);
  const rows = [], missing = [];
  for (let i = from; i < to; i++) {
    const [n, kind] = all[shown[i]];
    const r = cache.get(n);
    if (r === undefined) { missing.push(n); cache.set(n, null); }
    const row = el("div", { className: `row ${flags.get(n) ?? ""}`, id: `row-${i}`, role: "option" },
      el("i"), el("time", {}, r?.time ?? ""), el("b", {}, r?.what ?? ""), el("code", {}, r?.detail ?? ""),
      session === null ? el("span", { className: "quiet project" }, r?.project ?? "") : null);
    row.setAttribute("aria-selected", i === chosen);
    row.setAttribute("aria-posinset", i + 1);
    row.setAttribute("aria-setsize", shown.length);
    row.style.top = `${i * ROW}px`;
    row.style.setProperty("--kind", `var(${KINDS[kindOf(kind)].color === "--other" ? "--ink" : KINDS[kindOf(kind)].color})`);
    row.onclick = () => choose(i);
    rows.push(row);
  }
  $("space").replaceChildren(...rows);
  if (chosen >= from && chosen < to) box.setAttribute("aria-activedescendant", `row-${chosen}`);
  else box.removeAttribute("aria-activedescendant");
  drawWire();
  if (missing.length) fetchRows(missing);
}

async function fetchRows(numbers) {
  const held = cache;
  try {
    for (const r of await ask("rows", { numbers })) held.set(r.n, r);
  } catch (e) {
    for (const n of numbers) held.delete(n);
    return problem(e);
  }
  soon();
}

let waiting = false;
function soon() {
  if (waiting) return;
  waiting = true;
  requestAnimationFrame(() => { waiting = false; draw(); });
}

/** The whole list at a glance: a lane per kind, and alerts across all of them. */
function drawWire() {
  const c = $("wire"), scale = devicePixelRatio;
  const w = c.clientWidth, h = c.clientHeight;
  if (!w || !h) return;
  c.width = w * scale;
  c.height = h * scale;
  const g = c.getContext("2d");
  g.scale(scale, scale);
  // light-dark() only becomes one colour in a real colour property.
  const real = (name) => { probe.style.color = `var(${name})`; g.fillStyle = getComputedStyle(probe).color; };
  const n = shown.length, size = Math.max(1.5, Math.min(6, h / Math.max(n, 1)));
  const y = (i) => (n * size < h ? i * size : (i / n) * h);
  const box = $("scroll");
  if (n * ROW > box.clientHeight) {
    real("--chosen");
    g.fillRect(0, y(box.scrollTop / ROW), w, Math.max(6, y(box.clientHeight / ROW)));
  }
  KINDS.forEach((k, lane) => {
    real(k.color);
    let last = -9;
    for (let i = 0; i < n; i++) {
      if (y(i) - last < 0.5 || kindOf(all[shown[i]][1]) !== lane) continue;
      last = y(i);
      g.fillRect(8 + lane * 10, last, 7, size);
    }
  });
  for (const severity of ["medium", "high"]) {
    real(`--${severity}`);
    for (let i = 0; i < n; i++) if (flags.get(all[shown[i]][0]) === severity) g.fillRect(2, y(i) - 1, w - 4, 3);
  }
}
const probe = el("span", { hidden: true });

function choose(i, block = "nearest") {
  if (!shown.length) return;
  chosen = Math.max(0, Math.min(shown.length - 1, i));
  openEvent(all[shown[chosen]][0]);
  const box = $("scroll"), top = chosen * ROW;
  if (block === "center") box.scrollTop = top - box.clientHeight / 2;
  else if (top < box.scrollTop) box.scrollTop = top;
  else if (top + ROW > box.scrollTop + box.clientHeight) box.scrollTop = top + ROW - box.clientHeight;
  draw();
}

let opened = null;
async function openEvent(n) {
  opened = n;
  const first = $("event").hidden;
  $("event").hidden = false;
  if (first) soon();
  const e = await ask("event", { n });
  if (opened !== n) return;
  fill(
    $("event"),
    el("header", {}, el("h2", {}, e.what), button("close", false, () => { closeEvent(); draw(); $("scroll").focus(); }, "Close")),
    e.text == null ? el("p", { className: "quiet" }, "The log has no text for this event.") : el("pre", {}, e.text),
    e.cut ? el("p", { className: "quiet" }, "Cut here, because it is very long. The log file has the rest.") : null,
    facts(e.facts),
  );
  $("event").scrollTop = 0;
  // The panel takes space from the list, so the chosen row may have to move into view.
  const box = $("scroll"), top = chosen * ROW;
  if (chosen < 0) return;
  if (top < box.scrollTop || top + ROW > box.scrollTop + box.clientHeight) box.scrollTop = top - box.clientHeight / 2;
}
function closeEvent() {
  opened = null;
  chosen = -1;
  $("event").hidden = true;
}

function drawKinds() {
  fill($("kinds"), ...KINDS.map((k, i) => {
    const box = el("input", { type: "checkbox", checked: !off.has(i), onchange: () => { off.has(i) ? off.delete(i) : off.add(i); sift(); if (chosen < 0) closeEvent(); draw(); } });
    box.dataset.key = k.name;
    const label = el("label", {}, box, k.name);
    label.style.setProperty("--kind", `var(${k.color})`);
    return label;
  }));
}

// ---- What it can see

async function drawSources() {
  const s = await ask("sources");
  fill(
    $("sources"),
    el("h2", {}, "What it can see"),
    ...s.sources.flatMap((x) => [
      el("h3", {}, x.name),
      x.found ? facts(x.facts) : el("p", { className: "quiet" }, "No logs found on this computer."),
      x.failed.length ? el("ul", {}, ...x.failed.slice(0, 20).map((f) => el("li", {}, `Could not read ${f}`))) : null,
    ]),
    el("h3", {}, "What it can't see"),
    el("ul", {}, ...s.gaps.map((g) => el("li", {}, g))),
    el("h3", {}, "What it warns about"),
    el("ul", {}, ...s.rules.map((r) => el("li", {}, r))),
    el("h3", {}, "Where it keeps its copy"),
    el("p", {}, el("code", {}, s.stored)),
    el("p", { className: "quiet" }, "Known kinds of secrets are removed first. That doesn't catch every secret."),
    el("h3", {}, "What it sends"),
    el("p", {}, "Nothing. Makowire makes no connections."),
    s.windows ? el("p", {}, "This window is drawn by a part of Windows called WebView2. It sends Microsoft diagnostic data about itself, and apps can't switch that off. Your logs are not part of what Makowire gives it to send. The command line, mako, doesn't use it.") : null,
  );
}

// ---- Keeping up

function problem(text) {
  const notice = $("notice");
  notice.hidden = !text;
  notice.className = "problem";
  notice.textContent = text ? `Makowire has a problem: ${text}` : "";
}

let version = null, before = "";
async function refresh() {
  const next = await ask("overview", { since: $("since").value || null });
  const text = JSON.stringify(next);
  if (text === before) return;
  before = text;
  data = next;
  flags = new Map();
  for (const a of data.alerts) {
    for (const e of a.events) if (e.n != null && flags.get(e.n) !== "high") flags.set(e.n, a.severity);
  }
  drawSide();
  drawAlerts();
  if (place === "activity") { sift(); draw(); }
  if (place === "sources") drawSources();
}

async function tick() {
  try {
    const p = await ask("pulse");
    const now = new Map(p.running.map((r) => [r.id, r.state]));
    const changed = JSON.stringify([...now]) !== JSON.stringify([...running]);
    running = now;
    const done = p.rounds > 0;
    const first = done && !ready;
    ready ||= done;
    if (p.problem) problem(`${p.problem}. It stopped reading. Close it and open it again.`);
    else {
      $("notice").hidden = ready;
      $("notice").className = "";
      $("notice").textContent = `Reading your logs: ${p.done} of ${plural(p.total, "file")}. The first time takes longest.`;
    }
    if (p.version !== version || first) {
      version = p.version;
      if (first) before = "";
      await refresh();
      if (place === "activity") await more();
    } else if (changed) { drawSide(); drawAlerts(); }
  } catch (e) {
    problem(e);
  }
  setTimeout(tick, 1000);
}

$("since").onchange = () => refresh().catch(problem);
let typing;
$("search").oninput = () => { clearTimeout(typing); typing = setTimeout(() => load().catch(problem), 250); };
$("scroll").onscroll = soon;
$("scroll").onkeydown = (e) => {
  const page = Math.floor($("scroll").clientHeight / ROW) - 1;
  const to = { ArrowDown: chosen + 1, ArrowUp: chosen < 0 ? shown.length - 1 : chosen - 1, PageDown: chosen + page, PageUp: chosen - page, Home: 0, End: shown.length - 1 }[e.key];
  if (e.key === "Escape") { closeEvent(); draw(); }
  if (to === undefined) return;
  e.preventDefault();
  choose(to);
};
$("wire").onpointerdown = $("wire").onpointermove = (e) => {
  if (!e.buttons) return;
  if (e.type === "pointerdown") $("wire").setPointerCapture(e.pointerId);
  const h = $("wire").clientHeight, size = Math.max(1.5, Math.min(6, h / Math.max(shown.length, 1)));
  const part = e.offsetY / Math.min(h, shown.length * size);
  $("scroll").scrollTop = part * shown.length * ROW - $("scroll").clientHeight / 2;
};
new ResizeObserver(soon).observe($("scroll"));
matchMedia("(prefers-color-scheme: dark)").onchange = soon;
document.body.append(probe);
drawKinds();
drawAlerts();
tick();
