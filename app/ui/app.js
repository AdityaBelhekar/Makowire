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
const iso = (d) => `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;

/** "2026-12-24" as a person would say it. */
function dayName(day) {
  if (!/^\d{4}-\d\d-\d\d$/.test(day)) return day;
  const now = new Date();
  if (day === iso(now)) return "today";
  if (day === iso(new Date(now.getFullYear(), now.getMonth(), now.getDate() - 1))) return "yesterday";
  const [y, m, d] = day.split("-").map(Number);
  const year = y === now.getFullYear() ? undefined : "numeric";
  return new Date(y, m - 1, d).toLocaleDateString("en-GB", { day: "numeric", month: "short", year });
}
/** "2026-12-24 11:28:52" as "today 11:28". */
const when = (time) => (/^\d{4}-/.test(time) ? `${dayName(time.slice(0, 10))} ${time.slice(11, 16)}` : time);

/** A shark's fin: the bigger, the more serious. */
const fin = (a) => el("span", { className: `fin ${a.grouped ? "low" : a.severity}`, "aria-hidden": "true" });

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

let data = { alerts: [], sessions: [], hidden: 0, silences: [] };
let running = new Map(); // session -> { state, why }
let suspended = []; // by Makowire, or let go by something else
let place = "alerts"; // alerts, activity (called "Sessions") or sources
let session = null; // null is all of them
let chosenAlert = null;
let ready = false;

// ---- Places, sessions and alerts

/** Which events are loaded: a session, all of them, or those of the period that is shown. */
const scope = () => (place === "activity" ? `in ${session}` : `since ${$("since").value}`);

function show(next, inSession = null) {
  const before = scope();
  place = next;
  session = inSession;
  for (const id of ["alerts", "activity", "sources"]) $(id).hidden = id !== place;
  drawPlaces();
  drawSessions();
  drawFins();
  if (place === "sources") drawSources();
  if (scope() !== before) {
    $("search").value = "";
    return load();
  }
  soon();
}

function badge(alerts) {
  if (!alerts.length) return null;
  const high = alerts.some((a) => a.severity === "high");
  const label = `${plural(alerts.length, "alert")}, ${high ? "some high" : "none high"}`;
  return el("span", { className: high ? "badge high" : "badge medium", title: label, role: "img", "aria-label": label }, fin(alerts[0]), `${alerts.length}`);
}

function drawPlaces() {
  const single = data.alerts.filter((a) => !a.grouped);
  fill(
    $("places"),
    button("alerts", place === "alerts", () => show("alerts"), "Alerts", badge(single)),
    button("all", place === "activity", () => show("activity"), "Sessions"),
    button("sources", place === "sources", () => show("sources"), "What it can see"),
  );
  const states = data.sessions.map((s) => stateOf(s.id)).filter(Boolean);
  const still = states.filter((s) => s === "suspended" || s === "frozen").length, live = states.length - still;
  $("live").className = live ? "live" : "";
  $("live").textContent = (live ? `${plural(live, "session")} running` : "No session is running") + (still ? `, ${still} suspended` : "");
}

function drawSessions() {
  const single = data.alerts.filter((a) => !a.grouped);
  const one = (s) => {
    const state = { suspended: "suspended", frozen: "suspended by something else" }[stateOf(s.id)];
    return button(
      s.id,
      place === "activity" && session === s.id,
      () => show("activity", s.id),
      el("span", { className: "name" }, s.project),
      badge(single.filter((a) => a.session === s.id)),
      el("span", { className: "quiet" }, `${s.source}, ${state ?? when(s.last)}`),
    );
  };
  const known = data.sessions.filter((s) => s.id);
  const live = known.filter((s) => stateOf(s.id)), rest = known.filter((s) => !stateOf(s.id));
  fill(
    $("sessions"),
    button("every", place === "activity" && session === null, () => show("activity"), el("span", { className: "name" }, "All sessions")),
    ...(live.length ? [el("h3", {}, "Open now"), ...live.map(one)] : []),
    ...(rest.length ? [el("h3", {}, live.length ? "Earlier" : "Latest first"), ...rest.map(one)] : []),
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
  const row = ({ key, alerts }) => {
    const [a] = alerts;
    const where = alerts.length > 1 ? plural(alerts.length, "session") : a.project;
    return button(
      key,
      key === chosenAlert,
      () => { chosenAlert = key; drawAlerts(); $("alert").scrollTop = 0; },
      fin(a),
      el("span", { className: "name" }, a.title),
      el("span", { className: "quiet" }, `${where}, ${when(a.last)}`),
    );
  };
  const group = (title, of) => (of.length ? [el("h3", {}, title), ...of.map(row)] : []);
  const usual = (e) => e.alerts[0].grouped, high = (e) => e.alerts[0].severity === "high";
  fill(
    $("alert-list"),
    ...group("High", list.filter((e) => !usual(e) && high(e))),
    ...group("Medium", list.filter((e) => !usual(e) && !high(e))),
    ...group("Often normal", list.filter(usual)),
  );
  $("silenced").hidden = !data.silences.length;
  $("silenced").querySelector("summary").textContent = `Marked as normal: ${data.silences.length}. Alerts hidden now: ${data.hidden}.`;
  fill($("silenced").querySelector("ul"), ...data.silences.map((s) =>
    el("li", {}, el("span", {}, `${s.project}: ${s.what}`),
      el("span", { className: "buttons" }, button(s.id, false, () => act("unsilence", { id: s.id }), "Show again")))));
  drawAlert(list.find((e) => e.key === chosenAlert)?.alerts);
  drawFins();
}

function drawAlert(alerts) {
  if (!alerts) {
    const seen = data.sessions.length > 0;
    return fill(
      $("alert"),
      el("div", { className: "calm" },
        el("h2", {}, !ready ? "Reading your logs" : seen ? "No alerts in this period" : "No sessions found yet"),
        el("p", {}, !ready ? "Alerts appear here as they are found."
          : seen ? "That means no rule matched. It doesn't prove that nothing went wrong."
          : "Makowire reads the logs of Claude Code and Codex. Use one of them on this computer, and its sessions appear here.")),
    );
  }
  const [a] = alerts, many = alerts.length > 1;
  const severity = el("span", { className: "severity" }, a.severity === "high" ? "High" : "Medium");
  const times = a.count > 1 ? `, ${a.count.toLocaleString()} times` : "";
  const about = many ? `, in ${plural(alerts.length, "session")}. Often normal, so they share one entry.`
    : ` in ${a.project}, ${a.source}, ${when(a.last)}${times}`;
  fill(
    $("alert"),
    el("header", { className: a.severity },
      el("h2", {}, a.title),
      el("p", {}, severity, about),
      many ? null : el("div", { className: "buttons" },
        ...sessionButtons(a.session),
        button("report", false, () => openReport(a.id), "Report"),
        button("silence", false, () => act("silence", { id: a.id }), "Treat as normal"))),
    ...a.new.map((c) => el("p", {}, `Not silenced, unlike the rest: ${c}`)),
    el("h3", {}, many ? "Where" : "What happened"),
    many
      ? el("ul", { className: "where" }, ...alerts.map((x) =>
          el("li", { className: "buttons" },
            button(x.id, false, () => jump(x, x.events.at(-1)), el("b", {}, x.project), el("span", { className: "quiet" }, `${x.source}, ${when(x.last)}`)),
            button(`silence-${x.id}`, false, () => act("silence", { id: x.id }), "Treat as normal"))))
      : drawStory(a),
    el("div", { className: "two" },
      el("div", {}, el("h3", {}, "What this doesn't prove"), el("p", {}, a.not_proven)),
      el("div", {}, el("h3", {}, "What to do next"), el("p", {}, a.next_step))),
  );
}

// What came before and after an alert, once it is known. Until then, only its own events.
let story = { of: null, parts: null };

function drawStory(a) {
  const of = JSON.stringify([a.id, a.events]);
  if (story.of !== of) {
    story = { of, parts: null };
    tell(a, of).catch(problem);
  }
  const parts = story.parts ?? steps(a).map((e) => ({ ...e, what: "", detail: "" }));
  let day = "";
  return el("ol", { className: `story ${a.severity}` }, ...parts.map((p, i) => {
    if (p.skipped) {
      const text = p.end ? `${plural(p.skipped, "event")} ${p.end}` : `${plural(p.skipped, "event")} in between`;
      return el("li", {}, el("div", { className: "row skipped" }, el("i"), el("span", {}, text)));
    }
    const [wire, ...rest] = cells(p);
    const date = /^\d{4}-/.test(p.time) ? p.time.slice(0, 10) : "", first = date !== day;
    day = date;
    if (p.why) rest.splice(-1, 1, el("span", { className: "reason" }, ...p.why.map((w) => el("b", {}, w)), p.detail ? rest.at(-1) : null));
    const b = button(`story-${i}`, false, () => jump(a, p), wire, el("span", { className: "date" }, first ? dayName(date) : ""), ...rest);
    b.className = `row ${p.why ? a.severity : ""}`;
    b.style.setProperty("--kind", colorOf(p.kind));
    b.disabled = p.n == null;
    b.title = p.n == null ? "This event is no longer stored" : "Show it in the session";
    return el("li", {}, b);
  }));
}

/** An alert's own events, each with every reason why it is there. */
function steps(a) {
  const all = new Map();
  for (const e of a.events) {
    const key = e.n ?? `${e.time} ${e.detail}`;
    if (!all.has(key)) all.set(key, { n: e.n, time: e.time, why: [] });
    all.get(key).why.push(e.detail);
  }
  return [...all.values()];
}

async function tell(a, of) {
  const NEAR = 2;
  if (a.session == null || a.events.every((e) => e.n == null)) return;
  const list = await ask("timeline", { session: a.session, search: "", after: 0, since: null });
  const own = steps(a), at = new Map(own.map((e) => [list.findIndex(([n]) => n === e.n), e.why]));
  at.delete(-1);
  const near = new Set([...at.keys()].flatMap((i) => Array.from({ length: 2 * NEAR + 1 }, (_, k) => i - NEAR + k)));
  // The ends count as shown, so a gap of one or two events is filled there too.
  const shows = (i) => i < 0 || i >= list.length || near.has(i);
  const chosen = list.map((_, i) => i).filter((i) =>
    shows(i) || (shows(i - 1) && shows(i + 1)) || (shows(i - 1) && shows(i + 2)) || (shows(i - 2) && shows(i + 1)));
  const lines = new Map((await ask("rows", { numbers: chosen.map((i) => list[i][0]) })).map((r) => [r.n, r]));
  if (story.of !== of || !chosen.length) return;
  const parts = [];
  if (chosen[0] > 0) parts.push({ skipped: chosen[0], end: "earlier" });
  chosen.forEach((i, k) => {
    const gap = k ? i - chosen[k - 1] - 1 : 0;
    if (gap) parts.push({ skipped: gap });
    const line = lines.get(list[i][0]);
    if (line) parts.push({ ...line, kind: list[i][1], why: at.get(i) });
  });
  const after = list.length - 1 - chosen.at(-1);
  if (after) parts.push({ skipped: after, end: "later" });
  // An event can be gone while the alert still has it.
  for (const e of own) if (e.n == null) parts.push({ ...e, what: "", detail: "" });
  story.parts = parts;
  drawAlerts();
}

async function jump(alert, evidence) {
  await show("activity", alert.session);
  if ($("search").value || off.size) {
    $("search").value = "";
    off.clear();
    drawKinds();
    await load();
  }
  const at = evidence?.n != null ? shown.findIndex((i) => all[i][0] === evidence.n) : -1;
  if (at >= 0) choose(at, "center");
}

// ---- Acting. Rust asks the person in a window of the system before it does anything.

const stateOf = (id) => (suspended.some((s) => s.id === id && s.frozen) ? "suspended" : running.get(id)?.state);

function sessionButtons(id) {
  const state = stateOf(id);
  const suspend = () => button("suspend", false, () => act("contain", { id, end: false }), "Suspend session");
  const resume = () => button("resume", false, () => act("resume", { id }), "Resume session");
  const main = (b) => { b.className = "primary"; return b; };
  const stop = button("stop", false, () => act("contain", { id, end: true }), "End session");
  stop.className = "danger";
  if (state === "running") return [main(suspend()), stop];
  if (state === "suspended") return [main(resume()), stop];
  if (state === "frozen") return [stop, el("span", { className: "quiet" }, "Something other than Makowire froze this session.")];
  if (state === "unmatched") return [el("span", { className: "quiet" }, `It can't be suspended: ${running.get(id).why}.`)];
  return [];
}

function say(text, bad = false, ...more) {
  $("said").hidden = !text;
  $("said").className = bad ? "problem" : "";
  $("said").replaceChildren(el("span", {}, text ?? ""), ...more, el("button", { type: "button", onclick: () => say(null) }, "Close"));
}

/** Asked after the action, so that nobody has to type first. */
function why(id) {
  const text = el("input", { type: "text", maxLength: 300, placeholder: "Why? For the report, optional", spellcheck: false });
  text.setAttribute("aria-label", "Reason, optional");
  const save = async (e) => {
    e.preventDefault();
    if (!text.value.trim()) return text.focus();
    try { say(await ask("explain", { id, reason: text.value })); } catch (x) { say(String(x), true); }
  };
  return el("form", { className: "why", onsubmit: save }, text, el("button", { type: "submit" }, "Save reason"));
}

let acting = false;
async function act(command, args) {
  if (acting) return;
  acting = true;
  say(null);
  try {
    const text = await ask(command, args);
    if (text) say(text, text.startsWith("NOT FULLY"), ...(command === "contain" ? [why(args.id)] : []));
  } catch (e) {
    say(String(e), true);
  }
  acting = false;
  before = "";
  await pulse().then(refresh).catch(problem);
}

function drawSuspended() {
  fill($("suspended"), ...suspended.map((s) => {
    const part = s.running ? ` But ${s.running} of its processes are running.` : "";
    const text = s.frozen
      ? `${s.project} is suspended since ${when(s.since)}.${part}`
      : `${s.project} was suspended ${when(s.since)}, but is running again. Something other than Makowire let it continue.`;
    const resume = button(`resume-${s.id}`, false, () => act("resume", { id: s.id }), "Resume session");
    return el("div", { className: "buttons" }, el("span", {}, text), s.frozen ? resume : null);
  }));
}

async function openReport(id) {
  try {
    $("report-text").textContent = await ask("report", { id });
    $("report").showModal();
    $("report-text").scrollTop = 0;
  } catch (e) {
    say(String(e), true);
  }
}
$("report-close").onclick = () => $("report").close();
$("report-save").onclick = async () => {
  await act("save_report");
  if (!$("said").hidden) $("report").close();
};

// ---- Timeline

const ROW = 30;
const off = new Set(); // kinds that are hidden
let all = []; // [number, kind, date if it is the first of its day] of every event that fits
let shown = []; // positions in `all` that aren't hidden
let days = []; // the date of each of them
let flags = new Map(); // event number -> severity
let cache = new Map(); // event number -> its line, or null while it loads
let chosen = -1; // position in `shown`
let asked = 0; // so that a slow answer can't replace a newer one

const wanted = (after) => (place === "activity"
  ? { session, search: $("search").value.trim(), after, since: null }
  : { session: null, search: "", after, since: $("since").value || null });

async function load() {
  const mine = ++asked;
  const found = await ask("timeline", wanted(0));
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
  const found = await ask("timeline", wanted(last));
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
  let day = "";
  shown = [];
  days = [];
  all.forEach(([, kind, date], i) => {
    day = date || day;
    if (place === "activity" && off.has(kindOf(kind))) return;
    shown.push(i);
    days.push(day);
  });
  chosen = n < 0 ? -1 : shown.indexOf(n);
  drawSea();
  if (place !== "activity") return;
  $("space").style.height = `${shown.length * ROW}px`;
  const s = data.sessions.find((s) => s.id === session);
  $("activity-title").textContent = session === null ? "All sessions" : s?.project ?? "Session";
  $("activity-about").textContent =
    (s ? `${s.source}, session ${session.slice(0, 8)}, ` : "") +
    (shown.length === all.length ? plural(all.length, "event") : `${shown.length.toLocaleString()} of ${plural(all.length, "event")}`);
  drawButtons();
  $("nothing").hidden = shown.length > 0;
  $("nothing").textContent = !ready && !all.length ? "Reading your logs. Events appear here as they are found."
    : $("search").value ? `Nothing here contains “${$("search").value.trim()}”.` : "No events to show.";
}

function drawButtons() {
  const known = session !== null && data.sessions.some((s) => s.id === session);
  fill($("session-buttons"), ...(known ? [...sessionButtons(session), button("report", false, () => openReport(session), "Report")] : []));
}

const colorOf = (kind) => {
  const { color } = KINDS[kindOf(kind)];
  return `var(${color === "--other" ? "--ink" : color})`;
};
/** What a line about an event shows, in the timeline and in an alert's story. */
const cells = (r) => [
  el("i"),
  el("time", { title: r?.time ?? "" }, r?.time?.slice(11) ?? ""),
  el("b", {}, r?.what ?? ""),
  el("code", {}, r?.detail ?? ""),
];

function draw() {
  if (place !== "activity") return;
  const box = $("scroll");
  const top = Math.ceil(box.scrollTop / ROW);
  const from = Math.max(0, Math.floor(box.scrollTop / ROW) - 5);
  const to = Math.min(shown.length, Math.ceil((box.scrollTop + box.clientHeight) / ROW) + 5);
  const rows = [], missing = [];
  for (let i = from; i < to; i++) {
    const [n, kind] = all[shown[i]];
    const r = cache.get(n);
    if (r === undefined) { missing.push(n); cache.set(n, null); }
    const [wire, ...rest] = cells(r);
    const date = i === top || days[i] !== days[i - 1] ? dayName(days[i]) : "";
    const row = el("div", { className: `row ${flags.get(n) ?? ""}`, id: `row-${i}`, role: "option" },
      wire, el("span", { className: "date" }, date), ...rest,
      session === null ? el("span", { className: "quiet project" }, r?.project ?? "") : null);
    row.setAttribute("aria-selected", i === chosen);
    row.setAttribute("aria-posinset", i + 1);
    row.setAttribute("aria-setsize", shown.length);
    row.style.top = `${i * ROW}px`;
    row.style.setProperty("--kind", colorOf(kind));
    row.onclick = () => choose(i);
    rows.push(row);
  }
  $("space").replaceChildren(...rows);
  if (chosen >= from && chosen < to) box.setAttribute("aria-activedescendant", `row-${chosen}`);
  else box.removeAttribute("aria-activedescendant");
  drawView();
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

// ---- The sea: every loaded event hangs below the wire, and alerts stick out of the water

const EDGE = 24;
const step = () => ($("sea").clientWidth - 2 * EDGE) / Math.max(shown.length, 1);
const across = (i, each = step()) => EDGE + (i + 0.5) * each;

function drawSea() {
  const c = $("wire"), scale = devicePixelRatio;
  const w = c.clientWidth, h = c.clientHeight, n = shown.length;
  if (!w || !h) return;
  c.width = w * scale;
  c.height = h * scale;
  const g = c.getContext("2d");
  g.scale(scale, scale);
  // light-dark() only becomes one colour in a real colour property.
  const real = (name) => { probe.style.color = `var(${name})`; return (g.fillStyle = getComputedStyle(probe).color); };
  const each = step(), wide = Math.max(1, Math.min(14, each * 0.7));
  const line = real("--line"), lanes = shown.map((i) => kindOf(all[i][1]));
  KINDS.forEach((k, lane) => {
    const y = 6 + lane * 6, color = real(k.color);
    let last = -9;
    for (let i = 0; i < n; i++) {
      const x = across(i, each);
      if (x - last < 0.7 || lanes[i] !== lane) continue;
      last = x;
      if (wide > 6) { g.fillStyle = line; g.fillRect(x - 0.5, 0, 1, y); }
      g.fillStyle = color;
      g.fillRect(x - wide / 2, y, wide, 4);
    }
  });
  real("--quiet");
  g.font = `12px ${getComputedStyle(document.body).fontFamily}`;
  let free = 0;
  for (let i = 0; i < n; i++) {
    if (days[i] === days[i - 1]) continue;
    const x = Math.max(EDGE, across(i) - wide / 2), text = dayName(days[i]);
    if (h < 50 || x < free || x + g.measureText(text).width > w - EDGE / 2) continue;
    g.fillText(text, x, h - 5);
    free = x + g.measureText(text).width + 16;
  }
  drawFins();
  drawView();
}

const fins = new Map(); // alert -> its fin, so that only a new one rises out of the water
function drawFins() {
  const at = new Map();
  shown.forEach((i, k) => { if (flags.has(all[i][0])) at.set(all[i][0], k); });
  const seen = new Set();
  for (const a of data.alerts) {
    const n = a.events.findLast((e) => at.has(e.n))?.n;
    if (n === undefined) continue;
    seen.add(a.id);
    if (!fins.has(a.id)) {
      fins.set(a.id, fin(a));
      $("fins").append(fins.get(a.id));
    }
    const f = fins.get(a.id), key = a.grouped ? a.rule : a.id;
    f.title = `${a.title}, in ${a.project}, ${when(a.last)}`;
    f.style.left = `${across(at.get(n))}px`;
    f.classList.toggle("chosen", place !== "activity" && key === chosenAlert);
    f.onclick = () => {
      if (place === "activity") return choose(at.get(n), "center");
      chosenAlert = key;
      show("alerts");
      drawAlerts();
    };
  }
  for (const [id, f] of fins) if (!seen.has(id)) { f.remove(); fins.delete(id); }
  $("fins").classList.toggle("choosing", place === "alerts" && !!$("fins").querySelector(".chosen"));
}

/** The part of the events that the list shows. */
function drawView() {
  const box = $("scroll"), v = $("view"), n = shown.length;
  v.hidden = place !== "activity" || n * ROW <= box.clientHeight;
  if (v.hidden) return;
  const width = Math.max(8, (box.clientHeight / ROW) * step());
  v.style.width = `${width}px`;
  v.style.left = `${Math.min(EDGE + (box.scrollTop / ROW) * step(), $("sea").clientWidth - EDGE - width)}px`;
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
    ...content(e),
    e.cut ? el("p", { className: "quiet" }, "Cut here, because it is very long. The log file has the rest.") : null,
    facts(e.facts),
  );
  $("event").scrollTop = 0;
  // The panel takes space from the list, so the chosen row may have to move into view.
  const box = $("scroll"), top = chosen * ROW;
  if (chosen < 0) return;
  if (top < box.scrollTop || top + ROW > box.scrollTop + box.clientHeight) box.scrollTop = top - box.clientHeight / 2;
}
/** The input of a tool call as a list of its fields. Anything else as it is. */
function content({ text, fields }) {
  if (text == null) return [el("p", { className: "quiet" }, "The log has no text for this event.")];
  if (!fields) return [el("pre", {}, text)];
  return [el("dl", { className: "fields" }, ...fields.flatMap(([k, v]) => [el("dt", {}, k), el("dd", {}, el("pre", {}, v))]))];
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
  const part = (title, ...children) => el("div", {}, el("h3", {}, title), ...children);
  const list = (items) => el("ul", {}, ...items.map((x) => el("li", {}, x)));
  const tools = s.sources;
  fill(
    $("sources"),
    el("h2", {}, "What it can see"),
    el("table", {},
      el("thead", {}, el("tr", {}, el("td"), ...tools.map((t) => el("th", { scope: "col" }, t.name)))),
      el("tbody", {},
        el("tr", {}, el("th", { scope: "row" }, "Logs on this computer"), ...tools.map((t) => el("td", {}, t.found ? "Found" : "None found"))),
        ...tools[0].facts.map(([name], i) =>
          el("tr", {}, el("th", { scope: "row" }, name), ...tools.map((t) => el("td", {}, t.found ? shortFact(t.facts[i][1]) : "")))))),
    ...tools.filter((t) => t.failed.length).map((t) => part(`Could not read, ${t.name}`, list(t.failed.slice(0, 20)))),
    el("div", { className: "two" },
      part("What it can't see", list(s.gaps)),
      part("What it warns about", list(s.rules)),
      part("When it tells you",
        el("p", {}, "New alerts also appear as a notification, as long as this window is open or minimised. It names the project, but not the command or file. Alerts that are usually normal, or that you marked as normal, stay quiet. You can turn notifications off in the settings of your system."),
        s.silent ? el("p", {}, `The last notification could not be shown: ${s.silent}`) : null),
      part("What it sends",
        el("p", {}, "Nothing. Makowire makes no connections."),
        s.windows ? el("p", {}, "This window is drawn by a part of Windows called WebView2. It sends Microsoft diagnostic data about itself, and apps can't switch that off. Your logs are not part of what Makowire gives it to send. The command line, mako, doesn't use it.") : null),
      part("Where it keeps its copy",
        el("p", {}, el("code", {}, s.stored)),
        el("p", { className: "quiet" }, "Known kinds of secrets are removed first. That doesn't catch every secret."))),
  );
}
const shortFact = (v) => (/^\d{4}-/.test(v) ? when(v) : /^\d+$/.test(v) ? Number(v).toLocaleString() : v);

// ---- Keeping up

function problem(text) {
  const notice = $("notice");
  notice.hidden = !text;
  notice.className = "problem";
  notice.textContent = text ? `Makowire has a problem: ${text}` : "";
}

let version = null, before = "", clicked = null;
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
  drawPlaces();
  drawSessions();
  drawAlerts();
  if (place === "activity") { sift(); draw(); }
  if (place === "sources") drawSources();
}

async function pulse() {
  const p = await ask("pulse");
  const was = JSON.stringify([[...running], suspended]);
  running = new Map(p.running.map((r) => [r.id, r]));
  suspended = p.suspended;
  clicked = p.open ?? clicked;
  if (was !== JSON.stringify([[...running], suspended])) {
    drawSuspended();
    drawPlaces();
    drawSessions();
    drawAlerts();
    drawButtons();
  }
  return p;
}

async function tick() {
  try {
    const p = await pulse();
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
      // The first time, files were read one after the other, so the order was not right yet.
      await (first ? load() : more());
    }
    if (clicked) {
      chosenAlert = clicked;
      clicked = null;
      $("report").close();
      show("alerts");
      drawAlerts();
      $("alert").scrollTop = 0;
    }
  } catch (e) {
    problem(e);
  }
  setTimeout(tick, 1000);
}

$("since").onchange = () => refresh().then(load).catch(problem);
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
$("wire").onpointerdown = $("wire").onpointermove = async (e) => {
  if (!e.buttons || !shown.length) return;
  const i = Math.max(0, Math.min(shown.length - 1, Math.floor((e.offsetX - EDGE) / step())));
  if (place === "activity") {
    if (e.type === "pointerdown") $("wire").setPointerCapture(e.pointerId);
    $("scroll").scrollTop = i * ROW - $("scroll").clientHeight / 2;
  } else if (e.type === "pointerdown") {
    const n = all[shown[i]][0];
    await show("activity");
    choose(shown.findIndex((k) => all[k][0] === n), "center");
  }
};
// Up and down go through the lists on the left, and show what they reach.
for (const list of [$("alert-list"), $("sessions")]) {
  list.onkeydown = (e) => {
    const move = { ArrowDown: 1, ArrowUp: -1 }[e.key];
    if (!move) return;
    e.preventDefault();
    const items = [...list.querySelectorAll("button")];
    const next = items[items.indexOf(document.activeElement) + move];
    next?.focus();
    next?.click();
  };
}
document.onkeydown = (e) => {
  if (e.key !== "f" || !(e.ctrlKey || e.metaKey) || $("report").open) return;
  e.preventDefault();
  if (place !== "activity") show("activity");
  $("search").focus();
};
new ResizeObserver(soon).observe($("scroll"));
new ResizeObserver(drawSea).observe($("sea"));
matchMedia("(prefers-color-scheme: dark)").onchange = drawSea;
document.body.append(probe);
drawKinds();
drawPlaces();
drawAlerts();
load().catch(problem);
tick();
