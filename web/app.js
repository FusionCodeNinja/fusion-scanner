"use strict";
// Fusion Scanner page: the scan screen (drop, progress, results), history,
// quarantine, the engines and their updates, and settings.
(() => {
  const $ = (id) => document.getElementById(id);
  const h = (tag, attrs = {}, kids = []) => {
    const e = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (k === "text") e.textContent = v;
      else if (k === "class") e.className = v;
      else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
      else if (v !== false && v != null) e.setAttribute(k, v === true ? "" : v);
    }
    for (const c of [].concat(kids)) if (c != null && c !== false) e.append(c);
    return e;
  };

  // ---------------------------------------------------------------- bridge
  const pending = new Map();
  let seq = 0;
  const call = (cmd, args = {}) => new Promise((resolve, reject) => {
    const id = ++seq;
    pending.set(id, { resolve, reject });
    window.ipc.postMessage(JSON.stringify({ id, cmd, args }));
  });
  window.fsReply = (id, ok, v) => {
    const p = pending.get(id);
    if (!p) return;
    pending.delete(id);
    ok ? p.resolve(v) : p.reject(new Error(v));
  };
  const toast = (msg, err) => {
    const t = h("div", { class: "toast" + (err ? " err" : ""), role: err ? "alert" : "status", text: msg });
    $("toasts").append(t);
    setTimeout(() => t.remove(), err ? 8000 : 4000);
  };
  const fail = (e) => toast(e && e.message ? e.message : String(e), true);
  const confirmBox = (title, text, okLabel, danger) => new Promise((res) => {
    const prev = document.activeElement;
    const done = (v) => { back.remove(); document.removeEventListener("keydown", key, true); if (prev && prev.isConnected && prev.focus) prev.focus(); res(v); };
    const ok = h("button", { type: "button", class: "btn " + (danger ? "danger" : "primary"), text: okLabel, onclick: () => done(true) });
    const cancel = h("button", { type: "button", class: "btn", text: "Cancel", onclick: () => done(false) });
    const back = h("div", { class: "dlg-back" }, h("div", { class: "dlg", role: "dialog", "aria-modal": "true", "aria-label": title, "aria-describedby": "dlgText" }, [h("h3", { text: title }), h("p", { id: "dlgText", text }), h("div", { class: "row" }, [cancel, ok])]));
    const key = (e) => {
      if (e.key === "Escape") { e.preventDefault(); e.stopPropagation(); done(false); }
      if (e.key === "Tab") { e.preventDefault(); (document.activeElement === ok ? cancel : ok).focus(); }
    };
    document.addEventListener("keydown", key, true);
    document.body.append(back);
    cancel.focus();
  });

  // ---------------------------------------------------------------- words
  const num = (n) => Number(n || 0).toLocaleString();
  const plural = (n, one, many) => `${num(n)} ${n === 1 ? one : many || one + "s"}`;
  const size = (b) => (b >= 1073741824 ? (b / 1073741824).toFixed(1) + " GB" : b >= 1048576 ? (b / 1048576).toFixed(1) + " MB" : b >= 1024 ? Math.round(b / 1024).toLocaleString() + " KB" : b + " bytes");
  const took = (s) => (s < 1 ? "under a second" : s < 90 ? `${Math.round(s)} seconds` : `${Math.round(s / 60)} minutes`);
  const when = (secs) => {
    const d = new Date(secs * 1000);
    return d.toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" }) + ", " + d.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });
  };
  const ENGINE = { clamav: "ClamAV", defender: "Microsoft Defender", yara: "YARA rules", checks: "Fusion checks" };
  const VERDICT = { threat: "Threat", suspicious: "Suspicious", error: "Not checked", clean: "Clean" };
  const daysOld = (text) => {
    const m = /(\d{1,2}) (\w{3}) (\d{4})/.exec(text || "") || /(\d{4})-(\d{2})-(\d{2})/.exec(text || "");
    if (!m) return null;
    const t = Date.parse(m[0]);
    return isNaN(t) ? null : Math.floor((Date.now() - t) / 86400000);
  };

  // ---------------------------------------------------------------- look
  // ground, surface, ink, accent, selection, then threat, suspicious, clean.
  const P = (ground, surface, ink, accent, sel, threat, suspicious, clean) => ({ ground, surface, ink, accent, sel, wave: clean, waveOff: surface, playhead: threat, threat, suspicious, clean });
  window.Look.setup({
    colors: ["ground", "surface", "ink", "accent", "sel"], share: false,
    extra: {
      threat: { label: "Threats", css: "--c-threat", from: (b, dark) => (dark ? "#ff6b5e" : "#c62f22") },
      suspicious: { label: "Suspicious files", css: "--c-susp", from: (b, dark) => (dark ? "#f0b545" : "#9a6200") },
      clean: { label: "Clean files", css: "--c-clean", from: (b, dark) => (dark ? "#4fd08a" : "#187a45") },
      side: { label: "Side bar", css: "--side-bg", from: (b) => b.surface },
    },
    presets: {
      fusion: { name: "Fusion",
        light: P("#f1f4f8", "#ffffff", "#101a26", "#0b6bcb", "#0b6bcb", "#c62f22", "#9a6200", "#187a45"),
        dark: P("#0c1118", "#131b25", "#e8eef6", "#35a7ff", "#35a7ff", "#ff6b5e", "#f0b545", "#4fd08a") },
      carbon: { name: "Carbon", dark: P("#111111", "#1a1a1a", "#f0f0f0", "#ff7a1a", "#ff7a1a", "#ff5548", "#ffc145", "#6fdc8c") },
      terminal: { name: "Terminal", dark: P("#020805", "#07140c", "#d7ffe4", "#00e05a", "#00e05a", "#ff5a4d", "#e6e000", "#00e05a") },
      crimson: { name: "Crimson", dark: P("#14090b", "#1f0e12", "#ffecee", "#ff3b5c", "#ff3b5c", "#ff5a4d", "#ffb84d", "#5fe0a0") },
      midnight: { name: "Midnight", dark: P("#070b1a", "#0e1530", "#e6ebff", "#6c8cff", "#6c8cff", "#ff7a8a", "#ffcf5c", "#5ce1b0") },
      amber: { name: "Amber", dark: P("#120d05", "#1c150a", "#fff3dc", "#ffb000", "#ffb000", "#ff6a4d", "#ffd866", "#8bd96a") },
      synthwave: { name: "Synthwave", dark: P("#120b24", "#1c1236", "#f5e9ff", "#ff3cac", "#7b2ff7", "#ff5c7a", "#f9c80e", "#2de2e6") },
      arctic: { name: "Arctic", light: P("#eef6fb", "#ffffff", "#0c2233", "#0077d9", "#00a6e0", "#c4342a", "#a06a00", "#0f8a5f") },
      slate: { name: "Slate",
        light: P("#eceff1", "#f9fafb", "#1c2227", "#37566b", "#37566b", "#b83227", "#8c5b00", "#1d7446"),
        dark: P("#15191c", "#1e2428", "#e4e9ec", "#8fb6cf", "#8fb6cf", "#f07c70", "#e3b05c", "#6cc493") },
    },
  });

  // ---------------------------------------------------------------- state
  let settings = {};
  let engines = {};
  let scan = null;       // { id, summary, files } once a scan is finished
  let live = null;       // { id, found: [] } while one runs
  let liveEng = {};      // engine -> {state, msg} during a scan
  let filter = "found";
  let shown = 500;       // how many rows of the list are drawn
  let busyAll = false;   // "Quarantine all" is working
  const open = new Set();
  const isBusy = () => !!live;

  // ---------------------------------------------------------------- pages
  const pages = ["scan", "history", "quarantine", "engines", "settings"];
  const show = (name) => {
    for (const p of pages) $("p-" + p).hidden = p !== name;
    for (const b of document.querySelectorAll(".nav-b")) { if (b.dataset.page === name) b.setAttribute("aria-current", "page"); else b.removeAttribute("aria-current"); }
    if (name === "history") loadHistory();
    if (name === "quarantine") loadQuarantine();
    if (name === "engines") drawEngines();
    if (name === "settings") drawSettings();
    $("main").scrollTop = 0;
  };
  for (const b of document.querySelectorAll(".nav-b")) b.addEventListener("click", () => show(b.dataset.page));
  $("lookBtn").addEventListener("click", () => window.Look.open());

  // ---------------------------------------------------------------- engines strip
  // What one engine is doing right now, in a line. `run` is its state inside the current scan.
  const engineLine = (key, run) => {
    const e = engines[key] || {};
    if (run && run.state === "off") return { cls: "off", text: "Switched off for this scan" };
    if (!run && !e.on) return { cls: "off", text: "Switched off" };
    if (e.installed === false) return { cls: "bad", text: key === "defender" ? "Not on this PC" : "Not installed with this app. Reinstall Fusion Scanner." };
    if (run) {
      if (run.state === "loading") return { cls: "busy", text: key === "clamav" ? "Loading its database (about half a minute the first time)" : "Getting its rules ready" };
      if (run.state === "scanning") return { cls: "busy", text: "Scanning" };
      if (run.state === "error" || run.state === "missing") return { cls: "bad", text: run.msg || "Couldn't run" };
      if (run.state === "stopped") return { cls: "warn", text: "Stopped early" };
      if (run.state === "finished" || run.state === "ready" || run.state === "ok") return { cls: run.stopped ? "warn" : "ok", text: run.stopped ? "Stopped early" : run.done ? "Finished" : "Ready" };
    }
    if (key === "clamav") {
      if (!e.ready) return { cls: "bad", text: "No virus database yet. Open Engines and update." };
      const d = daysOld(e.built);
      const base = `${num(e.signatures)} virus patterns`;
      return d != null && d > 7 ? { cls: "warn", text: `${base}. The database is ${d} days old: update it.` } : { cls: "ok", text: `${base}${e.loaded ? ", loaded" : ""}` };
    }
    if (key === "defender") {
      if (e.checking) return { cls: "busy", text: "Asking Windows" };
      if (e.unknown) return { cls: "ok", text: "Part of Windows" };
      if (!e.ready) return { cls: "bad", text: "Not running. Another antivirus may be in charge." };
      const d = daysOld(e.built);
      return d != null && d > 7 ? { cls: "warn", text: `Definitions are ${d} days old: update them.` } : { cls: "ok", text: e.built ? `Up to date as of ${e.built}` : `Definitions ${e.version || ""}` };
    }
    if (key === "yara") {
      if (!e.ready) return { cls: "bad", text: "No rules yet. Open Engines and update." };
      const d = daysOld(e.built);
      return d != null && d > 60 ? { cls: "warn", text: `${num(e.rules)} rules, ${d} days old: update them.` } : { cls: "ok", text: `${num(e.rules)} rules` };
    }
    return { cls: "ok", text: "Disguised files, signatures, risky types" };
  };
  const drawStrip = (el, runs) => {
    el.replaceChildren(...Object.keys(ENGINE).map((k) => {
      const l = engineLine(k, runs && runs[k]);
      return h("div", { class: "eng " + l.cls, "data-engine": k }, [h("b", { text: ENGINE[k] }), h("span", { text: l.text, title: l.text })]);
    }));
  };
  const drawBadges = () => {
    const stale = ["clamav", "defender", "yara"].some((k) => ["warn", "bad"].includes(engineLine(k).cls) && engines[k] && engines[k].on);
    $("eCount").hidden = !stale;
  };
  const setEngines = (e) => {
    engines = e || engines;
    drawStrip($("strip"));
    drawBadges();
    if (!$("p-engines").hidden) drawEngines();
  };

  // ---------------------------------------------------------------- scan screen
  const mode = (m) => {
    $("scanIdle").hidden = m !== "idle";
    $("scanRun").hidden = m !== "run";
    $("scanDone").hidden = m !== "done";
  };
  const started = (r) => { if (r) show("scan"); };
  $("pickFiles").addEventListener("click", () => call("scan_files").then(started).catch(fail));
  $("pickFolder").addEventListener("click", () => call("scan_folder").then(started).catch(fail));
  $("stopBtn").addEventListener("click", () => { $("stopBtn").disabled = true; $("runTitle").textContent = "Stopping"; call("stop").catch((e) => { $("stopBtn").disabled = false; fail(e); }); });
  $("newBtn").addEventListener("click", () => { mode("idle"); });
  $("againBtn").addEventListener("click", () => call("rescan").catch(fail));
  const PLACE = { downloads: "Scan Downloads", desktop: "Scan Desktop", documents: "Scan Documents" };

  const why = (f) => {
    if (f.state === "quarantined") return "In quarantine";
    if (f.state === "deleted") return "Deleted";
    if (f.hits.length) return f.hits.map((x) => x.name).join(", ");
    const s = f.notes.find((n) => n.suspicious);
    if (s) return s.text;
    if (f.errors.length) return f.errors[0];
    return f.kind || "";
  };

  // `sid` is the scan the button was drawn for: a file id means nothing in another scan.
  const acting = new Set();
  const act = (cmd, sid, f, done) => {
    if (!scan || scan.id !== sid) { toast("That scan is no longer on screen. Nothing was changed.", true); return; }
    const key = sid + ":" + f.id;
    if (acting.has(key) || busyAll) return;
    acting.add(key);
    call(cmd, { scan: sid, id: f.id, path: f.path }).then((nf) => {
      if (!scan || scan.id !== sid) return;
      const i = scan.files.findIndex((x) => x.id === nf.id);
      if (i >= 0) scan.files[i] = nf;
      drawDone();
      toast(done);
      refreshQuarantineCount();
    }).catch(fail).finally(() => acting.delete(key));
  };

  const fileItem = (f, actions) => {
    const gone = !!f.state;
    const sid = scan ? scan.id : 0;
    const head = h("button", { type: "button", class: "item-head", "aria-expanded": String(open.has(f.path)) }, [
      h("span", { class: "tag", text: VERDICT[f.verdict] }),
      h("span", { class: "item-name" }, [h("b", { text: f.name }), h("span", { text: f.path, title: f.path })]),
      h("span", { class: "item-why", text: why(f), title: why(f) }),
    ]);
    const item = h("div", { class: `item ${f.verdict}${gone ? " gone" : ""}`, "data-name": f.name, "data-path": f.path, "data-verdict": f.verdict }, head);
    const body = () => {
      const byEngine = !scan ? f.hits.map((x) => [x.engine, "h-threat", x.name]) : Object.keys(ENGINE).map((k) => {
        const run = scan && scan.summary.engines[k];
        const hits = f.hits.filter((x) => x.engine === k);
        if (k === "checks") {
          const sus = f.notes.filter((n) => n.suspicious).length;
          if (run && run.state === "off") return [k, "", "Switched off"];
          return [k, sus ? "h-susp" : "h-clean", sus ? plural(sus, "warning") : "Nothing odd"];
        }
        if (hits.length) return [k, hits.some((x) => x.strong !== false) ? "h-threat" : "h-susp", hits.map((x) => x.name).join(", ")];
        if (!run || run.state === "off") return [k, "", "Switched off"];
        if (run.state === "stopped") return [k, "", "Not finished (the scan was stopped)"];
        if (run.state !== "ok") return [k, "", "Didn't run: " + (run.msg || "not available")];
        if ((f.skipped || []).includes(k)) return [k, "", "Didn't check this file (too big for it)"];
        if (f.errors.some((e) => e.startsWith(k === "clamav" ? "ClamAV" : k === "yara" ? "YARA" : "\u0000"))) return [k, "", "Couldn't check this file"];
        if (!f.sha256 && k !== "defender") return [k, "", "Couldn't read this file"];
        if (scan.summary.stopped && (k === "defender" || k === "yara")) return [k, "", "Not finished (the scan was stopped)"];
        return [k, "h-clean", "Clean"];
      });
      const kids = [
        h("dl", { class: "kv" }, [
          h("dt", { text: "Location" }), h("dd", { class: "mono small", text: f.path }),
          h("dt", { text: "Size" }), h("dd", { text: size(f.size) + (f.kind ? `, ${f.kind.toLowerCase()}` : "") }),
          h("dt", { text: "SHA-256" }), h("dd", { class: "mono small", text: f.sha256 || "Not read" }),
        ]),
        h("div", { class: "hits" }, byEngine.map(([k, cls, text]) => h("div", {}, [h("span", { class: "muted", text: ENGINE[k] }), h("span", { class: cls, text })]))),
      ];
      const notes = [...f.notes.map((n) => h("li", { class: n.suspicious ? "sus" : "", text: n.text })), ...f.errors.map((e) => h("li", { class: "err", text: e }))];
      if (notes.length) kids.push(h("ul", { class: "notes" }, notes));
      if (actions && !gone) {
        kids.push(h("div", { class: "row" }, [
          h("button", { type: "button", class: "btn sm" + (f.verdict === "clean" ? "" : " danger"), text: "Quarantine", title: "Lock the file away where it can't run. It can be put back.", onclick: () => act("quarantine", sid, f, `${f.name} is in quarantine.`) }),
          f.verdict === "clean" ? null : h("button", { type: "button", class: "btn sm", text: "Delete for good", onclick: async () => { if (await confirmBox("Delete this file for good?", `${f.path}\n\nIt does not go to the Recycle Bin. Quarantine is the safer choice.`, "Delete", true)) act("delete", sid, f, `${f.name} was deleted.`); } }),
          h("button", { type: "button", class: "btn sm", text: "Show in folder", onclick: () => call("show", { scan: sid, id: f.id }).catch(fail) }),
          f.sha256 ? h("button", { type: "button", class: "btn sm", text: "Copy SHA-256", onclick: () => navigator.clipboard.writeText(f.sha256).then(() => toast("Copied."), () => toast("Couldn't copy.", true)) }) : null,
        ]));
      } else if (gone) {
        kids.push(h("p", { class: "muted small", text: f.state === "quarantined" ? "This file is in quarantine. Put it back from the Quarantine page." : "This file was deleted." }));
      }
      return h("div", { class: "item-body" }, kids);
    };
    if (open.has(f.path)) item.append(body());
    head.addEventListener("click", () => {
      const b = item.querySelector(".item-body");
      if (b) { b.remove(); open.delete(f.path); } else { item.append(body()); open.add(f.path); }
      head.setAttribute("aria-expanded", String(open.has(f.path)));
    });
    return item;
  };

  // One verdict for a finished scan, used by the banner and by History.
  // Green only when a virus engine ran to the end on every file.
  const verdictOf = (s) => {
    const ran = Object.keys(ENGINE).filter((k) => s.engines && s.engines[k] && s.engines[k].state === "ok");
    const failed = ["clamav", "defender", "yara"].filter((k) => s.engines && s.engines[k] && (s.engines[k].state === "error" || s.engines[k].state === "missing"));
    const early = s.stopped ? " (scan stopped early)" : "";
    let cls, title, short;
    if (s.threats) { cls = "threat"; title = `${plural(s.threats, "threat")} found${early}`; short = `${plural(s.threats, "threat")}, ${num(s.suspicious)} suspicious`; }
    else if (s.suspicious) { cls = "suspicious"; title = `${plural(s.suspicious, "suspicious file")}${early}`; short = `${num(s.suspicious)} suspicious`; }
    else if (s.stopped) { cls = "partial"; title = "Stopped before the end"; short = "Stopped early"; }
    else if (s.engines && !ran.some((k) => k !== "checks")) { cls = "partial"; title = "No antivirus ran"; short = "No antivirus ran"; }
    else if (failed.length || s.errors || s.skipped || s.closed) { cls = "partial"; title = "No threats found, but not everything was checked"; short = "Not all checked"; }
    else if (!s.files) { cls = "partial"; title = "Nothing to scan"; short = "No files"; }
    else { cls = "clean"; title = "No threats found"; short = "No threats"; }
    return { cls, title, short, ran, failed };
  };

  const drawDone = () => {
    const s = scan.summary;
    const found = s.threats + s.suspicious;
    const v = verdictOf(s);
    let { cls, title } = v;
    const threats = scan.files.filter((f) => f.verdict === "threat");
    const todo = threats.filter((f) => !f.state);
    if (threats.length && !todo.length && !s.stopped) {
      const q = threats.every((f) => f.state === "quarantined");
      cls = s.suspicious ? "suspicious" : "partial";
      title = threats.length === 1 ? (q ? "The threat is in quarantine" : "The threat was dealt with") : (q ? `All ${num(threats.length)} threats are in quarantine` : `All ${num(threats.length)} threats were dealt with`);
    } else if (threats.length && todo.length < threats.length) {
      title = `${num(todo.length)} of ${plural(threats.length, "threat")} still to deal with`;
    }
    $("banner").className = "banner " + cls;
    $("banTitle").textContent = title;
    const by = v.ran.length ? "Checked by " + v.ran.map((k) => ENGINE[k]).join(", ") + "." : (Object.keys(ENGINE).every((k) => s.engines[k] && s.engines[k].state === "off") ? "Every engine is switched off. Open Settings to switch them on." : "No engine could start. Open Engines to see why.");
    $("banText").textContent = `${plural(s.files, "file")}${s.stopped ? ` of ${num(s.total)}` : ""}, ${size(s.bytes)}, in ${took(s.seconds)}. ${by}${v.failed.length ? " " + v.failed.map((k) => ENGINE[k]).join(" and ") + " didn't run." : ""}${s.errors ? ` ${plural(s.errors, "file")} couldn't be checked.` : ""}${s.skipped ? ` ${plural(s.skipped, "file was", "files were")} too big for some engines.` : ""}${s.closed ? ` Windows kept ${plural(s.closed, "folder")} closed to the app.` : ""}${s.cloud ? ` ${plural(s.cloud, "file")} only in the cloud (OneDrive) ${s.cloud === 1 ? "was" : "were"} left alone.` : ""}`;
    $("quarAll").hidden = todo.length < 2;
    $("quarAll").disabled = busyAll;
    const runs = {};
    for (const k of Object.keys(ENGINE)) { const ok = s.engines[k] && s.engines[k].state === "ok"; runs[k] = { ...s.engines[k], done: ok, stopped: ok && s.stopped && k !== "checks" }; }
    drawStrip($("doneStrip"), runs);

    const focusKey = (() => { const a = document.activeElement; const it = a && a.closest ? a.closest("#doneList .item") : null; return it ? it.dataset.path : a && a.dataset && a.dataset.filter ? "filter:" + a.dataset.filter : null; })();
    const counts = { found: scan.files.filter((f) => f.verdict === "threat" || f.verdict === "suspicious").length, error: scan.files.filter((f) => f.verdict === "error").length, clean: scan.files.filter((f) => f.verdict === "clean").length };
    if (!counts[filter]) filter = counts.found ? "found" : counts.error ? "error" : "clean";
    const tabs = [["found", "Found"], ["error", "Not checked"], ["clean", s.listedAll ? "Clean" : "Clean, with notes"]].filter(([k]) => counts[k]);
    $("filters").hidden = tabs.length < 2;
    $("filters").replaceChildren(...tabs.map(([k, label]) => h("button", { type: "button", class: "btn sm", "aria-pressed": String(filter === k), "data-filter": k, text: `${label} (${num(counts[k])})`, onclick: () => { filter = k; shown = 500; drawDone(); } })));
    const list = scan.files.filter((f) => (filter === "found" ? f.verdict === "threat" || f.verdict === "suspicious" : f.verdict === filter));
    const rows = list.length ? list.slice(0, shown).map((f) => fileItem(f, true)) : [h("div", { class: "empty", text: found ? "" : "Nothing here needs your attention." })];
    if (list.length > shown) rows.push(h("button", { type: "button", class: "btn sm more", text: `Show 500 more (${num(list.length - shown)} left)`, onclick: () => { shown += 500; drawDone(); } }));
    $("doneList").replaceChildren(...rows);
    const cut = s.kept > s.listed ? `The first ${num(s.listed)} of ${num(s.kept)} results are listed, threats first. ` : "";
    $("doneNote").textContent = cut + (!s.listedAll && filter !== "found" ? "With this many files, the clean ones aren't listed one by one." : "");
    if (focusKey) {
      const el = focusKey.startsWith("filter:") ? $("filters").querySelector(`[data-filter="${focusKey.slice(7)}"]`) : [...$("doneList").querySelectorAll(".item")].find((i) => i.dataset.path === focusKey);
      const t = el && (el.matches("button") ? el : el.querySelector(".item-head"));
      if (t) t.focus({ preventScroll: true });
    }
  };
  $("quarAll").addEventListener("click", async () => {
    if (busyAll || !scan) return;
    const cur = scan;
    const todo = cur.files.filter((f) => f.verdict === "threat" && !f.state);
    if (!(await confirmBox(`Quarantine ${plural(todo.length, "threat")}?`, "Each file is locked away where it can't run. You can put any of them back from the Quarantine page.", "Quarantine all", true))) return;
    if (scan !== cur || busyAll) return;
    busyAll = true;
    $("quarAll").disabled = true;
    let ok = 0, bad = 0;
    try {
      for (const f of todo) {
        if (scan !== cur) break;
        try {
          const nf = await call("quarantine", { scan: cur.id, id: f.id, path: f.path });
          const i = cur.files.findIndex((x) => x.id === nf.id);
          if (i >= 0) cur.files[i] = nf;
          ok++;
        } catch (e) { bad++; if (bad <= 3) fail(e); }
      }
    } finally {
      busyAll = false;
      if (scan === cur) drawDone();
      refreshQuarantineCount();
    }
    if (ok) toast(`${plural(ok, "file")} moved to quarantine.${bad ? ` ${plural(bad, "file")} couldn't be moved.` : ""}`, !!bad);
    else toast("No file could be moved to quarantine.", true);
  });

  // ---------------------------------------------------------------- events from the app
  const drawFound = () => {
    const e = live.last || { threats: 0, suspicious: 0 };
    const side = live.side.size;
    const parts = [];
    if (e.threats || e.suspicious) parts.push(`${plural(e.threats, "threat")}, ${num(e.suspicious)} suspicious`);
    if (side) parts.push(`${plural(side, "file")} flagged by Defender or YARA`);
    $("runFound").textContent = parts.length ? parts.join(". ") : "Nothing found so far";
    $("runFound").className = e.threats || side ? "hit" : "";
  };
  window.fsEvent = (e) => {
    if (e.t === "start") {
      live = { id: e.id, found: [], total: 0, more: 0, side: new Set() };
      shown = 500;
      liveEng = {};
      scan = null;
      open.clear();
      filter = "found";
      mode("run");
      show("scan");
      $("stopBtn").disabled = false;
      $("runTitle").textContent = "Scanning " + (e.roots.length === 1 ? e.roots[0] : plural(e.roots.length, "item"));
      $("runTitle").title = e.roots.join("\n");
      $("bar").removeAttribute("aria-valuenow");
      drawEngines();
      $("bar").classList.add("wait");
      $("barFill").style.width = "0";
      $("runCount").textContent = "Counting the files";
      $("runFound").textContent = "";
      $("runFound").className = "";
      $("runFile").textContent = "";
      $("liveList").replaceChildren();
      drawStrip($("runStrip"), liveEng);
    } else if (e.t === "count" && live) {
      live.total = e.total;
      if (!e.final) $("runCount").textContent = `Counting the files: ${num(e.total)}`;
      else $("runCount").textContent = `0 of ${num(e.total)} files`;
    } else if (e.t === "engine") {
      liveEng[e.engine] = { state: e.state, msg: e.msg };
      if (live) drawStrip($("runStrip"), liveEng);
      if (e.engine === "clamav" && (e.state === "ready" || e.state === "error")) call("engines").then(setEngines).catch(() => {});
    } else if (e.t === "progress" && live && (e.id === live.id || live.resumed)) {
      $("bar").classList.remove("wait");
      $("barFill").style.width = (e.total ? (e.done / e.total) * 100 : 100) + "%";
      $("bar").setAttribute("aria-valuenow", String(e.total ? Math.round((e.done / e.total) * 100) : 100));
      $("runCount").textContent = `${num(e.done)} of ${num(e.total)} files`;
      live.last = e;
      drawFound();
      $("runFile").textContent = e.file;
    } else if (e.t === "found" && live && e.id === live.id) {
      if (e.file && live.found.length < 200) { live.found.push(e.file); $("liveList").append(fileItem(e.file, false)); }
      else { live.more++; $("liveMore").textContent = `And ${num(live.more)} more, shown when the scan ends.`; }
    } else if (e.t === "hit" && live) {
      live.side.add(e.file);
      drawFound();
    } else if (e.t === "waiting" && live) {
      $("bar").classList.add("wait");
      $("bar").removeAttribute("aria-valuenow");
      const w = ["defender", "yara"].filter((k) => liveEng[k] && (liveEng[k].state === "scanning" || liveEng[k].state === "loading")).map((k) => ENGINE[k]);
      $("runFile").textContent = w.length ? "Waiting for " + w.join(" and ") + " to finish" : "Finishing up";
    } else if (e.t === "done") {
      live = null;
      $("liveMore").textContent = "";
      scan = { id: e.id, summary: e.summary, files: e.files };
      engines = e.engines || engines;
      setEngines(engines);
      mode("done");
      drawDone();
      drawEngines();
    } else if (e.t === "failed") {
      live = null;
      mode("idle");
      toast(e.msg, true);
      drawEngines();
    } else if (e.t === "engines") {
      setEngines(e.engines);
    } else if (e.t === "update_start") {
      updating.add(e.what);
      log(`\n== ${ENGINE[e.what]} ==`);
      drawEngines();
    } else if (e.t === "update") {
      log(e.line);
    } else if (e.t === "update_done") {
      updating.delete(e.what);
      log((e.ok ? "Done: " : "Failed: ") + e.msg);
      toast(e.msg, !e.ok);
      drawEngines();
    }
  };

  // ---------------------------------------------------------------- dropped files
  let dragDepth = 0;
  const hasFiles = (e) => e.dataTransfer && [...e.dataTransfer.types].includes("Files");
  window.addEventListener("dragenter", (e) => { if (hasFiles(e)) { e.preventDefault(); dragDepth++; $("dropveil").hidden = false; } });
  window.addEventListener("dragover", (e) => { if (hasFiles(e)) { e.preventDefault(); e.dataTransfer.dropEffect = "copy"; } });
  window.addEventListener("dragleave", (e) => { if (hasFiles(e) && --dragDepth <= 0) { dragDepth = 0; $("dropveil").hidden = true; } });
  const dropAcked = new Set();
  window.fsDropAck = (id) => dropAcked.add(id);
  window.addEventListener("drop", (e) => {
    if (!hasFiles(e)) return;
    e.preventDefault();
    dragDepth = 0;
    $("dropveil").hidden = true;
    const files = [...e.dataTransfer.files];
    if (!files.length) return;
    if (document.querySelector(".dlg-back")) { toast("Answer the question on screen first, then drop the files again.", true); return; }
    const wv = window.chrome && window.chrome.webview;
    if (!wv || !wv.postMessageWithAdditionalObjects) { toast("Dropping files needs a newer Microsoft Edge WebView2. Use Choose files instead.", true); return; }
    const id = ++seq;
    const done = new Promise((resolve, reject) => pending.set(id, { resolve, reject }));
    // WebView2 now and then loses a message carrying files, so it is sent
    // again until the app answers; the app acts on each drop only once.
    let tries = 0;
    const send = () => {
      if (!pending.has(id) || dropAcked.has(id)) return;
      if (tries++ >= 5) { pending.delete(id); toast("The dropped files couldn't be read. Try dropping them again.", true); return; }
      try { wv.postMessageWithAdditionalObjects(JSON.stringify({ fsDrop: id }), files); } catch (err) { /* tried again below */ }
      setTimeout(send, 1200);
    };
    send();
    done.then(started).catch(fail);
  });

  // ---------------------------------------------------------------- history
  const loadHistory = () => call("history").then((list) => {
    $("histClear").disabled = !list.length;
    $("histList").replaceChildren(...(list.length ? list.map((s) => {
      const v = verdictOf(s);
      const cls = v.cls === "partial" ? "error" : v.cls;
      const what = s.roots.length === 1 ? s.roots[0] : `${s.roots[0]} and ${plural(s.roots.length - 1, "other")}`;
      const result = v.short;
      const item = h("div", { class: "item hist " + cls });
      const head = h("button", { type: "button", class: "item-head", "aria-expanded": "false" }, [
        h("span", { class: "tag", text: result }),
        h("span", { class: "item-name" }, [h("b", { text: what, title: what }), h("span", { text: `${when(s.when)}, ${plural(s.files, "file")}, ${took(s.seconds)}` })]),
        h("span", { class: "item-why", text: s.findings.length ? "Show what was found" : "" }),
      ]);
      item.append(head);
      head.addEventListener("click", () => {
        const b = item.querySelector(".item-body");
        if (b) { b.remove(); head.setAttribute("aria-expanded", "false"); return; }
        head.setAttribute("aria-expanded", "true");
        item.append(h("div", { class: "item-body" }, s.findings.length ? [h("ul", { class: "notes" }, s.findings.map((f) => h("li", { class: f.verdict === "suspicious" ? "sus" : "", text: `${VERDICT[f.verdict]}: ${f.path}${f.hits.length ? " (" + f.hits.map((x) => `${ENGINE[x.engine]}: ${x.name}`).join(", ") + ")" : f.notes.filter((n) => n.suspicious).map((n) => " (" + n.text + ")").join("")}` })))] : [h("p", { class: "muted small", text: "Nothing was found in this scan." })]));
      });
      return item;
    }) : [h("div", { class: "empty", text: "No scans yet." })]));
  }).catch(fail);
  $("histClear").addEventListener("click", async () => {
    if (await confirmBox("Clear the scan history?", "Only the list of past scans is removed. Quarantined files stay where they are.", "Clear", true)) call("history_clear").then(loadHistory).catch(fail);
  });

  // ---------------------------------------------------------------- quarantine
  const drawQuarantine = (list) => {
    $("qCount").hidden = !list.length;
    $("qCount").textContent = String(list.length);
    $("quarList").replaceChildren(...(list.length ? list.map((q) => h("div", { class: "item threat" }, h("div", { class: "qrow", "data-name": q.name }, [
      h("span", { class: "item-name" }, [h("b", { text: q.name }), h("span", { text: `${(q.why.join(", ") || "Quarantined by you").replace(/\.+$/, "")}. From ${q.from}, ${when(q.when)}, ${size(q.size)}`, title: q.from })]),
      h("div", { class: "row" }, [
        h("button", { type: "button", class: "btn sm", text: "Put back", onclick: async () => { if (await confirmBox("Put this file back?", `${q.name} goes back to ${q.from}. Only do this if you are sure it is safe.`, "Put back", true)) call("quarantine_restore", { id: q.id }).then((r) => { drawQuarantine(r.list); toast("Put back as " + r.to); }).catch(fail); } }),
        h("button", { type: "button", class: "btn sm danger", text: "Delete for good", onclick: async () => { if (await confirmBox("Delete this file for good?", `${q.name} is removed from quarantine and can't be brought back.`, "Delete", true)) call("quarantine_delete", { id: q.id }).then((l) => { drawQuarantine(l); toast("Deleted."); }).catch(fail); } }),
      ]),
    ]))) : [h("div", { class: "empty", text: "Quarantine is empty." })]));
  };
  const loadQuarantine = () => call("quarantine_list").then(drawQuarantine).catch(fail);
  const refreshQuarantineCount = () => call("quarantine_list").then((l) => { $("qCount").hidden = !l.length; $("qCount").textContent = String(l.length); if (!$("p-quarantine").hidden) drawQuarantine(l); }).catch(() => {});
  $("quarFolder").addEventListener("click", () => call("quarantine_folder").catch(fail));

  // ---------------------------------------------------------------- engines page
  const updating = new Set();
  let logged = false;
  const log = (line) => {
    const el = $("updLog");
    if (!logged) { el.textContent = ""; logged = true; }
    const lines = (el.textContent + line + "\n").split("\n");
    el.textContent = lines.length > 501 ? lines.slice(-501).join("\n") : lines.join("\n");
    el.scrollTop = el.scrollHeight;
  };
  const ABOUT = {
    clamav: "The open-source antivirus engine from Cisco Talos. It knows millions of viruses, trojans and worms by their signatures and looks inside archives and documents.",
    defender: "The antivirus built into Windows. Fusion Scanner asks it for a second opinion on the same files. It is updated by Windows Update as well.",
    yara: "Pattern rules written by malware researchers, from the YARA Forge core set. Good at spotting malware families and hacking tools that signatures miss.",
    checks: "Fusion Scanner's own checks: programs disguised as documents, double extensions, hidden characters in names, broken signatures and files that run commands.",
  };
  const drawEngines = () => {
    $("engineCards").replaceChildren(...Object.keys(ENGINE).map((k) => {
      const e = engines[k] || {};
      const l = engineLine(k);
      const facts = [];
      if (k === "clamav" && e.parts) for (const p of e.parts) facts.push(`${p.name}: version ${p.version}, ${p.built.replace(/ \d\d-\d\d .*/, "")}`);
      if (k === "clamav") facts.push(e.loaded ? "Loaded in memory, ready to scan at once" : "Not loaded yet. The first scan will start slowly");
      if (k === "defender" && e.version) facts.push(`Definitions ${e.version}, ${e.built}`, `Real-time protection is ${e.realtime ? "on" : "off"}`);
      if (k === "yara" && e.ready) facts.push(`${e.name || "rules"} set, made ${e.built || "unknown"}`);
      const busy = updating.has(k);
      const canUpdate = k !== "checks" && e.installed !== false;
      return h("div", { class: "card " + l.cls, "data-engine": k }, [
        h("h3", { text: ENGINE[k] }),
        h("p", { class: "state", text: busy ? "Updating" : l.text }),
        h("p", { class: "muted", text: ABOUT[k] }),
        facts.length ? h("p", { class: "muted small", text: facts.join(". ") + "." }) : null,
        h("div", { class: "row" }, [
          canUpdate ? h("button", { type: "button", class: "btn sm", text: busy ? "Updating" : "Update", disabled: busy || updating.size > 0 || isBusy(), title: isBusy() ? "Wait for the scan to finish" : null, onclick: (ev) => { ev.currentTarget.disabled = true; call("update", { what: k }).catch((e) => { fail(e); drawEngines(); }); } }) : null,
          k === "clamav" && e.loaded ? h("button", { type: "button", class: "btn sm", text: "Free up memory", disabled: isBusy(), onclick: () => call("unload").then(setEngines).catch(fail) }) : null,
        ]),
      ]);
    }));
    $("updateAll").disabled = updating.size > 0 || isBusy();
    $("importBtn").disabled = updating.size > 0 || isBusy();
  };
  $("updateAll").addEventListener("click", () => { $("updateAll").disabled = true; call("update", { what: "all" }).catch((e) => { fail(e); drawEngines(); }); });
  $("importBtn").addEventListener("click", () => call("import_db").then((r) => { if (!r) return; for (const d of r.done) log("Imported " + d); setEngines(r.engines); toast(`Imported ${plural(r.done.length, "file")}.`); }).catch(fail));

  // ---------------------------------------------------------------- settings
  const SETTINGS = [
    ["clamav", "Scan with ClamAV", "The main engine. Leave it on."],
    ["defender", "Scan with Microsoft Defender", "A second opinion from the antivirus built into Windows."],
    ["yara", "Scan with YARA rules", "Researchers' pattern rules for malware families and hacking tools."],
    ["checks", "Run Fusion checks", "Disguised programs, double extensions, broken signatures."],
    ["keepLoaded", "Keep ClamAV loaded between scans", "Scans start at once, at the cost of about 1 GB of memory while the app is open. Off: each scan waits about half a minute for the database to load."],
    ["pua", "Also flag unwanted programs", "ClamAV also reports adware, toolbars and remote-control tools. Expect more warnings about programs that are a nuisance but not malware."],
  ];
  const saveSetting = (patch) => call("settings_set", patch).then((r) => { settings = r.settings; setEngines(r.engines); }).catch((e) => { fail(e); drawSettings(); });
  const drawSettings = () => {
    const rows = SETTINGS.map(([k, title, text]) => {
      const box = h("input", { type: "checkbox", id: "set-" + k, checked: !!settings[k] });
      box.checked = !!settings[k];
      box.addEventListener("change", () => saveSetting({ [k]: box.checked }));
      return h("div", { class: "set" }, [h("label", { for: "set-" + k }, [h("b", { text: title }), h("small", { text })]), box]);
    });
    const sel = h("select", { id: "set-maxMb", "aria-label": "Largest file ClamAV opens" }, [100, 250, 500, 1000, 2000].map((n) => h("option", { value: String(n), text: n >= 1000 ? `${n / 1000} GB` : `${n} MB` })));
    if (![100, 250, 500, 1000, 2000].includes(settings.maxMb)) sel.append(h("option", { value: String(settings.maxMb), text: `${settings.maxMb} MB` }));
    sel.value = String(settings.maxMb);
    sel.addEventListener("change", () => saveSetting({ maxMb: Number(sel.value) }));
    rows.push(h("div", { class: "set" }, [h("label", { for: "set-maxMb" }, [h("b", { text: "Largest file ClamAV opens" }), h("small", { text: "Bigger files are skipped by ClamAV and still checked by the other engines." })]), sel]));
    $("settings").replaceChildren(...rows);
  };
  $("dataFolder").addEventListener("click", () => call("data_folder").catch(fail));

  // ---------------------------------------------------------------- keys and start
  document.addEventListener("keydown", (e) => {
    if (document.querySelector(".dlg-back") || (window.Look.isOpen && window.Look.isOpen())) return;
    if (e.ctrlKey && e.key.toLowerCase() === "o") { e.preventDefault(); if (!live) (e.shiftKey ? $("pickFolder") : $("pickFiles")).click(); }
  });

  call("init").then((r) => {
    settings = r.settings;
    $("ver").textContent = "Version " + r.version;
    $("about").textContent = `Fusion Scanner ${r.version}. Made by LinderFusion Tech. ClamAV is from Cisco Talos (GPL 2), YARA from VirusTotal (BSD), the rules from YARA Forge; their licences are in the engines folder. Fusion Scanner never uploads your files.`;
    $("places").replaceChildren(...r.places.map((p) => h("button", { type: "button", class: "btn", text: PLACE[p], "data-place": p, onclick: () => call("scan_place", { place: p }).then(started).catch(fail) })));
    setEngines(r.engines);
    show("scan");
    if (r.scanning) {
      // The page was reloaded while a scan runs: show it so it can be stopped.
      live = { id: 0, found: [], total: 0, more: 0, side: new Set(), resumed: true };
      mode("run");
      $("runTitle").textContent = "Scanning";
      $("bar").classList.add("wait");
      $("runCount").textContent = "A scan is running";
    } else mode("idle");
    refreshQuarantineCount();
  }).catch(fail);
})();
