"use strict";
// Look editor shared by MediaGrab and ClipTune: presets, custom colours,
// corners, text size, spacing, font and motion. Loaded in <head> before the
// app paints; the saved look arrives as window.__LOOK (set by the exe).
(() => {
  const PRESETS = {
    mint: { name: "Mint", light: { ground: "#f4f4f1", surface: "#ffffff", ink: "#1b1d1e", accent: "#0d7a68", wave: "#0d7a68", waveOff: "#b9bdb7", playhead: "#d9480f", sel: "#2b7de9" },
      dark: { ground: "#17191a", surface: "#202324", ink: "#eceeeb", accent: "#3cbf9f", wave: "#3cbf9f", waveOff: "#4a5152", playhead: "#ff8a4c", sel: "#6aa8ff" } },
    ocean: { name: "Ocean", light: { ground: "#f1f5f9", surface: "#ffffff", ink: "#0f1b2a", accent: "#1d5fd1", wave: "#1d5fd1", waveOff: "#b8c3d1", playhead: "#e0471e", sel: "#14a1b8" },
      dark: { ground: "#0e1622", surface: "#152132", ink: "#e6edf6", accent: "#5b9cff", wave: "#5b9cff", waveOff: "#3a4a60", playhead: "#ff8a5c", sel: "#39c6dd" } },
    sunset: { name: "Sunset", light: { ground: "#fbf4ee", surface: "#fffdfb", ink: "#2a1a14", accent: "#c9431f", wave: "#e0602f", waveOff: "#e2cbbd", playhead: "#7a3bd1", sel: "#e8951c" },
      dark: { ground: "#1c1210", surface: "#271916", ink: "#f7e9e1", accent: "#ff7a4d", wave: "#ff8a5c", waveOff: "#5a3f36", playhead: "#ffd166", sel: "#ff5d8f" } },
    grape: { name: "Grape", light: { ground: "#f6f3fa", surface: "#ffffff", ink: "#1f1630", accent: "#6d3fd6", wave: "#6d3fd6", waveOff: "#cbc1dc", playhead: "#e0457b", sel: "#2f9fd8" },
      dark: { ground: "#15101f", surface: "#1e172c", ink: "#efe9fa", accent: "#a47dff", wave: "#a47dff", waveOff: "#43385a", playhead: "#ff6f9f", sel: "#4fc3f7" } },
    forest: { name: "Forest", light: { ground: "#f2f5ef", surface: "#fbfdf9", ink: "#18231a", accent: "#2f7d32", wave: "#3d8b40", waveOff: "#c3cfbf", playhead: "#c2571a", sel: "#7a9d2b" },
      dark: { ground: "#0f1a12", surface: "#16241a", ink: "#e4efe2", accent: "#7cc47f", wave: "#7cc47f", waveOff: "#34483a", playhead: "#f0a04b", sel: "#c5e063" } },
    neon: { name: "Neon club", dark: { ground: "#0a0a0f", surface: "#13131c", ink: "#f2f2ff", accent: "#ff2e88", wave: "#00e5ff", waveOff: "#2c2c3d", playhead: "#ffe600", sel: "#ff2e88" } },
    paper: { name: "Paper", light: { ground: "#efe9df", surface: "#faf7f1", ink: "#222018", accent: "#8a5a2b", wave: "#5b4636", waveOff: "#cfc5b4", playhead: "#b3261e", sel: "#3d6fb6" } },
    mono: { name: "Mono", light: { ground: "#f2f2f2", surface: "#ffffff", ink: "#111111", accent: "#2b2b2b", wave: "#333333", waveOff: "#c4c4c4", playhead: "#e00000", sel: "#777777" },
      dark: { ground: "#111111", surface: "#1b1b1b", ink: "#eeeeee", accent: "#dddddd", wave: "#dddddd", waveOff: "#444444", playhead: "#ff4444", sel: "#aaaaaa" } },
    contrast: { name: "High contrast", dark: { ground: "#000000", surface: "#000000", ink: "#ffffff", accent: "#ffd600", wave: "#ffd600", waveOff: "#777777", playhead: "#00e5ff", sel: "#ffffff" } },
  };
  const COLOR_LABELS = {
    ground: "Background", surface: "Panels", ink: "Text", accent: "Buttons and highlights",
    wave: "Waveform", waveOff: "Waveform (cut or trimmed)", playhead: "Playhead", sel: "Selection",
  };
  const DEFAULT = { preset: "mint", mode: "system", colors: {}, corners: "soft", size: "normal", density: "comfortable", font: "inter", motion: true };
  const ZOOM = { small: 0.9, normal: 1, large: 1.12, xlarge: 1.25 };
  const RADII = { square: [2, 3, 4], soft: [8, 12, 14], round: [12, 18, 22] };
  const FONTS = {
    inter: '"Inter", "Segoe UI", system-ui, sans-serif',
    segoe: '"Segoe UI Variable Text", "Segoe UI", system-ui, sans-serif',
    rounded: '"Segoe UI Variable Display", "Arial Rounded MT Bold", "Segoe UI", sans-serif',
    serif: 'Georgia, "Cambria", "Times New Roman", serif',
    mono: '"Cascadia Code", "Consolas", ui-monospace, monospace',
  };

  // ---------------------------------------------------------------- colour math
  const hex = (h) => {
    h = String(h || "").replace("#", "");
    if (h.length === 3) h = h.split("").map((c) => c + c).join("");
    const n = parseInt(h, 16);
    return isNaN(n) || h.length !== 6 ? [0, 0, 0] : [(n >> 16) & 255, (n >> 8) & 255, n & 255];
  };
  const toHex = (c) => "#" + c.map((v) => Math.round(Math.min(255, Math.max(0, v))).toString(16).padStart(2, "0")).join("");
  const mix = (a, b, t) => { const x = hex(a), y = hex(b); return toHex(x.map((v, i) => v + (y[i] - v) * t)); };
  const rgba = (h, a) => { const c = hex(h); return `rgba(${c[0]}, ${c[1]}, ${c[2]}, ${a})`; };
  const lum = (h) => {
    const c = hex(h).map((v) => { v /= 255; return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4); });
    return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2];
  };
  const contrast = (a, b) => { const x = lum(a), y = lum(b); return (Math.max(x, y) + 0.05) / (Math.min(x, y) + 0.05); };
  const validHex = (h) => /^#[0-9a-f]{6}$/i.test(h || "");

  const sysDark = () => matchMedia("(prefers-color-scheme: dark)").matches;
  const variant = (t) => {
    const p = PRESETS[t.preset] || PRESETS.mint;
    const want = t.mode === "light" ? "light" : t.mode === "dark" ? "dark" : (sysDark() ? "dark" : "light");
    return p[want] || p.light || p.dark;
  };
  // An app can add its own colours: {key: {label, css, from(base, dark)}}.
  let extras = {};
  const labelOf = (k) => COLOR_LABELS[k] || (extras[k] && extras[k].label) || k;
  const palette = (t) => {
    const v = variant(t);
    const base = { ...v };
    for (const k of Object.keys(COLOR_LABELS)) if (validHex(t.colors && t.colors[k])) base[k] = t.colors[k];
    const dark = lum(base.ground) < 0.2;
    for (const [k, x] of Object.entries(extras)) base[k] = validHex(t.colors && t.colors[k]) ? t.colors[k] : validHex(v[k]) ? v[k] : x.from(base, dark);
    return base;
  };

  // Every token the apps use, from the eight base colours.
  const tokens = (b, t) => {
    const dark = lum(b.ground) < 0.2;
    const hc = t.preset === "contrast";
    const bad = dark ? "#f08b77" : "#b23a26";
    const warn = dark ? "#e3b05c" : "#946112";
    const onAccent = contrast(b.accent, "#ffffff") >= contrast(b.accent, "#0b0b0b") ? "#ffffff" : "#0b0b0b";
    return {
      dark,
      v: {
        "--ground": b.ground, "--surface": b.surface, "--ink": b.ink,
        "--sunk": dark ? mix(b.surface, "#000000", 0.18) : mix(b.ground, b.ink, 0.035),
        "--muted": hc ? b.ink : mix(b.ink, b.surface, 0.4),
        "--line": hc ? mix(b.ink, b.surface, 0.45) : mix(b.ink, b.surface, dark ? 0.8 : 0.85),
        "--accent": b.accent, "--accent-hi": dark ? mix(b.accent, "#ffffff", 0.15) : mix(b.accent, "#000000", 0.15),
        "--on-accent": onAccent, "--track": mix(b.ink, b.surface, dark ? 0.84 : 0.88),
        "--bad": bad, "--bad-bg": mix(bad, b.surface, 0.86), "--warn": warn, "--warn-bg": mix(warn, b.surface, 0.86),
        "--focus": b.sel,
        "--shadow": dark ? "0 1px 2px rgba(0,0,0,.3), 0 6px 20px rgba(0,0,0,.25)" : "0 1px 2px rgba(20,30,25,.06), 0 4px 16px rgba(20,30,25,.05)",
        "--wave": b.wave, "--wave-off": b.waveOff, "--playhead": b.playhead,
        "--sel": rgba(b.sel, dark ? 0.2 : 0.16), "--sel-edge": b.sel, "--cut": rgba(bad, 0.1), "--handle": b.ink,
      },
    };
  };

  // ---------------------------------------------------------------- apply
  let look = { ...DEFAULT, ...(window.__LOOK && window.__LOOK.theme) };
  let linked = !(window.__LOOK && window.__LOOK.linked === false);
  const clean = (t) => {
    const o = { ...DEFAULT, ...t };
    if (!PRESETS[o.preset]) o.preset = DEFAULT.preset;
    if (!["system", "light", "dark"].includes(o.mode)) o.mode = "system";
    if (!RADII[o.corners]) o.corners = "soft";
    if (!ZOOM[o.size]) o.size = "normal";
    if (!["comfortable", "compact"].includes(o.density)) o.density = "comfortable";
    if (!FONTS[o.font]) o.font = "inter";
    o.motion = o.motion !== false;
    const c = {};
    // Unknown keys are kept: an app adds its own colours after this file loads.
    for (const k of Object.keys(o.colors || {}).slice(0, 48)) if (/^[a-z][a-zA-Z0-9]{0,23}$/.test(k) && validHex(o.colors[k])) c[k] = o.colors[k].toLowerCase();
    o.colors = c;
    return o;
  };
  look = clean(look);
  let resolved = null;
  const apply = () => {
    const pal = palette(look);
    const tk = tokens(pal, look);
    const root = document.documentElement;
    for (const [k, v] of Object.entries(tk.v)) root.style.setProperty(k, v);
    for (const [k, x] of Object.entries(extras)) if (x.css) root.style.setProperty(x.css, pal[k]);
    const r = RADII[look.corners];
    root.style.setProperty("--r-sm", `${r[0]}px`);
    root.style.setProperty("--r-md", `${r[1]}px`);
    root.style.setProperty("--r-lg", `${r[2]}px`);
    root.style.setProperty("--font", FONTS[look.font]);
    root.style.colorScheme = tk.dark ? "dark" : "light";
    root.dataset.theme = tk.dark ? "dark" : "light";
    root.classList.toggle("compact", look.density === "compact");
    root.classList.toggle("still", !look.motion);
    resolved = { ground: pal.ground, surface: pal.surface, ink: pal.ink, dark: tk.dark, zoom: ZOOM[look.size] };
    window.__lookPalette = pal;
    window.dispatchEvent(new CustomEvent("lookchange", { detail: resolved }));
  };
  apply();
  matchMedia("(prefers-color-scheme: dark)").addEventListener("change", () => { if (look.mode === "system") { apply(); tell(); } });

  // Tell the exe: title bar colours and zoom now, the file when it settles.
  let saveTimer = null;
  const tell = (save) => {
    if (!window.ipc) return;
    window.ipc.postMessage(JSON.stringify({ id: 0, cmd: "look_window", args: resolved }));
    if (save) {
      clearTimeout(saveTimer);
      saveTimer = setTimeout(() => window.ipc.postMessage(JSON.stringify({ id: 0, cmd: "look_set", args: { theme: look, linked, resolved } })), 250);
    }
  };
  document.addEventListener("DOMContentLoaded", () => tell(false));
  const set = (patch, save = true) => { look = clean({ ...look, ...patch }); apply(); tell(save); render(); };

  // ---------------------------------------------------------------- panel
  let panel = null;
  let app = { colors: Object.keys(COLOR_LABELS), name: "" };
  const el = (tag, attrs = {}, kids = []) => {
    const e = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (k === "text") e.textContent = v;
      else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
      else if (v !== false && v != null) e.setAttribute(k, v === true ? "" : v);
    }
    for (const c of [].concat(kids)) if (c) e.appendChild(c);
    return e;
  };
  const seg = (label, key, opts) => el("div", { class: "lk-row" }, [
    el("span", { class: "lk-label", text: label }),
    el("div", { class: "lk-seg", role: "radiogroup", "aria-label": label }, opts.map(([v, t]) => el("button", {
      type: "button", role: "radio", "aria-checked": String(look[key] === v), text: t, onclick: () => set({ [key]: v }),
    }))),
  ]);
  const render = () => {
    if (!panel || panel.hidden) return;
    const body = panel.querySelector(".lk-body");
    const scroll = body.scrollTop;
    body.replaceChildren();
    // Presets
    const grid = el("div", { class: "lk-presets" });
    for (const [id, p] of Object.entries(PRESETS)) {
      const v = (look.mode === "dark" ? p.dark : look.mode === "light" ? p.light : (sysDark() ? p.dark : p.light)) || p.light || p.dark;
      const sw = el("span", { class: "lk-sw" }, ["ground", "surface", "accent", "wave", "playhead"].map((k) => el("i", { style: `background:${v[k]}` })));
      grid.appendChild(el("button", {
        type: "button", class: "lk-preset", "aria-pressed": String(look.preset === id),
        title: p.light && p.dark ? "Light and dark" : p.dark ? "Dark only" : "Light only",
        onclick: () => set({ preset: id, colors: {} }),
      }, [sw, el("span", { text: p.name })]));
    }
    body.append(el("h4", { text: "Theme" }), grid);
    const p = PRESETS[look.preset];
    if (p.light && p.dark) body.appendChild(seg("Light or dark", "mode", [["system", "Match Windows"], ["light", "Light"], ["dark", "Dark"]]));
    // Colours
    const pal = palette(look);
    const groups = app.colorGroups || [{ title: "Colours", keys: app.colors }];
    for (const grp of groups) {
    body.appendChild(el("h4", { text: grp.title }));
    const cols = el("div", { class: "lk-colors" });
    for (const k of grp.keys) {
      const id = `lk-c-${k}`;
      const inp = el("input", { type: "color", id, value: pal[k] });
      inp.addEventListener("input", () => { look.colors = { ...look.colors, [k]: inp.value }; look = clean(look); apply(); tell(true); });
      inp.addEventListener("change", render);
      const changed = !!look.colors[k];
      cols.appendChild(el("div", { class: "lk-color" }, [
        inp, el("label", { for: id, text: labelOf(k) }),
        changed ? el("button", { type: "button", class: "lk-x", title: "Back to the theme's colour", "aria-label": `Reset ${labelOf(k)}`, text: "×", onclick: () => { const c = { ...look.colors }; delete c[k]; set({ colors: c }); } }) : null,
      ]));
    }
    body.appendChild(cols);
    }
    const ink = pal.ink, bg = pal.surface;
    if (contrast(ink, bg) < 4.5) body.appendChild(el("p", { class: "lk-warn", text: "The text colour is hard to read on the panel colour. Pick a lighter or darker one." }));
    if (Object.keys(look.colors).length) body.appendChild(el("button", { type: "button", class: "lk-link", text: "Reset all colours to the theme", onclick: () => set({ colors: {} }) }));
    // Shape and text
    body.appendChild(el("h4", { text: "Layout and text" }));
    body.appendChild(seg("Corners", "corners", [["square", "Square"], ["soft", "Soft"], ["round", "Round"]]));
    body.appendChild(seg("Text size", "size", [["small", "Small"], ["normal", "Normal"], ["large", "Large"], ["xlarge", "Largest"]]));
    body.appendChild(seg("Spacing", "density", [["comfortable", "Roomy"], ["compact", "Compact"]]));
    body.appendChild(el("div", { class: "lk-row" }, [
      el("label", { class: "lk-label", for: "lk-font", text: "Font" }),
      (() => {
        const s = el("select", { id: "lk-font", onchange: (e) => set({ font: e.target.value }) },
          [["inter", "Inter"], ["segoe", "Segoe UI"], ["rounded", "Rounded"], ["serif", "Serif"], ["mono", "Monospace"]].map(([v, t]) => el("option", { value: v, text: t })));
        s.value = look.font;
        return s;
      })(),
    ]));
    body.appendChild(el("label", { class: "lk-check" }, [
      el("input", { type: "checkbox", checked: look.motion, onchange: (e) => set({ motion: e.target.checked }) }),
      el("span", { text: "Animations" }),
    ]));
    // Sharing (MediaGrab and ClipTune only)
    body.appendChild(el("h4", { text: app.share === false ? "Share" : "Both apps" }));
    if (app.share !== false) body.appendChild(el("label", { class: "lk-check" }, [
      el("input", { type: "checkbox", checked: linked, onchange: (e) => { linked = e.target.checked; tell(true); } }),
      el("span", { text: "Use this look in MediaGrab and ClipTune" }),
    ]));
    const code = el("textarea", { class: "lk-code", rows: "3", spellcheck: "false", "aria-label": "Look code" });
    code.value = JSON.stringify(look);
    body.appendChild(el("details", {}, [
      el("summary", { text: "Look code (copy it to share, paste one to use it)" }),
      code,
      el("button", { type: "button", class: "lk-btn", text: "Use pasted code", onclick: () => {
        try { set(JSON.parse(code.value)); } catch (_) { code.classList.add("lk-bad"); }
      } }),
    ]));
    body.appendChild(el("div", { class: "lk-foot" }, [
      el("button", { type: "button", class: "lk-btn", text: "Reset everything", onclick: () => set({ ...DEFAULT }) }),
      el("button", { type: "button", class: "lk-btn lk-primary", text: "Done", onclick: close }),
    ]));
    body.scrollTop = scroll;
  };
  const close = () => { if (panel) panel.hidden = true; if (opener) opener.focus(); };
  let opener = null;
  const open = () => {
    opener = document.activeElement;
    if (!panel) {
      panel = el("aside", { class: "lk-panel", role: "dialog", "aria-label": "Look", hidden: true }, [
        el("header", { class: "lk-head" }, [
          el("h3", { text: "Look" }),
          el("button", { type: "button", class: "lk-close", "aria-label": "Close", text: "×", onclick: close }),
        ]),
        el("div", { class: "lk-body" }),
      ]);
      document.body.appendChild(panel);
      document.addEventListener("keydown", (e) => { if (e.key === "Escape" && panel && !panel.hidden) { e.stopPropagation(); close(); } }, true);
    }
    panel.hidden = false;
    render();
    panel.querySelector(".lk-preset[aria-pressed='true']")?.focus();
  };

  let restored = false;
  window.Look = {
    open, close, set, get: () => ({ ...look }), resolved: () => resolved, presets: PRESETS,
    setup: (opts) => {
      app = { ...app, ...opts };
      if (opts.presets) {
        Object.assign(PRESETS, opts.presets);
        // A saved look that uses one of the app's own presets was reset to
        // the default when this file loaded (the preset wasn't known yet).
        const want = window.__LOOK && window.__LOOK.theme && window.__LOOK.theme.preset;
        if (want && opts.presets[want] && look.preset !== want && !restored) { restored = true; look = clean({ ...look, preset: want }); apply(); }
      }
      if (opts.extra) { extras = opts.extra; look = clean(look); apply(); }
      if (opts.defaultPreset && !(window.__LOOK && window.__LOOK.theme && window.__LOOK.theme.preset)) { look = clean({ ...look, preset: opts.defaultPreset }); apply(); }
    },
    palette: () => palette(look),
    isOpen: () => !!panel && !panel.hidden,
    _tokens: (preset, mode) => tokens(palette(clean({ preset, mode })), clean({ preset })),
    _contrast: contrast,
  };
})();
