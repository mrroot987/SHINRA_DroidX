const state = {
  pickerApps: { scan: [], pull: [] },
  selectedPicker: { scan: new Set(), pull: new Set() },
  stagedToken: null,
  uploadResolver: null,
  consoleLines: 0,
  lastCounts: { keys: 0, devices: 0, mal: 0, sus: 0, reports: 0, history: 0 },
  reportsCache: [],
  historyCache: [],
};

const REDUCED_MOTION =
  typeof window !== "undefined" &&
  window.matchMedia &&
  window.matchMedia("(prefers-reduced-motion: reduce)").matches;

function esc(s) {
  return String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function fmtSize(n) {
  if (n == null) return "-";
  let v = Number(n);
  for (const u of ["B", "KB", "MB", "GB"]) {
    if (v < 1024 || u === "GB") return u === "B" ? `${v} B` : `${v.toFixed(1)} ${u}`;
    v /= 1024;
  }
  return `${v.toFixed(1)} GB`;
}

function badge(v) {
  const s = String(v || "unscanned").toLowerCase();
  return `<span class="badge b-${esc(s)}">${esc(s)}</span>`;
}

function pixelEmptyState(title, subtitle) {
  return `
    <div class="empty-state">
      <svg width="44" height="36" viewBox="0 0 22 18" fill="none" class="pixel-art" aria-hidden="true">
        <rect x="4" y="2" width="14" height="2" fill="#182437"/>
        <rect x="2" y="4" width="2" height="10" fill="#182437"/>
        <rect x="18" y="4" width="2" height="10" fill="#182437"/>
        <rect x="4" y="14" width="14" height="2" fill="#182437"/>
        <rect x="6" y="6" width="10" height="2" fill="#FF2E4C" opacity="0.55"/>
        <rect x="6" y="10" width="6" height="2" fill="#68778C" opacity="0.5"/>
      </svg>
      <div>${esc(title)}</div>
      <small>${esc(subtitle)}</small>
    </div>
  `;
}

function skeletonRows(cols, count = 4) {
  return Array.from({ length: count }, () =>
    `<tr>${Array.from({ length: cols }, () => `<td><div class="skeleton"></div></td>`).join("")}</tr>`
  ).join("");
}

function animateCount(el, fromVal, toVal, duration = 420) {
  if (!el) return;
  const start = Number(fromVal) || 0;
  const end = Number(toVal) || 0;
  if (REDUCED_MOTION || start === end) {
    el.textContent = String(end);
    return;
  }
  const t0 = performance.now();
  function frame(now) {
    const p = Math.min(1, (now - t0) / duration);
    const eased = 1 - Math.pow(1 - p, 3);
    el.textContent = String(Math.round(start + (end - start) * eased));
    if (p < 1) requestAnimationFrame(frame);
  }
  requestAnimationFrame(frame);
}

function animateHashReveal(el, realHash) {
  if (!el || !realHash) return;
  if (REDUCED_MOTION) {
    el.textContent = realHash;
    return;
  }
  const hex = "0123456789abcdef";
  const len = realHash.length;
  const t0 = performance.now();
  const dur = 480;
  function tick(now) {
    const p = Math.min(1, (now - t0) / dur);
    const revealed = Math.floor(p * len);
    let out = realHash.slice(0, revealed);
    for (let i = revealed; i < len; i++) {
      out += hex[(Math.random() * 16) | 0];
    }
    el.textContent = out;
    if (p < 1) requestAnimationFrame(tick);
    else el.textContent = realHash;
  }
  requestAnimationFrame(tick);
}

function logConsole(line, level = "info") {
  const body = document.getElementById("consoleBody");
  const drawer = document.getElementById("consoleDrawer");
  const ts = new Date().toLocaleTimeString();

  const row = document.createElement("div");
  row.className = `console-line lvl-${level}`;
  row.textContent = `[${ts}] ${line}`;
  body.appendChild(row);
  body.scrollTop = body.scrollHeight;

  drawer.classList.remove("sev-info", "sev-ok", "sev-warn", "sev-error");
  drawer.classList.add(`sev-${level}`);

  state.consoleLines += 1;
  document.getElementById("consoleCount").textContent = state.consoleLines;
}

function toggleConsole() {
  document.getElementById("consoleDrawer").classList.toggle("open");
}

function clearConsole() {
  document.getElementById("consoleBody").innerHTML = "";
  const drawer = document.getElementById("consoleDrawer");
  drawer.classList.remove("sev-ok", "sev-warn", "sev-error");
  state.consoleLines = 0;
  document.getElementById("consoleCount").textContent = "0";
}

function navTo(page) {
  document.querySelectorAll(".nav-btn").forEach((b) => b.classList.toggle("active", b.dataset.page === page));
  document.querySelectorAll(".page").forEach((p) => p.classList.toggle("active", p.id === `page-${page}`));
  const meta = {
    dashboard: ["Dashboard", "SHINRA DroidX · System Overview & Active Telemetry"],
    devices: ["Devices (ADB)", "USB Debugging & Android Device Bridge Monitor"],
    apps: ["Apps Browser", "Installed Package Inventory & Classification"],
    scan: ["Scan Device", "ADB Acquisition, Hash Conversion & VirusTotal Analysis"],
    pull: ["Pull / Extract", "Categorized APK Extraction Workspace"],
    "scan-file": ["Scan Local File", "Local Binary / APK Hash Converter & Threat Intelligence"],
    analyze: ["Analyze / Report", "Re-Analyze Last Collection & Report Regeneration"],
    reports: ["Reports", "Forensic HTML & JSON Report Library"],
    history: ["History", "Local File Scan Archive & Verdict Timeline"],
    settings: ["Settings & Features", "VirusTotal API Keys, Proxies, ADB Defaults & Capabilities"],
  };
  const [title, sub] = meta[page] || [page.toUpperCase(), "SHINRA DroidX"];
  document.getElementById("pageTitle").textContent = title;
  const subEl = document.getElementById("pageSubtitle");
  if (subEl) subEl.textContent = sub;

  if (page === "dashboard") refreshDashboard();
  if (page === "devices") loadDevices();
  if (page === "analyze") loadUnknownApks();
  if (page === "reports") loadReports();
  if (page === "history") loadHistory();
  if (page === "settings") loadSettings();
}

document.querySelectorAll(".nav-btn").forEach((btn) => {
  btn.addEventListener("click", () => navTo(btn.dataset.page));
});

async function api(url, opts) {
  const r = await fetch(url, opts);
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(data.detail || `HTTP ${r.status}`);
  return data;
}

function openWS(path, payload, onEvent) {
  return new Promise((resolve, reject) => {
    const proto = location.protocol === "https:" ? "wss" : "ws";
    const ws = new WebSocket(`${proto}://${location.host}${path}`);
    let finished = false;
    ws.onopen = () => ws.send(JSON.stringify(payload || {}));
    ws.onmessage = (evt) => {
      const msg = JSON.parse(evt.data);
      if (msg.type === "stage") {
        logConsole(`[stage] ${msg.message || ""}`, "info");
      } else if (msg.type === "log") {
        const lvl = msg.level === "ok" ? "ok" : msg.level === "warn" ? "warn" : msg.level === "error" ? "error" : "info";
        logConsole(`[${lvl}] ${msg.message || ""}`, lvl);
      } else if (msg.type === "rate_limit") {
        logConsole(`[rate_limit] ${msg.message || ""}`, "warn");
      } else if (msg.type === "progress") {
        logConsole(`[progress] ${msg.stage}: ${msg.done}/${msg.total} ${msg.note || ""}`, "info");
      } else if (msg.type === "error") {
        logConsole(`[error] ${msg.message}`, "error");
        finished = true;
        reject(new Error(msg.message));
        return;
      } else if (msg.type === "result") {
        finished = true;
        logConsole(`[complete] Operation finished.`, "ok");
        resolve(msg.data);
        return;
      }
      if (onEvent) onEvent(msg);
    };
    ws.onerror = () => {
      if (!finished) reject(new Error("WebSocket connection error"));
    };
    ws.onclose = () => {
      if (!finished) reject(new Error("Operation interrupted"));
    };
  });
}

function setRadarState(kind, mode, percent = 0, stageText = "", noteText = "") {
  const box = document.getElementById(`${kind}RadarBox`);
  const arc = document.getElementById(`${kind}RadarArc`);
  const bar = document.getElementById(`${kind}ProgressBar`);
  const stageEl = document.getElementById(`${kind}StageMsg`);
  const noteEl = document.getElementById(`${kind}ProgressNote`);
  const pctPill = document.getElementById(`${kind}PctPill`);
  if (!box || !arc || !bar) return;

  box.classList.remove("is-scanning", "is-complete");
  bar.classList.remove("shimmer");
  if (mode === "scanning") {
    box.classList.add("is-scanning");
    bar.classList.add("shimmer");
  } else if (mode === "complete") {
    box.classList.add("is-complete");
  }

  const pct = Math.max(0, Math.min(100, Number(percent) || 0));
  const circ = 226.2;
  arc.style.strokeDashoffset = String(circ * (1 - pct / 100));
  bar.style.width = `${pct}%`;
  if (pctPill) {
    pctPill.textContent = `${Math.round(pct)}%`;
    pctPill.className = `pill ${mode === "complete" ? "ok" : mode === "error" ? "warn" : ""}`;
  }
  if (stageText && stageEl) stageEl.textContent = stageText;
  if (noteEl) noteEl.textContent = noteText || "";
}

function updateUsbHero(mode, devices = [], adbPath = "", errMsg = "") {
  const stage = document.getElementById("usbHeroStage");
  const title = document.getElementById("usbHeroTitle");
  const desc = document.getElementById("usbHeroDesc");
  const sub = document.getElementById("adbPathInfo");
  if (!stage) return;

  stage.classList.remove("state-searching", "state-connected", "state-unauthorized");
  const ready = (devices || []).filter((d) => d.state === "device");
  const unauth = (devices || []).filter((d) => d.state !== "device");

  if (mode === "loading") {
    stage.classList.add("state-searching");
    title.textContent = "Scanning USB / ADB Bridge...";
    desc.textContent = "Querying connected Android devices via ADB.";
    sub.textContent = adbPath ? `ADB: ${adbPath}` : "";
    return;
  }

  if (errMsg) {
    stage.classList.add("state-unauthorized");
    title.textContent = "ADB Bridge Unavailable";
    desc.textContent = errMsg;
    sub.textContent = "";
    return;
  }

  sub.textContent = adbPath ? `ADB executable: ${adbPath}` : "";
  if (ready.length > 0) {
    stage.classList.add("state-connected");
    const first = ready[0];
    const label = `${first.manufacturer || ""} ${first.model || first.serial}`.trim();
    title.textContent = ready.length === 1 ? `Device Connected: ${label}` : `${ready.length} Devices Connected`;
    desc.textContent = `Serial ${first.serial} · Android ${first.android_version || "?"} (SDK ${first.sdk || "?"})`;
  } else if (unauth.length > 0) {
    stage.classList.add("state-unauthorized");
    title.textContent = `Device Detected (${unauth[0].state})`;
    desc.textContent = "Unlock your phone and accept the 'Allow USB debugging' RSA prompt, then refresh.";
  } else {
    stage.classList.add("state-searching");
    title.textContent = "Waiting for USB Device...";
    desc.textContent = "Connect an Android phone with USB debugging enabled and click Refresh ADB.";
  }
}

function renderDetBars(mal, sus, clean, total) {
  const t = Math.max(1, Number(total) || 1);
  const pM = Math.min(100, Math.round((100 * mal) / t));
  const pS = Math.min(100, Math.round((100 * sus) / t));
  const pC = Math.min(100, Math.round((100 * clean) / t));
  return `
    <div class="det-bars">
      <div class="det-row"><span>Malicious</span><div class="det-track"><div class="det-fill-mal" style="width:${pM}%"></div></div><span class="mono">${mal}/${t}</span></div>
      <div class="det-row"><span>Suspicious</span><div class="det-track"><div class="det-fill-sus" style="width:${pS}%"></div></div><span class="mono">${sus}/${t}</span></div>
      <div class="det-row"><span>Clean / Undet</span><div class="det-track"><div class="det-fill-ok" style="width:${pC}%"></div></div><span class="mono">${clean}/${t}</span></div>
    </div>
  `;
}

// ---------------- Dashboard ----------------
async function refreshDashboard() {
  try {
    const d = await api("/api/dashboard");
    const pk = document.getElementById("pillKeys");
    const vtReady = d.keys_count > 0 || Boolean(d.builtin_pool);
    pk.textContent = d.keys_count > 0 ? `VT Keys: ${d.keys_count}` : (d.builtin_pool ? "VT Engine: Ready" : "VT Keys: 0");
    pk.className = `pill ${vtReady ? "ok" : "warn"}`;

    const pd = document.getElementById("pillDevices");
    const readyCount = (d.devices || []).filter((x) => x.state === "device").length;
    pd.textContent = d.adb_available ? `ADB: ${readyCount} ready` : "ADB: unavailable";
    pd.className = `pill ${readyCount > 0 ? "ok" : "warn"}`;

    const ls = d.last_scan;
    const mal = ls ? (ls.stats?.verdicts?.malicious || 0) : 0;
    const sus = ls ? (ls.stats?.verdicts?.suspicious || 0) : 0;

    const prev = state.lastCounts;
    const ico = {
      key: `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="m21 2-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0 3 3L22 7l-3-3m-3.5 3.5L19 4"/></svg>`,
      dev: `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="7" y="2" width="10" height="20" rx="2"/><path d="M11 18h2"/></svg>`,
      mal: `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>`,
      sus: `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>`,
      rep: `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6"/></svg>`,
      hist: `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></svg>`,
    };

    document.getElementById("dashCards").innerHTML = `
      <div class="card ac"><div class="card-top"><span class="lbl">VT Keys / Engine</span><span class="card-icon">${ico.key}</span></div><div class="val" id="cntKeys">${prev.keys}</div></div>
      <div class="card"><div class="card-top"><span class="lbl">Connected Devices</span><span class="card-icon">${ico.dev}</span></div><div class="val" id="cntDev">${prev.devices}</div></div>
      <div class="card mal ${mal > 0 ? "has-threat" : ""}"><div class="card-top"><span class="lbl">Last Scan Malicious</span><span class="card-icon">${ico.mal}</span></div><div class="val" id="cntMal">${prev.mal}</div></div>
      <div class="card sus ${sus > 0 ? "has-threat" : ""}"><div class="card-top"><span class="lbl">Last Scan Suspicious</span><span class="card-icon">${ico.sus}</span></div><div class="val" id="cntSus">${prev.sus}</div></div>
      <div class="card"><div class="card-top"><span class="lbl">Saved Reports</span><span class="card-icon">${ico.rep}</span></div><div class="val" id="cntRep">${prev.reports}</div></div>
      <div class="card"><div class="card-top"><span class="lbl">File Scans</span><span class="card-icon">${ico.hist}</span></div><div class="val" id="cntHist">${prev.history}</div></div>
    `;
    if (d.keys_count === 0 && d.builtin_pool) {
      const kEl = document.getElementById("cntKeys");
      if (kEl) kEl.textContent = "Ready";
    } else {
      animateCount(document.getElementById("cntKeys"), prev.keys, d.keys_count);
    }
    animateCount(document.getElementById("cntDev"), prev.devices, readyCount);
    animateCount(document.getElementById("cntMal"), prev.mal, mal);
    animateCount(document.getElementById("cntSus"), prev.sus, sus);
    animateCount(document.getElementById("cntRep"), prev.reports, d.reports_count);
    animateCount(document.getElementById("cntHist"), prev.history, d.history_count);
    state.lastCounts = {
      keys: d.keys_count,
      devices: readyCount,
      mal,
      sus,
      reports: d.reports_count,
      history: d.history_count,
    };

    const box = document.getElementById("dashLastScan");
    if (!ls) {
      box.innerHTML = `<div class="panel-hdr"><span>Last Device Scan Summary</span></div>` +
        pixelEmptyState("No device scan recorded yet", "Connect an Android phone and start a scan to populate telemetry.");
    } else {
      const dev = ls.device || {};
      const st = ls.stats || {};
      const unk = ls.unknown_count ?? (st.verdicts?.unknown || 0);
      box.innerHTML = `
        <div class="panel-hdr">
          <span>Last Device Scan Summary</span>
          <div class="row">
            ${unk > 0 ? `<button class="btn primary" onclick="navTo('analyze')">Upload &amp; Rescan ${unk} Unknown APK(s)</button>` : ""}
            <span class="muted mono">${esc(ls.finished || ls.started)}</span>
          </div>
        </div>
        <div class="summary-kv-grid">
          <div class="kv-box"><span>Device</span><strong>${esc(`${dev.manufacturer || ""} ${dev.model || ""}`.trim() || "Unknown")}</strong></div>
          <div class="kv-box"><span>Android Version</span><strong class="mono">${esc(dev.android_version || "?")}</strong></div>
          <div class="kv-box"><span>Total Applications</span><strong class="mono">${st.apps_total || 0}</strong></div>
          <div class="kv-box"><span>APK Components</span><strong class="mono">${st.apks_total || 0}</strong></div>
          <div class="kv-box"><span>Malicious / Suspicious</span><strong class="mono">${mal} / ${sus}</strong></div>
          <div class="kv-box"><span>Unknown (Uploadable)</span><strong class="mono">${unk}</strong></div>
        </div>
      `;
    }
  } catch (e) {
    logConsole(`[dashboard] ${e.message}`, "error");
  }
}

// ---------------- Devices ----------------
async function loadDevices() {
  const body = document.getElementById("devicesBody");
  const cardsEl = document.getElementById("deviceSummaryCards");
  updateUsbHero("loading");
  if (cardsEl) cardsEl.innerHTML = "";
  body.innerHTML = skeletonRows(6, 2);
  try {
    const res = await api("/api/devices");
    const list = res.devices || [];
    updateUsbHero("ready", list, res.adb_path || "");
    if (!list.length) {
      body.innerHTML = `<tr><td colspan="6">${pixelEmptyState("No Android devices found", "Enable USB debugging on your phone and accept the RSA authorization prompt.")}</td></tr>`;
      return;
    }
    const primary = list.find((d) => d.state === "device") || list[0];
    if (cardsEl && primary) {
      cardsEl.innerHTML = `
        <div class="kv-box"><span>Serial Number</span><strong class="mono">${esc(primary.serial)}</strong></div>
        <div class="kv-box"><span>Manufacturer</span><strong>${esc(primary.manufacturer || "-")}</strong></div>
        <div class="kv-box"><span>Model</span><strong>${esc(primary.model || "-")}</strong></div>
        <div class="kv-box"><span>Android / SDK</span><strong class="mono">${esc(primary.android_version || "?")} (SDK ${esc(primary.sdk || "?")})</strong></div>
        <div class="kv-box"><span>Authorization</span><strong>${badge(primary.state === "device" ? "ok" : "suspicious")}</strong></div>
      `;
    }
    body.innerHTML = list
      .map(
        (d) => `<tr><td><code>${esc(d.serial)}</code></td><td>${badge(d.state === "device" ? "ok" : "suspicious")} <span class="mono">${esc(d.state)}</span></td>
        <td>${esc(d.model || "-")}</td><td>${esc(d.manufacturer || "-")}</td><td class="mono">${esc(d.android_version || "-")}</td><td class="mono">${esc(d.sdk || "-")}</td></tr>`
      )
      .join("");
  } catch (e) {
    updateUsbHero("error", [], "", e.message);
    body.innerHTML = `<tr><td colspan="6" style="color:var(--danger)">${esc(e.message)}</td></tr>`;
  }
}

// ---------------- Apps Browser ----------------
let cachedApps = [];
async function loadApps() {
  const body = document.getElementById("appsBody");
  body.innerHTML = skeletonRows(5, 5);
  try {
    const only = document.getElementById("appsOnly").value;
    const res = await api(`/api/apps?only=${encodeURIComponent(only)}`);
    cachedApps = res.apps || [];
    const c = res.counts || {};
    document.getElementById("appsCounts").textContent =
      `Device: ${res.device?.manufacturer || ""} ${res.device?.model || ""} | Total: ${cachedApps.length} (installed=${c.installed || 0}, system=${c.system || 0}, uninstalled=${c.uninstalled || 0}, default=${c.default || 0})`;
    renderAppsTable();
  } catch (e) {
    body.innerHTML = `<tr><td colspan="5" style="color:var(--danger)">${esc(e.message)}</td></tr>`;
  }
}

function renderAppsTable() {
  const q = (document.getElementById("appsFilter").value || "").toLowerCase();
  const rows = cachedApps.filter((a) => !q || a.package.toLowerCase().includes(q));
  document.getElementById("appsBody").innerHTML = rows.length
    ? rows
      .map((a, i) => {
        const notes = [];
        if (a.updated_system) notes.push("updated");
        if (!a.enabled) notes.push("disabled");
        if (a.hidden_from_launcher) notes.push("no launcher");
        return `<tr><td class="mono">${i + 1}</td><td class="pkg-cell"><code>${esc(a.package)}</code></td><td class="mono">${esc(a.version_name)}</td><td>${badge(a.forensic_category || a.category)}</td><td>${esc(notes.join(", ") || "-")}</td></tr>`;
      })
      .join("")
    : `<tr><td colspan="5">${pixelEmptyState("No matching applications", "Click Load Apps or adjust your search filter.")}</td></tr>`;
}

// ---------------- Device Scan & Pull Wizards ----------------
function updatePickedCountBadge(kind) {
  const pill = document.getElementById(`${kind}PickedCount`);
  if (pill) pill.textContent = `${state.selectedPicker[kind].size} selected`;
}

async function loadPickerApps(kind) {
  const panel = document.getElementById(`${kind}PickerPanel`);
  const body = document.getElementById(`${kind}PickerBody`);
  panel.style.display = "block";
  body.innerHTML = skeletonRows(4, 4);
  state.selectedPicker[kind].clear();
  updatePickedCountBadge(kind);
  try {
    const only = document.getElementById(`${kind}Only`).value;
    const res = await api(`/api/apps?only=${encodeURIComponent(only)}`);
    state.pickerApps[kind] = res.apps || [];
    renderPicker(kind);
  } catch (e) {
    body.innerHTML = `<tr><td colspan="4" style="color:var(--danger)">${esc(e.message)}</td></tr>`;
  }
}

function renderPicker(kind) {
  const q = (document.getElementById(`${kind}PickerSearch`).value || "").toLowerCase();
  const body = document.getElementById(`${kind}PickerBody`);
  const sel = state.selectedPicker[kind];
  const filtered = state.pickerApps[kind].filter((a) => !q || a.package.toLowerCase().includes(q));
  body.innerHTML = filtered.length
    ? filtered
        .map(
          (a) => `<tr>
      <td><input type="checkbox" class="${kind}-pkg-chk" value="${esc(a.package)}" ${sel.has(a.package) ? "checked" : ""} onchange="onPickerCheck('${kind}', this)"></td>
      <td class="pkg-cell"><code>${esc(a.package)}</code></td>
      <td class="mono">${esc(a.version_name)}</td>
      <td>${badge(a.forensic_category || a.category)}</td>
    </tr>`
        )
        .join("")
    : `<tr><td colspan="4" class="muted">No matching applications.</td></tr>`;
  updatePickedCountBadge(kind);
}

function onPickerCheck(kind, chk) {
  if (chk.checked) state.selectedPicker[kind].add(chk.value);
  else state.selectedPicker[kind].delete(chk.value);
  updatePickedCountBadge(kind);
}

function filterPicker(kind) { renderPicker(kind); }
function togglePickerAll(kind, checked) {
  document.querySelectorAll(`.${kind}-pkg-chk`).forEach((c) => {
    c.checked = checked;
    if (checked) state.selectedPicker[kind].add(c.value);
    else state.selectedPicker[kind].delete(c.value);
  });
  updatePickedCountBadge(kind);
}

function renderResultHeroBanner(mal, sus, titleText, subText) {
  const cls = mal > 0 ? "is-malicious" : sus > 0 ? "is-suspicious" : "is-clean";
  const iconSvg =
    mal > 0 || sus > 0
      ? `<svg width="34" height="34" viewBox="0 0 24 24" fill="none" stroke="${mal > 0 ? "#FF2E4C" : "#F5B94C"}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>`
      : `<svg width="34" height="34" viewBox="0 0 24 24" fill="none"><circle cx="12" cy="12" r="10" stroke="#22C55E" stroke-opacity="0.35" stroke-width="1.6"/><path class="result-check-path" d="M7.5 12.5l3 3 6-6.5" stroke="#22C55E" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/></svg>`;
  return `
    <div class="result-hero ${cls}">
      ${iconSvg}
      <div class="hero-meta">
        <h4>${esc(titleText)}</h4>
        <p>${esc(subText)}</p>
      </div>
    </div>
  `;
}

async function startDeviceOp(kind) {
  const isScan = kind === "scan";
  const pickerPanel = document.getElementById(`${kind}PickerPanel`);
  const pickedSet = state.selectedPicker[kind];
  const picked = pickedSet && pickedSet.size
    ? Array.from(pickedSet)
    : Array.from(document.querySelectorAll(`.${kind}-pkg-chk:checked`)).map((c) => c.value);

  const panel = document.getElementById(`${kind}StreamPanel`);
  const resBox = document.getElementById(`${kind}ResultBox`);
  const unkBox = isScan ? document.getElementById("scanUnknownBox") : null;
  const treeEl = isScan ? document.getElementById("scanTreeLog") : null;
  const btn = document.getElementById(isScan ? "btnStartScan" : "btnStartPull");

  if (pickerPanel && pickerPanel.style.display !== "none" && state.pickerApps[kind].length > 0 && picked.length === 0) {
    panel.style.display = "block";
    resBox.innerHTML = `<div style="color:var(--warning)">Select at least 1 application in the Checkbox Picker above (or click <b>Select All</b>).</div>`;
    return;
  }

  let chosenMode = "hash";
  if (isScan) {
    chosenMode = await askScanMode("the connected Android device APKs");
    if (!chosenMode) return;
    const modeSel = document.getElementById("scanVtMode");
    if (modeSel) modeSel.value = chosenMode;
  }

  panel.style.display = "block";
  resBox.innerHTML = "";
  if (unkBox) unkBox.innerHTML = "";
  setRadarState(kind, "scanning", 4, "Connecting & preparing...", "");
  if (treeEl) treeEl.textContent = "";
  btn.disabled = true;

  const pkgRaw = (document.getElementById(`${kind}Packages`).value || "").trim();
  const packages = pkgRaw ? pkgRaw.split(",").map((s) => s.trim()).filter(Boolean) : null;
  const limRaw = document.getElementById(`${kind}Limit`).value;

  const payload = {
    only: document.getElementById(`${kind}Only`).value,
    mode: document.getElementById(`${kind}Mode`).value,
    packages,
    selected_packages: picked.length ? picked : null,
    limit: limRaw ? Number(limRaw) : null,
    flat: document.getElementById(`${kind}Flat`).checked,
  };
  if (isScan) {
    payload.workers = Number(document.getElementById("scanWorkers").value || 3);
    payload.skip = Number(document.getElementById("scanSkip").value || 0);
    payload.no_extract = document.getElementById("scanNoExtract").checked;
    payload.no_cache = document.getElementById("scanNoCache").checked;
    payload.scan_mode = chosenMode;
    payload.upload_authorised = chosenMode === "direct_upload" || document.getElementById("scanUpload").checked;
  }

  let lastPct = 4;
  try {
    const res = await openWS(isScan ? "/ws/scan" : "/ws/pull", payload, (ev) => {
      if (ev.type === "stage") {
        setRadarState(kind, "scanning", lastPct, ev.message, "");
      } else if (ev.type === "rate_limit") {
        setRadarState(kind, "scanning", lastPct, ev.message, `Rest countdown: ${ev.remaining}s remaining (hits: ${ev.hits})`);
      } else if (ev.type === "progress") {
        lastPct = ev.percent;
        const elTxt = ev.elapsed_seconds !== undefined ? ` · Elapsed ${ev.elapsed_seconds}s` : "";
        setRadarState(kind, "scanning", ev.percent, `${ev.stage} (${ev.done}/${ev.total}${elTxt})`, ev.note || "");
      } else if (treeEl && ev.type === "tree_app_start") {
        treeEl.textContent += `╭─ [${String(ev.serial).padStart(3, "0")}] ${ev.category} ${ev.package}\n`;
        treeEl.scrollTop = treeEl.scrollHeight;
      } else if (treeEl && ev.type === "tree_apk") {
        const br = ev.is_last ? "╰─" : "├─";
        treeEl.textContent += `│  ${br} ${ev.file}  ${ev.verdict.toUpperCase()} [${ev.malicious + ev.suspicious}/${ev.total}]\n`;
        treeEl.scrollTop = treeEl.scrollHeight;
      } else if (treeEl && ev.type === "tree_app_end") {
        treeEl.textContent += `╰─ ${ev.verdict.toUpperCase()}\n\n`;
        treeEl.scrollTop = treeEl.scrollHeight;
      }
    });

    setRadarState(kind, "complete", 100, "Completed!", "");
    const st = res.stats || {};
    const mal = st.verdicts?.malicious || 0;
    const sus = st.verdicts?.suspicious || 0;
    const und = st.verdicts?.undetected || 0;
    const htmlName = res.paths?.html ? res.paths.html.split(/[\\/]/).pop() : null;
    const heroHtml = isScan
      ? renderResultHeroBanner(
        mal,
        sus,
        mal > 0 ? `${mal} Malicious APK(s) Flagged` : sus > 0 ? `${sus} Suspicious APK(s) Flagged` : "Scan Complete — No Threats Flagged",
        `Processed ${st.apks_total || 0} APK component(s) across ${st.apps_total || 0} app(s).`
      )
      : renderResultHeroBanner(0, 0, "APK Extraction Complete", `Collected ${st.apks_total || 0} APK component(s) across ${st.apps_total || 0} app(s).`);

    let pullTableHtml = "";
    if (!isScan && (res.apks || []).length) {
      const apkRows = res.apks.slice(0, 100).map((r) => `
        <tr>
          <td class="mono">${esc(r.package || "-")}</td>
          <td class="mono">${esc(r.file || "-")}</td>
          <td>${badge(r.status || "downloaded")}</td>
          <td class="mono" style="font-size:11px;word-break:break-all;">${esc(r.local_path || r.error || "-")}</td>
        </tr>
      `).join("");
      pullTableHtml = `
        <div class="table-wrap" style="margin-top:14px; max-height:260px; overflow-y:auto;">
          <table>
            <thead><tr><th>Package</th><th>APK File</th><th>Status</th><th>Saved Location</th></tr></thead>
            <tbody>${apkRows}</tbody>
          </table>
        </div>
      `;
    }

    resBox.innerHTML = `
      ${heroHtml}
      ${isScan ? renderDetBars(mal, sus, und, st.apks_total || 1) : ""}
      <div class="row" style="gap:16px; flex-wrap:wrap;">
        <span><b>Apps:</b> <span class="mono">${st.apps_total || 0}</span></span>
        <span><b>APKs:</b> <span class="mono">${st.apks_total || 0}</span></span>
        ${isScan ? `<span><b>Malicious:</b> <span class="mono">${mal}</span></span><span><b>Suspicious:</b> <span class="mono">${sus}</span></span><span><b>Unknown:</b> <span class="mono">${res.unknown_count ?? (st.verdicts?.unknown || 0)}</span></span>` : `<span><b>Saved:</b> <span class="mono">${(st.downloaded || 0) + (st.skipped_unchanged || 0)}</span></span><span><b>Restricted/Failed:</b> <span class="mono">${(st.restricted || 0) + (st.failed || 0)}</span></span>`}
        ${htmlName ? `<button class="btn primary" onclick="openSavedReport('${esc(htmlName)}')">View Full HTML Report</button>` : ""}
        ${!isScan ? `<button class="btn" onclick="navTo('analyze')">Analyze Pulled APKs on VirusTotal</button>` : ""}
      </div>
      ${pullTableHtml}
    `;
    if (isScan && unkBox) {
      renderInlineUnknownBox(res.unknown_apks || [], unkBox);
    }
    refreshDashboard();
  } catch (e) {
    setRadarState(kind, "error", lastPct, "Operation failed", e.message);
    resBox.innerHTML = `<div style="color:var(--danger)">Error: ${esc(e.message)}</div>`;
  } finally {
    btn.disabled = false;
  }
}

// ---------------- Local File Drag & Drop Scan ----------------
const dropzone = document.getElementById("dropzone");
const fileInput = document.getElementById("fileInput");
const scanFilePage = document.getElementById("page-scan-file");
let _dropFallbackTimer = null;
let _lastDropKey = "";
let _lastDropTime = 0;

function _hasDraggedFiles(e) {
  const dt = e.dataTransfer;
  if (!dt) return false;
  if (dt.files && dt.files.length > 0) return true;
  return Array.from(dt.types || []).includes("Files");
}

function _claimDrop(label) {
  const now = Date.now();
  if (_lastDropKey === label && now - _lastDropTime < 1500) return false;
  _lastDropKey = label;
  _lastDropTime = now;
  return true;
}

let _pickerOpen = false;
dropzone.addEventListener("click", async () => {
  if (_pickerOpen) return;
  _pickerOpen = true;
  try {
    if (window.pywebview?.api?.pick_local_file) {
      try {
        const picked = await window.pywebview.api.pick_local_file();
        if (picked && picked.path) {
          window.handleNativeFileDrop(picked.path);
        }
        return;
      } catch (err) {
        logConsole(`[picker] Native file picker fallback: ${err.message || err}`, "warn");
      }
    }
    fileInput.click();
  } finally {
    setTimeout(() => { _pickerOpen = false; }, 250);
  }
});

fileInput.addEventListener("click", (e) => e.stopPropagation());
fileInput.addEventListener("change", () => {
  if (fileInput.files.length) {
    const f = fileInput.files[0];
    fileInput.value = "";
    handleLocalFileDrop(f);
  }
});

// Prevent webview/browser navigation on dropped files anywhere in the window
window.addEventListener("dragenter", (e) => {
  if (_hasDraggedFiles(e)) {
    e.preventDefault();
    dropzone.classList.add("dragover");
  }
});
window.addEventListener("dragover", (e) => {
  e.preventDefault();
  if (e.dataTransfer) e.dataTransfer.dropEffect = "copy";
  if (_hasDraggedFiles(e)) dropzone.classList.add("dragover");
});
window.addEventListener("dragleave", (e) => {
  if (e.clientX <= 0 || e.clientY <= 0 || e.clientX >= window.innerWidth || e.clientY >= window.innerHeight) {
    dropzone.classList.remove("dragover");
  }
});
window.addEventListener("drop", (e) => {
  e.preventDefault();
  dropzone.classList.remove("dragover");
  const files = e.dataTransfer?.files;
  if (!files || !files.length) return;
  const droppedFile = files[0];

  // Auto-open Scan Local File tab if user dropped onto another section
  if (scanFilePage && !scanFilePage.classList.contains("active")) {
    navTo("scan-file");
  }

  // Inside pywebview desktop window, native DOM drop may deliver full OS path cleanly;
  // wait 180ms for native bridge before falling back to HTML5 File upload.
  if (window.pywebview) {
    clearTimeout(_dropFallbackTimer);
    _dropFallbackTimer = setTimeout(() => {
      if (_claimDrop(droppedFile.name)) handleLocalFileDrop(droppedFile);
    }, 180);
  } else if (_claimDrop(droppedFile.name)) {
    handleLocalFileDrop(droppedFile);
  }
});

window.handleNativeFileDrop = async function handleNativeFileDrop(localPath) {
  if (!localPath) return;
  clearTimeout(_dropFallbackTimer);
  dropzone.classList.remove("dragover");
  const baseName = localPath.split(/[\\/]/).pop() || localPath;
  if (!_claimDrop(baseName)) return;

  if (scanFilePage && !scanFilePage.classList.contains("active")) {
    navTo("scan-file");
  }
  await _scanFileSource({ path: localPath, label: baseName, sizeBytes: null });
};

function askScanMode(targetLabel) {
  return new Promise((resolve) => {
    state.scanModeResolver = resolve;
    const textEl = document.getElementById("scanModeModalText");
    if (textEl) {
      textEl.textContent = `Before scanning ${targetLabel}, choose how to send to VirusTotal: Hash format (SHA-256 / MD5 lookup) or Direct APK Upload.`;
    }
    document.getElementById("scanModeModal").classList.add("open");
  });
}

function resolveScanModeModal(choice) {
  document.getElementById("scanModeModal").classList.remove("open");
  if (state.scanModeResolver) {
    state.scanModeResolver(choice);
    state.scanModeResolver = null;
  }
}

function askUploadConfirmation(file, sha256) {
  return new Promise((resolve) => {
    state.uploadResolver = resolve;
    document.getElementById("uploadModalText").textContent =
      `The SHA-256 hash (${sha256.slice(0, 18)}...) for "${file}" is not in VirusTotal's database. ` +
      `Do you want to upload this sample to VirusTotal? Uploaded files may be shared with security vendors under VirusTotal's terms.`;
    document.getElementById("uploadModal").classList.add("open");
  });
}

function resolveUploadModal(choice) {
  document.getElementById("uploadModal").classList.remove("open");
  if (state.uploadResolver) {
    state.uploadResolver(choice);
    state.uploadResolver = null;
  }
}

async function handleLocalFileDrop(file) {
  await _scanFileSource({ fileObj: file, label: file.name, sizeBytes: file.size });
}

async function _scanFileSource({ fileObj = null, path = null, label = "sample.apk", sizeBytes = null }) {
  const scanMode = await askScanMode(`"${label}"`);
  if (!scanMode) return;
  const modeSel = document.getElementById("fileScanMode");
  if (modeSel) modeSel.value = scanMode;
  const isDirect = scanMode === "direct_upload";

  const panel = document.getElementById("fileResultPanel");
  const body = document.getElementById("fileResultBody");
  const info = document.getElementById("stagedFileInfo");
  panel.style.display = "block";
  info.textContent = sizeBytes != null
    ? `Hashing & staging ${label} (${fmtSize(sizeBytes)})...`
    : `Computing SHA-256 + MD5 for ${label}...`;

  const renderFileRadar = (msg, pct) => {
    const circ = 226.2;
    const off = circ * (1 - Math.max(0, Math.min(100, pct)) / 100);
    body.innerHTML = `
      <div class="radar-box is-scanning">
        <svg class="radar-svg" viewBox="0 0 84 84" fill="none" aria-hidden="true">
          <circle cx="42" cy="42" r="36" stroke="rgba(160,170,188,0.16)" stroke-width="3"/>
          <g class="radar-sweep"><path d="M42 42 L42 6 A36 36 0 0 1 73 24 Z" fill="rgba(255,46,76,0.26)"/><line x1="42" y1="42" x2="42" y2="6" stroke="#FF2E4C" stroke-width="1.6"/></g>
          <circle class="radar-arc" cx="42" cy="42" r="36" stroke="#FF2E4C" stroke-width="3" stroke-linecap="round" stroke-dasharray="226.2" stroke-dashoffset="${off}"/>
        </svg>
        <div class="hero-meta">
          <h4>${esc(msg)}</h4>
          <p class="mono" id="liveHashPreview"></p>
        </div>
      </div>
      <div class="progress-track"><div class="progress-fill shimmer" style="width:${pct}%"></div></div>
    `;
  };

  renderFileRadar("Running Hash Converter (SHA-256 + MD5)...", 18);

  try {
    const wsTarget = {};
    if (path) {
      wsTarget.path = path;
      info.textContent = `Local File: ${label} | Hashing via SHINRA Engine...`;
    } else if (fileObj) {
      const fd = new FormData();
      fd.append("file", fileObj);
      const staged = await api("/api/upload-temp", { method: "POST", body: fd });
      state.stagedToken = staged.token;
      wsTarget.token = staged.token;
      info.textContent = `Staged: ${staged.filename} | SHA-256: ${staged.sha256.slice(0, 16)}...`;
      animateHashReveal(document.getElementById("liveHashPreview"), staged.sha256);
    } else {
      throw new Error("No file selected or dropped.");
    }

    const noCache = document.getElementById("fileNoCache").checked;
    renderFileRadar(
      isDirect ? "Uploading APK directly to VirusTotal & waiting for engines..." : "Querying VirusTotal across multi-key pool...",
      45
    );

    let res = await openWS(
      "/ws/scan-file",
      { ...wsTarget, upload_authorised: isDirect, scan_mode: scanMode, no_cache: noCache },
      (ev) => {
        if (ev.type === "stage" || ev.type === "rate_limit") renderFileRadar(ev.message, isDirect ? 75 : 60);
      }
    );

    if (res.status === "needs_upload_confirmation") {
      const ok = await askUploadConfirmation(res.file, res.sha256);
      if (!ok) {
        body.innerHTML = `<div class="muted">Upload cancelled by user. Computed SHA-256: <code>${esc(res.sha256)}</code> | MD5: <code>${esc(res.md5)}</code></div>`;
        return;
      }
      renderFileRadar("Uploading & waiting for VirusTotal engines...", 75);
      res = await openWS("/ws/scan-file", { ...wsTarget, upload_authorised: true, scan_mode: scanMode, no_cache: noCache }, (ev) => {
        if (ev.type === "stage" || ev.type === "rate_limit") renderFileRadar(ev.message, 88);
      });
    }

    const htmlName = res.html_path ? res.html_path.split(/[\\/]/).pop() : null;
    const engines = (res.flagged_engines || [])
      .map((e) => `<tr><td>${esc(e.engine)}</td><td>${badge(e.category)}</td><td><code>${esc(e.signature)}</code></td></tr>`)
      .join("");
    const heroHtml = renderResultHeroBanner(
      res.malicious,
      res.suspicious,
      res.risk === "CLEAN" ? "Clean — No Security Vendor Flagged This File" : `${res.risk} — ${res.malicious} Malicious / ${res.suspicious} Suspicious`,
      `${res.file} (${fmtSize(res.size)}, ${res.type_description})`
    );
    body.innerHTML = `
      ${heroHtml}
      <div class="grid-cards cols-4">
        <div class="card"><div class="card-top"><span class="lbl">Risk Status</span></div><div class="val">${badge(res.risk)}</div></div>
        <div class="card mal ${res.malicious > 0 ? "has-threat" : ""}"><div class="card-top"><span class="lbl">Malicious</span></div><div class="val">${res.malicious}/${res.total_engines}</div></div>
        <div class="card sus ${res.suspicious > 0 ? "has-threat" : ""}"><div class="card-top"><span class="lbl">Suspicious</span></div><div class="val">${res.suspicious}/${res.total_engines}</div></div>
        <div class="card ac"><div class="card-top"><span class="lbl">Clean / Undetected</span></div><div class="val">${res.clean}/${res.total_engines}</div></div>
      </div>
      ${renderDetBars(res.malicious, res.suspicious, res.clean, res.total_engines)}
      <div class="summary-kv-grid" style="margin-bottom:14px;">
        <div class="kv-box"><span>File Name</span><strong>${esc(res.file)} (${fmtSize(res.size)})</strong></div>
        <div class="kv-box"><span>File Type</span><strong>${esc(res.type_description)}</strong></div>
        <div class="kv-box"><span>Suggested Threat Label</span><strong>${esc(res.threat_label || "-")}</strong></div>
        <div class="kv-box"><span>SHA-256 Digest</span><code id="finalShaCode">${esc(res.sha256)}</code></div>
        <div class="kv-box"><span>MD5 Digest</span><code>${esc(res.md5)}</code></div>
      </div>
      <div class="row" style="margin-bottom:14px;">
        ${htmlName ? `<button class="btn primary" onclick="openSavedReport('${esc(htmlName)}')">View Full HTML Report</button>` : ""}
        <a class="btn" href="${esc(res.vt_url)}" target="_blank" rel="noopener noreferrer">Open on VirusTotal ↗</a>
      </div>
      ${engines ? `<div class="table-wrap"><table><thead><tr><th>Engine</th><th>Category</th><th>Signature</th></tr></thead><tbody>${engines}</tbody></table></div>` : `<div class="muted">No AV vendor flagged this file.</div>`}
    `;
    animateHashReveal(document.getElementById("finalShaCode"), res.sha256);
    refreshDashboard();
  } catch (e) {
    body.innerHTML = `<div style="color:var(--danger)">Error: ${esc(e.message)}</div>`;
  }
}

// ---------------- Analyze / Report ----------------
async function runAnalyze() {
  const scanMode = await askScanMode("your last collected APKs");
  if (!scanMode) return;
  const modeSel = document.getElementById("analyzeScanMode");
  if (modeSel) modeSel.value = scanMode;

  const el = document.getElementById("analyzeStatus");
  el.innerHTML = `<div class="progress-box"><div class="muted">Running VirusTotal analysis on last collection...</div><div class="progress-track"><div class="progress-fill shimmer" style="width:45%"></div></div></div>`;
  try {
    const res = await openWS("/ws/analyze", {
      upload_authorised: document.getElementById("analyzeUpload").checked || scanMode === "direct_upload",
      scan_mode: scanMode,
      no_cache: document.getElementById("analyzeNoCache").checked,
    }, (ev) => {
      if (ev.type === "stage" || ev.type === "progress" || ev.type === "rate_limit") {
        const pct = ev.percent ?? 50;
        const elTxt = ev.elapsed_seconds !== undefined ? ` · Elapsed ${ev.elapsed_seconds}s` : "";
        el.innerHTML = `<div class="progress-box"><div>${esc(ev.message || `${ev.stage} (${ev.done}/${ev.total}${elTxt})`)}</div><div class="progress-track"><div class="progress-fill shimmer" style="width:${pct}%"></div></div></div>`;
      }
    });
    const st = res.stats || {};
    const mal = st.verdicts?.malicious || 0;
    const sus = st.verdicts?.suspicious || 0;
    const und = st.verdicts?.undetected || 0;
    const htmlName = res.paths?.html ? res.paths.html.split(/[\\/]/).pop() : null;
    el.innerHTML = `
      ${renderResultHeroBanner(mal, sus, "Analysis Complete", `Malicious APKs: ${mal}, Suspicious: ${sus}, Unknown: ${res.unknown_count ?? (st.verdicts?.unknown || 0)}`)}
      ${renderDetBars(mal, sus, und, st.apks_total || 1)}
      ${htmlName ? `<button class="btn primary" onclick="openSavedReport('${esc(htmlName)}')">Open HTML Report</button>` : ""}
    `;
    loadUnknownApks();
    refreshDashboard();
  } catch (e) {
    el.innerHTML = `<div style="color:var(--danger)">${esc(e.message)}</div>`;
  }
}

function unknownRowsHtml(items, chkClass) {
  return (items || []).map((u) => {
    const src = u.local_available || (u.local_path && !("local_available" in u))
      ? `<span class="badge ok">Local APK</span>`
      : (u.device_reextractable || u.status === "device_only")
        ? `<span class="badge warn">Phone (ADB)</span>`
        : `<span class="badge bad">Unavailable</span>`;
    return `
      <tr>
        <td><input type="checkbox" class="${chkClass}" value="${esc(u.sha256 || "")}" ${u.sha256 ? "checked" : "disabled"}></td>
        <td class="mono">${esc(u.package || "-")}</td>
        <td class="mono">${esc(u.file || "-")}</td>
        <td class="mono">${esc((u.sha256 || "").slice(0, 16))}...</td>
        <td>${src}</td>
      </tr>
    `;
  }).join("");
}

function renderInlineUnknownBox(items, container) {
  if (!container) return;
  if (!items || !items.length) {
    container.innerHTML = "";
    return;
  }
  container.innerHTML = `
    <div class="panel" style="margin:0; border-color:rgba(245,158,11,0.35);">
      <div class="panel-hdr">
        <span>Unknown APKs Detected (${items.length}) — Not in VirusTotal Database</span>
        <div class="row">
          <button class="btn" onclick="toggleUnknownSelection(true, 'unknown-chk-scan')">Select All</button>
          <button class="btn" onclick="toggleUnknownSelection(false, 'unknown-chk-scan')">Clear</button>
          <button class="btn primary" id="btnUploadUnknownScan" onclick="uploadUnknownApks('scan')">Direct Upload &amp; Rescan Selected</button>
        </div>
      </div>
      <div class="table-wrap" style="max-height:240px; overflow-y:auto;">
        <table>
          <thead><tr><th>Pick</th><th>Package</th><th>APK File</th><th>SHA-256</th><th>Source</th></tr></thead>
          <tbody>${unknownRowsHtml(items, "unknown-chk-scan")}</tbody>
        </table>
      </div>
      <div id="scanUnknownUploadStatus" style="margin-top:10px;"></div>
    </div>
  `;
}

function toggleUnknownSelection(checked, cls) {
  document.querySelectorAll(`.${cls}`).forEach((c) => { if (!c.disabled) c.checked = checked; });
}

async function loadUnknownApks() {
  const sum = document.getElementById("unknownApksSummary");
  const selRow = document.getElementById("unknownSelectRow");
  const wrap = document.getElementById("unknownApksTableWrap");
  const body = document.getElementById("unknownApksBody");
  const btn = document.getElementById("btnUploadUnknownAnalyze");
  if (!sum || !body) return;

  try {
    const res = await api("/api/unknown-apks");
    if (!res.scan_available) {
      sum.textContent = "No device scan recorded yet. Run a device scan first.";
      if (selRow) selRow.style.display = "none";
      if (wrap) wrap.style.display = "none";
      if (btn) btn.disabled = true;
      return;
    }
    const items = res.items || [];
    if (!items.length) {
      sum.textContent = "All APKs from the last scan were matched or resolved (0 unknown APKs pending).";
      if (selRow) selRow.style.display = "none";
      if (wrap) wrap.style.display = "none";
      if (btn) btn.disabled = true;
      return;
    }
    sum.textContent = `${items.length} unknown APK(s) from the last scan were not found on VirusTotal. Select APKs below to directly upload & rescan them.`;
    body.innerHTML = unknownRowsHtml(items, "unknown-chk-analyze");
    if (selRow) selRow.style.display = "flex";
    if (wrap) wrap.style.display = "block";
    if (btn) btn.disabled = false;
  } catch (e) {
    sum.textContent = `Could not inspect unknown APKs: ${e.message}`;
  }
}

async function uploadUnknownApks(context) {
  const chkClass = context === "scan" ? "unknown-chk-scan" : "unknown-chk-analyze";
  const statusEl = document.getElementById(context === "scan" ? "scanUnknownUploadStatus" : "unknownUploadStatus");
  const btn = document.getElementById(context === "scan" ? "btnUploadUnknownScan" : "btnUploadUnknownAnalyze");
  const selectedShas = Array.from(document.querySelectorAll(`.${chkClass}:checked`)).map((c) => c.value).filter(Boolean);
  if (!selectedShas.length) {
    if (statusEl) statusEl.innerHTML = `<div class="muted">Select at least one unknown APK to upload &amp; rescan.</div>`;
    return;
  }
  if (btn) btn.disabled = true;
  if (statusEl) {
    statusEl.innerHTML = `<div class="progress-box"><div class="muted">Uploading ${selectedShas.length} unknown APK(s) to VirusTotal &amp; waiting for verdicts...</div><div class="progress-track"><div class="progress-fill shimmer" style="width:45%"></div></div></div>`;
  }
  try {
    const res = await openWS("/ws/upload-unknown", { sha256s: selectedShas, no_cache: true }, (ev) => {
      if ((ev.type === "stage" || ev.type === "progress" || ev.type === "rate_limit") && statusEl) {
        const pct = ev.percent ?? 60;
        const elTxt = ev.elapsed_seconds !== undefined ? ` · Elapsed ${ev.elapsed_seconds}s` : "";
        statusEl.innerHTML = `<div class="progress-box"><div>${esc(ev.message || `${ev.stage} (${ev.done}/${ev.total}${elTxt})`)}</div><div class="progress-track"><div class="progress-fill shimmer" style="width:${pct}%"></div></div></div>`;
      }
    });
    const st = res.stats || {};
    const mal = st.verdicts?.malicious || 0;
    const sus = st.verdicts?.suspicious || 0;
    const remUnk = res.unknown_count ?? (st.verdicts?.unknown || 0);
    const htmlName = res.paths?.html ? res.paths.html.split(/[\\/]/).pop() : null;
    if (statusEl) {
      statusEl.innerHTML = `
        ${renderResultHeroBanner(mal, sus, "Unknown APKs Rescanned", `Updated verdicts — Malicious: ${mal}, Suspicious: ${sus}, Remaining Unknown: ${remUnk}`)}
        ${htmlName ? `<button class="btn primary" onclick="openSavedReport('${esc(htmlName)}')">View Updated HTML Report</button>` : ""}
      `;
    }
    if (context === "scan") {
      const unkBox = document.getElementById("scanUnknownBox");
      if (unkBox && !(res.unknown_apks || []).length) {
        unkBox.innerHTML = statusEl ? statusEl.innerHTML : "";
      }
    }
    loadUnknownApks();
    refreshDashboard();
  } catch (e) {
    if (statusEl) statusEl.innerHTML = `<div style="color:var(--danger)">Upload &amp; rescan failed: ${esc(e.message)}</div>`;
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function runRegenerateReport() {
  const el = document.getElementById("analyzeStatus");
  try {
    const res = await openWS("/ws/report", {});
    const htmlName = res.paths?.html ? res.paths.html.split(/[\\/]/).pop() : null;
    el.innerHTML = `
      ${renderResultHeroBanner(0, 0, "Reports Regenerated", "HTML & JSON reports updated from last scan.")}
      ${htmlName ? `<button class="btn primary" onclick="openSavedReport('${esc(htmlName)}')">Open HTML Report</button>` : ""}
    `;
  } catch (e) {
    el.innerHTML = `<div style="color:var(--danger)">${esc(e.message)}</div>`;
  }
}

// ---------------- Reports & History ----------------
function openSavedReport(name) {
  navTo("reports");
  loadReports().then(() => previewReport(name));
}

async function loadReports() {
  const body = document.getElementById("reportsBody");
  body.innerHTML = skeletonRows(5, 3);
  try {
    const res = await api("/api/reports");
    state.reportsCache = res.items || [];
    renderReportsTable();
  } catch (e) {
    body.innerHTML = `<tr><td colspan="5" style="color:var(--danger)">${esc(e.message)}</td></tr>`;
  }
}

function renderReportsTable() {
  const body = document.getElementById("reportsBody");
  const q = (document.getElementById("reportsFilter")?.value || "").toLowerCase();
  const kind = document.getElementById("reportsTypeFilter")?.value || "all";
  const items = state.reportsCache.filter(
    (r) => (!q || r.name.toLowerCase().includes(q)) && (kind === "all" || r.kind === kind)
  );
  body.innerHTML = items.length
    ? items
      .map(
        (r) => `<tr>
        <td><code>${esc(r.name)}</code></td>
        <td>${badge(r.kind)}</td>
        <td class="mono">${fmtSize(r.size)}</td>
        <td class="mono">${esc(r.modified)}</td>
        <td class="row">
          ${r.kind === "html" ? `<button class="btn primary" onclick="previewReport('${esc(r.name)}')">View Inline</button>` : ""}
          <a class="btn" href="/api/reports/${r.kind === "json" ? "json" : "view"}?name=${encodeURIComponent(r.name)}" target="_blank">Open Tab</a>
        </td>
      </tr>`
      )
      .join("")
    : `<tr><td colspan="5">${pixelEmptyState("No reports found", "Run a device or local file scan to generate HTML & JSON reports.")}</td></tr>`;
}

function previewReport(name) {
  document.getElementById("reportPreviewTitle").textContent = `Report Preview: ${name}`;
  document.getElementById("reportFrame").src = `/api/reports/view?name=${encodeURIComponent(name)}`;
  document.getElementById("reportPreviewWrap").style.display = "block";
}

async function loadHistory() {
  const body = document.getElementById("historyBody");
  body.innerHTML = skeletonRows(5, 4);
  try {
    const res = await api("/api/history");
    state.historyCache = res.items || [];
    renderHistoryTable();
  } catch (e) {
    body.innerHTML = `<tr><td colspan="5" style="color:var(--danger)">${esc(e.message)}</td></tr>`;
  }
}

function renderHistoryTable() {
  const body = document.getElementById("historyBody");
  const q = (document.getElementById("historyFilter")?.value || "").toLowerCase();
  const risk = document.getElementById("historyRiskFilter")?.value || "all";
  const items = state.historyCache.filter(
    (h) =>
      (!q || (h.file || "").toLowerCase().includes(q) || (h.sha256 || "").toLowerCase().includes(q)) &&
      (risk === "all" || h.risk === risk)
  );
  body.innerHTML = items.length
    ? items
      .map(
        (h) => `<tr><td class="mono">${esc(h.timestamp)}</td><td>${esc(h.file)}</td><td><code>${esc((h.sha256 || "").slice(0, 18))}…</code></td><td>${badge(h.risk)}</td><td class="mono">${h.malicious}/${h.total_engines}</td></tr>`
      )
      .join("")
    : `<tr><td colspan="5">${pixelEmptyState("No local file scan history", "Drop an APK or file in Scan Local File to build your scan archive.")}</td></tr>`;
}

// ---------------- Settings & Features ----------------
async function loadSettings() {
  const s = await api("/api/settings");
  document.getElementById("settingsFilePath").textContent = `Local settings store: ${s.settings_file}`;
  document.getElementById("setAdbPath").value = s.adb_path || "auto";
  document.getElementById("setOutputDir").value = s.output_dir || "";
  document.getElementById("setMode").value = s.mode || "auto";
  document.getElementById("setWorkers").value = s.workers || 3;
  document.getElementById("setProxies").value = (s.proxies || []).join("\n");
  const pills = [];
  if (s.builtin_pool) {
    pills.push(`<span class="pill ok">Built-in Multi-Key Pool: Active (Protected)</span>`);
  }
  if ((s.keys_masked || []).length) {
    s.keys_masked.forEach((k) => pills.push(`<span class="pill ok">${esc(k)}</span>`));
  }
  document.getElementById("keysList").innerHTML = pills.length
    ? pills.join("")
    : `<span class="pill warn">No VirusTotal API keys stored</span>`;

  const f = await api("/api/features");
  document.getElementById("featuresBody").innerHTML = (f.features || [])
    .map((x) => `<tr><td>${badge("ok")} <span class="mono">${esc(x.kind)}</span></td><td><b>${esc(x.feature)}</b></td><td>${esc(x.source)}</td><td>${esc(x.description)}</td></tr>`)
    .join("");
}

async function addApiKey() {
  const inp = document.getElementById("newApiKey");
  const k = inp.value.trim();
  if (!k) return;
  await api("/api/settings", {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ add_api_key: k }),
  });
  inp.value = "";
  await loadSettings();
  await refreshDashboard();
}

async function clearApiKeys() {
  await api("/api/settings", {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ api_keys: [] }),
  });
  await loadSettings();
  await refreshDashboard();
}

async function saveSettings() {
  const msg = document.getElementById("settingsSaveMsg");
  try {
    const proxies = document.getElementById("setProxies").value.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
    await api("/api/settings", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        adb_path: document.getElementById("setAdbPath").value,
        output_dir: document.getElementById("setOutputDir").value,
        mode: document.getElementById("setMode").value,
        workers: Number(document.getElementById("setWorkers").value || 3),
        proxies,
      }),
    });
    msg.textContent = "Settings saved!";
    await refreshDashboard();
  } catch (e) {
    msg.textContent = `Error: ${e.message}`;
  }
}

refreshDashboard();
