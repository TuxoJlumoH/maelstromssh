// MaelstromSSH web UI. Plain browser JavaScript, no build step.
//
// Each tab opens one WebSocket to the server, which holds one SSH
// connection, serial port or Telnet/raw TCP connection: terminal bytes travel as binary frames, everything else as
// JSON (see web/src/conn.rs). Text from the server or remote machines is
// only ever inserted with textContent, never as HTML.
"use strict";

const $ = (selector, root = document) => root.querySelector(selector);

const SEND_CHUNK = 64 * 1024;

function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) {
    if (key === "class") node.className = value;
    else if (key === "text") node.textContent = value;
    else if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
    else if (value !== undefined && value !== null && value !== false) node.setAttribute(key, value === true ? "" : value);
  }
  for (const child of children) if (child != null) node.append(child);
  return node;
}

// The access token arrives in the link's #fragment (never sent to any
// server) and is kept in localStorage (default mode, per origin/port) or
// sessionStorage (--app mode, per tab, signalled via &app=1). It goes with
// every request as a header; there is no cookie, because browsers send
// cookies to every port on 127.0.0.1.
const TOKEN_KEY = "maelstromssh-token";
const APP_KEY = "maelstromssh-app";
let pendingLaunch = null;
{
  const params = new URLSearchParams(location.hash.replace(/^#/, ""));
  const tokenParam = params.get("token");
  const appParam = params.get("app") === "1";
  const launchParam = params.get("launch");
  if (tokenParam && /^[0-9a-f]+$/.test(tokenParam)) {
    if (appParam) {
      sessionStorage.setItem(APP_KEY, "1");
      sessionStorage.setItem(TOKEN_KEY, tokenParam);
    } else {
      sessionStorage.removeItem(APP_KEY);
      localStorage.setItem(TOKEN_KEY, tokenParam);
    }
  } else if (appParam) {
    sessionStorage.setItem(APP_KEY, "1");
  }
  if (launchParam && /^[0-9a-f]+$/.test(launchParam)) pendingLaunch = launchParam;
  if (location.hash) history.replaceState(null, "", "/");
}
const isAppMode = () => sessionStorage.getItem(APP_KEY) === "1";
const tokenStorage = () => (isAppMode() ? sessionStorage : localStorage);
const token = () => tokenStorage().getItem(TOKEN_KEY) || "";

/// Shown when there is no valid token (e.g. opened without a link).
/// Only forgets `refused`, not a newer token another tab stored meanwhile.
function needLink(refused) {
  clearPresenceRetry();
  if (token() === refused) tokenStorage().removeItem(TOKEN_KEY);
  if (!$("#server-gone").hidden) return;
  $("#welcome").replaceChildren(
    el("img", { src: "/assets/icon.svg", alt: "", width: "72", height: "72" }),
    el("h1", { text: "MaelstromSSH" }),
    el("p", { class: "muted", text: "Open the link that maelstromssh-web printed when it started." }));
  for (const b of document.querySelectorAll("#sidebar button")) b.disabled = true;
}

function hasOpenWebSocket() {
  if (presenceWs && presenceWs.readyState !== WebSocket.CLOSED) return true;
  return tabs.some((t) => t.ws && t.ws.readyState !== WebSocket.CLOSED);
}

function showServerGone(statusText = "") {
  clearPresenceRetry();
  for (const d of document.querySelectorAll("dialog[open]")) d.close("cancel");
  const status = $("#server-gone-status");
  status.textContent = statusText;
  status.hidden = !statusText;
  $("#server-gone").hidden = false;
  $("#server-gone-retry").focus();
}

function hideServerGone() {
  $("#server-gone-status").hidden = true;
  $("#server-gone").hidden = true;
}

let probingServer = false;
async function probeServerOnce() {
  if (probingServer || hasOpenWebSocket() || !$("#server-gone").hidden) return;
  probingServer = true;
  try {
    await api("GET", "/api/hosts");
    if (isAppMode() && token() && !presenceWs) schedulePresenceRetry();
  } catch (_) {
    // api() shows the server-gone overlay when no WebSockets remain open.
  } finally {
    probingServer = false;
  }
}

async function api(method, url, body) {
  const used = token();
  const options = { method, headers: { Authorization: `Bearer ${used}` } };
  if (body !== undefined) {
    options.headers["Content-Type"] = "application/json";
    options.body = JSON.stringify(body);
  }
  let response;
  try {
    response = await fetch(url, options);
  } catch (err) {
    if (!hasOpenWebSocket()) showServerGone();
    throw err;
  }
  if (response.status === 401) {
    if (used && isAppMode()) {
      if (token() === used) tokenStorage().removeItem(TOKEN_KEY);
      if (!hasOpenWebSocket()) showServerGone();
    } else {
      needLink(used);
    }
  } else if (response.status === 502 || response.status === 503 || response.status === 504) {
    if (!hasOpenWebSocket()) showServerGone();
  }
  if (!response.ok) {
    const text = await response.text();
    throw new Error(text || `${response.status} ${response.statusText}`);
  }
  return response.status === 204 ? null : response.json();
}

function formatSize(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  const units = ["KiB", "MiB", "GiB", "TiB"];
  let value = bytes;
  let unit = -1;
  do { value /= 1024; unit++; } while (value >= 1024 && unit < units.length - 1);
  return `${value.toFixed(value < 10 ? 1 : 0)} ${units[unit]}`;
}

function formatTime(seconds) {
  if (seconds == null) return "";
  const date = new Date(seconds * 1000);
  // Like `ls -l`: the year only when it isn't this year, so names get more room.
  const year = date.getFullYear() === new Date().getFullYear() ? undefined : "numeric";
  return date.toLocaleString(undefined, {
    year, month: "short", day: "numeric", hour: "2-digit", minute: "2-digit",
  });
}

function formatMode(perm, dir, link) {
  if (perm == null) return "";
  const kind = link ? "l" : dir ? "d" : "-";
  let text = kind;
  for (const shift of [6, 3, 0]) {
    const bits = (perm >> shift) & 7;
    text += (bits & 4 ? "r" : "-") + (bits & 2 ? "w" : "-") + (bits & 1 ? "x" : "-");
  }
  return text;
}

function joinPath(dir, name) {
  return dir.endsWith("/") ? dir + name : `${dir}/${name}`;
}

function parentPath(path) {
  if (path === "/" || !path.includes("/")) return "/";
  const parent = path.replace(/\/+$/, "").replace(/\/[^/]*$/, "");
  return parent === "" ? "/" : parent;
}

// ---------------------------------------------------------------------------
// Dialogs. Questions (login prompts, confirmations) are queued so that two
// tabs asking at once take turns.

const askDialog = $("#ask-dialog");
const askQueue = [];
let asking = null;

/// Shows a question; resolves with the answer, or null when cancelled.
/// `spec`: { title, message, fields: [{label, secret, value}], ok, cancel,
///           danger, monospace, owner }
function ask(spec) {
  return new Promise((resolve) => {
    askQueue.push({ spec, resolve });
    if (!asking) nextQuestion();
  });
}

function nextQuestion() {
  asking = askQueue.shift() || null;
  if (!asking) return;
  const { spec } = asking;
  $(".title", askDialog).textContent = spec.title;
  const message = $(".message", askDialog);
  message.textContent = spec.message || "";
  message.hidden = !spec.message;
  const fields = $(".fields", askDialog);
  fields.replaceChildren();
  if (spec.monospace) fields.append(el("div", { class: "fingerprint", text: spec.monospace }));
  if (spec.preview) fields.append(el("pre", { class: "paste-preview", text: spec.preview }));
  for (const field of spec.fields || []) {
    const input = el("input", {
      type: field.secret ? "password" : "text",
      autocomplete: field.secret ? "off" : "off",
      spellcheck: "false",
    });
    input.value = field.value || "";
    fields.append(el("label", { text: field.label }, input));
  }
  const ok = $(".ok", askDialog);
  ok.textContent = spec.ok || "OK";
  ok.classList.toggle("danger", !!spec.danger);
  ok.classList.toggle("primary", !spec.danger);
  $(".cancel", askDialog).textContent = spec.cancel || "Cancel";
  askDialog.returnValue = "";
  askDialog.showModal();
  // Dangerous confirmations start on Cancel, so a stray Enter is harmless.
  const first = $("input", fields);
  (first || (spec.danger ? $(".cancel", askDialog) : ok)).focus();
}

askDialog.addEventListener("close", () => {
  if (!asking) return;
  const current = asking;
  let answer = null;
  if (askDialog.returnValue === "ok") {
    const values = [...askDialog.querySelectorAll(".fields input")].map((i) => i.value);
    answer = current.spec.fields && current.spec.fields.length ? values : true;
  }
  $(".fields", askDialog).replaceChildren(); // drop typed secrets
  asking = null;
  current.resolve(answer);
  nextQuestion();
});

/// Drops the questions of a closed tab, or only the one with `serverId`.
function cancelQuestions(owner, serverId) {
  const matches = (spec) => spec.owner === owner && (serverId === undefined || spec.serverId === serverId);
  for (let i = askQueue.length - 1; i >= 0; i--) {
    if (matches(askQueue[i].spec)) askQueue.splice(i, 1)[0].resolve(null);
  }
  if (asking && matches(asking.spec)) askDialog.close("cancel");
}

// ---------------------------------------------------------------------------
// Tabs

const tabsBar = $("#tabs");
const views = $("#views");
const welcome = $("#welcome");
const tabs = [];
let selected = null;

const FONT_SIZE_KEY = "maelstromssh.fontSize";
const DEFAULT_FONT_SIZE = 14;
const MIN_FONT_SIZE = 8;
const MAX_FONT_SIZE = 32;

function clampFontSize(n) {
  return Math.min(MAX_FONT_SIZE, Math.max(MIN_FONT_SIZE, Math.round(n)));
}

function loadFontSize() {
  const raw = localStorage.getItem(FONT_SIZE_KEY);
  if (raw === null || raw.trim() === "") return DEFAULT_FONT_SIZE;
  const n = Number(raw);
  return Number.isFinite(n) ? clampFontSize(n) : DEFAULT_FONT_SIZE;
}

let fontSize = loadFontSize();

function updateFontControls() {
  for (const tab of tabs) {
    tab.fontDecButton.disabled = fontSize <= MIN_FONT_SIZE;
    tab.fontIncButton.disabled = fontSize >= MAX_FONT_SIZE;
    tab.fontResetButton.textContent = `${fontSize}px`;
  }
}

function setFontSize(next) {
  fontSize = clampFontSize(next);
  localStorage.setItem(FONT_SIZE_KEY, String(fontSize));
  for (const tab of tabs) {
    tab.term.options.fontSize = fontSize;
    tab.refit();
  }
  updateFontControls();
}

function fontShortcutAction(e) {
  if (!e.ctrlKey || !e.altKey) return null;
  if (!e.shiftKey && (e.key === "=" || e.key === "+" || e.code === "Equal" || e.code === "NumpadAdd")) return "inc";
  if (e.key === "+" && e.code === "Equal") return "inc";
  if (!e.shiftKey && (e.key === "-" || e.code === "Minus" || e.code === "NumpadSubtract")) return "dec";
  if (!e.shiftKey && (e.key === "0" || e.code === "Digit0" || e.code === "Numpad0")) return "reset";
  return null;
}

function updateDocumentTitle() {
  const bell = tabs.some((t) => t.hasBell) ? "🔔 " : "";
  if (!selected) {
    document.title = `${bell}MaelstromSSH`;
    return;
  }
  const prefix = selected.state === "connecting" ? "⟳ "
    : selected.state === "closed" ? "✕ "
    : "";
  document.title = `${bell}${prefix}${selected.title} — MaelstromSSH`;
}

function clearSelectedBell() {
  if (!document.hidden && document.hasFocus() && selected && selected.hasBell) {
    selected.hasBell = false;
    updateDocumentTitle();
  }
}

document.addEventListener("visibilitychange", clearSelectedBell);
window.addEventListener("focus", clearSelectedBell);

const encoder = new TextEncoder();

const TERMINAL_THEME = {
  background: "#0b0d11",
  foreground: "#d7dce5",
  cursor: "#d7dce5",
  selectionBackground: "#3a4a6b",
  black: "#1c2028", red: "#f0605a", green: "#3fb950", yellow: "#d29922",
  blue: "#4f8cff", magenta: "#c678dd", cyan: "#39c5cf", white: "#d7dce5",
  brightBlack: "#5c6370", brightRed: "#ff7b72", brightGreen: "#56d364", brightYellow: "#e3b341",
  brightBlue: "#79c0ff", brightMagenta: "#d2a8ff", brightCyan: "#56d4dd", brightWhite: "#ffffff",
};

const FORWARD_HELP = {
  local: "[bind:]port:host:hostport. Connections to this machine's port go through the server to host:hostport.",
  remote: "[bind:]port:host:hostport. Connections to the server's port come back to host:hostport from here.",
  dynamic: "[bind:]port. A SOCKS5 proxy on this machine that connects through the server.",
};

class Tab {
  /// `target`: what to send in `connect` ({target, port, identity},
  /// {serial: {device, baud, ...}}, {tcp: {protocol, host, port}} or
  /// {profile}; `log: true` also saves the output to a file).
  constructor(title, target) {
    this.title = title;
    this.target = target;
    /// The server's id for the SSH connection (files, forwards); null for
    /// other protocols and while not connected.
    this.conn = null;
    this.live = false;
    this.state = "connecting";
    this.hasActivity = false;
    this.hasBell = false;
    this.ws = null;
    this.nextId = 1;
    this.replies = new Map();
    this.cwd = null;

    this.button = el("div", { class: "tab", role: "tab", tabindex: "0", title, onclick: () => select(this) },
      el("span", { class: "activity-dot", "aria-hidden": "true" }),
      el("span", { class: "label", text: title }),
      el("button", { class: "close", title: "Close", "aria-label": "Close tab",
        onclick: (e) => { e.stopPropagation(); this.close(); } }, "×"));
    this.button.addEventListener("keydown", (e) => { if (e.key === "Enter") select(this); });
    tabsBar.append(this.button);

    this.view = $("#tab-view").content.firstElementChild.cloneNode(true);
    views.append(this.view);
    this.status = $(".status-text", this.view);
    this.logBadge = $(".log-badge", this.view);
    this.warnings = $(".warnings", this.view);
    this.filesPanel = $(".files-panel", this.view);
    this.forwardsPanel = $(".forwards-panel", this.view);
    this.filesButton = $(".toggle-files", this.view);
    this.forwardsButton = $(".toggle-forwards", this.view);
    this.breakButton = $(".send-break", this.view);
    this.fontDecButton = $(".font-dec", this.view);
    this.fontResetButton = $(".font-reset", this.view);
    this.fontIncButton = $(".font-inc", this.view);
    this.fontDecButton.addEventListener("click", () => { setFontSize(fontSize - 1); if (this.live) this.term.focus(); });
    this.fontResetButton.addEventListener("click", () => { setFontSize(DEFAULT_FONT_SIZE); if (this.live) this.term.focus(); });
    this.fontIncButton.addEventListener("click", () => { setFontSize(fontSize + 1); if (this.live) this.term.focus(); });
    this.breakButton.addEventListener("click", () => this.sendBreak());
    $(".open-snippets", this.view).addEventListener("click", () => openSnippetPicker());
    if (target.serial || target.tcp) {
      this.filesButton.hidden = true;
      this.forwardsButton.hidden = true;
    }

    this.term = new Terminal({
      cursorBlink: true,
      fontFamily: '"JetBrains Mono", "Fira Code", "DejaVu Sans Mono", ui-monospace, monospace',
      fontSize,
      // At 1.0 some fonts (Noto Sans Mono) lose the underscore row.
      lineHeight: 1.2,
      scrollback: 10000,
      theme: TERMINAL_THEME,
      allowProposedApi: false,
    });
    this.fit = new FitAddon.FitAddon();
    this.term.loadAddon(this.fit);
    const termWrap = $(".terminal-wrap", this.view);
    this.term.open($(".terminal", this.view));
    termWrap.addEventListener("paste", (e) => {
      if (!this.live || this.term.modes.bracketedPasteMode) return;
      const text = e.clipboardData?.getData("text/plain");
      if (!text || !/[\r\n]/.test(text)) return;
      e.preventDefault();
      e.stopPropagation();
      this.confirmPaste(text);
    }, { capture: true });
    this.term.attachCustomKeyEventHandler((e) => {
      if (e.type === "keydown" && e.ctrlKey && e.shiftKey && !e.altKey
        && (e.key === "C" || e.key === "c") && this.term.hasSelection()) {
        e.preventDefault();
        navigator.clipboard?.writeText(this.term.getSelection()).catch(() => {});
        return false;
      }
      // Let Ctrl+Alt+S and font-size shortcuts reach window instead of the shell.
      if (e.ctrlKey && e.altKey && !e.shiftKey && (e.key === "s" || e.key === "S")) {
        return false;
      }
      if (fontShortcutAction(e) !== null) {
        return false;
      }
      return true;
    });
    this.term.onData((data) => this.sendBytes(encoder.encode(data)));
    this.term.onBinary((data) => this.sendBytes(Uint8Array.from(data, (c) => c.charCodeAt(0) & 0xff)));
    this.term.onResize(({ cols, rows }) => this.sendJson({ type: "resize", cols, rows }));
    // The tab keeps the host name, so tabs stay distinguishable; the
    // shell's window title goes into the tooltip.
    this.term.onTitleChange((t) => { this.button.title = t ? `${title} — ${t}` : title; });
    this.term.onBell(() => {
      if (this !== selected || document.hidden || !document.hasFocus()) {
        this.hasBell = true;
        updateDocumentTitle();
      }
    });
    this.resizer = new ResizeObserver(() => this.refit());
    this.resizer.observe(termWrap);

    this.setupFiles();
    this.setupForwards();
    $(".toggle-files", this.view).addEventListener("click", () => this.togglePanel(this.filesPanel));
    $(".toggle-forwards", this.view).addEventListener("click", () => this.togglePanel(this.forwardsPanel));
    for (const close of this.view.querySelectorAll(".close-panel")) {
      close.addEventListener("click", () => this.togglePanel(close.closest(".panel"), false));
    }

    tabs.push(this);
    updateFontControls();
    select(this);
    this.connect();
  }

  setActivity(active) {
    if (this.hasActivity === active) return;
    this.hasActivity = active;
    this.button.classList.toggle("activity", active);
  }

  async confirmPaste(text) {
    const MAX_PREVIEW_LINES = 10;
    const lines = text.replace(/\r\n?/g, "\n").split("\n");
    const shown = lines.slice(0, MAX_PREVIEW_LINES).join("\n");
    const preview = lines.length > MAX_PREVIEW_LINES
      ? `${shown}\n… (${lines.length - MAX_PREVIEW_LINES} more lines)`
      : shown;
    const ok = await ask({
      owner: this,
      title: "Confirm multi-line paste",
      message: `Paste ${lines.length} lines into ${this.title}? Each newline will be sent as Enter.`,
      preview,
      ok: "Paste",
      cancel: "Cancel",
    });
    if (ok && this.live) this.term.paste(text);
    if (this.live) this.term.focus();
  }

  refit() {
    if (this.view.hidden) return;
    try { this.fit.fit(); } catch (_) { /* not laid out yet */ }
  }

  setState(state, text) {
    this.state = state;
    this.view.classList.toggle("connected", state === "connected");
    this.view.classList.toggle("closed", state === "closed");
    this.status.textContent = text;
    const ready = state === "connected";
    this.live = ready;
    const ssh = this.conn !== null;
    this.filesButton.disabled = !(ready && ssh);
    this.forwardsButton.disabled = !(ready && ssh);
    this.breakButton.disabled = !ready;
    if (!ready) {
      this.togglePanel(this.filesPanel, false);
      this.togglePanel(this.forwardsPanel, false);
    }
    if (this === selected) updateDocumentTitle();
  }

  connect() {
    $(".closed-banner", this.view)?.remove();
    this.warnings.replaceChildren();
    this.warnings.hidden = true;
    this.conn = null;
    this.setCwd(null);
    this.entries = [];
    this.fileRows.replaceChildren();
    this.filesMessage.textContent = "";
    this.abortUploads();
    this.transfers.replaceChildren();
    const forwardError = $(".forward-error", this.forwardsPanel);
    forwardError.textContent = "";
    forwardError.hidden = true;
    this.setState("connecting", `Connecting to ${this.title}…`);
    this.refit();

    const ws = new WebSocket(`ws://${location.host}/ws`, ["maelstromssh", `token-${token()}`]);
    ws.binaryType = "arraybuffer";
    this.ws = ws;
    ws.onopen = () => {
      if (this.target.launch) {
        this.sendJson({ type: "connect_launch", launch: this.target.launch, cols: this.term.cols, rows: this.term.rows });
      } else if (this.target.reconnect) {
        this.sendJson({ type: "connect_reconnect", reconnect: this.target.reconnect, cols: this.term.cols, rows: this.term.rows });
      } else {
        this.sendJson({ type: "connect", ...this.target, cols: this.term.cols, rows: this.term.rows });
      }
    };
    ws.onmessage = (event) => {
      if (event.data instanceof ArrayBuffer) {
        this.term.write(new Uint8Array(event.data));
        if (this !== selected) this.setActivity(true);
      } else {
        this.handle(JSON.parse(event.data));
      }
    };
    ws.onclose = () => {
      if (this.ws !== ws) return;
      this.ws = null;
      for (const { reject } of this.replies.values()) reject(new Error("disconnected"));
      this.replies.clear();
      cancelQuestions(this);
      if (!this.view.classList.contains("closed")) {
        // Whatever answers on this port now may not be the server that
        // started this page (and a restarted one has a new token), so
        // offer no Reconnect that would send it a login.
        this.closed("Lost the connection to maelstromssh-web. Start it again and open the new link it prints.",
          { serverLost: true });
        if (!hasOpenWebSocket()) probeServerOnce();
      }
    };
  }

  sendJson(message) {
    if (this.ws && this.ws.readyState === WebSocket.OPEN) this.ws.send(JSON.stringify(message));
  }

  /// Large pastes go in chunks: the server refuses messages over 1 MiB.
  sendBytes(bytes) {
    if (!(this.live && this.ws && this.ws.readyState === WebSocket.OPEN)) return;
    for (let i = 0; i < bytes.length; i += SEND_CHUNK) this.ws.send(bytes.subarray(i, i + SEND_CHUNK));
  }

  /// Sends a request that the server answers with a `reply`.
  request(message) {
    return new Promise((resolve, reject) => {
      if (!this.ws || this.ws.readyState !== WebSocket.OPEN) {
        reject(new Error("not connected"));
        return;
      }
      const id = this.nextId++;
      this.replies.set(id, { resolve, reject });
      this.sendJson({ ...message, id });
    });
  }

  async handle(msg) {
    switch (msg.type) {
      case "ask":
        this.sendJson({ type: "answer", id: msg.id, value: await this.answer(msg) });
        break;
      case "ask_cancel":
        cancelQuestions(this, msg.id);
        break;
      case "warning":
        this.warnings.append(el("div", { text: `⚠ ${msg.message}` }));
        this.warnings.hidden = false;
        break;
      case "launch_params": {
        this.target = msg.reconnect ? { reconnect: msg.reconnect } : { launch: this.target.launch };
        if (msg.protocol && msg.protocol !== "ssh") {
          this.filesButton.hidden = true;
          this.forwardsButton.hidden = true;
        }
        break;
      }
      case "ready": {
        this.conn = msg.conn ?? null;
        const ssh = msg.conn != null;
        this.filesButton.hidden = !ssh;
        this.forwardsButton.hidden = !ssh;
        // Serial lines and Telnet have a break signal; raw TCP has none.
        this.breakButton.hidden = !(msg.protocol === "serial" || msg.protocol === "telnet");
        this.setState("connected", msg.label);
        this.logBadge.hidden = !msg.log;
        this.logBadge.title = msg.log ? `Saving the output to ${msg.log}` : "";
        this.renderForwards(msg.forwards);
        this.term.focus();
        break;
      }
      case "reply": {
        const pending = this.replies.get(msg.id);
        if (!pending) break;
        this.replies.delete(msg.id);
        if (msg.ok) pending.resolve(msg.data);
        else pending.reject(new Error(msg.error));
        break;
      }
      case "forwards":
        this.renderForwards(msg.list);
        break;
      case "closed":
        this.closed(msg.reason);
        break;
    }
  }

  /// Turns a server question into a dialog; returns the answer to send.
  async answer(q) {
    if (q.kind === "secret") {
      const values = await ask({ owner: this, serverId: q.id, title: this.title, message: q.prompt,
        fields: [{ label: "", secret: true }], ok: "Continue" });
      return values ? values[0] : null;
    }
    if (q.kind === "host_key") {
      const answer = await ask({
        owner: this,
        serverId: q.id,
        title: "Unknown host key",
        message: `The authenticity of ${q.host}:${q.port} can't be established. ` +
          "Check that this fingerprint matches the server before trusting it. " +
          "It will be saved to ~/.ssh/known_hosts.",
        monospace: q.fingerprint,
        ok: "Trust and connect",
      });
      return answer === true;
    }
    if (q.kind === "keyboard_interactive") {
      const message = [q.name, q.instructions].filter(Boolean).join("\n");
      if (q.prompts.length === 0) return [];
      return ask({ owner: this, serverId: q.id, title: this.title, message: message || "The server asks:",
        fields: q.prompts.map((p) => ({ label: p.text, secret: !p.echo })), ok: "Continue" });
    }
    return null;
  }

  /// A serial or Telnet break, e.g. to stop a router's boot and enter
  /// ROM monitor.
  async sendBreak() {
    this.breakButton.disabled = true;
    try {
      await this.request({ type: "break" });
    } catch (e) {
      this.warnings.append(el("div", { text: `⚠ Could not send a break: ${e.message}` }));
      this.warnings.hidden = false;
    } finally {
      this.breakButton.disabled = !this.live;
      this.term.focus();
    }
  }

  closed(reason, { serverLost = false } = {}) {
    this.conn = null;
    this.abortUploads();
    this.setState("closed", reason);
    this.renderForwards([]); // the server stops them with the connection
    cancelQuestions(this);
    $(".closed-banner", this.view)?.remove();
    const canReconnect = !serverLost && !this.target.launch;
    const banner = el("div", { class: "closed-banner" },
      el("span", { class: "text", text: reason }),
      reason.includes("known_hosts") ? el("button", { onclick: () => openKnownHosts() }, "Known hosts…") : null,
      canReconnect ? el("button", { class: "primary", onclick: () => this.reconnect() }, "Reconnect") : null,
      el("button", { onclick: () => this.close() }, "Close tab"));
    $(".terminal-wrap", this.view).append(banner);
    if (this.ws) this.ws.close();
  }

  reconnect() {
    this.term.write("\r\n");
    this.connect();
  }

  async close() {
    if (this.closing) return;
    if (this.live) {
      const ok = await ask({
        owner: this,
        title: "Close connection?",
        message: `Disconnect ${this.title}?`,
        ok: "Disconnect",
        danger: true,
      });
      if (!ok) return;
    }
    if (this.closing) return;
    this.closing = true;
    cancelQuestions(this);
    this.abortUploads();
    const ws = this.ws;
    this.ws = null;
    if (ws) ws.close();
    this.resizer.disconnect();
    this.term.dispose();
    this.view.remove();
    this.button.remove();
    const index = tabs.indexOf(this);
    if (index !== -1) tabs.splice(index, 1);
    if (selected === this) select(tabs[Math.min(index, tabs.length - 1)] || null);
    else updateDocumentTitle();
  }

  togglePanel(panel, show) {
    const other = panel === this.filesPanel ? this.forwardsPanel : this.filesPanel;
    const visible = show ?? panel.hidden;
    panel.hidden = !visible;
    if (visible) other.hidden = true;
    this.filesButton.classList.toggle("active", !this.filesPanel.hidden);
    this.forwardsButton.classList.toggle("active", !this.forwardsPanel.hidden);
    if (visible && panel === this.filesPanel) this.listFiles(this.cwd ?? "");
    if (visible && panel === this.forwardsPanel) $(".forward-spec", panel).focus();
    if (!visible && this.live) this.term.focus();
    requestAnimationFrame(() => this.refit());
  }

  // ------------------------------------------------------------------ files

  setupFiles() {
    const panel = this.filesPanel;
    this.pathInput = $(".path", panel);
    this.fileRows = $("tbody", panel);
    this.filesMessage = $(".files-message", panel);
    this.transfers = $(".transfers", panel);
    this.uploads = new Set();
    this.entries = [];
    this.listing = 0;
    this.folderButtons = [$(".mkdir", panel), $(".upload", panel), $(".refresh", panel), $(".up", panel)];
    $(".path-bar", panel).addEventListener("submit", (e) => {
      e.preventDefault();
      this.listFiles(this.pathInput.value.trim());
    });
    $(".up", panel).addEventListener("click", () => this.listFiles(parentPath(this.cwd ?? "/")));
    $(".refresh", panel).addEventListener("click", () => this.listFiles(this.cwd ?? ""));
    $(".mkdir", panel).addEventListener("click", () => this.makeDir());
    const fileInput = $(".file-input", panel);
    $(".upload", panel).addEventListener("click", () => fileInput.click());
    fileInput.addEventListener("change", () => {
      this.uploadFiles([...fileInput.files]);
      fileInput.value = "";
    });

    const zone = $(".drop-zone", panel);
    zone.addEventListener("dragover", (e) => {
      if (!e.dataTransfer.types.includes("Files")) return;
      e.preventDefault();
      zone.classList.add("dragging");
    });
    zone.addEventListener("dragleave", () => zone.classList.remove("dragging"));
    zone.addEventListener("drop", (e) => {
      e.preventDefault();
      zone.classList.remove("dragging");
      const files = [];
      let folders = 0;
      for (const item of e.dataTransfer.items) {
        if (item.kind !== "file") continue;
        const entry = item.webkitGetAsEntry && item.webkitGetAsEntry();
        if (entry && entry.isDirectory) { folders++; continue; }
        const file = item.getAsFile();
        if (file) files.push(file);
      }
      if (folders) this.filesMessage.textContent = "Folders can't be uploaded; drop the files inside them instead.";
      if (this.cwd !== null) this.uploadFiles(files);
    });
  }

  /// The folder shown; actions that need one are disabled without it.
  setCwd(path) {
    this.cwd = path;
    for (const b of this.folderButtons) b.disabled = path === null;
  }

  async listFiles(path) {
    if (!this.conn) return;
    // Only the latest listing counts, if replies arrive out of order.
    const listing = ++this.listing;
    this.filesMessage.textContent = "Loading…";
    try {
      const result = await this.request({ type: "sftp", op: "list", path });
      if (listing !== this.listing) return;
      this.setCwd(result.path);
      this.pathInput.value = result.path;
      this.renderFiles(result.entries);
      this.filesMessage.textContent = result.entries.length ? "" : "This folder is empty.";
    } catch (e) {
      if (listing !== this.listing) return;
      this.filesMessage.textContent = e.message;
      this.pathInput.value = this.cwd ?? path;
    }
  }

  renderFiles(entries) {
    this.entries = entries;
    entries.sort((a, b) => (b.dir - a.dir) || a.name.localeCompare(b.name));
    const rows = entries.map((entry) => {
      const path = joinPath(this.cwd, entry.name);
      const name = el("button", {
        class: entry.dir ? "dir" : "",
        title: entry.dir ? `Open ${entry.name}` : `Download ${entry.name}`,
        text: (entry.dir ? "📁 " : "📄 ") + entry.name + (entry.link ? " →" : ""),
        onclick: () => entry.dir ? this.listFiles(path) : this.download(path),
      });
      const actions = el("td", { class: "actions" },
        entry.dir ? null : el("button", { title: "Download", "aria-label": `Download ${entry.name}`,
          onclick: () => this.download(path) }, "⬇"),
        el("button", { title: "Rename", "aria-label": `Rename ${entry.name}`,
          onclick: () => this.rename(entry.name) }, "✎"),
        el("button", { title: "Delete", "aria-label": `Delete ${entry.name}`,
          onclick: () => this.remove(entry) }, "🗑"));
      return el("tr", { title: formatMode(entry.perm, entry.dir, entry.link) },
        el("td", { class: "name" }, name),
        el("td", { class: "num", text: entry.dir ? "" : formatSize(entry.size) }),
        el("td", { class: "when", text: formatTime(entry.mtime) }),
        actions);
    });
    this.fileRows.replaceChildren(...rows);
  }

  /// The browser downloads by itself (straight to disk) with a one-time
  /// ticket, since it can't send the token header for a plain link.
  async download(path) {
    try {
      const { ticket } = await api("POST", `/api/conn/${this.conn}/download`, { path });
      const link = el("a", { href: `/download/${ticket}`, download: path.split("/").pop() });
      document.body.append(link);
      link.click();
      link.remove();
    } catch (e) {
      this.filesMessage.textContent = e.message;
    }
  }

  async uploadFiles(files) {
    const dir = this.cwd;
    if (dir === null) return;
    for (const file of files) {
      const existing = this.entries.find((e) => e.name === file.name);
      if (existing?.dir) {
        this.transfers.append(this.failedRow(`${file.name}: there is a folder with this name in ${dir}`));
        continue;
      }
      if (existing) {
        const ok = await ask({ owner: this, title: "Replace file?",
          message: `${file.name} already exists in ${dir}. Replace it?`, ok: "Replace", danger: true });
        if (!ok) continue;
      }
      await this.upload(file, joinPath(dir, file.name));
    }
    if (this.cwd === dir) this.listFiles(dir);
  }

  failedRow(message) {
    const row = el("div", { class: "transfer failed" }, el("span", { text: message }));
    row.append(el("button", { class: "icon", "aria-label": "Dismiss", onclick: () => row.remove() }, "×"));
    return row;
  }

  abortUploads() {
    for (const xhr of this.uploads) xhr.abort();
    this.uploads.clear();
  }

  upload(file, path) {
    const progress = el("progress", { max: "100", value: "0" });
    const label = el("span", { text: `Uploading ${file.name} (0 B / ${formatSize(file.size)})` });
    const cancelBtn = el("button", {
      class: "icon",
      title: "Cancel upload",
      "aria-label": `Cancel ${file.name}`,
    }, "×");
    const barRow = el("div", { class: "transfer-bar" }, progress, cancelBtn);
    const row = el("div", { class: "transfer" }, label, barRow);
    this.transfers.append(row);
    return new Promise((resolve) => {
      const xhr = new XMLHttpRequest();
      const startedAt = performance.now();
      let bodySent = false;
      cancelBtn.addEventListener("click", () => {
        if (!bodySent) xhr.abort();
      });
      this.uploads.add(xhr);
      xhr.onloadend = () => this.uploads.delete(xhr);
      xhr.open("PUT", `/api/conn/${this.conn}/upload?path=${encodeURIComponent(path)}`);
      xhr.setRequestHeader("Authorization", `Bearer ${token()}`);
      xhr.upload.onprogress = (e) => {
        if (!e.lengthComputable) return;
        const pct = e.total > 0 ? Math.round((100 * e.loaded) / e.total) : 0;
        progress.value = pct;
        const elapsed = (performance.now() - startedAt) / 1000;
        const speed = elapsed > 0.2 ? ` · ${formatSize(Math.round(e.loaded / elapsed))}/s` : "";
        label.textContent = `Uploading ${file.name} — ${formatSize(e.loaded)} / ${formatSize(e.total)} (${pct}%)${speed}`;
      };
      xhr.upload.onload = () => {
        bodySent = true;
        cancelBtn.disabled = true;
        cancelBtn.title = "Finishing on server…";
        label.textContent = `Finishing ${file.name} on server…`;
      };
      const fail = (message) => {
        row.classList.add("failed");
        label.textContent = `${file.name}: ${message}`;
        barRow.remove();
        row.append(el("button", { class: "icon", "aria-label": "Dismiss", onclick: () => row.remove() }, "×"));
        resolve();
      };
      xhr.onload = () => {
        if (xhr.status >= 200 && xhr.status < 300) {
          row.remove();
          resolve();
        } else {
          fail(xhr.responseText || `HTTP ${xhr.status}`);
        }
      };
      xhr.onerror = () => fail("upload failed");
      xhr.onabort = () => fail(bodySent ? "aborted after sending (server may have saved file)" : "cancelled");
      xhr.send(file);
    });
  }

  async makeDir() {
    if (this.cwd === null) return;
    const values = await ask({ owner: this, title: "New folder", message: `In ${this.cwd}`,
      fields: [{ label: "Name" }], ok: "Create" });
    const name = values && values[0].trim();
    if (!name) return;
    await this.sftpAction({ op: "mkdir", path: joinPath(this.cwd, name) });
  }

  async rename(oldName) {
    if (this.cwd === null) return;
    const values = await ask({ owner: this, title: "Rename", fields: [{ label: "New name", value: oldName }],
      ok: "Rename" });
    const name = values && values[0].trim();
    if (!name || name === oldName) return;
    await this.sftpAction({ op: "rename", from: joinPath(this.cwd, oldName), to: joinPath(this.cwd, name) });
  }

  async remove(entry) {
    const what = entry.dir ? "folder" : "file";
    const ok = await ask({ owner: this, title: `Delete ${what}?`,
      message: `${joinPath(this.cwd, entry.name)} will be deleted from the server.` +
        (entry.dir ? " Only empty folders can be deleted." : ""),
      ok: "Delete", danger: true });
    if (!ok) return;
    await this.sftpAction({ op: "remove", path: joinPath(this.cwd, entry.name), dir: entry.dir && !entry.link });
  }

  async sftpAction(op) {
    try {
      await this.request({ type: "sftp", ...op });
      await this.listFiles(this.cwd);
    } catch (e) {
      this.filesMessage.textContent = e.message;
    }
  }

  // --------------------------------------------------------------- forwards

  setupForwards() {
    const panel = this.forwardsPanel;
    const kind = $(".forward-kind", panel);
    const spec = $(".forward-spec", panel);
    const help = $(".forward-help", panel);
    const error = $(".forward-error", panel);
    const placeholders = { local: "8080:localhost:80", remote: "9000:localhost:3000", dynamic: "1080" };
    const update = () => {
      help.textContent = FORWARD_HELP[kind.value];
      spec.placeholder = placeholders[kind.value];
    };
    kind.addEventListener("change", update);
    update();
    $(".forward-form", panel).addEventListener("submit", async (e) => {
      e.preventDefault();
      if (!spec.value.trim()) return;
      error.hidden = true;
      try {
        await this.request({ type: "forward_add", kind: kind.value, spec: spec.value.trim() });
        spec.value = "";
      } catch (err) {
        error.textContent = err.message;
        error.hidden = false;
      }
    });
  }

  renderForwards(list) {
    const panel = this.forwardsPanel;
    const items = (list || []).map((f) => el("li", {},
      el("span", { class: "badge", text: { local: "L", remote: "R", dynamic: "SOCKS" }[f.kind] }),
      el("div", { class: "info" },
        el("div", { class: "spec", text: f.spec }),
        el("div", { class: "detail", text: `${f.listen} → ${f.dest}` })),
      el("button", { onclick: () => this.request({ type: "forward_stop", forward: f.id }).catch(() => {}) }, "Stop")));
    $(".forward-list", panel).replaceChildren(...items);
    $(".no-forwards", panel).hidden = items.length > 0;
    this.forwardsButton.textContent = items.length ? `Port forwards (${items.length})` : "Port forwards";
  }
}

function select(tab) {
  selected = tab;
  welcome.hidden = tabs.length > 0;
  for (const t of tabs) {
    const on = t === tab;
    t.view.hidden = !on;
    t.button.classList.toggle("selected", on);
    t.button.setAttribute("aria-selected", on);
  }
  if (tab) {
    tab.setActivity(false);
    if (!document.hidden && document.hasFocus()) tab.hasBell = false;
    requestAnimationFrame(() => {
      tab.refit();
      if (tab.live) tab.term.focus();
    });
  }
  updateDocumentTitle();
}

// ---------------------------------------------------------------------------
// Sidebar: profiles and ssh_config aliases

let profiles = [];
let presenceWs = null;
let presenceRetryTimer = null;
let presenceRetryAttempts = 0;
const MAX_PRESENCE_RETRIES = 6;

function clearPresenceRetry() {
  if (presenceRetryTimer !== null) {
    clearTimeout(presenceRetryTimer);
    presenceRetryTimer = null;
  }
}

function schedulePresenceRetry() {
  if (presenceRetryTimer !== null || presenceWs || !isAppMode() || !token() || !$("#server-gone").hidden) return;
  if (presenceRetryAttempts >= MAX_PRESENCE_RETRIES) return;
  const delay = Math.min(30000, 500 * (2 ** presenceRetryAttempts));
  presenceRetryAttempts += 1;
  presenceRetryTimer = setTimeout(() => {
    presenceRetryTimer = null;
    startPresence();
  }, delay);
}

function startPresence() {
  if (presenceWs || !isAppMode() || !token() || !$("#server-gone").hidden) return;
  clearPresenceRetry();
  const ws = new WebSocket(`ws://${location.host}/api/presence`, ["maelstromssh", `token-${token()}`]);
  presenceWs = ws;
  ws.onopen = () => {
    if (presenceWs === ws) presenceRetryAttempts = 0;
  };
  ws.onclose = () => {
    if (presenceWs === ws) {
      presenceWs = null;
      if (!hasOpenWebSocket()) probeServerOnce();
      else schedulePresenceRetry();
    }
  };
}

async function loadHosts() {
  let data;
  try {
    data = await api("GET", "/api/hosts");
  } catch (e) {
    showHostErrors([e.message]);
    return;
  }
  profiles = data.profiles;
  $("#profiles").replaceChildren(...profiles.map((p) => el("li", {},
    el("button", { class: "host", title: `Connect to ${p.name}`,
      onclick: () => { setSidebarOpen(false); new Tab(p.name, { profile: p.name }); } },
      el("span", { text: p.name }),
      el("span", { class: "sub", text: profileSummary(p) })),
    el("button", { class: "edit icon", title: "Edit", "aria-label": `Edit ${p.name}`,
      onclick: () => editProfile(p) }, "✎"))));
  $("#no-profiles").hidden = profiles.length > 0;
  $("#aliases").replaceChildren(...data.aliases.map((alias) => el("li", {},
    el("button", { class: "host", title: `Connect to ${alias}`,
      onclick: () => { setSidebarOpen(false); new Tab(alias, { target: alias }); } }, el("span", { text: alias })))));
  $("#no-aliases").hidden = data.aliases.length > 0;
  showHostErrors(data.errors);
  if (pendingLaunch && token()) {
    const id = pendingLaunch;
    pendingLaunch = null;
    startLaunch(id);
  }
}

async function startLaunch(id) {
  try {
    const info = await api("GET", `/api/launch/${encodeURIComponent(id)}`);
    new Tab(info.title, { launch: id });
  } catch (e) {
    showHostErrors([`Could not start connection: ${e.message}`]);
  }
}

function profileSummary(p) {
  if (p.protocol === "serial") return `${p.device} ${p.line}`;
  if (p.protocol === "telnet" || p.protocol === "raw") return `${p.protocol} ${p.host}:${p.port}`;
  return `${p.user}@${p.host}${p.port !== 22 ? `:${p.port}` : ""}`;
}

function showHostErrors(errors) {
  const node = $("#host-errors");
  node.textContent = errors.join("\n");
  node.hidden = errors.length === 0;
}

// New connection dialog

// Both dialogs offer SSH, a serial port, Telnet or raw TCP. The fields of
// the other types are hidden and not required.

const TCP_NOTES = {
  telnet: "Telnet is not encrypted: anyone on the network path can read it, passwords included.",
  raw: "Bytes go both ways unchanged, e.g. to a serial-over-IP adapter or a test service.",
};

function protocolOf(form) {
  return form.querySelector("input[name=protocol]:checked").value;
}

function showProtocol(form) {
  const protocol = protocolOf(form);
  const serial = protocol === "serial";
  const tcp = protocol === "telnet" || protocol === "raw";
  $(".ssh-only", form).hidden = protocol !== "ssh";
  $(".serial-only", form).hidden = !serial;
  $(".tcp-only", form).hidden = !tcp;
  form.target.required = protocol === "ssh";
  form.device.required = serial;
  form.tcp_host.required = tcp;
  // Telnet defaults to 23; a raw connection has no usual port.
  form.tcp_port.required = protocol === "raw";
  form.tcp_port.placeholder = protocol === "telnet" ? "23" : "";
  if (tcp) $(".tcp-note", form).textContent = TCP_NOTES[protocol];
  if (serial) loadSerialPorts(form);
}

function tcpSettings(form) {
  return {
    protocol: protocolOf(form),
    host: form.tcp_host.value.trim(),
    port: form.tcp_port.value ? Number(form.tcp_port.value) : null,
  };
}

for (const form of [$("#connect-dialog form"), $("#profile-dialog form")]) {
  for (const radio of form.querySelectorAll("input[name=protocol]")) {
    radio.addEventListener("change", () => showProtocol(form));
  }
}

/// Fills the device suggestions with this machine's serial ports.
async function loadSerialPorts(form) {
  const note = $(".ports-note", form);
  note.textContent = "Looking for serial ports…";
  try {
    const ports = await api("GET", "/api/serial-ports");
    $("#serial-ports").replaceChildren(...ports.map((p) =>
      el("option", { value: p.path }, p.description || p.path)));
    note.textContent = ports.length
      ? `Found: ${ports.map((p) => p.description ? `${p.path} (${p.description})` : p.path).join(", ")}`
      : "No serial ports found. USB adapters show up as /dev/ttyUSB0 or /dev/ttyACM0 once plugged in.";
    if (!form.device.value && ports.length === 1) form.device.value = ports[0].path;
  } catch (e) {
    note.textContent = e.message;
  }
}

function serialSettings(form) {
  return {
    device: form.device.value.trim(),
    baud: Number(form.baud.value) || 9600,
    data_bits: Number(form.data_bits.value),
    parity: form.parity.value,
    stop_bits: Number(form.stop_bits.value),
    flow_control: form.flow_control.value,
  };
}

function fillSerial(form, device, settings) {
  form.device.value = device;
  form.baud.value = settings.baud;
  form.data_bits.value = settings.data_bits;
  form.parity.value = settings.parity;
  form.stop_bits.value = settings.stop_bits;
  form.flow_control.value = settings.flow_control;
}

function setProtocol(form, protocol) {
  form.querySelector(`input[name=protocol][value=${protocol}]`).checked = true;
  showProtocol(form);
}

const connectDialog = $("#connect-dialog");

function openConnect() {
  setSidebarOpen(false);
  const form = $("form", connectDialog);
  form.reset();
  $(".error", connectDialog).hidden = true;
  showProtocol(form);
  connectDialog.showModal();
}

$("form", connectDialog).addEventListener("submit", (e) => {
  const action = e.submitter && e.submitter.value;
  if (action === "cancel") return;
  e.preventDefault();
  const form = e.target;
  const error = $(".error", connectDialog);
  error.hidden = true;
  const log = form.log.checked || undefined;
  if (protocolOf(form) === "serial") {
    const serial = serialSettings(form);
    if (!serial.device) return;
    connectDialog.close();
    new Tab(serial.device.replace(/^\/dev\//, ""), { serial, log });
    return;
  }
  if (protocolOf(form) !== "ssh") {
    const tcp = tcpSettings(form);
    if (!tcp.host) return;
    connectDialog.close();
    new Tab(tcp.port ? `${tcp.host}:${tcp.port}` : tcp.host, { tcp, log });
    return;
  }
  const target = form.target.value.trim();
  if (!target) return;
  const port = form.port.value ? Number(form.port.value) : undefined;
  const auth = form.auth.value !== "auto" ? form.auth.value : undefined;
  const identity = form.identity.value.trim() || undefined;
  const jump = form.jump.value.trim() || undefined;
  let forwards;
  try {
    if (auth === "key" && !identity) {
      throw new Error("Key file auth requires a key file path.");
    }
    forwards = parseForwardLines(form.forwards.value);
  } catch (err) {
    error.textContent = err.message;
    error.hidden = false;
    return;
  }
  connectDialog.close();
  new Tab(port ? `${target}:${port}` : target, {
    target,
    port,
    auth,
    identity,
    jump,
    forwards: forwards.length ? forwards : undefined,
    log,
  });
});

// Profile dialog

const profileDialog = $("#profile-dialog");
let editing = null;

const FLAGS = { local: "-L", remote: "-R", dynamic: "-D" };
const KINDS = { "-L": "local", "-R": "remote", "-D": "dynamic" };

function editProfile(profile) {
  editing = profile;
  const form = $("form", profileDialog);
  form.reset();
  $(".title", profileDialog).textContent = profile ? `Edit ${profile.name}` : "New profile";
  $(".delete", profileDialog).hidden = !profile;
  $(".error", profileDialog).hidden = true;
  setProtocol(form, profile?.protocol ?? "ssh");
  if (profile?.protocol === "serial") {
    form.name.value = profile.name;
    fillSerial(form, profile.device, profile.serial);
  } else if (profile?.protocol === "telnet" || profile?.protocol === "raw") {
    form.name.value = profile.name;
    form.tcp_host.value = profile.host;
    form.tcp_port.value = profile.protocol === "telnet" && profile.port === 23 ? "" : profile.port;
  } else if (profile) {
    form.name.value = profile.name;
    form.target.value = `${profile.user}@${profile.host}`;
    form.port.value = profile.port !== 22 ? profile.port : "";
    form.auth.value = profile.auth || "auto";
    form.identity.value = profile.identity || "";
    form.jump.value = profile.jump || "";
    form.forwards.value = profile.forwards.map((f) => `${FLAGS[f.kind]} ${f.spec}`).join("\n");
  }
  profileDialog.showModal();
}

function parseForwardLines(text) {
  const forwards = [];
  for (const raw of text.split("\n")) {
    const line = raw.trim();
    if (!line) continue;
    const match = line.match(/^(-[LRD])\s*(\S+)$/);
    if (!match) throw new Error(`"${line}": write each forward as -L, -R or -D followed by the spec`);
    forwards.push({ kind: KINDS[match[1]], spec: match[2] });
  }
  return forwards;
}

$("form", profileDialog).addEventListener("submit", async (e) => {
  const action = e.submitter && e.submitter.value;
  if (action === "cancel") return;
  e.preventDefault();
  const form = e.target;
  const error = $(".error", profileDialog);
  error.hidden = true;
  try {
    if (action === "delete") {
      const ok = await ask({ title: "Delete profile?", message: `Delete the profile ${editing.name}?`,
        ok: "Delete", danger: true });
      if (!ok) return;
      await api("DELETE", `/api/profiles/${encodeURIComponent(editing.name)}`);
    } else if (protocolOf(form) === "serial") {
      const { device, ...serial } = serialSettings(form);
      await api("POST", "/api/profiles", {
        name: form.name.value.trim(),
        target: device,
        serial,
        original: editing ? editing.name : null,
      });
    } else if (protocolOf(form) !== "ssh") {
      const { protocol, host, port } = tcpSettings(form);
      await api("POST", "/api/profiles", {
        name: form.name.value.trim(),
        protocol,
        target: host,
        port,
        original: editing ? editing.name : null,
      });
    } else {
      await api("POST", "/api/profiles", {
        name: form.name.value.trim(),
        target: form.target.value.trim(),
        port: form.port.value ? Number(form.port.value) : null,
        auth: form.auth.value,
        identity: form.identity.value.trim() || null,
        jump: form.jump.value.trim() || null,
        forwards: parseForwardLines(form.forwards.value),
        original: editing ? editing.name : null,
      });
    }
    profileDialog.close();
    loadHosts();
  } catch (err) {
    error.textContent = err.message;
    error.hidden = false;
  }
});

// Known hosts dialog

const knownHostsDialog = $("#known-hosts-dialog");

async function loadKnownHosts() {
  const error = $("#known-hosts-error");
  error.hidden = true;
  try {
    const data = await api("GET", "/api/known-hosts");
    $("#known-hosts-path").textContent = `Trusted server fingerprints in ${data.path}:`;
    const tbody = $("#known-hosts-body");
    tbody.replaceChildren(...data.entries.map((entry) => el("tr", {},
      el("td", { text: entry.hosts }),
      el("td", { class: "muted", text: entry.algorithm }),
      el("td", { class: "mono small", text: entry.fingerprint }),
      el("td", { class: "actions" },
        el("button", { type: "button", class: "danger small", onclick: async () => {
          try {
            await api("DELETE", `/api/known-hosts/${entry.line}`);
            await loadKnownHosts();
          } catch (err) {
            error.textContent = err.message;
            error.hidden = false;
          }
        } }, "Forget")))));
    $("#no-known-hosts").hidden = data.entries.length > 0;
  } catch (err) {
    error.textContent = err.message;
    error.hidden = false;
  }
}

function openKnownHosts() {
  loadKnownHosts();
  knownHostsDialog.showModal();
}

// SSH keys dialog

const keysDialog = $("#keys-dialog");
const keygenForm = $("#keygen-form");

async function loadSshKeys() {
  const error = $("#keys-error");
  if (error) error.hidden = true;
  try {
    const data = await api("GET", "/api/keys");
    $("#ssh-keys").replaceChildren(...data.keys.map((k) =>
      el("option", { value: k.private_path }, `${k.name} (${k.algorithm})`)));
    $("#keys-dir-note").textContent = `Public keys in ${data.dir} (copy a public key to paste into ~/.ssh/authorized_keys on a server):`;
    const tbody = $("#keys-body");
    tbody.replaceChildren(...data.keys.map((k) => {
      const copyBtn = el("button", { type: "button", class: "small", onclick: async () => {
        try {
          await navigator.clipboard.writeText(k.openssh);
          copyBtn.textContent = "Copied!";
          setTimeout(() => { copyBtn.textContent = "Copy .pub"; }, 1500);
        } catch {
          prompt("Copy public key:", k.openssh);
        }
      } }, "Copy .pub");
      return el("tr", {},
        el("td", { title: k.public_path, text: k.name }),
        el("td", { class: "muted", text: k.algorithm }),
        el("td", { class: "mono small", text: k.fingerprint }),
        el("td", { class: "actions" }, copyBtn));
    }));
    $("#no-keys").hidden = data.keys.length > 0;
  } catch (err) {
    if (error) {
      error.textContent = err.message;
      error.hidden = false;
    }
  }
}

keygenForm.kind.addEventListener("change", () => {
  if (keygenForm.name.value === "id_ed25519" || keygenForm.name.value === "id_rsa") {
    keygenForm.name.value = keygenForm.kind.value === "rsa" ? "id_rsa" : "id_ed25519";
  }
});

keygenForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  const error = $("#keys-error");
  error.hidden = true;
  try {
    await api("POST", "/api/keys", {
      kind: keygenForm.kind.value,
      name: keygenForm.name.value.trim(),
      comment: keygenForm.comment.value.trim(),
    });
    await loadSshKeys();
  } catch (err) {
    error.textContent = err.message;
    error.hidden = false;
  }
});

$("#keys-close").addEventListener("click", () => keysDialog.close());

function openSshKeys() {
  loadSshKeys();
  keysDialog.showModal();
}

// Command snippets

const snippetDialog = $("#snippet-dialog");
const snippetPickerDialog = $("#snippet-picker-dialog");
const snippetPickerList = $("#snippet-picker-list");
const snippetPickerFilter = $('input[name="filter"]', snippetPickerDialog);
const snippetPickerEmpty = $("#snippet-picker-empty");
let snippets = [];
let filteredSnippets = [];
let pickerIndex = 0;
let editingSnippet = null;

function sendSnippet(s) {
  if (!s || !selected?.live) return;
  selected.sendBytes(encoder.encode(s.command + (s.run ? "\r" : "")));
  selected.term.focus();
}

function renderSnippets(list) {
  snippets = list;
  $("#snippets").replaceChildren(...list.map((s) => el("li", {},
    el("button", {
      class: "host",
      title: s.run ? `Run: ${s.command}` : `Paste: ${s.command}`,
      onclick: () => {
        setSidebarOpen(false);
        sendSnippet(s);
      },
    },
      el("span", { text: s.name }),
      el("span", { class: "sub", text: s.command })),
    el("button", {
      class: "edit icon",
      title: "Edit",
      "aria-label": `Edit ${s.name}`,
      onclick: () => editSnippet(s),
    }, "✎"))));
  $("#no-snippets").hidden = list.length > 0;
}

function renderSnippetPicker() {
  const query = snippetPickerFilter.value.trim().toLowerCase();
  filteredSnippets = snippets.filter((s) =>
    !query || s.name.toLowerCase().includes(query) || s.command.toLowerCase().includes(query));
  if (pickerIndex >= filteredSnippets.length) pickerIndex = Math.max(0, filteredSnippets.length - 1);
  snippetPickerList.replaceChildren(...filteredSnippets.map((s, idx) =>
    el("li", {}, el("button", {
      type: "button",
      role: "option",
      "aria-selected": String(idx === pickerIndex),
      onclick: () => {
        snippetPickerDialog.close();
        sendSnippet(s);
      },
    },
      el("div", { class: "picker-head" },
        el("span", { text: s.name }),
        s.run ? el("span", { class: "badge", text: "run" }) : null),
      el("span", { class: "sub", text: s.command })))));
  const selectedBtn = snippetPickerList.querySelector('button[aria-selected="true"]');
  selectedBtn?.scrollIntoView({ block: "nearest" });
  if (snippets.length === 0) {
    snippetPickerEmpty.textContent = "No saved snippets yet. Add one from the sidebar.";
    snippetPickerEmpty.hidden = false;
  } else if (filteredSnippets.length === 0) {
    snippetPickerEmpty.textContent = "No matching snippets.";
    snippetPickerEmpty.hidden = false;
  } else if (!selected?.live) {
    snippetPickerEmpty.textContent = "Open and connect a tab first to send a snippet.";
    snippetPickerEmpty.hidden = false;
  } else {
    snippetPickerEmpty.hidden = true;
  }
}

function openSnippetPicker() {
  setSidebarOpen(false);
  snippetPickerFilter.value = "";
  pickerIndex = 0;
  renderSnippetPicker();
  snippetPickerDialog.showModal();
  snippetPickerFilter.focus();
}

snippetPickerFilter.addEventListener("input", () => {
  pickerIndex = 0;
  renderSnippetPicker();
});

snippetPickerDialog.addEventListener("keydown", (e) => {
  if (e.key === "ArrowDown") {
    e.preventDefault();
    if (filteredSnippets.length) {
      pickerIndex = (pickerIndex + 1) % filteredSnippets.length;
      renderSnippetPicker();
    }
  } else if (e.key === "ArrowUp") {
    e.preventDefault();
    if (filteredSnippets.length) {
      pickerIndex = (pickerIndex - 1 + filteredSnippets.length) % filteredSnippets.length;
      renderSnippetPicker();
    }
  } else if (e.key === "Enter" && document.activeElement === snippetPickerFilter) {
    e.preventDefault();
    const chosen = filteredSnippets[pickerIndex];
    if (chosen) {
      snippetPickerDialog.close();
      sendSnippet(chosen);
    }
  }
});

snippetPickerDialog.addEventListener("close", () => {
  if (selected?.live) selected.term.focus();
});

async function loadSnippets() {
  try {
    renderSnippets(await api("GET", "/api/snippets"));
  } catch (e) {
    showHostErrors([e.message]);
  }
}

function editSnippet(snippet) {
  editingSnippet = snippet;
  const form = $("form", snippetDialog);
  form.reset();
  $(".title", snippetDialog).textContent = snippet ? `Edit ${snippet.name}` : "New snippet";
  $(".delete", snippetDialog).hidden = !snippet;
  $(".error", snippetDialog).hidden = true;
  if (snippet) {
    form.name.value = snippet.name;
    form.command.value = snippet.command;
    form.run.checked = Boolean(snippet.run);
  }
  snippetDialog.showModal();
}

$("form", snippetDialog).addEventListener("submit", async (e) => {
  const action = e.submitter && e.submitter.value;
  if (action === "cancel") return;
  e.preventDefault();
  const form = e.target;
  const error = $(".error", snippetDialog);
  error.hidden = true;
  try {
    let list;
    if (action === "delete") {
      const ok = await ask({
        title: "Delete snippet?",
        message: `Delete the snippet ${editingSnippet.name}?`,
        ok: "Delete",
        danger: true,
      });
      if (!ok) return;
      list = await api("DELETE", `/api/snippets/${encodeURIComponent(editingSnippet.name)}`);
    } else {
      list = await api("POST", "/api/snippets", {
        name: form.name.value.trim(),
        command: form.command.value.trim(),
        run: form.run.checked,
        original: editingSnippet ? editingSnippet.name : null,
      });
    }
    snippetDialog.close();
    renderSnippets(list);
  } catch (err) {
    error.textContent = err.message;
    error.hidden = false;
  }
});

// ---------------------------------------------------------------------------
// Narrow-window sidebar toggle and keyboard shortcuts

const sidebar = $("#sidebar");
const sidebarToggle = $("#toggle-sidebar");

function setSidebarOpen(open) {
  sidebar.classList.toggle("sidebar-open", open);
  sidebarToggle.setAttribute("aria-expanded", String(open));
}

sidebarToggle.addEventListener("click", (e) => {
  e.stopPropagation();
  setSidebarOpen(!sidebar.classList.contains("sidebar-open"));
});

document.addEventListener("click", (e) => {
  if (sidebar.classList.contains("sidebar-open")
    && !sidebar.contains(e.target) && e.target !== sidebarToggle) {
    setSidebarOpen(false);
  }
});

window.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && sidebar.classList.contains("sidebar-open")) {
    setSidebarOpen(false);
    return;
  }
  if (!$("#server-gone").hidden || document.querySelector("dialog[open]")) return;
  if (e.ctrlKey && e.altKey && !e.shiftKey && (e.key === "s" || e.key === "S")) {
    e.preventDefault();
    openSnippetPicker();
    return;
  }
  const fontAction = fontShortcutAction(e);
  if (fontAction) {
    e.preventDefault();
    if (fontAction === "inc") setFontSize(fontSize + 1);
    else if (fontAction === "dec") setFontSize(fontSize - 1);
    else setFontSize(DEFAULT_FONT_SIZE);
  }
});

$("#server-gone-retry").addEventListener("click", async () => {
  const btn = $("#server-gone-retry");
  const status = $("#server-gone-status");
  btn.disabled = true;
  status.textContent = "Checking…";
  status.hidden = false;
  const used = token();
  try {
    const response = await fetch("/api/hosts", {
      method: "GET",
      headers: { Authorization: `Bearer ${used}` },
    });
    if (response.status === 401) {
      if (used && token() === used) tokenStorage().removeItem(TOKEN_KEY);
      status.textContent = "The server restarted with a new token. Open the new link printed by maelstromssh-web.";
      return;
    }
    if (!response.ok) {
      status.textContent = `Server returned ${response.status} ${response.statusText}.`;
      return;
    }
    hideServerGone();
    for (const b of document.querySelectorAll("#sidebar button")) b.disabled = false;
    presenceRetryAttempts = 0;
    startPresence();
    loadHosts();
    loadSshKeys();
    loadSnippets();
  } catch (_) {
    status.textContent = "Still unable to reach the server.";
  } finally {
    btn.disabled = false;
  }
});

$("#new-connection").addEventListener("click", openConnect);
$("#welcome-connect").addEventListener("click", openConnect);
$("#new-profile").addEventListener("click", () => { setSidebarOpen(false); editProfile(null); });
$("#new-snippet").addEventListener("click", () => { setSidebarOpen(false); editSnippet(null); });
$("#ssh-keys-btn").addEventListener("click", () => { setSidebarOpen(false); openSshKeys(); });
$("#known-hosts-btn").addEventListener("click", () => { setSidebarOpen(false); openKnownHosts(); });
window.addEventListener("beforeunload", (e) => {
  if (tabs.some((t) => t.live)) e.preventDefault();
});
startPresence();
loadHosts();
loadSshKeys();
loadSnippets();
