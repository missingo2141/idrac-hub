import RFB from "/novnc/core/rfb.js";
import KeyTable from "/novnc/core/input/keysym.js";

const id = location.pathname.split("/").pop();
const $ = s => document.querySelector(s);
const esc = v => String(v ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
let rfb, server, repaired = false, retries = 0, wantClose = false;

function show(html, buttons = []) {
  $("#overlay").style.display = "flex";
  $("#ovbox").innerHTML = html + (buttons.length ? `<div class="row" style="margin-top:14px">${buttons.map((b, i) => `<button data-b="${i}" class="${b.primary ? "primary" : ""}">${esc(b.label)}</button>`).join("")}</div>` : "");
  buttons.forEach((b, i) => $(`[data-b="${i}"]`).onclick = b.run);
}
const hide = () => $("#overlay").style.display = "none";
const status = t => $("#status").textContent = t;

async function prepare(repair) {
  show(`<h2>Getting the console ready…</h2><p class="muted">${repair ? "Resetting the iDRAC's VNC settings" : "Checking the licence and VNC server"}… <span id="elapsed">0s</span></p>
    <p class="muted" style="font-size:12px">Older iDRACs (iDRAC7/8) answer slowly over SSH - this can take up to a minute.</p>`);
  const t0 = Date.now();
  const tick = setInterval(() => { const e = $("#elapsed"); if (e) e.textContent = Math.round((Date.now() - t0) / 1000) + "s"; }, 1000);
  const ctl = new AbortController(); const kill = setTimeout(() => ctl.abort(), 180000);
  try {
    const r = await fetch(`/api/servers/${id}/console/prepare`, {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify({repair}), signal: ctl.signal});
    const j = await r.json().catch(() => ({}));
    if (!r.ok) return {ok: false, message: j.detail || r.statusText};
    return j;
  } catch (e) {
    return {ok: false, message: e.name === "AbortError" ? "No answer from the Hub after 3 minutes." : "Lost contact with the Hub: " + e.message};
  } finally { clearInterval(tick); clearTimeout(kill); }
}

async function start(repair = false) {
  wantClose = false;
  const old = rfb; rfb = null;          // stale handlers of the old connection now ignore their events
  try { old?.disconnect(); } catch {}
  if (!server) server = (await (await fetch(`/api/servers/${id}`)).json()).server;
  document.title = `${server.name} · Console`; $("#title").textContent = server.name;
  const p = await prepare(repair);
  if (!p.ok) {
    const webui = `https://${server.host}${server.port !== 443 ? ":" + server.port : ""}/`;
    show(`<h2>${p.reason === "license" ? "Remote console isn't licensed on this iDRAC" : "Couldn't start the console"}</h2>
      <p style="white-space:pre-wrap">${esc(p.message)}</p>${p.steps ? `<p class="muted" style="font-size:12px">${p.steps.map(esc).join(" → ")}</p>` : ""}`,
      [{label: "Try again", primary: true, run: () => start(false)}, {label: "Repair", run: () => start(true)},
       {label: "Check console", run: runCheck}, {label: "Open iDRAC web UI", run: () => window.open(webui, "_blank")}]);
    status("Not connected"); return;
  }
  const vnc = await (await fetch(`/api/servers/${id}/vnc`)).json();
  connect(vnc.password);
}

async function runCheck() {
  const box = document.createElement("div"); box.innerHTML = `<p class="muted">Checking every step (up to a minute)…</p>`;
  $("#ovbox").appendChild(box);
  try {
    const r = await (await fetch(`/api/servers/${id}/console/check`, {method: "POST"})).json();
    box.innerHTML = `<table style="margin-top:10px">${(r.report || []).map(x => `<tr><td style="color:${x.ok ? "var(--ok)" : "var(--crit)"}">${x.ok ? "✓" : "✗"}</td><td style="white-space:nowrap">${esc(x.step)}</td><td>${esc(x.detail)}</td></tr>`).join("")}</table>`;
  } catch (e) { box.textContent = "Check failed: " + e.message; }
}

function connect(password) {
  show(`<h2>Connecting…</h2>`);
  $("#screen").innerHTML = "";
  const proto = location.protocol === "https:" ? "wss" : "ws";
  const me = rfb = new RFB($("#screen"), `${proto}://${location.host}/ws/vnc/${id}`, {credentials: {password}, wsProtocols: ["binary"]});
  rfb.scaleViewport = $("#scale").value === "fit";
  rfb.viewOnly = $("#vo").checked;
  rfb.focusOnClick = true;
  let gotFrame = false;
  try {   // noVNC has no public "picture received" event: watch for the first real pixel rectangle
    const handle = me._handleRect.bind(me);   // (pseudo-encodings like desktop size are negative)
    me._handleRect = () => {
      const enc = me._FBU.encoding, done = handle();
      if (done && enc >= 0 && !gotFrame) { gotFrame = true; if (me === rfb) { hide(); status("Connected"); } }
      return done;
    };
  } catch {}
  const wake = () => { try { me.sendKey(KeyTable.XK_Shift_L, "ShiftLeft", true); me.sendKey(KeyTable.XK_Shift_L, "ShiftLeft", false); } catch {} };
  me.addEventListener("connect", () => {
    if (me !== rfb) return; retries = 0; hide(); status("Connected"); me.focus();
    setTimeout(() => { if (me === rfb && !gotFrame) { status("Connected - waking the screen…"); wake(); } }, 3000);
    setTimeout(() => {
      if (me !== rfb || gotFrame) return;
      status("Connected - no picture");
      show(`<h2>Connected, but the server isn't sending a picture</h2>
        <p>The VNC login worked, so the console itself is fine. The server's screen is probably <b>asleep, blanked or showing no signal</b> (common on Windows servers), or the server is off.</p>
        <p class="muted" style="font-size:13px">Try waking it below. If the server is off, power it on from the Power & boot tab - the picture appears as soon as there's video.</p>`,
        [{label: "Wake screen", primary: true, run: () => { wake(); try { me._mouseButtonMask = 0; me._sendMouse?.(5, 5, 0); } catch {} status("Sent wake-up…"); }},
         {label: "Send Ctrl+Alt+Del", run: () => me.sendCtrlAltDel()},
         {label: "Close this message", run: hide}]);
    }, 7000);
    setTimeout(() => {   // no picture after 90 s: let go, so the iDRAC's own console isn't left locked
      if (me !== rfb || gotFrame) return;
      wantClose = true; try { me.disconnect(); } catch {}
      show(`<h2>No picture from the iDRAC's VNC server</h2><p>The Hub disconnected so the iDRAC's own Virtual Console isn't left locked.
        On iDRAC7/8, use <b>Open Dell console (Java)</b> on the Console tab instead.</p>`,
        [{label: "Try again", primary: true, run: () => { retries = 0; start(false); }}, {label: "Check console", run: runCheck}]);
      status("Disconnected");
    }, 90000);
  });
  me.addEventListener("desktopname", e => { if (me === rfb) status("Connected · " + e.detail.name); });
  me.addEventListener("securityfailure", () => {
    if (me !== rfb) return;
    me._secfail = true;
    if (!repaired) { repaired = true; status("Password rejected — resetting VNC…"); start(true); return; }
    show(`<h2>The iDRAC rejected the VNC password</h2><p>Even after resetting it. Another tool may be changing the iDRAC's VNC settings.</p>`,
      [{label: "Repair again", primary: true, run: () => { repaired = false; start(true); }}]);
  });
  me.addEventListener("disconnect", e => {
    if (wantClose || me !== rfb || me._secfail) return;
    if (!e.detail.clean && retries < 3) {
      retries++; status(`Connection dropped — reconnecting (${retries}/3)…`);
      setTimeout(() => connect(password), 2500 * retries); return;
    }
    show(`<h2>Disconnected</h2><p class="muted">${e.detail.clean ? "The iDRAC closed the session (another VNC viewer may have taken over, or it timed out)." : "Lost the connection to the iDRAC."}</p>`,
      [{label: "Reconnect", primary: true, run: () => { retries = 0; start(false); }}, {label: "Repair", run: () => start(true)},
       {label: "Check console", run: runCheck}]);
    status("Disconnected");
  });
}

const K = KeyTable;
const combos = {
  f2: [K.XK_F2], f10: [K.XK_F10], f11: [K.XK_F11], f12: [K.XK_F12], esc: [K.XK_Escape],
  cf1: [K.XK_Control_L, K.XK_Alt_L, K.XK_F1], cf2: [K.XK_Control_L, K.XK_Alt_L, K.XK_F2], cf7: [K.XK_Control_L, K.XK_Alt_L, K.XK_F7],
};
$("#keys").onchange = e => {
  const v = e.target.value; e.target.value = ""; if (!rfb || !v) return;
  if (v === "cad") return rfb.sendCtrlAltDel();
  const ks = combos[v]; ks.forEach(k => rfb.sendKey(k, null, true)); [...ks].reverse().forEach(k => rfb.sendKey(k, null, false));
  rfb.focus();
};
$("#paste").onclick = async () => {
  if (!rfb) return;
  let text; try { text = await navigator.clipboard.readText(); } catch { text = prompt("Text to type into the server:"); }
  if (!text) return;
  for (const ch of text) {
    const code = ch === "\n" ? K.XK_Return : ch.codePointAt(0) < 256 ? ch.codePointAt(0) : 0x01000000 + ch.codePointAt(0);
    rfb.sendKey(code, null, true); rfb.sendKey(code, null, false);
    await new Promise(r => setTimeout(r, 8));
  }
};
$("#scale").onchange = () => rfb && (rfb.scaleViewport = $("#scale").value === "fit");
$("#vo").onchange = () => rfb && (rfb.viewOnly = $("#vo").checked);
$("#fs").onclick = () => document.documentElement.requestFullscreen?.();
$("#re").onclick = () => { retries = 0; start(false); };
// Always end the VNC session when this window closes - on iDRAC7/8 a lingering one locks the iDRAC's own console
const release = () => { wantClose = true; try { rfb?.disconnect(); } catch {} };
window.addEventListener("beforeunload", release);
window.addEventListener("pagehide", release);
start(new URLSearchParams(location.search).has("repair"));
