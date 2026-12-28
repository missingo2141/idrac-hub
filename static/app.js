// BMC Hub front-end (no build step)
const $ = (s, el = document) => el.querySelector(s);
const esc = v => String(v ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const app = $("#app");
let timer = null, selected = new Set(), dashCache = null, gen = 0;
// Repeating timer tied to the current page: it stops itself as soon as you navigate anywhere else.
function every(fn, ms) {
  const mine = gen;
  const id = setInterval(() => { if (mine !== gen) return clearInterval(id); fn(); }, ms);
  return id;
}
function go(hash) { if (location.hash === hash) route(); else location.hash = hash; }

let ME = null;   // signed-in account: {username, role, ...}
const can = role => ME && ({viewer: 0, operator: 1, admin: 2}[ME.role] >= {viewer: 0, operator: 1, admin: 2}[role]);

async function api(method, path, body, _retried) {
  const r = await fetch(path, {method, headers: body ? {"Content-Type": "application/json"} : {},
    body: body ? JSON.stringify(body) : undefined, credentials: "same-origin"});
  if (r.status === 401 && !path.startsWith("/api/auth")) { ME = null; location.hash = "#/login"; throw new Error("Signed out - please sign in again"); }
  const ct = r.headers.get("content-type") || "";
  const data = ct.includes("json") ? await r.json() : await r.text();
  if (r.status === 403 && r.headers.get("X-Hub-Auth") === "sudo" && !_retried) {
    if (await sudoPrompt()) return api(method, path, body, true);
    throw new Error("Cancelled");
  }
  if (!r.ok) { const e = new Error(data?.detail ? (typeof data.detail === "string" ? data.detail : JSON.stringify(data.detail)) : r.statusText);
    e.code = r.headers.get("X-Hub-Auth"); e.status = r.status; throw e; }
  return data;
}
// Sensitive actions: confirm password + a fresh 2FA code (valid 10 minutes)
function sudoPrompt() {
  return new Promise(res => {
    const m = modal(`<h2>Confirm it's you</h2><p class="muted">This change needs your password and a code from your authenticator app.</p>
      <form id="sf"><label>Password</label><input type="password" id="spw" autocomplete="current-password" autofocus>
      <label>6-digit code</label><input id="scode" inputmode="numeric" autocomplete="one-time-code" maxlength="6" style="letter-spacing:4px;font-size:18px">
      <div class="row" style="justify-content:flex-end;margin-top:12px"><button type="button" data-x>Cancel</button><button class="primary">Confirm</button></div></form>`);
    $("[data-x]", m).onclick = () => { m.remove(); res(false); };
    $("#sf", m).onsubmit = async e => { e.preventDefault();
      try { await api("POST", "/api/auth/sudo", {password: $("#spw", m).value, code: $("#scode", m).value}, true); m.remove(); res(true); }
      catch (er) { toast(er.message, 1); $("#scode", m).value = ""; } };
  });
}
function toast(msg, err) {
  const t = document.createElement("div"); t.className = "toast" + (err ? " err" : ""); t.textContent = msg;
  document.body.appendChild(t); setTimeout(() => t.remove(), err ? 7000 : 3500);
}
function modal(html) {
  const bg = document.createElement("div"); bg.className = "modal-bg";
  bg.innerHTML = `<div class="modal">${html}</div>`;
  bg.addEventListener("mousedown", e => { if (e.target === bg) bg.remove(); });
  document.body.appendChild(bg); return bg;
}
function confirmBox(text, okLabel = "Confirm", danger = true) {
  return new Promise(res => {
    const m = modal(`<h2>Are you sure?</h2><p>${text}</p><div class="row" style="justify-content:flex-end">
      <button data-x>Cancel</button><button class="${danger ? "danger" : "primary"}" data-ok>${esc(okLabel)}</button></div>`);
    $("[data-x]", m).onclick = () => { m.remove(); res(false); };
    $("[data-ok]", m).onclick = () => { m.remove(); res(true); };
  });
}
const sevClass = s => /crit/i.test(s || "") ? "crit" : /warn/i.test(s || "") ? "warn" : /^ok$/i.test(s || "") ? "ok" : "";
const ago = t => { if (!t) return "never"; const s = Math.max(0, Math.round(Date.now() / 1000 - t)); return s < 60 ? s + "s ago" : Math.round(s / 60) + "m ago"; };
const tempColor = (c, warn = 75, crit = 90) => c == null ? "var(--muted)" : c >= crit ? "var(--crit)" : c >= warn ? "var(--warn)" : "var(--ok)";
function spark(vals) {
  const v = vals.filter(x => x != null); if (v.length < 2) return "";
  const min = Math.min(...v) - 2, max = Math.max(...v) + 2, w = 300, h = 34;
  const pts = vals.map((x, i) => x == null ? null : `${(i / (vals.length - 1)) * w},${h - ((x - min) / (max - min)) * h}`).filter(Boolean).join(" ");
  return `<svg class="spark" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none"><polyline fill="none" stroke="var(--accent)" stroke-width="1.5" points="${pts}"/></svg>`;
}

// ------------------------------------------------------------------ diagnostics
function diagHtml(steps) {
  return `<table style="margin-top:8px">${steps.map(x => `<tr><td style="width:22px;color:${x.ok ? "var(--ok)" : "var(--crit)"}">${x.ok ? "✓" : "✗"}</td>
    <td style="white-space:nowrap">${esc(x.step)}</td><td class="${x.ok ? "muted" : ""}" style="word-break:break-word">${esc(x.detail)}</td>
    <td class="muted" style="white-space:nowrap">${x.ms != null ? x.ms + " ms" : ""}</td></tr>`).join("")}</table>`;
}
async function runDiag(target, body) {
  target.innerHTML = `<p class="muted">Running checks (up to ~30 s)…</p>`;
  try {
    const r = await api("POST", "/api/diagnose", body);
    target.innerHTML = diagHtml(r.steps) + `<details style="margin-top:8px"><summary class="muted">Hub network info</summary>
      <pre class="out">${esc([r.hub.platform, "Python " + r.hub.python, r.hub.openssl, "Loop: " + r.hub.loop, "", ...r.hub.interfaces].join("\n"))}</pre></details>`;
  } catch (e) { target.innerHTML = `<div class="callout">${esc(e.message)}</div>`; }
}

// ------------------------------------------------------------------ routing
window.addEventListener("hashchange", route);
async function route() {
  clearInterval(timer); timer = null; gen++;
  const myGen = gen;
  const h = location.hash || "#/";
  if (h === "#/login") return renderLogin();
  let st; try { st = await api("GET", "/api/auth/state"); } catch { st = {}; }
  if (myGen !== gen) return;  // a newer navigation already took over
  if (st.setup_needed) return renderSetup();
  if (!st.logged_in) return renderLogin();
  ME = st.user;
  $("#hdr").hidden = false;
  $("#who").textContent = `${ME.username} · ${ME.role}`;
  $("#addbtn").hidden = !can("admin");
  document.querySelector('[data-nav="audit"]').hidden = !can("admin");
  const parts = h.slice(2).split("/");
  document.querySelectorAll("[data-nav]").forEach(a => a.classList.toggle("active",
    a.dataset.nav === (parts[0] || "dash") || (parts[0] === "" && a.dataset.nav === "dash")));
  if (parts[0] === "server") return renderServer(+parts[1], parts[2] || "overview");
  if (parts[0] === "discover") return renderDiscover();
  if (parts[0] === "audit") return renderAudit();
  if (parts[0] === "settings") return renderSettings();
  return renderDash();
}

// ------------------------------------------------------------------ sign-in
function authShell(inner) {
  $("#hdr").hidden = true;
  app.innerHTML = `<div class="center"><div class="panel" style="width:400px">${inner}</div></div>`;
}
const pwHint = `<p class="muted" style="font-size:12px">At least 12 characters. A few unrelated words is easy to remember and hard to guess.</p>`;
function renderSetup() {
  authShell(`<h1>Welcome to BMC Hub</h1>
    <p class="muted">Create the first administrator. This account protects the saved logins for every server, so sign-in always
    needs a password <b>and</b> an authenticator app (Google/Microsoft Authenticator, 1Password, Bitwarden…).</p>
    <form id="f"><label>Username</label><input id="u" value="admin" autocomplete="username">
    <label>Password</label><input type="password" id="p1" autocomplete="new-password">
    <label>Repeat password</label><input type="password" id="p2" autocomplete="new-password">${pwHint}
    <div style="margin-top:14px"><button class="primary">Create and set up 2FA</button></div></form>`);
  $("#f").onsubmit = async e => { e.preventDefault();
    if ($("#p1").value !== $("#p2").value) return toast("Passwords don't match", 1);
    try { authStep(await api("POST", "/api/auth/setup", {username: $("#u").value, password: $("#p1").value})); } catch (er) { toast(er.message, 1); } };
}
function renderLogin() {
  authShell(`<h1>BMC Hub</h1><form id="f">
    <label>Username</label><input id="u" autocomplete="username" autofocus>
    <label>Password</label><input type="password" id="pw" autocomplete="current-password">
    <div style="margin-top:14px"><button class="primary">Continue</button></div></form>`);
  const last = localStorage.getItem("hub_user"); if (last) { $("#u").value = last; $("#pw").focus(); }
  $("#f").onsubmit = async e => { e.preventDefault();
    try { localStorage.setItem("hub_user", $("#u").value); authStep(await api("POST", "/api/auth/login", {username: $("#u").value, password: $("#pw").value})); }
    catch (er) { toast(er.message, 1); $("#pw").value = ""; } };
}
// The server answers each step with what comes next: change password, set up 2FA, or enter a code
function authStep(r) {
  if (r.next === "change") {
    authShell(`<h1>Choose a new password</h1><p class="muted">${r.reason === "weak" ? "Your password no longer meets the rules." : "Your administrator gave you a temporary password."}</p>
      <form id="f"><label>New password</label><input type="password" id="p1" autocomplete="new-password" autofocus>
      <label>Repeat</label><input type="password" id="p2" autocomplete="new-password">${pwHint}
      <div style="margin-top:14px"><button class="primary">Continue</button></div></form>`);
    $("#f").onsubmit = async e => { e.preventDefault();
      if ($("#p1").value !== $("#p2").value) return toast("Passwords don't match", 1);
      try { authStep(await api("POST", "/api/auth/change", {ticket: r.ticket, new_password: $("#p1").value})); } catch (er) { toast(er.message, 1); if (er.code === "expired") renderLogin(); } };
  } else if (r.next === "enrol") {
    authShell(`<h1>Set up two-factor sign-in</h1>
      <p class="muted">Scan this with your authenticator app, then enter the 6-digit code it shows.</p>
      <div style="background:#fff;border-radius:8px;padding:8px;width:fit-content;margin:8px auto">${r.qr || ""}</div>
      <details><summary class="muted">Can't scan? Enter this key instead</summary><code style="word-break:break-all;user-select:all">${esc(r.secret.replace(/(.{4})/g, "$1 ").trim())}</code></details>
      <form id="f"><label>Code from the app</label><input id="c" inputmode="numeric" autocomplete="one-time-code" maxlength="6" autofocus style="letter-spacing:4px;font-size:20px">
      <div style="margin-top:14px"><button class="primary">Turn on 2FA</button></div></form>`);
    $("#f").onsubmit = async e => { e.preventDefault();
      try { const x = await api("POST", "/api/auth/enrol", {ticket: r.ticket, code: $("#c").value}); showRecovery(x.recovery_codes, () => go("#/")); }
      catch (er) { toast(er.message, 1); $("#c").value = ""; if (er.code === "expired") renderLogin(); } };
  } else if (r.next === "totp") {
    authShell(`<h1>Two-factor sign-in</h1><form id="f">
      <label>6-digit code from your authenticator app</label><input id="c" inputmode="numeric" autocomplete="one-time-code" autofocus style="letter-spacing:4px;font-size:20px">
      <p class="muted" style="font-size:12px">Lost your phone? Enter one of your recovery codes (like ABCDE-12345) instead.</p>
      <div style="margin-top:14px"><button class="primary">Sign in</button></div></form>`);
    $("#f").onsubmit = async e => { e.preventDefault();
      try { const x = await api("POST", "/api/auth/totp", {ticket: r.ticket, code: $("#c").value});
        if (x.recovery_left <= 2) toast(`Only ${x.recovery_left} recovery codes left - make new ones in Settings > My account.`, 1);
        go("#/"); }
      catch (er) { toast(er.message, 1); $("#c").value = ""; if (["expired", "locked"].includes(er.code)) renderLogin(); } };
  }
}
function showRecovery(codes, then) {
  authShell(`<h1>Save your recovery codes</h1>
    <p class="muted">If you lose your phone, each of these gets you in <b>once</b>. Store them somewhere safe (a password manager, or printed).
    They won't be shown again.</p><pre class="out" style="font-size:16px;line-height:1.7;text-align:center;user-select:all">${codes.map(esc).join("\n")}</pre>
    <div class="row"><button id="cp">Copy</button><button id="dl">Download</button></div>
    <label style="margin-top:12px"><input type="checkbox" id="ok"> I've saved them</label>
    <div style="margin-top:12px"><button class="primary" id="go" disabled>Continue</button></div>`);
  const text = "BMC Hub recovery codes (each works once)\n\n" + codes.join("\n") + "\n";
  $("#cp").onclick = () => navigator.clipboard.writeText(text).then(() => toast("Copied"));
  $("#dl").onclick = () => { const a = document.createElement("a"); a.href = URL.createObjectURL(new Blob([text], {type: "text/plain"}));
    a.download = "bmc-hub-recovery-codes.txt"; a.click(); };
  $("#ok").onchange = e => { $("#go").disabled = !e.target.checked; };
  $("#go").onclick = then;
}
async function logout() { try { await api("POST", "/api/auth/logout"); } catch {} ME = null; location.hash = "#/login"; }

// ------------------------------------------------------------------ add / edit server
const KINDS = {bmc: "Server (BMC: iDRAC, iLO, XCC, Supermicro, IPMI…)", amt: "Intel vPro (AMT)", switch: "Switch (SNMP)",
  router: "Router / firewall (SNMP)", unifi: "UniFi controller (UDM, Cloud Key, self-hosted)"};
function serverForm(s = {}, prefill = {}) {
  const v = {...{port: 443, username: "", ssh_port: 22, vnc_port: 5901, protocol: "auto", ipmi_port: 623, kind: "bmc"}, ...s, ...prefill};
  const st = {...(s.settings || {}), ...(prefill.settings || {})};
  const sel = (id, opts, cur) => `<select id="${id}">${opts.map(([k, l]) => `<option value="${esc(k)}" ${String(cur ?? "") === String(k) ? "selected" : ""}>${esc(l)}</option>`).join("")}</select>`;
  const secretPh = k => st[k + "_set"] ? "(saved - blank keeps it)" : "";
  return `
    <label>Type</label>${sel("f_kind", Object.entries(KINDS), v.kind)}
    <label>Name</label><input id="f_name" value="${esc(v.name)}" placeholder="e.g. core switch, FX2 blade 1">
    <div class="row"><div class="grow"><label id="l_host">Address</label><input id="f_host" value="${esc(v.host)}"></div>
      <div style="width:90px" data-k="bmc unifi"><label>HTTPS port</label><input id="f_port" type="number" value="${v.port}"></div></div>
    <div class="row" data-k="bmc amt unifi switch router"><div class="grow"><label id="l_user">Username</label><input id="f_user" value="${esc(v.username)}" autocomplete="off"></div>
      <div class="grow"><label>Password ${s.id ? '<span class="muted">(blank = keep)</span>' : ""}</label><input id="f_pw" type="password" autocomplete="new-password"></div></div>
    <p class="muted" style="font-size:12px" data-k="switch router">Username / password are only used for the SSH terminal (optional).</p>
    <p class="muted" style="font-size:12px" data-k="unifi">Use a <b>local</b> admin on the controller (Settings › Admins &amp; Users › "Restrict to local access only") - Ubiquiti cloud/SSO logins can't use the API.</p>
    <p class="muted" style="font-size:12px" data-k="amt">The AMT admin account (usually <span class="mono">admin</span>), set in MEBx / Intel EMA / MeshCommander. AMT must be provisioned with network access on.</p>
    <div data-k="switch router">
      <div class="row"><div style="width:110px"><label>SNMP version</label>${sel("f_snmpv", [["2c", "v2c"], ["3", "v3"], ["1", "v1"]], st.snmp_version || "2c")}</div>
        <div style="width:90px"><label>SNMP port</label><input id="f_snmpp" type="number" value="${st.snmp_port || 161}"></div>
        <div class="grow" data-v="1 2c"><label>Read community</label><input id="f_comm" type="password" placeholder="${secretPh("snmp_community") || "public"}" autocomplete="off"></div>
        <div class="grow" data-v="1 2c"><label>Write community <span class="muted">(for port control)</span></label><input id="f_wcomm" type="password" placeholder="${secretPh("snmp_write_community") || "optional"}" autocomplete="off"></div></div>
      <div class="row" data-v="3"><div class="grow"><label>SNMPv3 user</label><input id="f_v3u" value="${esc(st.snmp_user || "")}"></div>
        <div style="width:110px"><label>Auth</label>${sel("f_v3ap", [["SHA", "SHA"], ["SHA256", "SHA-256"], ["SHA512", "SHA-512"], ["MD5", "MD5"], ["none", "none"]], st.snmp_auth_proto || "SHA")}</div>
        <div class="grow"><label>Auth key</label><input id="f_v3ak" type="password" placeholder="${secretPh("snmp_auth_key")}" autocomplete="off"></div></div>
      <div class="row" data-v="3"><div style="width:110px"><label>Privacy</label>${sel("f_v3pp", [["AES", "AES-128"], ["AES256", "AES-256"], ["DES", "DES"], ["none", "none"]], st.snmp_priv_proto || "AES")}</div>
        <div class="grow"><label>Privacy key</label><input id="f_v3pk" type="password" placeholder="${secretPh("snmp_priv_key")}" autocomplete="off"></div></div></div>
    <div class="row" data-k="unifi"><div class="grow"><label>Site</label><input id="f_site" value="${esc(st.unifi_site || "default")}"></div></div>
    <div class="row" data-k="amt"><label style="display:flex;gap:6px;align-items:center;color:var(--text)"><input type="checkbox" id="f_amttls" style="width:auto" ${st.amt_tls ? "checked" : ""}> AMT uses TLS (port 16993)</label></div>
    <div class="row"><div class="grow"><label>Group</label><input id="f_group" value="${esc(v.group_name)}" placeholder="e.g. Seven Hills"></div>
      <div style="width:110px" data-k="bmc switch router"><label>Terminal</label>${sel("f_term", [["ssh", "SSH"], ["telnet", "Telnet"]], st.term || "ssh")}</div>
      <div style="width:90px" data-k="bmc switch router"><label>SSH port</label><input id="f_ssh" type="number" value="${v.ssh_port}"></div>
      <div style="width:90px" data-k="bmc"><label>VNC port</label><input id="f_vnc" type="number" value="${v.vnc_port}"></div></div>
    <label>Notes</label><input id="f_notes" value="${esc(v.notes)}">
    <details style="margin-top:8px" data-k="bmc"><summary class="muted">Advanced</summary>
      <div class="row"><div class="grow"><label>Talk to it with</label>${sel("f_proto", [["auto", "Automatic (Redfish, else IPMI)"], ["redfish", "Redfish only"], ["ipmi", "IPMI only (older BMCs)"]], v.protocol)}</div>
      <div style="width:100px"><label>IPMI port</label><input id="f_ipmi" type="number" value="${v.ipmi_port || 623}"></div></div>
      <p class="muted" style="font-size:12px">Default logins: Dell root/calvin · HPE Administrator/(tag on server) · Lenovo USERID/PASSW0RD · Supermicro ADMIN/(label on board).</p></details>`;
}
function wireForm(m) {
  const sync = () => {
    const k = $("#f_kind", m).value, v = $("#f_snmpv", m).value;
    m.querySelectorAll("[data-k]").forEach(el => el.hidden = !el.dataset.k.split(" ").includes(k));
    m.querySelectorAll("[data-v]").forEach(el => el.hidden = !el.dataset.v.split(" ").includes(v) || !["switch", "router"].includes(k));
    $("#l_host", m).textContent = {bmc: "BMC IP / hostname", amt: "PC's IP / hostname", unifi: "Controller IP / hostname", switch: "Switch IP / hostname", router: "Router IP / hostname"}[k];
    if (k === "unifi" && !$("#f_port", m).dataset.touched) $("#f_port", m).value = $("#f_port", m).value === "443" || $("#f_port", m).value === "8443" ? $("#f_port", m).value : "443";
  };
  $("#f_kind", m).onchange = sync; $("#f_snmpv", m).onchange = sync; $("#f_port", m).oninput = e => e.target.dataset.touched = 1;
  sync();
}
const readForm = m => {
  const k = $("#f_kind", m).value;
  const settings = {term: $("#f_term", m).value};
  if (k === "switch" || k === "router") Object.assign(settings, {snmp_version: $("#f_snmpv", m).value, snmp_port: +$("#f_snmpp", m).value,
    snmp_community: $("#f_comm", m).value || null, snmp_write_community: $("#f_wcomm", m).value || null,
    snmp_user: $("#f_v3u", m).value.trim(), snmp_auth_proto: $("#f_v3ap", m).value, snmp_auth_key: $("#f_v3ak", m).value || null,
    snmp_priv_proto: $("#f_v3pp", m).value, snmp_priv_key: $("#f_v3pk", m).value || null});
  if (k === "unifi") settings.unifi_site = $("#f_site", m).value.trim() || "default";
  if (k === "amt") settings.amt_tls = $("#f_amttls", m).checked;
  return {kind: k, settings, name: $("#f_name", m).value.trim(), host: $("#f_host", m).value.trim(), port: +$("#f_port", m).value,
    username: $("#f_user", m).value.trim(), password: $("#f_pw", m).value || null, group_name: $("#f_group", m).value.trim(),
    notes: $("#f_notes", m).value, ssh_port: +$("#f_ssh", m).value, vnc_port: +$("#f_vnc", m).value,
    protocol: $("#f_proto", m).value, ipmi_port: +$("#f_ipmi", m).value};
};

function openAddServer(prefill = {}) {
  const m = modal(`<h2>Add device</h2>${serverForm({}, prefill)}
    <div id="testres" class="muted" style="margin-top:10px"></div>
    <div class="row" style="justify-content:flex-end;margin-top:14px"><button data-x>Cancel</button><button data-test>Test</button><button class="primary" data-save>Save</button></div>`);
  wireForm(m);
  $("[data-x]", m).onclick = () => m.remove();
  $("[data-test]", m).onclick = async () => {
    $("#testres", m).textContent = "Testing… (runs full diagnostics if it fails, up to ~30 s)";
    try { const r = await api("POST", "/api/servers/test", readForm(m));
      $("#testres", m).innerHTML = r.ok ? `<span style="color:var(--ok)">✓ ${esc(r.vendor_name)} ${esc(r.bmc)} ${esc(r.bmc_fw || "")} · ${esc(r.model || "")} · ${esc(r.service_tag || "")} · power ${esc(r.power || "?")} · via ${esc(r.protocol)}</span>${r.note ? `<div class="muted">${esc(r.note)}</div>` : ""}` :
        `<span style="color:var(--crit)">✗ ${esc(r.error)}</span>${r.steps ? diagHtml(r.steps) : ""}`;
    } catch (e) { $("#testres", m).textContent = e.message; }
  };
  $("[data-save]", m).onclick = async () => {
    try { await api("POST", "/api/servers", readForm(m)); m.remove(); toast("Saved — first poll running"); route(); } catch (e) { toast(e.message, 1); }
  };
}

// ------------------------------------------------------------------ dashboard
async function renderDash() {
  app.innerHTML = `<div class="muted">Loading…</div>`;
  const draw = async () => {
    const mine = gen;
    let d; try { d = await api("GET", "/api/dashboard"); } catch (e) { return; }
    if (mine !== gen) return;
    dashCache = d;
    const S = d.servers;
    if (!S.length) {
      app.innerHTML = `<div class="center"><div class="panel" style="max-width:460px;text-align:center"><h1>No servers yet</h1>
        <p class="muted">Add one by IP, or scan your network to find them.</p>
        <div class="row" style="justify-content:center"><button class="primary" id="addfirst" ${can("admin") ? "" : "hidden"}>+ Add server</button><a href="#/discover"><button>Scan network</button></a></div></div></div>`;
      const af = $("#addfirst"); if (af) af.onclick = () => openAddServer();
      return;
    }
    const online = S.filter(s => s.ok).length, hosts = S.filter(s => s.kind === "bmc" || s.kind === "amt"),
      on = hosts.filter(s => s.power_state === "On" || /^On/.test((s.net || {}).power_detail || "")).length;
    const crit = S.reduce((n, s) => n + s.issues.filter(i => sevClass(i.severity) === "crit").length, 0);
    const warn = S.reduce((n, s) => n + s.issues.filter(i => sevClass(i.severity) === "warn").length, 0);
    const watts = S.filter(s => s.kind === "bmc").reduce((n, s) => n + (s.watts || 0), 0);
    const hottest = Math.max(...S.filter(s => s.kind === "bmc").map(s => s.cpu_temp ?? -1));
    const allIssues = S.flatMap(s => s.issues.map(i => ({...i, name: s.server.name, id: s.server.id})));
    const groups = {};
    S.forEach(s => (groups[s.server.group_name || ""] ||= []).push(s));
    app.innerHTML = `
      <div class="tiles">
        <div class="tile"><div class="v">${online}/${S.length}</div><div class="k">devices reachable</div></div>
        <div class="tile"><div class="v">${hosts.length ? on + "/" + hosts.length : "—"}</div><div class="k">Hosts powered on</div></div>
        <div class="tile"><div class="v" style="color:${crit ? "var(--crit)" : "inherit"}">${crit}</div><div class="k">Critical issues</div></div>
        <div class="tile"><div class="v" style="color:${warn ? "var(--warn)" : "inherit"}">${warn}</div><div class="k">Warnings</div></div>
        <div class="tile"><div class="v" style="color:${tempColor(hottest)}">${hottest >= 0 ? hottest + "°C" : "—"}</div><div class="k">Hottest CPU</div></div>
        <div class="tile"><div class="v">${watts ? watts.toLocaleString() + " W" : "—"}</div><div class="k">Total power draw</div></div>
      </div>
      ${allIssues.length ? `<div class="panel" style="margin-bottom:16px"><h2>Issues across all devices</h2>
        ${allIssues.slice(0, 12).map(i => `<div class="issue ${sevClass(i.severity)}"><span class="i">${sevClass(i.severity) === "crit" ? "✖" : "▲"}</span>
          <a href="#/server/${i.id}">${esc(i.name)}</a><span>— ${esc(i.text)}</span></div>`).join("")}
        ${allIssues.length > 12 ? `<div class="muted">+${allIssues.length - 12} more</div>` : ""}</div>` : ""}
      ${Object.entries(groups).map(([g, list]) => `
        ${g ? `<h3>${esc(g)}</h3>` : Object.keys(groups).length > 1 ? "<h3>Ungrouped</h3>" : ""}
        <div class="grid">${list.map(card).join("")}</div>`).join("")}
      <div id="bulk"></div>
      <p class="muted" style="margin-top:14px">Polling every ${d.poll_interval}s · page refreshes every 10s</p>`;
    app.querySelectorAll(".card").forEach(c => c.onclick = e => {
      if (e.target.matches("input")) return;
      location.hash = `#/server/${c.dataset.id}`;
    });
    app.querySelectorAll(".card .sel").forEach(cb => cb.onchange = () => {
      cb.checked ? selected.add(+cb.dataset.id) : selected.delete(+cb.dataset.id); drawBulk();
    });
    drawBulk();
  };
  const mine = gen;
  await draw();
  if (mine === gen) timer = every(draw, 10000);
}
function card(s) {
  if (s.kind && s.kind !== "bmc") return devCard(s);
  const sev = s.issues.some(i => sevClass(i.severity) === "crit") ? "crit" : s.issues.length ? "warn" : "";
  const fanAvg = s.fans.length ? Math.round(s.fans.reduce((n, f) => n + (f.reading || 0), 0) / s.fans.length) : null;
  const fanUnit = s.fans[0]?.units === "%" ? "%" : "";
  const fp = s.fan_policy_state;
  return `<div class="card ${sev}" data-id="${s.server.id}">
    <input type="checkbox" class="sel" data-id="${s.server.id}" ${selected.has(s.server.id) ? "checked" : ""} title="Select for bulk actions">
    <div class="top"><span class="dot ${s.power_state === "On" ? "on" : ""}" title="Host power: ${esc(s.power_state || "?")}"></span>
      <span class="name">${esc(s.server.name)}</span></div>
    <div class="sub">${esc(s.model || "")} ${s.service_tag ? "· " + esc(s.service_tag) : ""} · <span class="mono">${esc(s.server.host)}</span>
      ${s.bmc_name ? `<span class="muted"> · ${esc(s.bmc_name)}</span>` : ""}</div>
    ${s.ok === false ? `<span class="badge crit">Unreachable</span>` : s.ok == null ? `<span class="badge">Polling…</span>` :
      `<span class="badge ${sevClass(s.health)}">Health: ${esc(s.health || "?")}</span>`}
    ${s.raid && s.raid.health !== "OK" ? `<span class="badge ${s.raid.health === "Critical" ? "crit" : "warn"}">RAID ${esc(s.raid.health.toLowerCase())}</span>` : s.raid ? `<span class="badge ok">RAID OK</span>` : ""}
    ${s.updates ? `<span class="badge warn">${s.updates} update${s.updates === 1 ? "" : "s"}</span>` : ""}
    ${fp && (fp.pct != null || fp.failsafe) ? `<span class="badge ${fp.failsafe ? "warn" : ""}">Fans: ${fp.failsafe ? "failsafe" : fp.pct + "% (hub)"}</span>` : ""}
    <div class="stats" style="margin-top:10px">
      <div class="stat"><div class="k">CPU</div><div class="v" style="color:${tempColor(s.cpu_temp)}">${s.cpu_temp ?? "—"}${s.cpu_temp != null ? "°" : ""}</div></div>
      <div class="stat"><div class="k">Inlet</div><div class="v" style="color:${tempColor(s.inlet, 35, 42)}">${s.inlet ?? "—"}${s.inlet != null ? "°" : ""}</div></div>
      <div class="stat"><div class="k">Fans</div><div class="v">${fanAvg != null ? fanAvg.toLocaleString() + fanUnit : "—"}</div></div>
      <div class="stat"><div class="k">Power</div><div class="v">${s.watts != null ? s.watts + "W" : "—"}</div></div>
    </div>
    ${spark(s.spark)}
    ${s.issues.length ? `<div class="issues">${s.issues.slice(0, 3).map(i => `<div class="issue ${sevClass(i.severity)}"><span class="i">${sevClass(i.severity) === "crit" ? "✖" : "▲"}</span><span>${esc(i.text)}</span></div>`).join("")}
      ${s.issues.length > 3 ? `<div class="muted">+${s.issues.length - 3} more</div>` : ""}</div>` : ""}
  </div>`;
}
function drawBulk() {
  const el = $("#bulk"); if (!el) return;
  if (!selected.size) { el.innerHTML = ""; return; }
  el.innerHTML = `<div class="bulkbar row"><b>${selected.size} selected</b>
    <select id="b_act">
      <option value="power:On">Power on</option><option value="power:GracefulShutdown">Graceful shutdown</option>
      <option value="power:ForceOff">Force off</option><option value="power:GracefulRestart">Graceful restart</option>
      <option value="power:ForceRestart">Force restart</option><option value="power:PowerCycle">Power cycle</option>
      <option value="fan_manual">Set fan speed % (IPMI)</option><option value="fan_auto">Fans back to automatic</option>
      <option value="identify:1">Identify LED on</option><option value="identify:0">Identify LED off</option>
      <option value="racadm">Run racadm command</option><option value="clear_sel">Clear SEL</option>
    </select>
    <input id="b_arg" placeholder="value / command" style="max-width:260px">
    <button class="primary" id="b_go">Run on selected</button><button id="b_clr">Clear</button></div><pre class="out" id="b_out" hidden></pre>`;
  $("#b_clr").onclick = () => { selected.clear(); route(); };
  $("#b_go").onclick = async () => {
    const [act, val] = $("#b_act").value.split(":"); const arg = $("#b_arg").value;
    const params = act === "power" ? {reset_type: val} : act === "identify" ? {on: val === "1"} :
      act === "fan_manual" ? {percent: +arg} : act === "racadm" ? {command: arg} : {};
    if (act === "fan_manual" && !(arg >= 0 && arg <= 100 && arg !== "")) return toast("Enter a fan % in the box", 1);
    if (act === "racadm" && !arg) return toast("Enter a racadm command in the box", 1);
    if (!await confirmBox(`Run <b>${esc($("#b_act").selectedOptions[0].text)}</b> ${esc(arg)} on ${selected.size} server(s)?`, "Run")) return;
    const r = await api("POST", "/api/bulk", {ids: [...selected], action: act, params});
    const o = $("#b_out"); o.hidden = false;
    o.textContent = r.results.map(x => `${x.ok ? "✓" : "✗"} ${x.name || x.id}: ${x.output}`).join("\n\n");
  };
}

// ------------------------------------------------------------------ server detail
const TABS = [["overview", "Overview"], ["console", "Console"], ["hardware", "Hardware"], ["storage", "Storage / RAID"],
  ["network", "Network"], ["firmware", "Firmware"], ["fans", "Fans & thermal"], ["power", "Power & boot"],
  ["cli", "Command line"], ["terminal", "Terminal"], ["logs", "Logs"], ["edit", "Settings"]];

async function renderServer(id, tab) {
  const mine = gen;
  let d; try { d = await api("GET", `/api/servers/${id}`); } catch (e) { app.innerHTML = esc(e.message); return; }
  if (mine !== gen) return;
  if (d.server.kind && d.server.kind !== "bmc") return renderDevice(id, tab, d);
  const s = d.server, st = d.status || {}, x = Object.assign({}, st.data || {});
  if (!x.idrac_fw && d.idrac_fw) x.idrac_fw = d.idrac_fw;   // live status not in yet (Hub just restarted)
  app.innerHTML = `
    <div class="row"><a href="#/">← Dashboard</a></div>
    <div class="row" style="margin-top:10px"><span class="dot ${x.power_state === "On" ? "on" : ""}"></span>
      <h1 style="margin:0">${esc(s.name)}</h1>
      ${st.ok === false ? `<span class="badge crit">Unreachable</span>` : `<span class="badge ${sevClass(x.health)}">Health: ${esc(x.health || "?")}</span>`}
      <span class="muted">${esc(x.manufacturer && !/dell/i.test(x.manufacturer) ? x.manufacturer + " " : "")}${esc(x.model || "")} · ${esc(x.service_tag || "")} · <span class="mono">${esc(s.host)}</span> ·
        ${esc(d.bmc_name || "BMC")} ${esc(x.bmc_fw || x.idrac_fw || "")}${d.protocol === "ipmi" ? ` <span class="badge">IPMI</span>` : ""}</span>
      <span class="grow"></span><span class="muted">updated ${ago(st.updated)}</span><button id="rf">Refresh</button>
      <a href="https://${esc(s.host)}${s.port !== 443 ? ":" + s.port : ""}/" target="_blank" rel="noopener"><button>${esc(d.bmc_name || "BMC")} web UI ↗</button></a></div>
    ${x.note ? `<div class="callout info">${esc(x.note)}</div>` : ""}
    <div class="tabs">${TABS.filter(([k]) => !((k === "edit" || k === "terminal") && !can("admin")) && !(k === "cli" && !can("operator"))).map(([k, l]) => `<a href="#/server/${id}/${k}" class="${k === tab ? "active" : ""}">${l}</a>`).join("")}</div>
    <div id="tab"></div>`;
  $("#rf").onclick = async () => { $("#rf").disabled = true; await api("POST", `/api/servers/${id}/refresh`).catch(e => toast(e.message, 1)); route(); };
  const T = $("#tab");
  ({overview: tabOverview, console: tabConsole, hardware: tabHardware, storage: tabStorage, network: tabNetwork,
    firmware: tabFirmware, fans: tabFans, power: tabPower, cli: tabCli, logs: tabLogs, terminal: tabTerminal, edit: tabEdit})[tab]?.(T, id, s, st, x, d);
  if (tab === "overview") timer = every(async () => {
    const d2 = await api("GET", `/api/servers/${id}`).catch(() => null);
    if (d2 && location.hash.startsWith(`#/server/${id}`) && (location.hash.endsWith("overview") || location.hash.split("/").length === 3))
      tabOverview($("#tab"), id, d2.server, d2.status || {}, (d2.status || {}).data || {}, d2);
  }, 15000);
}

async function act(id, action, params = {}, confirmText) {
  if (confirmText && !await confirmBox(confirmText, "Yes, do it")) return null;
  try { const r = await api("POST", `/api/servers/${id}/action`, {action, params}); toast(typeof r.output === "string" ? r.output.slice(0, 300) : "Done"); return r.output; }
  catch (e) { toast(e.message, 1); return null; }
}

function tabOverview(T, id, s, st, x, d) {
  if (!x.temps || st.ok === false) {
    const msg = st.error ? `<div class="callout">${esc(st.error)}</div>` : `<p class="muted">Waiting for first poll…</p>`;
    if (T.querySelector("#diagout")) { $("#errmsg").innerHTML = msg; return; }  // keep diagnostics results on refresh
    T.innerHTML = `<div class="panel"><div id="errmsg">${msg}</div><button id="diagbtn">Run diagnostics</button><div id="diagout"></div></div>`;
    $("#diagbtn").onclick = () => runDiag($("#diagout"), {host: s.host, server_id: id});
    return;
  }
  T.innerHTML = `<div class="cols">
    <div class="panel"><h2>Issues</h2>${st.issues?.length ? st.issues.map(i => `<div class="issue ${sevClass(i.severity)}"><span class="i">${sevClass(i.severity) === "crit" ? "✖" : "▲"}</span><span>${esc(i.text)}</span></div>`).join("") : `<span style="color:var(--ok)">✓ No issues</span>`}
      ${Object.keys(x.rollups || {}).length ? `<h3>Subsystem health</h3><div class="chips">${Object.entries(x.rollups).map(([k, v]) => `<span class="badge ${sevClass(v === "Ok" ? "ok" : v)}">${esc(k)}: ${esc(v)}</span>`).join("")}</div>` : ""}
      <h3>System</h3><table>
        <tr><td class="muted">Host power</td><td>${esc(x.power_state)}</td></tr>
        <tr><td class="muted">Hostname</td><td>${esc(x.hostname || "—")}</td></tr>
        <tr><td class="muted">CPU</td><td>${x.cpu_count || ""}× ${esc(x.cpu || "")}</td></tr>
        <tr><td class="muted">Memory</td><td>${x.mem_gib ?? "?"} GiB</td></tr>
        <tr><td class="muted">BIOS</td><td>${esc(x.bios)}</td></tr>
        ${x.chassis_tag ? `<tr><td class="muted">Chassis</td><td>${esc(x.chassis_name || "")} ${esc(x.chassis_tag)}</td></tr>` : ""}
      </table></div>
    <div class="panel"><h2>Temperatures</h2><table>${x.temps.map(t => {
        const max = t.crit || 100; return `<tr><td>${esc(t.name)}</td><td style="width:45%"><div class="bar"><i style="width:${Math.min(100, t.c / max * 100)}%;background:${tempColor(t.c, t.warn || 80, t.crit || 95)}"></i></div></td>
        <td style="color:${tempColor(t.c, t.warn || 80, t.crit || 95)}">${t.c}°C</td><td class="muted">${t.crit ? "crit " + t.crit + "°" : ""}</td></tr>`; }).join("") || "<tr><td class=muted>No temperature sensors reported</td></tr>"}</table>
      <h2 style="margin-top:16px">Fans</h2><table>${x.fans.map(f => `<tr><td>${esc(f.name)}</td><td>${f.reading?.toLocaleString() ?? "—"} ${esc(f.units)}</td><td><span class="badge ${sevClass(f.health)}">${esc(f.health || "")}</span></td></tr>`).join("") ||
        `<tr><td class="muted">No fans reported — on blade servers (FX2s, M1000e) the chassis CMC owns the fans.</td></tr>`}</table></div>
    <div class="panel"><h2>Power</h2>
      <div class="row"><div class="tile grow"><div class="v">${x.power?.watts ?? "—"} W</div><div class="k">Now</div></div>
        <div class="tile grow"><div class="v">${x.power?.avg ?? "—"} W</div><div class="k">Average</div></div>
        <div class="tile grow"><div class="v">${x.power?.max ?? "—"} W</div><div class="k">Peak</div></div></div>
      <table style="margin-top:8px">${(x.power?.psus || []).map(p => `<tr><td>${esc(p.name)}</td><td>${p.watts ?? "—"} W / ${p.capacity ?? "?"} W</td><td><span class="badge ${sevClass(p.health)}">${esc(p.health || p.state)}</span></td></tr>`).join("")}</table>
      <h2 style="margin-top:16px">History</h2><canvas class="chart" id="chart"></canvas>
      <div class="muted" style="font-size:12px"><span style="color:#ff8a65">■</span> CPU °C &nbsp;<span style="color:#4fc3f7">■</span> Inlet °C &nbsp;<span style="color:#ba68c8">■</span> Watts (right)</div></div>
    <div class="panel"><h2>Recent events</h2><table>${(x.sel || []).slice(0, 12).map(e => `<tr><td class="muted" style="white-space:nowrap">${esc((e.created || "").slice(0, 16).replace("T", " "))}</td><td><span class="badge ${sevClass(e.severity)}">${esc(e.severity)}</span></td><td>${esc(e.message)}</td></tr>`).join("") || "<tr><td class=muted>No events</td></tr>"}</table></div>
  </div>`;
  drawChart($("#chart"), d.history || []);
}
function drawChart(cv, H) {
  if (!cv || H.length < 2) return;
  const dpr = devicePixelRatio || 1, w = cv.clientWidth, h = cv.clientHeight;
  cv.width = w * dpr; cv.height = h * dpr; const g = cv.getContext("2d"); g.scale(dpr, dpr);
  const temps = H.flatMap(p => [p.cpu, p.inlet]).filter(v => v != null), watts = H.map(p => p.w).filter(v => v != null);
  const tmin = Math.min(...temps, 20) - 2, tmax = Math.max(...temps, 50) + 5, wmax = Math.max(...watts, 100) * 1.15;
  g.strokeStyle = "#2a313b"; g.fillStyle = "#8b95a3"; g.font = "10px system-ui";
  for (let i = 0; i <= 4; i++) { const y = 10 + (h - 20) * i / 4; g.beginPath(); g.moveTo(30, y); g.lineTo(w - 30, y); g.stroke();
    g.fillText(Math.round(tmax - (tmax - tmin) * i / 4) + "°", 2, y + 3); g.fillText(Math.round(wmax - wmax * i / 4), w - 28, y + 3); }
  const line = (key, color, scale) => { g.strokeStyle = color; g.lineWidth = 1.6; g.beginPath(); let first = true;
    H.forEach((p, i) => { if (p[key] == null) return; const X = 30 + (w - 60) * i / (H.length - 1), Y = 10 + (h - 20) * (1 - scale(p[key]));
      first ? g.moveTo(X, Y) : g.lineTo(X, Y); first = false; }); g.stroke(); };
  line("cpu", "#ff8a65", v => (v - tmin) / (tmax - tmin)); line("inlet", "#4fc3f7", v => (v - tmin) / (tmax - tmin)); line("w", "#ba68c8", v => v / wmax);
}

// ---- console
function tabConsoleGeneric(T, id, s, st, x, d) {
  const web = `https://${s.host}${s.port !== 443 ? ":" + s.port : ""}/`;
  T.innerHTML = `<div class="cols"><div class="panel"><h2>Remote control</h2>
      <p>Opens the ${esc(d.vendor_name)} ${esc(d.bmc_name)}'s own remote console. Sign in there with the same login if it asks.</p>
      <div class="row"><a href="${esc(d.caps.console_url)}" target="_blank" rel="noopener"><button class="primary" style="font-size:16px;padding:10px 18px">Open ${esc(d.bmc_name)} console ↗</button></a>
        <a href="${esc(web)}" target="_blank" rel="noopener"><button>${esc(d.bmc_name)} web UI ↗</button></a></div>
      <ul class="muted" style="font-size:13px;line-height:1.6;margin-top:12px">
        ${d.vendor === "hpe" ? "<li>iLO's HTML5 console needs an iLO Advanced licence on iLO 4 (iLO 5/6 Standard allows it only during POST).</li>" : ""}
        ${d.vendor === "supermicro" ? "<li>Older X9/X10 boards only have the Java iKVM (download it from the BMC's Remote Control menu).</li>" : ""}
        ${d.vendor === "lenovo" ? "<li>XClarity remote console needs an XCC Advanced/Enterprise licence (Standard gives a screen preview only).</li>" : ""}
        <li>The Hub embeds the console itself only for Dell iDRACs. For other vendors it opens the BMC's own page.</li></ul></div>
    <div class="panel"><h2>Virtual media</h2>
      ${d.caps.redfish ? `<div class="row"><input id="iso" placeholder="http://nas/isos/proxmox.iso  or  //share/path.iso" class="grow"><button id="mount">Mount</button><button id="eject">Eject</button></div>
      <p class="muted" style="font-size:12px">The BMC fetches the image itself. Some need a licence for remote media (iLO Advanced, XCC Advanced).</p>` :
      `<p class="muted">Needs Redfish - this BMC is being managed over IPMI.</p>`}</div></div>`;
  const mt = $("#mount"); if (mt) mt.onclick = () => act(id, "media_insert", {url: $("#iso").value.trim()});
  const ej = $("#eject"); if (ej) ej.onclick = () => act(id, "media_eject");
}
function tabConsole(T, id, s, st, x, d) {
  if (d && d.caps && !d.caps.dell) return tabConsoleGeneric(T, id, s, st, x, d);
  const fw = x.idrac_fw || "";
  const legacy = /^[12]\./.test(fw);                     // iDRAC7 / iDRAC8 firmware is 1.x / 2.x
  const gen = legacy ? (x.idrac_model && /12G/.test(x.idrac_model) ? "iDRAC7" : "iDRAC7/8") : fw ? "iDRAC9" : "iDRAC";
  T.innerHTML = `<div class="cols">
    <div class="panel"><div class="row"><h2 class="grow" style="margin:0">Screen preview</h2>
      <label style="margin:0;display:flex;gap:6px;align-items:center;color:var(--text)"><input type="checkbox" id="auto" style="width:auto"> auto-refresh</label>
      <button id="snap">Refresh</button></div>
      <img class="shot" id="shot" alt="" style="margin-top:10px">
      <div class="muted" id="shotmsg" style="margin-top:6px;font-size:12px">Loading preview…</div></div>
    <div class="panel"><h2>Remote control</h2>
      ${legacy ? `
      <p>Opens <b>Dell's own HTML5 console</b> for this ${gen} in a window, already logged in - nothing to install or download. It runs through the Hub, so it works wherever the Hub does.</p>
      <div id="ready" class="callout info">Checking whether the remote console can work on this iDRAC (licence, console port)…</div>
      <div class="row"><button class="primary" id="h5" style="font-size:16px;padding:10px 18px">Open remote console</button></div>
      <p class="muted" style="font-size:12px">Needs iDRAC firmware 2.30 or newer (this one: ${esc(fw)}). Full keyboard, mouse, Ctrl+Alt+Del and virtual media from Dell's toolbar.
        Not working? Open the console once, wait ~20 s, then <a href="#" id="kvmdiag"><b>Download diagnostics</b></a> and send that zip - it has everything needed to fix it (passwords and tokens removed). Can't download? <a href="#" id="kvmlog">Copy diagnostics as text</a></p><pre class="out" id="kvmlogout" hidden></pre>
      <details style="margin-top:6px"><summary class="muted">Prefer Dell's Java console? (downloads a launcher)</summary>
        <div class="row" style="margin:8px 0"><button id="java">Download Java launcher (.jnlp)</button>
          <button id="plugjava" title="If the launcher download fails, the iDRAC's console plug-in is probably set to HTML5">Switch iDRAC console to Java</button></div>
        <ol style="font-size:13px;line-height:1.6">
          <li>Install <a href="https://openwebstart.com/" target="_blank" rel="noopener">OpenWebStart</a> (free) once.</li>
          <li>Click <b>Open Dell console (Java)</b> - a <span class="mono">.jnlp</span> file downloads. Open it (tick "always open files of this type" in your browser so next time it's one click).</li>
          <li>Accept the Java security prompts for the iDRAC's certificate.</li>
          <li>iDRAC7 says <i>"Network connection has dropped"</i>? Newer Java blocks the old encryption iDRAC7 uses: in OpenWebStart's Java folder, edit <span class="mono">conf/security/java.security</span> and remove <span class="mono">3DES_EDE_CBC</span> from <span class="mono">jdk.tls.disabledAlgorithms</span>.</li>
        </ol></details>
      <div id="javamsg"></div>` : `
      <p>Opens the iDRAC's own HTML5 console in a new tab, logged in automatically.</p>
      <div id="ready" class="callout info">Checking the iDRAC licence…</div>
      <div class="row"><button class="primary" id="kvm" style="font-size:16px;padding:10px 18px">Open iDRAC console ↗</button></div>`}
      ${legacy ? `<details style="margin-top:14px"><summary><b>Fallback: VNC console</b> <span class="muted">(only if the button above doesn't work)</span></summary>` : `<h3>Console via the iDRAC's VNC server</h3>`}
      <p class="muted" style="font-size:13px">Runs in this browser with no Java, via the iDRAC's VNC server. ${legacy ? "<b>Not the same as Dell's console above.</b> On iDRAC7/8 an active VNC session locks out Dell's own console - turn VNC off when you're done." : ""}</p>
      <div class="row"><button id="open">${legacy ? "Open VNC fallback" : "Open in the Hub"}</button><button id="repair" title="Resets the iDRAC's VNC settings and password">Repair</button>
        <button id="vncoff" title="Turns the iDRAC's VNC server off, freeing its Virtual Console">Turn VNC off</button>
        <button id="ccheck" title="Tests every step the console and preview need">Check console</button></div>
      ${legacy ? "</details>" : ""}
      <div id="licinfo" class="muted" style="margin-top:10px;font-size:13px"></div><div id="ccreport"></div>
      <h3>Other ways in</h3>
      <div class="row">${legacy ? `<button id="kvm">iDRAC console page ↗</button>` : `<button id="java">Java console (.jnlp)</button>`}<a href="https://${esc(s.host)}${s.port !== 443 ? ":" + s.port : ""}/" target="_blank" rel="noopener"><button>iDRAC web UI ↗</button></a></div>
      <h3>Virtual media</h3>
      <div class="row"><input id="iso" placeholder="http://nas/isos/proxmox.iso  or  //share/path.iso" class="grow"><button id="mount">Mount</button><button id="eject">Eject</button></div>
      <p class="muted" style="font-size:12px">The iDRAC fetches the image itself from an HTTP/HTTPS/NFS/CIFS share.</p>
    </div></div>`;
  const kl = $("#kvmlog"); if (kl) kl.onclick = async e => { e.preventDefault();
    const r = await fetch(`/api/servers/${id}/kvm-diagnostics.txt`); const o = $("#kvmlogout"); o.hidden = false;
    o.textContent = r.ok ? await r.text() : "Couldn't get diagnostics: HTTP " + r.status;
    try { await navigator.clipboard.writeText(o.textContent); toast("Diagnostics copied - paste them in the chat"); }
    catch { toast("Select the text below and copy it (Ctrl+A in the box, Ctrl+C)"); } };
  // Chrome won't save a plain download from a site with an untrusted certificate (the Hub's own one), so fetch it
  // in the page and save it from memory - the same way the Java launcher is saved.
  const saveBlob = (blob, name) => { const a = document.createElement("a"); a.href = URL.createObjectURL(blob); a.download = name;
    document.body.appendChild(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 60000); };
  const kd = $("#kvmdiag"); if (kd) kd.onclick = async e => { e.preventDefault();
    try { const r = await fetch(`/api/servers/${id}/kvm-diagnostics.zip`);
      if (!r.ok) throw new Error("HTTP " + r.status + " " + (await r.text()).slice(0, 200));
      saveBlob(await r.blob(), `console-diagnostics-${(s.name || "idrac").replace(/[^A-Za-z0-9_-]+/g, "-")}.zip`);
      toast("Diagnostics saved - attach the zip in the chat"); }
    catch (er) { toast("Download failed: " + er.message + " - use 'Copy diagnostics as text' instead", 1); } };
  const h5 = $("#h5"); if (h5) h5.onclick = () => {
    const w = window.open(`/kvm/${id}/launch`, `kvm${id}`, "width=1280,height=900");
    const note = (m) => fetch(`/api/servers/${id}/kvm-event`, {method: "POST", headers: {"Content-Type": "application/json"},
      body: JSON.stringify({msg: m})}).catch(() => {});
    if (!w) { note("Open remote console clicked - the browser BLOCKED the popup window");
      alert("Your browser blocked the console window. Allow pop-ups for this site (icon at the right of the address bar), then click again."); return; }
    note(`Open remote console clicked - popup opened (${navigator.userAgent})`);
    setTimeout(() => { try { note(`popup after 8s: ${w.closed ? "CLOSED" : w.location.href.replace(/(ST\d|TokenKey|aimSession)=[^&]*/g, "$1=…")} title="${w.closed ? "" : w.document.title}"`); }
      catch (e) { note("popup after 8s: can't read it (" + e.message + ")"); } }, 8000);
  };
  $("#java").onclick = async () => {
    const m = $("#javamsg"); if (m) m.innerHTML = `<p class="muted">Getting the launcher from the iDRAC…</p>`;
    const r = await fetch(`/api/servers/${id}/console.jnlp`);
    if (!r.ok) { const j = await r.json().catch(() => ({})); (m ? (m.innerHTML = `<div class="callout">${esc(j.detail || r.statusText)}</div>`) : toast(j.detail, 1)); return; }
    const blob = await r.blob(); const a = document.createElement("a");
    a.href = URL.createObjectURL(blob); a.download = (s.name || "idrac").replace(/[^A-Za-z0-9_-]+/g, "-") + "-console.jnlp";
    document.body.appendChild(a); a.click(); a.remove();
    if (m) m.innerHTML = `<p style="color:var(--ok);font-size:13px">✓ Launcher downloaded - open it to start the console. It works once; click again for a new session.</p>`;
  };
  const vo = $("#vncoff"); if (vo) vo.onclick = async () => {
    try { await api("POST", `/api/servers/${id}/vnc/disable`); toast("VNC turned off - the iDRAC's own console is available again"); } catch (e) { toast(e.message, 1); }
  };
  const pj = $("#plugjava"); if (pj) pj.onclick = async () => {
    try { await api("POST", `/api/servers/${id}/console/plugin-java`); toast("iDRAC console plug-in set to Java"); } catch (e) { toast(e.message, 1); }
  };
  let it = null, busy = false;
  const load = async () => {
    const img = $("#shot"); if (!img || busy) return; busy = true;
    try {
      const r = await fetch(`/api/servers/${id}/screenshot?t=${Date.now()}`);
      if (!r.ok) throw new Error((await r.json()).detail);
      img.src = URL.createObjectURL(await r.blob()); img.style.minHeight = "0";
      $("#shotmsg").textContent = "Updated " + new Date().toLocaleTimeString();
    } catch (e) { if ($("#shotmsg")) $("#shotmsg").textContent = e.message; }
    busy = false;
  };
  load();
  $("#snap").onclick = load;
  $("#auto").onchange = e => { clearInterval(it); if (e.target.checked) { it = every(load, 8000); timer = it; } };

  const showReady = r => {
    const el = $("#ready"); if (!el) return;
    const bad = ["no_license", "port_closed"].includes(r.verdict), warn = ["unreachable", "unknown"].includes(r.verdict);
    el.className = "callout " + (bad ? "crit" : warn ? "" : "ok");
    el.innerHTML = `${bad ? "<b>Remote console not available.</b> " : r.verdict === "ok" ? "✓ " : ""}${esc(r.message || "")}
      <span class="muted" style="font-size:12px"> · checked ${ago(r.checked)} · <a href="#" id="recheck">re-check</a></span>`;
    const b = $("#h5") || $("#kvm");
    if (b) { b.classList.toggle("primary", !bad); b.style.fontSize = bad ? "13px" : "16px";
      b.textContent = bad ? "Try anyway" : (b.id === "h5" ? "Open remote console" : "Open iDRAC console ↗"); }
    const rc = $("#recheck"); if (rc) rc.onclick = e => { e.preventDefault(); el.className = "callout info"; el.textContent = "Re-checking…";
      api("GET", `/api/servers/${id}/console/readiness?force=1`).then(showReady).catch(x => { el.textContent = x.message; }); };
  };
  api("GET", `/api/servers/${id}/console/readiness`).then(showReady).catch(e => { const el = $("#ready"); if (el) { el.className = "callout"; el.textContent = "Couldn't check: " + e.message; } });
  const openConsole = repair => window.open(`/console/${id}${repair ? "?repair=1" : ""}`, `console${id}`, "width=1180,height=860");
  $("#open").onclick = () => openConsole(false);
  $("#repair").onclick = () => openConsole(true);
  $("#ccheck").onclick = async () => {
    $("#ccreport").innerHTML = `<p class="muted">Checking (SSH, licence, VNC settings, VNC login, preview — up to a minute)…</p>`;
    try {
      const r = await api("POST", `/api/servers/${id}/console/check`);
      $("#ccreport").innerHTML = diagHtml(r.report) + `<div class="row" style="margin-top:8px"><button id="cccopy">Copy report as text</button>
        <span class="muted" style="font-size:12px">Fix the first ✗ and the rest usually follows.</span></div>`;
      $("#cccopy").onclick = () => { navigator.clipboard.writeText(`${r.name} (${r.host})\n` + r.report.map(x => `${x.ok ? "OK  " : "FAIL"} ${x.step}: ${x.detail}${x.ms != null ? ` [${x.ms} ms]` : ""}`).join("\n")).then(() => toast("Copied")); };
    } catch (e) { $("#ccreport").innerHTML = `<div class="callout">${esc(e.message)}</div>`; }
  };
  $("#kvm").onclick = async () => {
    const w = window.open("about:blank", "_blank");
    try { const r = await api("GET", `/api/servers/${id}/kvm-url`); w.location = r.url;
      if (!r.auto_login) toast("This iDRAC will ask you to log in.", 0); } catch (e) { w.close(); toast(e.message, 1); }
  };
  $("#mount").onclick = () => act(id, "media_insert", {url: $("#iso").value});
  $("#eject").onclick = () => act(id, "media_eject");
}

// ---- inventory helpers
const hbadge = h => `<span class="badge ${h === "OK" ? "ok" : h === "Critical" ? "crit" : h === "Warning" ? "warn" : ""}">${esc(h || "?")}</span>`;
function tbl(rows, cols) {
  if (!rows || !rows.length) return `<p class="muted">None reported.</p>`;
  return `<div style="overflow-x:auto"><table><tr>${cols.map(c => `<th>${esc(c[0])}</th>`).join("")}</tr>${rows.map(r => `<tr>${cols.map(c => `<td>${typeof c[1] === "function" ? c[1](r) : esc(r[c[1]] ?? "")}</td>`).join("")}</tr>`).join("")}</table></div>`;
}
async function withInventory(T, id, render, refresh) {
  T.innerHTML = `<div class="panel"><p class="muted">${refresh ? "Reading the hardware inventory from the BMC (older iDRACs can take 30–90 s)…" : "Loading…"}</p></div>`;
  let r;
  try { r = await api("GET", `/api/servers/${id}/inventory${refresh ? "?refresh=1" : ""}`); }
  catch (e) {
    T.innerHTML = `<div class="panel"><div class="callout">${esc(e.message)}</div><button id="invretry">Try again</button></div>`;
    $("#invretry").onclick = () => withInventory(T, id, render, true); return;
  }
  const inv = r.inventory; if (!T.isConnected) return;
  T.innerHTML = `<div class="row" style="margin-bottom:10px"><span class="muted">Inventory read ${ago(inv.collected)} via racadm${inv.refresh_error ? ` — <span style="color:var(--warn)">refresh failed: ${esc(inv.refresh_error)}</span>` : ""}</span>
    <span class="grow"></span><button id="invref">Refresh inventory</button></div><div id="invbody"></div>` +
    (Object.keys(inv.errors || {}).length ? `<details style="margin-top:10px"><summary class="muted">Some racadm commands failed</summary><pre class="out">${esc(Object.entries(inv.errors).map(([k, v]) => k + ": " + v).join("\n"))}</pre></details>` : "");
  $("#invref").onclick = () => withInventory(T, id, render, true);
  render($("#invbody"), inv, r);
}

function tabHardware(T, id) {
  withInventory(T, id, (B, inv) => {
    const S = inv.system, L = inv.license;
    B.innerHTML = `<div class="cols">
      <div class="panel"><h2>System</h2><table>
        ${[["Model", S.model], ["Service tag", S.service_tag], ["Express service code", S.express_code], ["Host name", S.host_name], ["Operating system", [S.os_name, S.os_version].filter(Boolean).join(" ")],
           ["BIOS", S.bios], [S.bmc ? S.bmc + " firmware" : "iDRAC firmware", S.bmc_fw || S.idrac_fw], ["Manufacturer", S.manufacturer], ["Lifecycle Controller", S.lc_version], ["Total memory", S.memory_total], ["BMC licence", L?.name], ["Chassis tag", S.chassis !== S.service_tag ? S.chassis : null]]
          .filter(r => r[1]).map(r => `<tr><td class="muted">${r[0]}</td><td>${esc(r[1])}</td></tr>`).join("")}</table>
        ${S.service_tag ? `<p><a href="https://www.dell.com/support/home/en-au/product-support/servicetag/${esc(S.service_tag)}/overview" target="_blank" rel="noopener">Dell support page for ${esc(S.service_tag)} ↗</a> (warranty, manuals, downloads)</p>` : ""}</div>
      <div class="panel"><h2>Processors</h2>${tbl(inv.cpus, [["Socket", "slot"], ["Model", "model"], ["Cores", "cores"], ["Threads", "threads"], ["Speed", "speed"], ["Health", r => hbadge(r.health)]])}
        <h2 style="margin-top:16px">Power supplies</h2>${tbl(inv.psus, [["Slot", "slot"], ["Model", "model"], ["Output", "watts"], ["Firmware", "firmware"], ["Health", r => hbadge(r.health)]])}</div>
      <div class="panel" style="grid-column:1/-1"><h2>Memory <span class="muted" style="font-weight:400">(${inv.memory.length} DIMMs${S.memory_total ? ", " + esc(S.memory_total) + " total" : ""})</span></h2>
        ${tbl(inv.memory, [["Slot", "slot"], ["Size", "size"], ["Speed", "speed"], ["Type", "type"], ["Rank", "rank"], ["Manufacturer", "manufacturer"], ["Part number", "part"], ["Serial", "serial"], ["Health", r => hbadge(r.health)]])}</div>
      <div class="panel" style="grid-column:1/-1"><h2>PCIe devices</h2>${tbl(inv.pcie, [["Device", "fqdd"], ["Name", "name"], ["Manufacturer", "manufacturer"], ["Slot", "slot"]])}</div>
    </div>`;
  });
}

function tabStorage(T, id) {
  withInventory(T, id, (B, inv) => {
    const st = inv.storage, rs = inv.raid_summary;
    const prog = r => r.progress ? `<div class="bar" style="margin-top:4px"><i style="width:${parseInt(r.progress) || 0}%;background:var(--warn)"></i></div><span class="muted" style="font-size:11px">${esc(r.operation || "")} ${esc(r.progress)}</span>` : "";
    B.innerHTML = `${rs ? `<div class="callout ${rs.health === "OK" ? "info" : ""}" style="${rs.health === "Critical" ? "border-color:var(--crit);background:#2a1515" : ""}">${hbadge(rs.health)} <b>RAID: ${esc(rs.text)}</b></div>` : ""}
      ${inv.issues.filter(i => /RAID|Disk|battery/i.test(i.text)).map(i => `<div class="issue ${sevClass(i.severity)}"><span class="i">${sevClass(i.severity) === "crit" ? "✖" : "▲"}</span><span>${esc(i.text)}</span></div>`).join("")}
      <div class="panel" style="margin-top:12px"><h2>Virtual disks (arrays)</h2>${tbl(st.vdisks, [["Name", r => esc(r.name || r.fqdd)], ["RAID", "layout"], ["Size", "size"], ["State", r => esc(r.state) + prog(r)], ["Redundancy left", "redundancy"], ["Cache", r => esc([r.read, r.write].filter(Boolean).join(" / "))], ["Health", r => hbadge(r.health)]])}</div>
      <div class="panel" style="margin-top:12px"><h2>Physical drives</h2>${tbl(st.pdisks, [["Bay", "slot"], ["Model", r => esc([r.manufacturer, r.model].filter(Boolean).join(" "))], ["Size", "size"], ["Type", r => esc([r.media, r.bus, r.rpm && r.rpm !== "Not Applicable" ? r.rpm + " rpm" : ""].filter(Boolean).join(" · "))],
        ["State", r => esc(r.state) + (r.hotspare && r.hotspare !== "NO" ? ` <span class="badge">hot spare</span>` : "") + prog(r)], ["Predicted failure", r => r.failure_predicted ? `<b style="color:var(--crit)">YES</b>` : "no"],
        ["Firmware", "firmware"], ["Serial", "serial"], ["Health", r => hbadge(r.health)]])}</div>
      <div class="cols" style="margin-top:12px"><div class="panel"><h2>Controllers</h2>${tbl(st.controllers, [["Name", r => esc(r.name || r.fqdd)], ["Firmware", "firmware"], ["Cache", "cache"], ["Mode", "mode"], ["Health", r => hbadge(r.health)]])}</div>
      <div class="panel"><h2>Batteries</h2>${tbl(st.batteries, [["Name", r => esc(r.name || r.fqdd)], ["State", "state"], ["Health", r => hbadge(r.health)]])}</div></div>`;
  });
}

function tabNetwork(T, id, s) {
  withInventory(T, id, async (B, inv) => {
    const n = inv.idrac_net;
    B.innerHTML = `<div class="cols"><div class="panel"><h2>BMC network</h2><table>
      ${[["IP address", n.ip], ["Subnet mask", n.netmask], ["Gateway", n.gateway], ["DHCP", n.dhcp], ["DNS servers", [n.dns1, n.dns2].filter(x => x && x !== "0.0.0.0").join(", ")],
         ["DNS name", n.dns_name], ["Domain", n.domain], ["MAC address", n.mac], ["Port", n.nic_selection], ["Link", [n.speed && n.speed + " Mb/s", n.duplex].filter(Boolean).join(" ")], ["VLAN", n.vlan === "Enabled" ? "VLAN " + n.vlan_id : n.vlan]]
        .filter(r => r[1]).map(r => `<tr><td class="muted">${r[0]}</td><td class="mono">${esc(r[1])}</td></tr>`).join("")}</table></div>
      <div class="panel"><h2>Server (host OS) addresses</h2><div id="hostips" class="muted">Looking up…</div>
        <p class="muted" style="font-size:12px">Matched by the NICs' MAC addresses against what this Hub can see on the network (its ARP table and the last network scan). iDRACs don't know the host OS's IP addresses unless Dell's iDRAC Service Module is installed in the OS.</p></div>
      <div class="panel" style="grid-column:1/-1"><h2>Network adapters</h2>${tbl(inv.nics, [["Port", "fqdd"], ["Adapter", "name"], ["MAC", r => `<span class="mono">${esc(r.mac || "")}</span>`], ["Link", r => r.link ? `<span class="badge ${/up/i.test(r.link) ? "ok" : ""}">${esc(r.link)}</span>` : ""], ["Speed", "speed"], ["Firmware", "firmware"]])}</div></div>`;
    try {
      const h = await api("GET", `/api/servers/${id}/host-ips`);
      $("#hostips").innerHTML = h.ips.length ? tbl(h.ips, [["IP", r => `<span class="mono">${esc(r.ip)}</span>`], ["Name", "name"], ["Port", "nic"], ["MAC", r => `<span class="mono">${esc(r.mac)}</span>`]]) :
        `Not seen yet. Run a scan of the server's subnet on the Discover page, then come back.`;
    } catch (e) { $("#hostips").textContent = e.message; }
  });
}

function tabFirmware(T, id, s0, st0, x0, d0) {
  const dell = !d0 || !d0.caps || d0.caps.dell;
  withInventory(T, id, (B, inv, r) => {
    const fc = r.firmware_check;
    const idrac8 = /^2\./.test(inv.system.idrac_fw || "");
    const draw = fc => {
      const rows = fc ? fc.rows : inv.firmware.map(f => ({name: f.name, fqdd: f.fqdd, installed: f.version, status: "unchecked"}));
      const sbadge = r => ({update: `<span class="badge warn">Update available</span>`, current: `<span class="badge ok">Up to date</span>`, check: `<span class="badge">Check manually</span>`,
        "not-found": `<span class="badge">Not in catalog</span>`, unchecked: `<span class="badge">Not checked</span>`, unknown: `<span class="badge">?</span>`})[r.status] || esc(r.status);
      $("#fwtable").innerHTML = (fc ? `<p>${fc.updates ? `<b style="color:var(--warn)">${fc.updates} update${fc.updates === 1 ? "" : "s"} available</b>` : `<b style="color:var(--ok)">Everything matched is up to date</b>`}
          <span class="muted"> · checked ${ago(fc.checked)} against Dell's catalog (${new Date((fc.catalog?.downloaded || 0) * 1000).toLocaleDateString()}) · ${fc.catalog_components} packages for this model</span></p>` : "") +
        tbl(rows, [["Component", r => esc(r.name || r.fqdd) + (r.package && r.status === "check" ? `<div class="muted" style="font-size:11px">${esc(r.package)}</div>` : "")], ["Installed", r => `<span class="mono">${esc(r.installed)}</span>`],
          ["Latest", r => r.latest ? `<span class="mono">${esc(r.latest)}</span>` : ""], ["Status", sbadge], ["Priority", r => r.criticality ? `<span class="badge ${/urgent|critical/i.test(r.criticality) ? "crit" : ""}">${esc(r.criticality)}</span>` : ""],
          ["Released", r => esc((r.date || "").replace(/T.*/, ""))], ["", r => r.url && r.status === "update" ? `<a href="${esc(r.url)}" target="_blank" rel="noopener">Download ↗</a>` : ""]]);
    };
    B.innerHTML = `${idrac8 ? `<div class="callout">This is an iDRAC7/8 server. Dell's last iDRAC8 firmware is <b>2.86.86.86</b> (end of support Feb 2024). Updating the iDRAC first makes everything else more reliable — including this Hub's console and API access.</div>` : ""}
      <div class="panel"><div class="row"><h2 class="grow" style="margin:0">Firmware</h2><span id="fwstate" class="muted"></span>${dell ? `<button class="primary" id="fwcheck">Check for updates</button>` : ""}</div>
        <div id="fwtable" style="margin-top:10px"></div>
        ${dell ? "" : `<p class="muted" style="font-size:12px;margin-top:10px">Installed versions as reported by the ${esc(d0.bmc_name)}. Automatic update checks use Dell's public catalog, so they're Dell-only;
          for ${esc(d0.vendor_name)} use the vendor's support site${d0.vendor === "hpe" ? " (or HPE's Service Pack for ProLiant)" : d0.vendor === "lenovo" ? " (or Lenovo XClarity Essentials)" : ""}.</p>`}
        <p class="muted" style="font-size:12px;margin-top:10px" ${dell ? "" : "hidden"}>Compared with Dell's official update catalog (downloads.dell.com, the same one Dell's update tools use), matched by system ID, PCI IDs and model. To install: download the .EXE package and upload it in the iDRAC web UI (Maintenance → System Update), or mount it with racadm.</p></div>`;
    draw(fc);
    if ($("#fwcheck")) $("#fwcheck").onclick = async () => {
      $("#fwcheck").disabled = true; $("#fwstate").textContent = "Checking — the first check downloads Dell's catalog (~20 MB) and reads it, which can take a minute or two…";
      try { const res = await api("POST", `/api/servers/${id}/firmware-check`); draw(res); $("#fwstate").textContent = ""; }
      catch (e) { $("#fwstate").innerHTML = `<span style="color:var(--crit)">${esc(e.message)}</span>`; }
      $("#fwcheck").disabled = false;
    };
  });
}

// ---- fans
async function tabFans(T, id, s, st, x, d) {
  const caps = (d && d.caps) || {fan: true, dell: true};
  if (!caps.fan) {
    T.innerHTML = `<div class="cols"><div class="panel"><h2>Fans</h2>
      <div class="callout info">${esc(caps.fan_note || "This controller doesn't allow fan speeds to be set.")}</div>
      ${x.fans?.length ? `<table>${x.fans.map(f => `<tr><td>${esc(f.name)}</td><td>${f.reading?.toLocaleString() ?? "—"} ${esc(f.units)}</td><td><span class="badge ${sevClass(f.health)}">${esc(f.health || "")}</span></td></tr>`).join("")}</table>` : `<p class="muted">No fan readings reported.</p>`}</div>
      <div class="panel"><h2>Temperatures</h2>${(x.temps || []).length ? `<table>${x.temps.map(t => `<tr><td>${esc(t.name)}</td><td style="color:${tempColor(t.c, t.warn || 75, t.crit || 90)}">${t.c}°C</td></tr>`).join("")}</table>` : `<p class="muted">None reported.</p>`}</div></div>`;
    return;
  }
  const pol = Object.keys(s.fan_policy || {}).length ? s.fan_policy : {mode: "auto", percent: 30, curve: [[40, 15], [50, 20], [60, 30], [70, 50]], failsafe_c: 80, min_pct: 5};
  const fps = st.fan_policy_state;
  T.innerHTML = `<div class="cols">
    <div class="panel"><h2>Force fan speed now (IPMI)</h2>
      <p class="muted">${caps.dell ? `Same as <span class="mono">ipmitool raw 0x30 0x30 …</span>. Works on iDRAC7/8 and iDRAC9 before 3.34.34.34. Needs “IPMI over LAN” enabled on the iDRAC.` : esc(caps.fan_note || "")}</p>
      <div class="row"><input type="range" min="0" max="100" value="${pol.percent || 30}" id="pct" class="grow"><b id="pctv" style="width:44px">${pol.percent || 30}%</b></div>
      <div class="row" style="margin-top:10px"><button class="primary" id="setfan">Set all fans</button><button id="autofan">Back to automatic</button></div>
      <div class="callout">Manual speed stays until you hand back control or the iDRAC resets. Watch temps — the hub's failsafe only runs when a fan policy (right) is active.</div>
      ${caps.dell ? `<h3>Third-party PCIe cooling response (13G)</h3>
      <div class="row"><button id="pcieoff">Disable (quieter)</button><button id="pcieon">Enable (default)</button></div>` : ""}
      ${x.fans?.length ? `<h3>Current fans</h3><table>${x.fans.map(f => `<tr><td>${esc(f.name)}</td><td>${f.reading?.toLocaleString()} ${esc(f.units)}</td></tr>`).join("")}</table>` :
        `<div class="callout info">This iDRAC reports no fans. On an FX2s, the fans belong to the chassis — add the CMC's IP and use racadm on it (Command line tab).</div>`}
    </div>
    <div class="panel"><h2>Automatic fan policy (run by the Hub)</h2>
      <p class="muted">The Hub checks the hottest CPU every poll and sets fans via IPMI. If temps go over the failsafe, or the iDRAC can't be read, fans are handed back to Dell's automatic control.</p>
      ${fps ? `<div class="callout ${fps.failsafe ? "" : "info"}">${esc(fps.msg || "")}</div>` : ""}
      <label>Mode</label><select id="mode"><option value="auto">Off — iDRAC automatic</option><option value="static">Static %</option><option value="curve">Temperature curve</option></select>
      <div id="staticbox"><label>Static fan %</label><input type="number" id="spct" min="0" max="100" value="${pol.percent}"></div>
      <div id="curvebox"><label>Curve (CPU °C → fan %)</label><div id="curve"></div><button id="addpt">+ point</button></div>
      <div class="row"><div class="grow"><label>Failsafe °C (hand back to iDRAC)</label><input type="number" id="fs" value="${pol.failsafe_c}"></div>
        <div class="grow"><label>Minimum %</label><input type="number" id="minp" value="${pol.min_pct ?? 5}"></div></div>
      <div style="margin-top:12px"><button class="primary" id="savepol">Save policy</button></div>
    </div>
    ${caps.dell ? `<div class="panel"><h2>Thermal settings <span class="badge" id="thvia"></span></h2>
      <p class="muted">Dell's supported fan tuning: minimum fan speed, fan speed offset and thermal profile. Works on iDRAC9 (via Redfish) and iDRAC7/8 (via racadm over SSH). Use these instead of manual speeds on iDRAC9 3.34+.</p>
      <div id="therm" class="muted">Loading…</div></div>` : ""}
  </div>`;
  $("#pct").oninput = e => $("#pctv").textContent = e.target.value + "%";
  $("#setfan").onclick = () => { const p = +$("#pct").value; act(id, "fan_manual", {percent: p}, p < 15 ? `Set all fans to ${p}%? Very low speeds can overheat a loaded server.` : null); };
  $("#autofan").onclick = () => act(id, "fan_auto");
  if (caps.dell) { $("#pcieoff").onclick = () => act(id, "pcie_cooling", {enabled: false});
    $("#pcieon").onclick = () => act(id, "pcie_cooling", {enabled: true}); }
  let curve = pol.curve.map(p => [...p]);
  const drawCurve = () => { $("#curve").innerHTML = curve.map((p, i) => `<div class="curve-row"><input type="number" value="${p[0]}" data-i="${i}" data-k="0" placeholder="°C"><input type="number" value="${p[1]}" data-i="${i}" data-k="1" placeholder="%"><button data-del="${i}">✕</button></div>`).join("");
    $("#curve").querySelectorAll("input").forEach(inp => inp.oninput = () => curve[inp.dataset.i][inp.dataset.k] = +inp.value);
    $("#curve").querySelectorAll("[data-del]").forEach(b => b.onclick = () => { curve.splice(+b.dataset.del, 1); drawCurve(); }); };
  drawCurve();
  $("#addpt").onclick = () => { curve.push([(curve.at(-1)?.[0] || 60) + 5, Math.min(100, (curve.at(-1)?.[1] || 40) + 10)]); drawCurve(); };
  const sync = () => { $("#staticbox").hidden = $("#mode").value !== "static"; $("#curvebox").hidden = $("#mode").value !== "curve"; };
  $("#mode").value = pol.mode; $("#mode").onchange = sync; sync();
  $("#savepol").onclick = async () => {
    const body = {mode: $("#mode").value, percent: +$("#spct").value, curve, failsafe_c: +$("#fs").value, min_pct: +$("#minp").value};
    try { const r = await api("PUT", `/api/servers/${id}/fan-policy`, body); toast("Policy saved. " + (r.state?.msg || "")); route(); } catch (e) { toast(e.message, 1); }
  };
  if (caps.dell) try {
    const th = await api("GET", `/api/servers/${id}/thermal`);
    const keys = Object.keys(th.current);
    $("#thvia").textContent = th.via === "racadm" ? "via racadm" : "via Redfish";
    $("#therm").innerHTML = keys.length ? keys.map(k => { const m = th.meta[k] || {}, v = th.current[k];
      const ro = m.readonly ? "disabled" : "";
      const input = m.values?.length ? `<select data-k="${esc(k)}" ${ro}>${m.values.map(o => `<option ${o == v ? "selected" : ""}>${esc(o)}</option>`).join("")}</select>`
        : `<input data-k="${esc(k)}" value="${esc(v)}" ${ro} ${typeof v === "number" ? `type="number" min="${m.min ?? ""}" max="${m.max ?? ""}"` : ""}>`;
      return `<label title="${esc(m.help || "")}">${esc(m.label || k.replace("ThermalSettings.1.", ""))}${m.min != null ? ` <span class="muted">(${m.min}–${m.max})</span>` : ""}${m.readonly ? ` <span class="muted">(read-only)</span>` : ""}</label>${input}${th.via === "racadm" && m.help ? `<div class="muted" style="font-size:11px;margin-top:3px">${esc(m.help)}</div>` : ""}`; }).join("") +
      `<div style="margin-top:12px"><button class="primary" id="savetherm">Apply thermal settings</button></div>` : "No ThermalSettings attributes on this iDRAC.";
    if (keys.length) $("#savetherm").onclick = () => {
      const attrs = {}; $("#therm").querySelectorAll("[data-k]").forEach(el => { if (el.disabled) return; const k = el.dataset.k, orig = th.current[k];
        const val = typeof orig === "number" ? +el.value : el.value; if (val != orig) attrs[k] = val; });
      if (!Object.keys(attrs).length) return toast("Nothing changed");
      act(id, "thermal", {attributes: attrs, via: th.via});
    };
  } catch (e) { $("#therm").innerHTML = `<span class="muted">${esc(e.message)}</span>`; }
}

// ---- power
function tabPower(T, id, s, st, x) {
  const resets = x.reset_types || ["On", "GracefulShutdown", "ForceOff", "GracefulRestart", "ForceRestart", "PowerCycle", "Nmi"];
  const label = {On: "Power on", ForceOff: "Force off", GracefulShutdown: "Graceful shutdown", GracefulRestart: "Graceful restart",
    ForceRestart: "Force restart (reset)", PowerCycle: "Power cycle", Nmi: "Send NMI", PushPowerButton: "Press power button", ForceOn: "Force on"};
  const risky = ["ForceOff", "ForceRestart", "PowerCycle", "Nmi", "PushPowerButton"];
  T.innerHTML = `<div class="cols">
    <div class="panel"><h2>Host power <span class="badge">${esc(x.power_state || "?")}</span></h2>
      <div class="row">${resets.map(r => `<button data-r="${r}" class="${risky.includes(r) ? "danger" : ""}">${label[r] || r}</button>`).join("")}</div></div>
    <div class="panel"><h2>Boot</h2><label>Next boot only</label>
      <div class="row"><select id="bt" class="grow">${(x.boot_targets || []).map(b => `<option>${esc(b)}</option>`).join("")}</select><button id="setbt">Set</button></div>
      <p class="muted" style="font-size:12px">Pxe = network boot · Cd = virtual/physical CD (mount ISO on the Console tab) · BiosSetup = F2</p></div>
    <div class="panel"><h2>Identify & BMC</h2>
      <div class="row"><button id="idon">Blink identify LED</button><button id="idoff">LED off</button></div>
      <div class="row" style="margin-top:10px"><button class="danger" id="idr">Restart BMC</button><button class="danger" id="csel">Clear event log</button></div>
      <p class="muted" style="font-size:12px">Restarting the management controller doesn't affect the running host.</p></div></div>`;
  T.querySelectorAll("[data-r]").forEach(b => b.onclick = () => act(id, "power", {reset_type: b.dataset.r},
    `Send <b>${esc(label[b.dataset.r] || b.dataset.r)}</b> to ${esc(s.name)}?${risky.includes(b.dataset.r) ? " This is like pulling the plug — unsaved data on the host can be lost." : ""}`));
  $("#setbt").onclick = () => act(id, "boot_once", {target: $("#bt").value});
  $("#idon").onclick = () => act(id, "identify", {on: true});
  $("#idoff").onclick = () => act(id, "identify", {on: false});
  $("#idr").onclick = () => act(id, "idrac_reset", {}, "Restart the management controller (iDRAC/iLO/BMC)? It will be unreachable for a few minutes.");
  $("#csel").onclick = () => act(id, "clear_sel", {}, "Clear the system event log? This cannot be undone.");
}

// ---- command line
const RACADM_EX = ["getsysinfo", "getsensorinfo", "get iDRAC.ThermalSettings", "get System.ThermalSettings", "serveraction powerstatus", "getsel -i", "lclog view -n 10", "get iDRAC.NIC", "getversion", "jobqueue view"];
const IPMI_EX = ["sdr elist full", "sensor list", "chassis status", "sel list last 20", "mc info", "lan print 1", "raw 0x30 0x30 0x01 0x01"];
function tabCli(T, id, s, st, x, d) {
  const dell = !d || !d.caps || d.caps.dell;
  const sshEx = {hpe: ["show /system1", "show /map1/firmware1", "power"], lenovo: ["syshealth", "fans", "temps", "volts"],
                 supermicro: ["show /system1", "show /system1/sensors1"]}[d?.vendor] || ["help"];
  T.innerHTML = `<div class="callout info">Raw commands need an <b>admin</b> account and ask you to confirm your password and 2FA code.</div><div class="cols">
    ${dell ? `<div class="panel"><h2>racadm (over SSH)</h2>
      <div class="chips">${RACADM_EX.map(c => `<span class="chip" data-rc="${esc(c)}">${esc(c)}</span>`).join("")}</div>
      <form id="rf_" class="row" style="margin-top:10px"><span class="mono">racadm</span><input id="rc" class="grow mono" placeholder="getsysinfo"><button class="primary">Run</button></form>
      <pre class="out" id="rco">Output appears here.</pre></div>` :
    `<div class="panel"><h2>${esc(d.bmc_name)} command line (SSH)</h2>
      <div class="chips">${sshEx.map(c => `<span class="chip" data-rc="${esc(c)}">${esc(c)}</span>`).join("")}</div>
      <form id="rf_" class="row" style="margin-top:10px"><input id="rc" class="grow mono" placeholder="${esc(sshEx[0])}"><button class="primary">Run</button></form>
      <pre class="out" id="rco">Output appears here.</pre></div>`}
    <div class="panel"><h2>ipmitool (lanplus)</h2>
      <div class="chips">${IPMI_EX.map(c => `<span class="chip" data-ic="${esc(c)}">${esc(c)}</span>`).join("")}</div>
      <form id="if_" class="row" style="margin-top:10px"><span class="mono">ipmitool</span><input id="ic" class="grow mono" placeholder="sdr elist full"><button class="primary">Run</button></form>
      <pre class="out" id="ico">Host, user and password are added automatically.</pre></div>
    <div class="panel" style="grid-column:1/-1"><h2>Redfish explorer</h2>
      <div class="row"><select id="rm" style="width:110px"><option>GET</option><option>PATCH</option><option>POST</option><option>DELETE</option></select>
        <input id="rp" class="grow mono" value="${dell ? "/redfish/v1/Systems/System.Embedded.1" : "/redfish/v1/Systems"}"><button class="primary" id="rgo">Send</button></div>
      <textarea id="rb" rows="4" placeholder='JSON body for PATCH/POST, e.g. {"Attributes":{"ThermalSettings.1.MinimumFanSpeed":20}}' style="margin-top:8px"></textarea>
      <pre class="out" id="ro"></pre></div></div>`;
  const run = async (kind, input, out) => {
    const v = input.value.trim(); if (!v) return; out.textContent = "Running…";
    try { const r = await api("POST", `/api/servers/${id}/action`, kind === "racadm" ? (dell ? {action: "racadm", params: {command: v}} : {action: "ssh", params: {command: v}}) : {action: "ipmi", params: {args: v}});
      out.textContent = r.output || "(no output)"; } catch (e) { out.textContent = "Error: " + e.message; } };
  T.querySelectorAll("[data-rc]").forEach(c => c.onclick = () => { $("#rc").value = c.dataset.rc; run("racadm", $("#rc"), $("#rco")); });
  T.querySelectorAll("[data-ic]").forEach(c => c.onclick = () => { $("#ic").value = c.dataset.ic; });
  $("#rf_").onsubmit = e => { e.preventDefault(); run("racadm", $("#rc"), $("#rco")); };
  $("#if_").onsubmit = e => { e.preventDefault(); run("ipmi", $("#ic"), $("#ico")); };
  const rgo = async () => {
    let body = null; const m = $("#rm").value;
    if (m !== "GET" && $("#rb").value.trim()) { try { body = JSON.parse($("#rb").value); } catch { return toast("Body isn't valid JSON", 1); } }
    if (m !== "GET" && !await confirmBox(`Send ${m} ${esc($("#rp").value)}?`, "Send")) return;
    $("#ro").textContent = "…";
    const r = await api("POST", `/api/servers/${id}/redfish`, {method: m, path: $("#rp").value, body}).catch(e => ({error: e.message}));
    const out = $("#ro"); out.innerHTML = "";
    if (r.error) out.append("Error: " + r.error + "\n\n");
    out.append(JSON.stringify(r.result, null, 2) || "");
    out.innerHTML = out.innerHTML.replace(/"(\/redfish\/v1[^"]*)"/g, `"<a href="#" data-link="$1">$1</a>"`);
    out.querySelectorAll("[data-link]").forEach(a => a.onclick = e => { e.preventDefault(); $("#rm").value = "GET"; $("#rp").value = a.dataset.link; rgo(); });
  };
  $("#rgo").onclick = rgo;
}

// ---- logs
async function tabLogs(T, id) {
  T.innerHTML = `<div class="panel"><div class="row"><select id="lk" style="width:auto"><option value="sel">System Event Log</option><option value="lc">Lifecycle log</option></select>
    <input id="lf" placeholder="Filter…" class="grow"></div><div id="lt" class="muted" style="margin-top:10px">Loading…</div></div>`;
  let rows = [];
  const draw = () => { const f = $("#lf").value.toLowerCase();
    $("#lt").innerHTML = `<table><tr><th>Time</th><th>Severity</th><th>Message</th><th>ID</th></tr>${rows.filter(r => !f || JSON.stringify(r).toLowerCase().includes(f)).map(e =>
      `<tr><td class="muted" style="white-space:nowrap">${esc((e.created || "").slice(0, 19).replace("T", " "))}</td><td><span class="badge ${sevClass(e.severity)}">${esc(e.severity)}</span></td><td>${esc(e.message)}</td><td class="muted mono">${esc(e.code || "")}</td></tr>`).join("")}</table>`; };
  const load = async () => { $("#lt").textContent = "Loading…"; try { rows = await api("GET", `/api/servers/${id}/logs?kind=${$("#lk").value}`); draw(); } catch (e) { $("#lt").textContent = e.message; } };
  $("#lk").onchange = load; $("#lf").oninput = draw; load();
}

// ---- edit
function tabEdit(T, id, s) {
  T.innerHTML = `<div class="panel" style="max-width:620px">${serverForm(s)}
    <div class="row" style="margin-top:14px"><button class="primary" id="sv">Save</button><button id="dg">Run diagnostics</button><span class="grow"></span><button class="danger" id="del">Remove from Hub</button></div><div id="dgo"></div></div>`;
  wireForm(T);
  $("#dg").onclick = () => runDiag($("#dgo"), {host: s.host, server_id: id});
  $("#sv").onclick = async () => { try { await api("PUT", `/api/servers/${id}`, readForm(T)); toast("Saved"); route(); } catch (e) { toast(e.message, 1); } };
  $("#del").onclick = async () => { if (!await confirmBox(`Remove ${esc(s.name)} and its saved login from the Hub? (Doesn't change the device.)`, "Remove")) return;
    await api("DELETE", `/api/servers/${id}`); location.hash = "#/"; };
}

// ------------------------------------------------------------------ terminal
async function hubTerminal(id, proto, name, win, extra = {}) {
  let t; try { t = await api("POST", `/api/servers/${id}/terminal`, {proto, ...extra}); } catch (e) { toast(e.message, 1); return; }
  const frag = new URLSearchParams({ticket: t.ticket, proto, name: name || ""});
  if (win && !win.closed && win.hubConnect) { win.hubConnect(t.ticket); win.focus(); return; }
  window.open(`/terminal/${id}#${frag}`, `term${id}${proto}`, "width=1000,height=640");
}
window.hubTerminal = hubTerminal;
function tabTerminal(T, id, s) {
  const st = s.settings || {};
  T.innerHTML = `<div class="panel" style="max-width:640px"><h2>Terminal</h2>
    <p class="muted">Opens an SSH or Telnet session to <span class="mono">${esc(s.host)}</span> in a new window. Admins only; asks you to confirm your password and 2FA code.
      Sessions are recorded in Activity (start, end, who), not what's typed.</p>
    <div class="row"><div style="width:120px"><label>Protocol</label><select id="tp"><option value="ssh">SSH</option><option value="telnet">Telnet</option></select></div>
      <div style="width:100px"><label>Port</label><input id="tport" type="number"></div>
      <div class="grow" id="tuw"><label>Log in as <span class="muted">(blank = saved login)</span></label><input id="tu" placeholder="${esc(s.username || "")}" autocomplete="off"></div>
      <div class="grow" id="tpw"><label>Password <span class="muted">(blank = saved)</span></label><input id="tpass" type="password" autocomplete="new-password"></div></div>
    <p id="twarn" class="callout" hidden style="margin-top:10px">Telnet is unencrypted: anything you type, including passwords, crosses the network in the clear. Prefer SSH where the device supports it.</p>
    <div class="row" style="margin-top:12px"><button class="primary" id="topen">Open terminal</button></div></div>`;
  $("#tp").value = st.term || "ssh";
  const sync = () => { const tel = $("#tp").value === "telnet"; $("#tport").value = tel ? (st.term === "telnet" && st.term_port ? st.term_port : 23) : s.ssh_port || 22;
    $("#tuw").hidden = $("#tpw").hidden = tel; $("#twarn").hidden = !tel; };
  $("#tp").onchange = sync; sync();
  $("#topen").onclick = () => hubTerminal(id, $("#tp").value, s.name, null, {port: +$("#tport").value || null,
    username: $("#tu").value.trim() || null, password: $("#tpass").value || null});
}

// ------------------------------------------------------------------ switches, routers, UniFi, vPro
const fmtBps = b => b == null ? "—" : b >= 1e9 ? (b / 1e9).toFixed(2) + " Gb/s" : b >= 1e6 ? (b / 1e6).toFixed(1) + " Mb/s" : b >= 1e3 ? (b / 1e3).toFixed(0) + " kb/s" : b + " b/s";
const fmtSpeed = b => !b ? "" : b >= 1e9 ? (b / 1e9) + "G" : (b / 1e6) + "M";
const fmtUp = sec => sec == null ? "—" : sec > 86400 ? Math.floor(sec / 86400) + "d " + Math.floor(sec % 86400 / 3600) + "h" : Math.floor(sec / 3600) + "h " + Math.floor(sec % 3600 / 60) + "m";
const KICON = {switch: "Switch", router: "Router", unifi: "UniFi", amt: "vPro", bmc: "server"};
function devCard(s) {
  const n = s.net || {}, k = s.kind;
  const sev = s.issues.some(i => sevClass(i.severity) === "crit") ? "crit" : s.issues.some(i => sevClass(i.severity) === "warn") ? "warn" : "";
  const stat = (k_, v) => `<div class="stat"><div class="k">${k_}</div><div class="v">${v ?? "—"}</div></div>`;
  const stats = k === "amt" ? [stat("Power", esc(n.power_detail || s.power_state || "—")), stat("AMT", esc(n.amt_version || "—"))] :
    k === "unifi" ? [stat("Devices", n.total != null ? `${n.online}/${n.total}` : null), stat("Clients", n.clients), stat("WAN", n.wan ? esc(n.wan.status || "—") : null),
      stat("PoE", n.poe_used_w != null ? Math.round(n.poe_used_w) + "W" : null)] :
    [stat("Ports up", n.ports_total != null ? `${n.ports_up}/${n.ports_total}` : null), stat("Traffic", n.throughput_bps != null ? fmtBps(n.throughput_bps) : null),
      stat(n.poe_used_w != null ? "PoE" : "CPU", n.poe_used_w != null ? Math.round(n.poe_used_w) + "W" : n.cpu != null ? n.cpu + "%" : null), stat("Uptime", fmtUp(n.uptime_s))];
  return `<div class="card ${sev}" data-id="${s.server.id}">
    <div class="top"><span class="dot ${s.ok ? "on" : ""}"></span><span class="name">${esc(s.server.name)}</span><span class="badge" style="margin-left:auto">${KICON[k] || k}</span></div>
    <div class="sub">${esc(s.model || n.sys_name || "")} · <span class="mono">${esc(s.server.host)}</span></div>
    ${s.ok === false ? `<span class="badge crit">Unreachable</span>` : s.ok == null ? `<span class="badge">Polling…</span>` : `<span class="badge ${sevClass(s.health)}">${esc(s.health || "OK")}</span>`}
    <div class="stats" style="margin-top:10px">${stats.join("")}</div>
    ${s.issues.length ? `<div class="issues">${s.issues.slice(0, 3).map(i => `<div class="issue ${sevClass(i.severity)}"><span class="i">${sevClass(i.severity) === "crit" ? "✖" : "▲"}</span><span>${esc(i.text)}</span></div>`).join("")}
      ${s.issues.length > 3 ? `<div class="muted">+${s.issues.length - 3} more</div>` : ""}</div>` : ""}</div>`;
}
const DTABS = {switch: [["overview", "Overview"], ["ports", "Ports"], ["vlans", "VLANs"], ["lldp", "Neighbours"], ["macs", "MAC table"], ["terminal", "Terminal"], ["edit", "Edit"]],
  router: [["overview", "Overview"], ["ports", "Interfaces"], ["ips", "IP addresses"], ["routes", "Routes"], ["arp", "ARP"], ["terminal", "Terminal"], ["edit", "Edit"]],
  unifi: [["overview", "Overview"], ["devices", "Devices & ports"], ["edit", "Edit"]],
  amt: [["overview", "Overview"], ["log", "Event log"], ["edit", "Edit"]]};
async function devAct(id, action, params, confirmText) {
  if (confirmText && !await confirmBox(confirmText, "Yes, do it")) return false;
  try { const r = await api("POST", `/api/servers/${id}/device-action`, {action, params}); toast(r.message || "Done"); return true; }
  catch (e) { toast(e.message, 1); return false; }
}
function renderDevice(id, tab, d) {
  const s = d.server, st = d.status || {}, x = st.data || {}, k = s.kind;
  const tabs = DTABS[k].filter(([t]) => !((t === "edit" || t === "terminal") && !can("admin")));
  if (!tabs.some(([t]) => t === tab)) tab = "overview";
  const web = k === "amt" ? `http${(s.settings || {}).amt_tls ? "s" : ""}://${s.host}:${(s.settings || {}).amt_tls ? 16993 : 16992}/` : `https://${s.host}${s.port !== 443 ? ":" + s.port : ""}/`;
  app.innerHTML = `<div class="row"><a href="#/">← Dashboard</a></div>
    <div class="row" style="margin-top:10px"><span class="dot ${st.ok ? "on" : ""}"></span><h1 style="margin:0">${esc(s.name)}</h1><span class="badge">${KICON[k]}</span>
      ${st.ok === false ? `<span class="badge crit">Unreachable</span>` : `<span class="badge ${sevClass(x.health)}">${esc(x.health || "…")}</span>`}
      <span class="muted">${esc(x.model || x.sys_name || "")} · <span class="mono">${esc(s.host)}</span></span><span class="grow"></span>
      <span class="muted">updated ${ago(st.updated)}</span><button id="rf">Refresh</button>
      <a href="${esc(web)}" target="_blank" rel="noopener"><button>Web UI ↗</button></a>
      ${can("admin") && (k === "switch" || k === "router") ? `<button id="qterm">${((s.settings || {}).term || "ssh").toUpperCase()} terminal</button>` : ""}</div>
    <div class="tabs">${tabs.map(([t, l]) => `<a href="#/server/${id}/${t}" class="${t === tab ? "active" : ""}">${l}</a>`).join("")}</div><div id="tab"></div>`;
  $("#rf").onclick = async () => { await api("POST", `/api/servers/${id}/refresh`).catch(() => {}); route(); };
  const qt = $("#qterm"); if (qt) qt.onclick = () => hubTerminal(id, (s.settings || {}).term || "ssh", s.name);
  const T = $("#tab");
  if (tab === "edit") return tabEdit(T, id, s);
  if (tab === "terminal") return tabTerminal(T, id, s);
  if (!st.ok && tab === "overview") { T.innerHTML = `<div class="panel">${st.error ? `<div class="callout">${esc(st.error)}</div>` : `<p class="muted">Waiting for first poll…</p>`}
    ${k === "switch" || k === "router" ? `<p class="muted">Check SNMP is enabled on the device, the version and community / v3 user match, and UDP 161 is allowed from the Hub.</p>` : ""}</div>`; return; }
  const kv = rows => `<table>${rows.filter(r => r[1] != null && r[1] !== "").map(([a, b]) => `<tr><td class="muted" style="width:180px">${esc(a)}</td><td>${esc(b)}</td></tr>`).join("")}</table>`;
  const issues = (st.issues || []).length ? `<div class="panel"><h2>Issues</h2>${st.issues.map(i => `<div class="issue ${sevClass(i.severity)}"><span class="i">▲</span><span>${esc(i.text)}</span></div>`).join("")}</div>` : "";
  if (k === "switch" || k === "router") {
    if (tab === "overview") {
      T.innerHTML = `<div class="cols"><div class="panel"><h2>Device</h2>${kv([["Name", x.sys_name], ["Description", x.descr], ["Location", x.location], ["Contact", x.contact],
        ["Uptime", fmtUp(x.uptime_s)], ["CPU", x.cpu != null ? x.cpu + "%" : null], ["Memory", x.mem != null ? x.mem + "%" : null],
        ["Ports up", `${x.ports_up}/${x.ports_total}`], ["Traffic now", fmtBps(x.throughput_bps)],
        ["PoE", x.poe_used_w != null ? `${x.poe_used_w} W used${x.poe_budget_w ? " of " + x.poe_budget_w + " W" : ""}` : null]])}
        ${(x.temps || []).length ? `<h3>Temperatures</h3>${kv(x.temps.map(t => [t.name, t.c + "°C"]))}` : ""}</div>${issues}</div>`;
    } else if (tab === "ports") drawPorts(T, id, s, x, k);
    else netTable(T, id, tab);
  } else if (k === "unifi") {
    if (tab === "overview") {
      const w = x.wan || {};
      T.innerHTML = `<div class="cols"><div class="panel"><h2>Site "${esc(x.site)}"</h2>${kv([["Devices online", `${x.online}/${x.total}`], ["Clients", x.clients], ["Guests", x.guests],
        ["Switch ports up", `${x.ports_up}/${x.ports_total}`], ["PoE in use", x.poe_used_w != null ? x.poe_used_w + " W" : null]])}</div>
        <div class="panel"><h2>Internet</h2>${kv([["WAN", w.status], ["WAN IP", w.ip], ["ISP", w.isp], ["Gateway", w.gateway], ["Latency", w.latency_ms != null ? w.latency_ms + " ms" : null],
          ["Traffic now", w.rx_bps != null ? `↓ ${fmtBps(w.rx_bps)} · ↑ ${fmtBps(w.tx_bps)}` : null], ["Last speed test", w.down_bps ? `↓ ${fmtBps(w.down_bps)} · ↑ ${fmtBps(w.up_bps)}` : null]])}</div>
        ${issues}</div>`;
    } else drawUnifi(T, id, x);
  } else if (k === "amt") {
    if (tab === "overview") {
      T.innerHTML = `<div class="cols"><div class="panel"><h2>Power: ${esc(x.power_detail || x.power_state)}</h2>
          <div class="row">${[["on", "Power on"], ["graceful_off", "Shut down (graceful)"], ["graceful_reset", "Restart (graceful)"], ["off", "Power off"], ["reset", "Reset"], ["cycle", "Power cycle"]]
            .map(([a, l]) => `<button data-pw="${a}" ${!can("operator") ? "disabled" : ""}>${l}</button>`).join("")}</div>
          <p class="muted" style="font-size:12px">Graceful options need Intel's AMT service / LMS running in the OS; otherwise use Power off / Reset.</p>
          <h3>System</h3>${kv([["Model", x.model], ["Serial", x.serial], ["BIOS", x.bios], ["Host name", x.hostname], ["AMT version", x.amt_version],
            ["Memory", x.mem_gib ? x.mem_gib + " GB" : null], ["CPU", (x.cpus || []).join(", ")]])}</div>
        <div class="panel"><h2>Memory</h2>${(x.memory || []).length ? `<table><tr><th>Slot</th><th>Size</th><th>Speed</th><th>Part</th></tr>${x.memory.map(m => `<tr><td>${esc(m.slot)}</td><td>${esc(m.size)}</td><td>${esc(m.speed || "")}</td><td class="mono">${esc(m.part || "")}</td></tr>`).join("")}</table>` : `<p class="muted">—</p>`}
          <h2>Network</h2>${(x.nics || []).length ? `<table>${x.nics.map(n => `<tr><td>${esc(n.name || "")}</td><td class="mono">${esc(n.mac || "")}</td><td class="mono">${esc(n.ip || "")}</td><td>${esc(n.link)}${n.dhcp ? " · DHCP" : ""}</td></tr>`).join("")}</table>` : ""}</div>
        <div class="panel"><h2>Remote control</h2><p>Use the AMT web UI, or MeshCommander / Intel EMA for the remote screen (AMT KVM).</p>
          <a href="${esc(web)}" target="_blank" rel="noopener"><button>Open AMT web UI ↗</button></a></div></div>`;
      T.querySelectorAll("[data-pw]").forEach(b => b.onclick = async () => {
        const a = b.dataset.pw; if (await devAct(id, "power", {state: a}, a === "on" ? null : `${b.textContent} ${esc(s.name)}?`)) setTimeout(route, 4000); });
    } else {
      T.innerHTML = `<div class="panel"><p class="muted">Loading…</p></div>`;
      api("GET", `/api/servers/${id}/amt/log`).then(r => { T.innerHTML = `<div class="panel"><table><tr><th>Time (UTC)</th><th>Severity</th><th>Event</th></tr>
        ${r.entries.map(e => `<tr><td class="mono" style="white-space:nowrap">${esc(e.created)}</td><td><span class="badge ${sevClass(e.severity)}">${esc(e.severity)}</span></td><td>${esc(e.message)}</td></tr>`).join("")}</table>${r.entries.length ? "" : `<p class="muted">Empty.</p>`}</div>`; })
        .catch(e => { T.innerHTML = `<div class="callout">${esc(e.message)}</div>`; });
    }
  }
  if (tab === "overview" || tab === "ports" || tab === "devices") timer = every(async () => {
    if (document.querySelector(".modal-bg")) return;
    const d2 = await api("GET", `/api/servers/${id}`).catch(() => null);
    if (d2 && location.hash.startsWith(`#/server/${id}`) && !document.activeElement?.matches("input,select")) renderDevice(id, tab, d2);
  }, 15000);
}
function drawPorts(T, id, s, x, k) {
  const phys = JSON.parse(localStorage.getItem("allports") || "0") ? x.ports : x.ports.filter(p => p.physical || k === "router");
  T.innerHTML = `<div class="panel"><div class="row"><span class="grow muted">${x.ports_up}/${x.ports_total} up · rates update every poll (30 s)</span>
      <label style="margin:0;display:flex;gap:6px;align-items:center;color:var(--text)"><input type="checkbox" id="allp" style="width:auto" ${phys === x.ports ? "checked" : ""}> Show virtual interfaces</label></div>
    <div style="overflow-x:auto"><table><tr><th>Port</th><th>Description</th><th>Status</th><th>Speed</th><th>In</th><th>Out</th><th>Errors</th><th>PoE</th><th></th></tr>
    ${phys.map(p => `<tr><td class="mono">${esc(p.name)}</td><td>${esc(p.alias || (p.descr !== p.name ? p.descr : ""))}</td>
      <td>${p.admin === "down" ? `<span class="badge">disabled</span>` : `<span class="badge ${p.oper === "up" ? "ok" : ""}">${esc(p.oper)}</span>`}</td>
      <td>${p.oper === "up" ? fmtSpeed(p.speed) : ""}</td><td>${p.oper === "up" ? fmtBps(p.in_bps) : ""}</td><td>${p.oper === "up" ? fmtBps(p.out_bps) : ""}</td>
      <td>${(p.in_errors || 0) + (p.out_errors || 0) || ""}</td>
      <td>${p.poe ? `<span class="badge ${p.poe.status === "delivering" ? "ok" : p.poe.status?.includes("fault") ? "crit" : ""}">${esc(p.poe.status)}${p.poe.class != null && p.poe.status === "delivering" ? " · class " + p.poe.class : ""}</span>` : ""}</td>
      <td style="white-space:nowrap">${can("operator") ? `${p.admin === "down" ? `<button data-pe="${p.index}">Enable</button>` : `<button data-pd="${p.index}" data-n="${esc(p.name)}">Disable</button>`}
        ${p.poe ? `<button data-pc="${esc(p.poe.key)}" data-n="${esc(p.name)}">PoE cycle</button>` : ""}` : ""}</td></tr>`).join("")}</table></div>
    <p class="muted" style="font-size:12px">Port and PoE control need write access: a write community (v1/v2c) or an SNMPv3 user with write permission. Disabling asks you to confirm it's you - don't disable the port the Hub reaches the switch through.</p></div>`;
  $("#allp").onchange = e => { localStorage.setItem("allports", e.target.checked ? "1" : "0"); drawPorts(T, id, s, x, k); };
  T.querySelectorAll("[data-pe]").forEach(b => b.onclick = async () => { if (await devAct(id, "port_enable", {index: +b.dataset.pe})) setTimeout(route, 2000); });
  T.querySelectorAll("[data-pd]").forEach(b => b.onclick = async () => { if (await devAct(id, "port_disable", {index: +b.dataset.pd}, `Disable port ${esc(b.dataset.n)}? Anything plugged into it loses its connection.`)) setTimeout(route, 2000); });
  T.querySelectorAll("[data-pc]").forEach(b => b.onclick = () => devAct(id, "poe_cycle", {key: b.dataset.pc}, `Cut power to the device on ${esc(b.dataset.n)} for 5 seconds?`));
}
async function netTable(T, id, what) {
  T.innerHTML = `<div class="panel"><p class="muted">Reading from the device…</p></div>`;
  let r; try { r = await api("GET", `/api/servers/${id}/net/${what}`); } catch (e) { T.innerHTML = `<div class="callout">${esc(e.message)}</div>`; return; }
  const tbl = (rows, cols) => rows.length ? `<input id="nf" placeholder="Filter…" style="max-width:320px;margin-bottom:8px"><table id="nt"><tr>${cols.map(c => `<th>${esc(c[1])}</th>`).join("")}</tr>
    ${rows.map(x => `<tr>${cols.map(c => `<td class="${c[2] || ""}">${esc(Array.isArray(x[c[0]]) ? x[c[0]].join(", ") : x[c[0]] ?? "")}</td>`).join("")}</tr>`).join("")}</table>` : `<p class="muted">Nothing reported (the device may not support this MIB).</p>`;
  const spec = {vlans: [r.vlans, [["id", "VLAN"], ["name", "Name"], ["untagged_ports", "Untagged / native ports"]]],
    lldp: [r.neighbors, [["local", "Local port"], ["sys_name", "Neighbour"], ["port_id", "Their port"], ["port_desc", "Port description"], ["chassis", "Chassis ID", "mono"], ["sys_desc", "Description"]]],
    macs: [r.macs, [["mac", "MAC", "mono"], ["vlan", "VLAN"], ["port", "Port"]]],
    routes: [r.routes, [["dest", "Destination", "mono"], ["mask", "Mask", "mono"], ["next_hop", "Next hop", "mono"], ["interface", "Interface"], ["proto", "Source"]]],
    arp: [r.arp, [["ip", "IP", "mono"], ["mac", "MAC", "mono"], ["interface", "Interface"]]],
    ips: [r.ips, [["ip", "IP", "mono"], ["mask", "Mask", "mono"], ["interface", "Interface"]]]}[what];
  T.innerHTML = `<div class="panel"><p class="muted">${spec[0].length} entr${spec[0].length === 1 ? "y" : "ies"}</p>${tbl(spec[0], spec[1])}</div>`;
  const f = $("#nf"); if (f) f.oninput = () => { const q = f.value.toLowerCase(); $("#nt").querySelectorAll("tr").forEach((tr, i) => { if (i) tr.hidden = q && !tr.textContent.toLowerCase().includes(q); }); };
}
function drawUnifi(T, id, x) {
  const devs = x.devices || [];
  T.innerHTML = devs.map((d, di) => `<div class="panel" style="margin-bottom:12px"><div class="row"><span class="dot ${d.online ? "on" : ""}"></span>
      <h2 style="margin:0">${esc(d.name)}</h2><span class="badge">${esc(d.type)}</span><span class="muted">${esc(d.model_name || "")} · <span class="mono">${esc(d.ip || "")}</span> · v${esc(d.version || "?")}
      ${d.uptime_s ? " · up " + fmtUp(d.uptime_s) : ""}${d.cpu != null ? ` · CPU ${d.cpu}%` : ""}${d.temp_c ? ` · ${d.temp_c}°C` : ""}${d.clients ? ` · ${d.clients} clients` : ""}</span>
      ${d.upgradable ? `<span class="badge warn">update ${esc(d.upgrade_to || "")}</span>` : ""}<span class="grow"></span>
      ${can("operator") ? `<button data-loc="${di}">${d.locating ? "Stop locating" : "Locate"}</button><button data-rst="${di}">Restart</button>` : ""}</div>
    ${d.wan ? `<p class="muted">WAN ${esc(d.wan.ip || "")} ${d.wan.up === false ? "(down)" : ""}</p>` : ""}
    ${d.ports.length ? `<div style="overflow-x:auto"><table><tr><th>#</th><th>Name</th><th>Status</th><th>Speed</th><th>In</th><th>Out</th><th>PoE</th><th></th></tr>
      ${d.ports.map(p => `<tr><td>${p.idx}</td><td>${esc(p.name)}${p.uplink ? ` <span class="badge">uplink</span>` : ""}</td>
        <td>${!p.enabled ? `<span class="badge">disabled</span>` : `<span class="badge ${p.up ? "ok" : ""}">${p.up ? "up" : "down"}</span>`}</td>
        <td>${p.up ? fmtSpeed(p.speed) + (p.duplex === "half" ? " half" : "") : ""}</td><td>${p.up ? fmtBps(p.in_bps) : ""}</td><td>${p.up ? fmtBps(p.out_bps) : ""}</td>
        <td>${p.poe ? (p.poe_w ? `<span class="badge ok">${p.poe_w.toFixed(1)} W</span>` : `<span class="badge">${esc(p.poe_mode || "off")}</span>`) : ""}</td>
        <td style="white-space:nowrap">${can("operator") && d.raw_type === "usw" ? `${p.poe ? `<button data-uc="${di}:${p.idx}">PoE cycle</button>` : ""}
          ${p.uplink ? "" : p.enabled ? `<button data-ud="${di}:${p.idx}">Disable</button>` : `<button data-ue="${di}:${p.idx}">Enable</button>`}` : ""}</td></tr>`).join("")}</table></div>` : ""}</div>`).join("")
    || `<div class="panel"><p class="muted">No devices on this site.</p></div>`;
  const dv = v => { const [a, b] = v.split(":"); return [devs[+a], +b]; };
  T.querySelectorAll("[data-uc]").forEach(b => b.onclick = () => { const [d, p] = dv(b.dataset.uc); devAct(id, "poe_cycle", {mac: d.mac, port: p}, `Power-cycle whatever is on ${esc(d.name)} port ${p}?`); });
  T.querySelectorAll("[data-ud]").forEach(b => b.onclick = async () => { const [d, p] = dv(b.dataset.ud); if (await devAct(id, "port_disable", {mac: d.mac, port: p}, `Disable ${esc(d.name)} port ${p}? Anything plugged into it loses its connection.`)) setTimeout(route, 4000); });
  T.querySelectorAll("[data-ue]").forEach(b => b.onclick = async () => { const [d, p] = dv(b.dataset.ue); if (await devAct(id, "port_enable", {mac: d.mac, port: p})) setTimeout(route, 4000); });
  T.querySelectorAll("[data-rst]").forEach(b => b.onclick = () => { const d = devs[+b.dataset.rst]; devAct(id, "restart", {mac: d.mac}, `Restart ${esc(d.name)}? It drops connections for a minute or two.`); });
  T.querySelectorAll("[data-loc]").forEach(b => b.onclick = async () => { const d = devs[+b.dataset.loc]; if (await devAct(id, d.locating ? "unlocate" : "locate", {mac: d.mac})) setTimeout(route, 2000); });
}

// ------------------------------------------------------------------ discovery
const SEVC = {high: "crit", medium: "warn", low: "", info: ""};
async function downloadFile(url, fallbackName) {
  try { const r = await fetch(url, {credentials: "same-origin"}); if (!r.ok) throw new Error((await r.json().catch(() => ({}))).detail || r.statusText);
    const cd = r.headers.get("content-disposition") || ""; const name = (/filename="([^"]+)"/.exec(cd) || [])[1] || fallbackName;
    const a = document.createElement("a"); a.href = URL.createObjectURL(await r.blob()); a.download = name; a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 5000); }
  catch (e) { toast("Download failed: " + e.message, 1); }
}
function worstFinding(r) { return (r.findings || []).find(f => f.severity !== "info"); }

async function renderDiscover() {
  const mine = gen;
  const view = sessionStorage.getItem("discview") || "scan";
  const info = await api("GET", "/api/discovery/subnets").catch(() => ({local: [], private: {}, profiles: {}}));
  if (mine !== gen) return;
  const saved = JSON.parse(localStorage.getItem("scanopts") || "{}");
  app.innerHTML = `<h1>Network scanner</h1>
    <div class="tabs"><a href="#" data-dv="scan" class="${view === "scan" ? "active" : ""}">Scan</a><a href="#" data-dv="history" class="${view === "history" ? "active" : ""}">History & reports</a></div>
    <div id="dv"></div>`;
  document.querySelectorAll("[data-dv]").forEach(a => a.onclick = e => { e.preventDefault(); sessionStorage.setItem("discview", a.dataset.dv); renderDiscover(); });
  if (view === "history") return renderScanHistory($("#dv"));
  const loc = info.local || [];
  $("#dv").innerHTML = `<div class="panel">
    <div class="cols" style="gap:18px">
      <div><h3 style="margin-top:0">Networks to scan</h3>
        ${loc.length ? `<label style="display:flex;gap:6px;align-items:center;color:var(--text)"><input type="checkbox" id="alllocal" style="width:auto"> <b>All of this Hub's networks</b></label>
          <div class="chips" style="margin:6px 0 10px">${loc.map(n => `<label class="chip" style="display:inline-flex;gap:6px;align-items:center"><input type="checkbox" class="ln" value="${esc(n.cidr)}" style="width:auto"> ${esc(n.cidr)} <span class="muted">${esc(n.iface)}</span></label>`).join("")}</div>` :
          `<p class="muted">No local networks detected.</p>`}
        <label style="margin-top:6px">Every private address range <span class="muted">(finds the networks in use first, then scans those)</span></label>
        <div class="chips">${Object.entries(info.private || {}).map(([k, v]) => `<label class="chip" style="display:inline-flex;gap:6px;align-items:center"><input type="checkbox" class="pr" value="${esc(k)}" style="width:auto"> ${esc(v)}
          <span class="muted">${k.startsWith("10.") ? "slow: 10-15 min" : k.startsWith("172") ? "~1 min" : "~15 s"}</span></label>`).join("")}</div>
        <label>Other addresses</label><input id="tg" class="mono" placeholder="10.20.0.0/24, 10.30.1.10-60, 192.168.50.7" value="${esc(saved.targets || "")}">
        <label>Skip these</label><input id="ex" class="mono" placeholder="e.g. 192.168.1.1, 192.168.1.200-254" value="${esc(saved.exclude || "")}"></div>
      <div><h3 style="margin-top:0">How deep</h3>
        <label>Ports</label><select id="prof">
          <option value="quick">Quick - ${info.profiles?.quick || 23} common ports</option>
          <option value="standard">Standard - ${info.profiles?.standard || 104} ports (recommended)</option>
          <option value="deep">Deep - ${info.profiles?.deep || 411} ports (slower)</option></select>
        <label style="display:flex;gap:6px;align-items:center;color:var(--text);margin-top:12px"><input type="checkbox" id="probes" style="width:auto" ${saved.probes === false ? "" : "checked"}>
          Identify devices in detail <span class="muted">(service banners, TLS certificates, Windows/SMB, SNMP, UPnP, mDNS, IPMI)</span></label>
        <label>SNMP community strings to try <span class="muted">(read-only)</span></label><input id="snmp" class="mono" value="${esc((saved.snmp || ["public"]).join(", "))}">
        <p class="muted" style="font-size:12px">Everything is read-only and unauthenticated: the scanner never logs in to anything. Only scan networks you're responsible for.</p>
        <div class="row" style="margin-top:12px"><button class="primary" id="scan" ${can("operator") ? "" : "disabled title='Needs an operator account'"}>Start scan</button><button id="cancel" hidden>Cancel</button></div></div></div>
    <div class="progress" id="pg" hidden style="margin-top:14px"><i style="width:0"></i></div><div id="scanstate"></div></div>
    <div id="results" style="margin-top:14px"></div>
    <div class="panel" style="margin-top:14px"><h2>Diagnose one address</h2>
      <p class="muted">Steps through every check (network, TLS, Redfish, login, SSH, IPMI) and shows exactly where it fails.</p>
      <div class="row"><input id="dg_ip" class="mono" placeholder="BMC IP" style="max-width:180px"><input id="dg_u" placeholder="user (optional)" style="max-width:140px">
        <input id="dg_p" type="password" placeholder="password (optional)" style="max-width:180px"><button id="dg_go">Diagnose</button></div><div id="dg_out"></div></div>`;
  $("#prof").value = saved.profile || "standard";
  const syncAll = () => { const a = $("#alllocal"); if (a) a.checked = [...document.querySelectorAll(".ln")].every(c => c.checked); };
  document.querySelectorAll(".ln").forEach(c => { c.checked = saved.nets ? saved.nets.includes(c.value) : true; c.onchange = syncAll; });
  document.querySelectorAll(".pr").forEach(c => { c.checked = (saved.private || []).includes(c.value); });
  syncAll(); if ($("#alllocal")) $("#alllocal").onchange = e => document.querySelectorAll(".ln").forEach(c => c.checked = e.target.checked);
  const diagIp = ip => { $("#dg_ip").value = ip; runDiag($("#dg_out"), {host: ip, username: $("#dg_u").value || null, password: $("#dg_p").value || null}); $("#dg_out").scrollIntoView({behavior: "smooth"}); };
  $("#dg_go").onclick = () => diagIp($("#dg_ip").value.trim());
  let fails = 0, shownScan = null;
  const poll = async () => {
    if (mine !== gen || !$("#pg")) return;
    let st;
    try { st = await api("GET", "/api/discovery/status?full=" + (window._scanFull ? 1 : 0)); fails = 0; if (mine !== gen) return; }
    catch (e) { fails++; $("#scanstate").innerHTML = `<div class="callout">Lost contact with the Hub (${esc(e.message)}). Retrying…</div>`; if (fails < 30) setTimeout(poll, 2000); return; }
    $("#scan").disabled = st.running || !can("operator"); $("#cancel").hidden = !st.running;
    $("#pg").hidden = !st.running; $("#pg i").style.width = (st.total ? st.progress / st.total * 100 : 0) + "%";
    const secs = st.started ? Math.round(((st.finished || Date.now() / 1000) - st.started)) : 0;
    $("#scanstate").innerHTML = (st.error ? `<div class="callout">${st.error === "Cancelled" ? "Scan cancelled." : "Scan failed: " + esc(st.error)}</div>` : "") +
      (st.running ? `<p>${esc(st.phase || "Scanning")} — ${st.progress.toLocaleString()}/${st.total.toLocaleString()} · ${st.alive || 0} live hosts${st.networks_found != null ? ` · ${st.networks_found} networks in use` : ""} · ${secs}s</p>` : "") +
      ((st.notes || []).length ? `<div class="callout info">${st.notes.map(esc).join("<br>")}</div>` : "");
    if (st.running) { window._scanFull = false; return setTimeout(poll, 1000); }
    if (st.scan_id && shownScan !== st.scan_id) { shownScan = st.scan_id; showScanResults($("#results"), st.scan_id, diagIp); }
  };
  $("#cancel").onclick = () => api("POST", "/api/discovery/cancel").catch(e => toast(e.message, 1));
  $("#scan").onclick = async () => {
    const nets = [...document.querySelectorAll(".ln:checked")].map(c => c.value);
    const body = {targets: [...nets, $("#tg").value.trim()].filter(Boolean).join(", "), exclude: $("#ex").value.trim(),
      private: [...document.querySelectorAll(".pr:checked")].map(c => c.value), profile: $("#prof").value,
      probes: $("#probes").checked, snmp: $("#snmp").value.split(/[,\s]+/).filter(Boolean)};
    localStorage.setItem("scanopts", JSON.stringify({...body, targets: $("#tg").value.trim(), nets}));
    if (body.private.includes("10.0.0.0/8") && !await confirmBox("Sweeping all of 10.x.x.x checks 65,536 networks and takes 10-15 minutes. Continue?", "Scan", false)) return;
    $("#scan").disabled = true; $("#scanstate").innerHTML = `<p class="muted">Starting…</p>`; $("#results").innerHTML = "";
    try { await api("POST", "/api/discovery/scan", body); shownScan = null; setTimeout(poll, 400); }
    catch (e) { $("#scan").disabled = false; $("#scanstate").innerHTML = `<div class="callout">${esc(e.message)}</div>`; }
  };
  poll();
}

async function showScanResults(box, scanId, diagIp) {
  let sc; try { sc = await api("GET", `/api/scans/${scanId}`); } catch (e) { box.innerHTML = `<div class="callout">${esc(e.message)}</div>`; return; }
  const R = sc.results, S = sc.summary || {}, F = S.findings || {};
  const f = {q: "", bmc: false, issues: false, type: ""};
  const types = Object.keys(S.types || {});
  box.innerHTML = `<div class="panel"><div class="row"><h2 class="grow" style="margin:0">${R.length} device${R.length === 1 ? "" : "s"} · ${S.bmcs || 0} BMC${S.bmcs === 1 ? "" : "s"}
      <span class="muted" style="font-size:13px;font-weight:normal">· ${esc(sc.targets)} · ${new Date(sc.started * 1000).toLocaleString()}</span></h2>
      <button data-exp="html">Report (HTML)</button><button data-exp="csv">CSV</button><button data-exp="json">JSON</button></div>
    <div class="row" style="margin:8px 0">${["high", "medium", "low"].map(k => F[k] ? `<span class="badge ${SEVC[k]}">${F[k]} ${k}</span>` : "").join(" ")}</div>
    <div class="row" style="margin:6px 0 10px"><input id="sq" class="grow" placeholder="Filter: IP, name, type, manufacturer, MAC, OS, port…">
      <select id="st" style="max-width:220px"><option value="">All types</option>${types.map(t => `<option>${esc(t)}</option>`).join("")}</select>
      <label style="margin:0;display:flex;gap:6px;align-items:center;color:var(--text)"><input type="checkbox" id="sb" style="width:auto"> BMCs</label>
      <label style="margin:0;display:flex;gap:6px;align-items:center;color:var(--text)"><input type="checkbox" id="si" style="width:auto"> With findings</label></div>
    <div id="rt" style="overflow-x:auto"></div><div id="addrow"></div></div>`;
  box.querySelectorAll("[data-exp]").forEach(b => b.onclick = () => downloadFile(`/api/scans/${scanId}/export?fmt=${b.dataset.exp}`, `scan.${b.dataset.exp}`));
  const draw = () => {
    const rows = R.map((r, i) => [r, i]).filter(([r]) => (!f.bmc || r.is_bmc) && (!f.issues || worstFinding(r)) && (!f.type || r.type === f.type) &&
      (!f.q || [r.ip, r.name, r.hostname, r.manufacturer, r.vendor, r.mac, r.type, r.product, r.os, r.ports.join(" ")].join(" ").toLowerCase().includes(f.q.toLowerCase())));
    $("#rt").innerHTML = `<table><tr><th></th><th>IP</th><th>Name</th><th>Type</th><th>Manufacturer</th><th>OS</th><th>MAC</th><th>Open ports</th><th>Findings</th><th></th></tr>
      ${rows.map(([r, i]) => { const w = worstFinding(r); const nf = (r.findings || []).filter(x => x.severity !== "info").length; return `<tr data-row="${i}" style="cursor:pointer${r.is_bmc ? ";background:#15202c" : ""}">
        <td>${r.is_bmc && !r.saved ? `<input type="checkbox" style="width:auto" data-pick="${i}">` : ""}</td>
        <td class="mono" style="white-space:nowrap">${esc(r.ip)}</td><td>${esc(r.name || "")}</td>
        <td>${r.is_bmc ? `<span class="badge ok">BMC</span> ` : ""}${esc(r.type || "")}</td><td>${esc(r.manufacturer || "")}</td><td class="muted">${esc(r.os || "")}</td>
        <td class="mono" style="font-size:12px;white-space:nowrap">${esc(r.mac || "")}</td>
        <td style="font-size:11px;max-width:260px">${r.ports.slice(0, 12).map(p => `<span class="badge" title="${esc((r.services || {})[p] || "")}">${p}</span>`).join(" ")}${r.ports.length > 12 ? ` +${r.ports.length - 12}` : ""}</td>
        <td>${w ? `<span class="badge ${SEVC[w.severity]}" title="${esc(w.text)}">${nf} ${esc(w.severity)}</span>` : ""}</td>
        <td style="white-space:nowrap">${r.saved ? `<span class="badge ok">Saved</span>` : r.add_kind && can("admin") ? `<button data-add="${i}" title="Add as ${esc(KINDS[r.add_kind] || r.add_kind)}">Add${r.add_kind !== "bmc" ? " " + esc(KICON[r.add_kind] || "") : ""}</button>` : ""}</td></tr>`; }).join("")}</table>
      ${rows.length ? "" : `<p class="muted">Nothing matches.</p>`}`;
    $("#addrow").innerHTML = R.some(r => r.is_bmc && !r.saved) && can("admin") ? `<div class="row" style="margin-top:12px"><button id="addsel">Add ticked BMCs with one login…</button></div>` : "";
    $("#rt").querySelectorAll("[data-row]").forEach(tr => tr.onclick = e => { if (e.target.closest("button,input")) return; hostModal(R[+tr.dataset.row], diagIp); });
    $("#rt").querySelectorAll("[data-add]").forEach(b => b.onclick = () => openAddServer(addPrefill(R[+b.dataset.add])));
    const as = $("#addsel"); if (as) as.onclick = () => bulkAdd([...$("#rt").querySelectorAll("[data-pick]:checked")].map(c => R[+c.dataset.pick]));
  };
  $("#sq").oninput = e => { f.q = e.target.value; clearTimeout(window._fq); window._fq = setTimeout(draw, 200); };
  $("#st").onchange = e => { f.type = e.target.value; draw(); };
  $("#sb").onchange = e => { f.bmc = e.target.checked; draw(); };
  $("#si").onchange = e => { f.issues = e.target.checked; draw(); };
  draw();
}

function addPrefill(r) {
  const k = r.add_kind || "bmc";
  return {host: r.ip, name: r.name || r.service_tag || r.ip, kind: k, group_name: r.kind === "CMC" ? "Chassis" : "",
    port: k === "unifi" && r.ports.includes(8443) && !r.ports.includes(443) ? 8443 : 443,
    username: k === "amt" ? "admin" : "", settings: k === "amt" ? {amt_tls: !!(r.amt || {}).tls} : {},
    ssh_port: 22};
}
function hostModal(r, diagIp) {
  const kv = (k, v) => v == null || v === "" || (Array.isArray(v) && !v.length) ? "" : `<tr><td class="muted" style="width:170px">${esc(k)}</td><td>${esc(Array.isArray(v) ? v.join(", ") : v)}</td></tr>`;
  const t = r.tls || {}, w = r.web || {}, sm = r.smb || {}, sn = r.snmp || {}, up = r.upnp || {}, md = r.mdns || {}, ic = r.ipmi_caps || {};
  const webUrl = r.ports.includes(443) ? `https://${r.ip}/` : r.ports.includes(80) ? `http://${r.ip}/` : w.url;
  const m = modal(`<div class="row"><h2 class="grow" style="margin:0">${esc(r.name || r.ip)}</h2>${webUrl ? `<a href="${esc(webUrl)}" target="_blank" rel="noopener noreferrer"><button>Open web page ↗</button></a>` : ""}<button data-x>Close</button></div>
    <p class="muted">${esc(r.ip)} · ${esc(r.type || "Unknown device")}${r.manufacturer ? " · " + esc(r.manufacturer) : ""}${r.os ? " · " + esc(r.os) : ""}</p>
    ${(r.findings || []).length ? `<h3>Findings</h3>${r.findings.map(x => `<div style="margin:3px 0"><span class="badge ${SEVC[x.severity]}">${esc(x.severity)}</span> ${esc(x.text)}</div>`).join("")}` : ""}
    <h3>Identity</h3><table>${kv("Hostname (DNS)", r.hostname)}${kv("NetBIOS", [r.netbios, r.workgroup].filter(Boolean).join(" / "))}${kv("MAC", r.mac)}${kv("MAC vendor", r.vendor)}
      ${kv("Product", r.product)}${kv("Service tag / serial", r.service_tag || up.serial)}${kv("mDNS names", md.names)}${kv("mDNS services", md.services)}</table>
    <h3>Open ports</h3><div>${r.ports.map(p => `<span class="badge">${p}${(r.services || {})[p] ? " " + esc(r.services[p]) : ""}</span>`).join(" ") || "<span class='muted'>none found</span>"}${r.ipmi ? ` <span class="badge">IPMI (UDP 623)</span>` : ""}</div>
    ${Object.keys(r.banners || {}).length ? `<h3>Service banners</h3><table>${Object.entries(r.banners).map(([p, b]) => kv(":" + p, b)).join("")}</table>` : ""}
    ${w.url ? `<h3>Web</h3><table>${kv("URL", w.url)}${kv("Title", w.title)}${kv("Server", w.server)}${kv("Powered by", w.powered_by)}${kv("Redirects to", w.final_url)}${kv("HTTP status", w.status)}${kv("Error", w.error)}</table>` : ""}
    ${t.cn || t.org ? `<h3>TLS certificate</h3><table>${kv("Subject", t.cn)}${kv("Organisation", [t.org, t.ou].filter(Boolean).join(" / "))}${kv("Issuer", t.issuer + (t.self_signed ? " (self-signed)" : ""))}
      ${kv("Valid", t.not_before && `${t.not_before} → ${t.not_after}${t.days_left != null ? ` (${t.days_left} days left)` : ""}`)}${kv("Other names", t.sans)}${kv("Key / signature", [t.key, t.sig].filter(Boolean).join(" · "))}${kv("Protocol", [t.tls, t.cipher].filter(Boolean).join(" · "))}</table>` : ""}
    ${sm.smb ? `<h3>Windows / SMB</h3><table>${kv("SMB", sm.smb)}${kv("OS", [sm.os, sm.os_build].filter(Boolean).join(" · build "))}${kv("Computer name", sm.netbios_name)}${kv("DNS name", sm.dns_name)}
      ${kv("Domain", [sm.netbios_domain, sm.dns_domain].filter(Boolean).join(" / "))}${kv("Signing required", sm.signing_required == null ? null : sm.signing_required ? "yes" : "no")}</table>` : ""}
    ${Object.keys(sn).length ? `<h3>SNMP</h3><table>${kv("Description", sn.descr)}${kv("Name", sn.name)}${kv("Location", sn.location)}${kv("Contact", sn.contact)}${kv("Uptime", sn.uptime)}${kv("Object ID", sn.object_id)}${kv("Community", sn.community)}</table>` : ""}
    ${Object.keys(up).length ? `<h3>UPnP</h3><table>${kv("Name", up.friendly_name)}${kv("Manufacturer", up.manufacturer)}${kv("Model", [up.model, up.model_number].filter(Boolean).join(" "))}${kv("Serial", up.serial)}${kv("Device type", up.device_type)}</table>` : ""}
    ${Object.keys(ic).length ? `<h3>IPMI</h3><table>${kv("Version", ic.ipmi2 ? "2.0" : "1.5")}${kv("Authentication", ic.auth)}${kv("Anonymous login", ic.anonymous ? "ENABLED" : "off")}${kv("Null usernames", ic.null_user ? "allowed" : "no")}</table>` : ""}
    ${r.amt ? `<h3>Intel vPro</h3><table>${kv("AMT version", r.amt.version)}${kv("TLS", r.amt.tls ? "yes (16993)" : "no (16992)")}</table>` : ""}
    <div class="row" style="justify-content:flex-end;margin-top:14px">${r.add_kind && !r.saved && can("admin") ? `<button class="primary" data-add>Add as ${esc(KICON[r.add_kind] || "server")}</button>` : ""}<button data-diag>Diagnose</button></div>`);
  $("[data-x]", m).onclick = () => m.remove();
  $("[data-diag]", m).onclick = () => { m.remove(); diagIp(r.ip); };
  const ad = $("[data-add]", m); if (ad) ad.onclick = () => { m.remove(); openAddServer(addPrefill(r)); };
}

async function renderScanHistory(box) {
  const r = await api("GET", "/api/scans");
  const L = r.scans;
  box.innerHTML = `<div class="panel"><div class="row"><h2 class="grow" style="margin:0">Past scans</h2><button id="cmp">Compare the two ticked</button></div>
    <p class="muted" style="font-size:13px">The last 100 scans are kept. Reports open in any browser and print cleanly.</p>
    ${L.length ? `<table><tr><th></th><th>When</th><th>Networks</th><th>Profile</th><th>By</th><th>Devices</th><th>BMCs</th><th>Findings</th><th></th></tr>
    ${L.map(x => { const F = x.summary?.findings || {}; return `<tr><td><input type="checkbox" class="cs" value="${x.id}" style="width:auto"></td>
      <td style="white-space:nowrap">${new Date(x.started * 1000).toLocaleString()}${x.status === "running" ? ` <span class="badge">running</span>` : x.status === "error" ? ` <span class="badge warn">stopped</span>` : ""}</td>
      <td class="mono" style="font-size:12px;max-width:360px">${esc(x.targets)}</td><td>${esc(x.profile)}</td><td>${esc(x.user || "")}</td>
      <td>${x.summary?.hosts ?? ""}</td><td>${x.summary?.bmcs ?? ""}</td>
      <td>${["high", "medium"].map(k => F[k] ? `<span class="badge ${SEVC[k]}">${F[k]} ${k}</span>` : "").join(" ")}</td>
      <td style="white-space:nowrap"><button data-view="${x.id}">View</button><button data-e="${x.id}" data-f="html">HTML</button><button data-e="${x.id}" data-f="csv">CSV</button><button data-e="${x.id}" data-f="json">JSON</button>
        ${can("admin") ? `<button class="danger" data-del="${x.id}">✕</button>` : ""}</td></tr>`; }).join("")}</table>` : `<p class="muted">No scans yet.</p>`}</div><div id="hv" style="margin-top:14px"></div>`;
  box.querySelectorAll("[data-e]").forEach(b => b.onclick = () => downloadFile(`/api/scans/${b.dataset.e}/export?fmt=${b.dataset.f}`, `scan.${b.dataset.f}`));
  box.querySelectorAll("[data-view]").forEach(b => b.onclick = () => { showScanResults($("#hv"), +b.dataset.view, ip => { sessionStorage.setItem("discview", "scan"); renderDiscover(); }); $("#hv").scrollIntoView({behavior: "smooth"}); });
  box.querySelectorAll("[data-del]").forEach(b => b.onclick = async () => { if (!await confirmBox("Delete this scan and its results?", "Delete")) return;
    try { await api("DELETE", `/api/scans/${b.dataset.del}`); renderScanHistory(box); } catch (e) { toast(e.message, 1); } });
  $("#cmp").onclick = async () => {
    const ids = [...box.querySelectorAll(".cs:checked")].map(c => c.value);
    if (ids.length !== 2) return toast("Tick exactly two scans", 1);
    let c; try { c = await api("GET", `/api/scans/compare/${ids[0]}/${ids[1]}`); } catch (e) { return toast(e.message, 1); }
    const li = r => `<tr><td class="mono">${esc(r.ip)}</td><td>${esc(r.name || "")}</td><td>${esc(r.type || "")}</td><td class="mono" style="font-size:12px">${esc(r.mac || "")}</td><td style="font-size:11px">${r.ports.join(" ")}</td></tr>`;
    $("#hv").innerHTML = `<div class="panel"><h2>What changed</h2><p class="muted">${new Date(c.older.started * 1000).toLocaleString()} → ${new Date(c.newer.started * 1000).toLocaleString()}</p>
      <h3>New devices (${c.new.length})</h3>${c.new.length ? `<table>${c.new.map(li).join("")}</table>` : `<p class="muted">None</p>`}
      <h3>Gone (${c.gone.length})</h3>${c.gone.length ? `<table>${c.gone.map(li).join("")}</table>` : `<p class="muted">None</p>`}
      <h3>Changed (${c.changed.length})</h3>${c.changed.length ? `<table>${c.changed.map(x => `<tr><td class="mono">${esc(x.ip)}</td><td>${esc(x.name || "")}</td><td>${x.changes.map(esc).join("<br>")}</td></tr>`).join("")}</table>` : `<p class="muted">None</p>`}</div>`;
  };
}
function bulkAdd(list) {
  if (!list.length) return toast("Tick some rows first", 1);
  const m = modal(`<h2>Add ${list.length} BMCs</h2><p class="muted">Uses the same login for all. Each is tested (Redfish, then IPMI) before saving.</p>
    <label>Username</label><input id="bu" value=""><label>Password</label><input id="bp" type="password">
    <label>Group</label><input id="bg"><pre class="out" id="bo" hidden></pre>
    <div class="row" style="justify-content:flex-end;margin-top:14px"><button data-x>Close</button><button class="primary" data-go>Test & add</button></div>`);
  $("[data-x]", m).onclick = () => { m.remove(); route(); };
  $("[data-go]", m).onclick = async () => {
    const o = $("#bo", m); o.hidden = false; o.textContent = "";
    for (const r of list) {
      const body = {host: r.ip, name: r.service_tag || r.name || r.ip, username: $("#bu", m).value, password: $("#bp", m).value, group_name: $("#bg", m).value, port: 443, ssh_port: 22, vnc_port: 5901, notes: "", protocol: "auto", ipmi_port: 623};
      const t = await api("POST", "/api/servers/test", body).catch(e => ({ok: false, error: e.message}));
      if (!t.ok) { o.textContent += `✗ ${r.ip}: ${t.error}\n`; continue; }
      body.name = t.service_tag ? `${t.model || ""} ${t.service_tag}`.trim() : r.ip;
      await api("POST", "/api/servers", body).then(() => o.textContent += `✓ ${r.ip}: ${body.name}\n`).catch(e => o.textContent += `✗ ${r.ip}: ${e.message}\n`);
    }
  };
}

// ------------------------------------------------------------------ audit + settings
async function renderAudit() {
  const mine = gen;
  const rows = await api("GET", "/api/audit");
  if (mine !== gen) return;
  app.innerHTML = `<h1>Activity</h1><div class="panel"><div class="row"><span class="grow muted">Newest first. Sign-ins, failures, every change and command, with who and from where.</span>
    <a href="/api/audit/export" download><button>Export CSV</button></a></div>
    <table><tr><th>Time</th><th>User</th><th>Address</th><th>Server</th><th>Action</th><th>Detail</th><th></th></tr>
    ${rows.map(r => `<tr><td class="muted" style="white-space:nowrap">${new Date(r.ts * 1000).toLocaleString()}</td>
      <td>${esc(r.user || "")}</td><td class="mono muted">${esc(r.ip || "")}</td><td>${esc(r.server_id ? (r.name || "#" + r.server_id) : "")}</td>
      <td class="mono">${esc(r.action)}</td><td class="muted mono" style="max-width:500px;overflow:hidden;text-overflow:ellipsis">${esc(r.detail)}</td><td>${r.ok ? "✓" : `<span style="color:var(--crit)">✗</span>`}</td></tr>`).join("")}</table></div>`;
}
async function renderSettings() {
  const tabs = [["account", "My account"], ...(can("admin") ? [["users", "Users"], ["security", "Security"], ["hub", "Hub"]] : [])];
  const cur = sessionStorage.getItem("settab") || "account";
  const t = tabs.some(x => x[0] === cur) ? cur : "account";
  app.innerHTML = `<h1>Settings</h1><div class="tabs">${tabs.map(([k, l]) => `<a href="#" data-st="${k}" class="${k === t ? "active" : ""}">${l}</a>`).join("")}</div><div id="sbox"></div>`;
  document.querySelectorAll("[data-st]").forEach(a => a.onclick = e => { e.preventDefault(); sessionStorage.setItem("settab", a.dataset.st); renderSettings(); });
  const box = $("#sbox");
  try { await ({account: renderAccount, users: renderUsers, security: renderSecurity, hub: renderAdminSettings})[t](box); }
  catch (e) { box.innerHTML = `<div class="callout">${esc(e.message)}</div>`; }
}

async function renderAccount(box) {
  const [st, ss] = await Promise.all([api("GET", "/api/auth/state"), api("GET", "/api/auth/sessions")]);
  const u = st.user;
  box.innerHTML = `<div class="cols">
    <div class="panel"><h2>${esc(u.username)} <span class="badge">${esc(u.role)}</span></h2>
      <p class="muted">Last sign-in ${u.last_login ? new Date(u.last_login * 1000).toLocaleString() : "—"} from ${esc(u.last_ip || "—")}.
      Password changed ${u.pw_changed ? new Date(u.pw_changed * 1000).toLocaleDateString() : "—"}.</p>
      <h3>Change password</h3><form id="pwf"><label>Current password</label><input type="password" id="cp" autocomplete="current-password">
      <label>New password</label><input type="password" id="np" autocomplete="new-password"><label>Repeat</label><input type="password" id="np2" autocomplete="new-password">${pwHint}
      <button class="primary">Change password</button></form>
      <p class="muted" style="font-size:12px">Changing it signs out your other devices.</p></div>
    <div class="panel"><h2>Two-factor sign-in</h2>
      <p>${u.totp_on ? "✓ On" : "Off"} · <b>${u.recovery_left}</b> recovery code${u.recovery_left === 1 ? "" : "s"} left</p>
      <div class="row"><button id="newrc">Make new recovery codes</button><button id="mv2fa">Move to a new phone</button></div>
      <div id="tfa"></div>
      <h2 style="margin-top:20px">Signed-in devices</h2>
      <table><tr><th>Address</th><th>Browser</th><th>Last active</th><th></th></tr>${ss.sessions.map(x => `<tr>
        <td class="mono">${esc(x.ip)}</td><td class="muted" style="font-size:12px;max-width:260px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${esc(x.agent)}">${esc(x.agent)}</td>
        <td>${ago(x.last_seen)}</td><td>${x.current ? `<span class="badge ok">this one</span>` : `<button data-rev="${esc(x.id)}">Sign out</button>`}</td></tr>`).join("")}</table></div></div>`;
  $("#pwf").onsubmit = async e => { e.preventDefault();
    if ($("#np").value !== $("#np2").value) return toast("New passwords don't match", 1);
    try { await api("POST", "/api/auth/password", {password: $("#cp").value, new_password: $("#np").value}); toast("Password changed"); renderSettings(); } catch (er) { toast(er.message, 1); } };
  document.querySelectorAll("[data-rev]").forEach(b => b.onclick = async () => { try { await api("DELETE", `/api/auth/sessions/${b.dataset.rev}`); renderSettings(); } catch (e) { toast(e.message, 1); } });
  $("#newrc").onclick = async () => {
    if (!await confirmBox("Make 10 new recovery codes? The old ones stop working.", "Make new codes", false)) return;
    try { const r = await api("POST", "/api/auth/recovery"); codesModal(r.recovery_codes); } catch (e) { toast(e.message, 1); } };
  $("#mv2fa").onclick = async () => {
    let r; try { r = await api("POST", "/api/auth/2fa/reset"); } catch (e) { return toast(e.message, 1); }
    $("#tfa").innerHTML = `<p class="muted">Scan with the new phone, then enter its code. Your old phone keeps working until you confirm.</p>
      <div style="background:#fff;border-radius:8px;padding:8px;width:fit-content">${r.qr || ""}</div>
      <code style="word-break:break-all;user-select:all">${esc(r.secret)}</code>
      <form id="cf"><label>Code from the new phone</label><input id="cc" inputmode="numeric" maxlength="6" style="letter-spacing:4px">
      <button class="primary">Confirm</button></form>`;
    $("#cf").onsubmit = async e => { e.preventDefault();
      try { const x = await api("POST", "/api/auth/2fa/confirm", {ticket: r.ticket, code: $("#cc").value}); codesModal(x.recovery_codes); renderSettings(); }
      catch (er) { toast(er.message, 1); } };
  };
}
function codesModal(codes) {
  const text = "BMC Hub recovery codes (each works once)\n\n" + codes.join("\n") + "\n";
  const m = modal(`<h2>New recovery codes</h2><p class="muted">Save these now - they won't be shown again. The old codes no longer work.</p>
    <pre class="out" style="font-size:16px;line-height:1.7;text-align:center;user-select:all">${codes.map(esc).join("\n")}</pre>
    <div class="row" style="justify-content:flex-end"><button data-cp>Copy</button><button class="primary" data-x>Done</button></div>`);
  $("[data-cp]", m).onclick = () => navigator.clipboard.writeText(text).then(() => toast("Copied"));
  $("[data-x]", m).onclick = () => m.remove();
}

async function renderUsers(box) {
  const r = await api("GET", "/api/users");
  const roleInfo = {viewer: "sees everything, changes nothing", operator: "+ power, console, fans, scans", admin: "+ users, servers, settings, raw commands"};
  box.innerHTML = `<div class="panel"><div class="row"><h2 class="grow" style="margin:0">Users</h2><button class="primary" id="adduser">+ Add user</button></div>
    <p class="muted" style="font-size:13px">${Object.entries(roleInfo).map(([k, v]) => `<b>${k}</b>: ${v}`).join(" · ")}. Everyone signs in with a password and 2FA.</p>
    <table><tr><th>User</th><th>Role</th><th>2FA</th><th>Last sign-in</th><th>Status</th><th></th></tr>
    ${r.users.map(u => `<tr><td><b>${esc(u.username)}</b>${u.id === ME.id ? ` <span class="muted">(you)</span>` : ""}</td>
      <td><select data-role="${u.id}" ${u.id === ME.id ? "disabled" : ""}>${r.roles.map(x => `<option ${x === u.role ? "selected" : ""}>${x}</option>`).join("")}</select></td>
      <td>${u.totp_on ? "✓" : `<span class="muted">at next sign-in</span>`}</td>
      <td>${u.last_login ? ago(u.last_login) + ` <span class="muted mono">${esc(u.last_ip || "")}</span>` : `<span class="muted">never</span>`}</td>
      <td>${u.disabled ? `<span class="badge crit">disabled</span>` : u.locked_s ? `<span class="badge warn">locked ${Math.ceil(u.locked_s / 60)} min</span>` : u.must_change ? `<span class="badge">temp password</span>` : `<span class="badge ok">active</span>`}</td>
      <td class="row" style="gap:4px">${u.id === ME.id ? "" : `${u.locked_s ? `<button data-unlock="${u.id}">Unlock</button>` : ""}
        <button data-reset="${u.id}">Reset</button><button data-dis="${u.id}" data-v="${u.disabled ? 0 : 1}">${u.disabled ? "Enable" : "Disable"}</button>
        <button class="danger" data-del="${u.id}">Delete</button>`}</td></tr>`).join("")}</table></div>`;
  const showTemp = (who, pw) => modal(`<h2>Temporary password for ${esc(who)}</h2><p>Give this to them privately. At first sign-in they choose their own password and set up 2FA.</p>
    <pre class="out" style="font-size:18px;text-align:center;user-select:all">${esc(pw)}</pre><div class="row" style="justify-content:flex-end"><button class="primary" data-x>Done</button></div>`)
    .querySelector("[data-x]").addEventListener("click", e => { e.target.closest(".modal-bg").remove(); });
  $("#adduser").onclick = () => {
    const m = modal(`<h2>Add user</h2><form id="uf"><label>Username</label><input id="un" autocomplete="off">
      <label>Role</label><select id="ur">${r.roles.map(x => `<option ${x === "viewer" ? "selected" : ""}>${x}</option>`).join("")}</select>
      <p class="muted" style="font-size:12px">The Hub makes a temporary password; they replace it and set up 2FA at first sign-in.</p>
      <div class="row" style="justify-content:flex-end"><button type="button" data-x>Cancel</button><button class="primary">Add</button></div></form>`);
    $("[data-x]", m).onclick = () => m.remove();
    $("#uf", m).onsubmit = async e => { e.preventDefault();
      try { const x = await api("POST", "/api/users", {username: $("#un", m).value, role: $("#ur", m).value}); m.remove(); renderSettings(); showTemp($("#un", m).value, x.temp_password); }
      catch (er) { toast(er.message, 1); } };
  };
  document.querySelectorAll("[data-role]").forEach(sel => sel.onchange = async () => {
    try { await api("PUT", `/api/users/${sel.dataset.role}`, {role: sel.value}); toast("Role changed - they'll need to sign in again"); } catch (e) { toast(e.message, 1); } renderSettings(); });
  document.querySelectorAll("[data-dis]").forEach(b => b.onclick = async () => {
    try { await api("PUT", `/api/users/${b.dataset.dis}`, {disabled: b.dataset.v === "1"}); } catch (e) { toast(e.message, 1); } renderSettings(); });
  document.querySelectorAll("[data-unlock]").forEach(b => b.onclick = async () => {
    try { await api("POST", `/api/users/${b.dataset.unlock}/unlock`); } catch (e) { toast(e.message, 1); } renderSettings(); });
  document.querySelectorAll("[data-reset]").forEach(b => b.onclick = async () => {
    const who = r.users.find(u => u.id === +b.dataset.reset).username;
    if (!await confirmBox(`Reset ${esc(who)}? They get a new temporary password, must set up 2FA again, and are signed out everywhere.`, "Reset")) return;
    try { const x = await api("POST", `/api/users/${b.dataset.reset}/reset`); renderSettings(); showTemp(who, x.temp_password); } catch (e) { toast(e.message, 1); } });
  document.querySelectorAll("[data-del]").forEach(b => b.onclick = async () => {
    const who = r.users.find(u => u.id === +b.dataset.del).username;
    if (!await confirmBox(`Delete the account ${esc(who)}?`, "Delete")) return;
    try { await api("DELETE", `/api/users/${b.dataset.del}`); renderSettings(); } catch (e) { toast(e.message, 1); } });
}

async function renderSecurity(box) {
  const s = await api("GET", "/api/security");
  box.innerHTML = `<div class="cols"><div class="panel"><h2>Sessions</h2>
      <label>Sign out after this many idle minutes</label><input type="number" id="idle" min="5" max="480" value="${s.idle_min}">
      <label>Always sign out after (hours)</label><input type="number" id="abs" min="1" max="72" value="${s.absolute_h}">
      <p class="muted" style="font-size:12px">Sign-in also ends when the browser closes. Sensitive changes ask for your password and a 2FA code again after 10 minutes.</p></div>
    <div class="panel"><h2>Allowed addresses</h2>
      <p class="muted" style="font-size:13px">Only these addresses or ranges may reach the Hub at all (one per line, e.g. <span class="mono">192.168.0.0/24</span>). Empty = any. Your address is <span class="mono">${esc(s.your_ip)}</span>.</p>
      <textarea id="allow" rows="6" class="mono">${esc(s.allow.join("\n"))}</textarea>
      <p class="muted" style="font-size:12px">Locked out? On the Hub's computer run <span class="mono">serve.py --clear-allowlist</span>.</p></div>
    <div class="panel" style="grid-column:1/-1"><h2>Built in</h2><ul class="muted" style="font-size:13px;line-height:1.7">
      <li>Passwords hashed with Argon2id; 12+ characters; common passwords refused.</li>
      <li>2FA required for every account; recovery codes stored hashed; codes can't be reused.</li>
      <li>5 wrong attempts lock an account (15 min, doubling each time); 15 from one address block that address.</li>
      <li>Saved server passwords and 2FA secrets encrypted at rest. Key protection: <b>${esc(s.key_protection)}</b>.</li>
      <li>Session cookies are HttpOnly, SameSite=Strict, and only their hash is stored. Requests from other sites are refused.</li>
      <li>Every sign-in, failure and change is in Activity, with the user and address.</li></ul></div></div>
    <div class="row" style="margin-top:10px"><button class="primary" id="secsave">Save</button></div>`;
  $("#secsave").onclick = async () => {
    try { await api("PUT", "/api/security", {idle_min: +$("#idle").value, absolute_h: +$("#abs").value,
      allow: $("#allow").value.split(/[\n,]+/).map(x => x.trim()).filter(Boolean)}); toast("Saved"); renderSettings(); } catch (e) { toast(e.message, 1); } };
}

async function renderAdminSettings(box) {
  const s = await api("GET", "/api/settings");
  box.innerHTML = `<div class="cols">
    <div class="panel"><h2>Polling</h2><label>Poll every (seconds)</label><input type="number" id="pi" value="${s.poll_interval}" min="10">
      <div style="margin-top:10px"><button class="primary" id="savep">Save</button></div></div>
    <div class="panel" style="grid-column:1/-1"><h2>Dell firmware catalog</h2><div id="catinfo" class="muted">…</div>
      <p class="muted" style="font-size:12px">Downloaded automatically (weekly) for the Firmware tab. If this server can't reach downloads.dell.com, download <span class="mono">https://downloads.dell.com/catalog/Catalog.xml.gz</span> on another PC and upload it here.</p>
      <div class="row"><input type="file" id="catfile" accept=".gz,.xml" style="max-width:340px"><button id="catup">Upload catalog</button></div></div>
    <div class="panel" style="grid-column:1/-1"><div class="row"><h2 class="grow" style="margin:0">Updates</h2><button id="upchk">Check now</button></div>
      <div id="upd" class="muted">Checking GitHub…</div></div>
    <div class="panel" style="grid-column:1/-1"><div class="row"><h2 class="grow" style="margin:0">Hub log</h2><button id="lg">Refresh</button></div>
      <pre class="out" id="hi"></pre><pre class="out" id="log">Loading…</pre></div></div>`;
  const loadLog = async () => {
    const [h, l] = await Promise.all([api("GET", "/api/hub").catch(e => null), api("GET", "/api/log").catch(e => ({text: e.message}))]);
    if (h) $("#hi").textContent = [h.platform, "Python " + h.python, h.openssl, "Event loop: " + h.loop, "", ...h.interfaces].join("\n");
    $("#log").textContent = l.text; $("#log").scrollTop = 1e9;
  };
  $("#lg").onclick = loadLog; loadLog();
  const short = v => v?.sha ? v.sha.slice(0, 7) : "—";
  const loadUpd = async (refresh) => {
    let u; try { u = await api("GET", "/api/update" + (refresh ? "?refresh=1" : "")); } catch (e) { $("#upd").textContent = e.message; return; }
    $("#upd").innerHTML = `<table>
      <tr><td class="muted">Installed</td><td><span class="mono">${short(u.current)}</span> ${esc(u.current.message || "")} ${u.current.date ? `<span class="muted">(${esc(u.current.date.slice(0, 10))})</span>` : ""}</td></tr>
      <tr><td class="muted">On GitHub</td><td>${u.latest.error ? `<span style="color:var(--warn)">${esc(u.latest.error)}</span>` :
        `<span class="mono">${short(u.latest)}</span> ${esc(u.latest.message || "")} <span class="muted">(${esc((u.latest.date || "").slice(0, 10))})</span>`}
        <span class="muted"> · ${esc(u.config.repo)}@${esc(u.config.branch)}</span></td></tr></table>
      <div class="row" style="margin-top:10px">
        ${u.available ? `<span class="badge warn">Update available</span>` : u.latest.sha ? `<span class="badge ok">Up to date</span>` : ""}
        ${u.windows ? `<button class="primary" id="upgo">${u.available ? "Update now" : "Reinstall latest"}</button>
          <label style="margin:0;display:flex;gap:6px;align-items:center;color:var(--text)"><input type="checkbox" id="upauto" style="width:auto" ${u.auto ? "checked" : ""} ${u.auto == null ? "disabled" : ""}> Update automatically every night (4:20am)</label>`
          : `<span class="muted">On Linux run <span class="mono">./update.sh</span></span>`}</div>
      ${u.log ? `<pre class="out">${esc(u.log)}</pre>` : ""}`;
    const go = $("#upgo"); if (go) go.onclick = async () => {
      if (!await confirmBox("Download the latest version from GitHub and restart the Hub? It's back in about a minute; your servers and settings are kept. If the new version doesn't start, the old one is put back automatically.", "Update", false)) return;
      try { await api("POST", "/api/update/run"); } catch (e) { return toast(e.message, 1); }
      $("#upd").innerHTML = `<p>Updating… the page will reload when the Hub is back.</p>`;
      const before = (await api("GET", "/api/version").catch(() => ({}))).asset;
      let down = false;
      for (let i = 0; i < 90; i++) {
        await new Promise(r => setTimeout(r, 2000));
        try { const v = await (await fetch("/api/version", {cache: "no-store"})).json();
          if (down || v.asset !== before) { location.reload(); return; } } catch { down = true; }
      }
      loadUpd();
    };
    const au = $("#upauto"); if (au) au.onchange = async () => { try { await api("POST", "/api/update/auto", {enabled: au.checked}); toast(au.checked ? "Nightly updates on" : "Nightly updates off"); } catch (e) { toast(e.message, 1); au.checked = !au.checked; } };
  };
  $("#upchk").onclick = () => loadUpd(true); loadUpd();
  const loadCat = async () => { const f = await api("GET", "/api/firmware/status").catch(() => null); if (!f || !$("#catinfo")) return;
    $("#catinfo").textContent = f.catalog.present ? `Catalog downloaded ${new Date(f.catalog.downloaded * 1000).toLocaleString()} (${(f.catalog.size / 1e6).toFixed(1)} MB)${f.catalog.stale ? " — will refresh on next check" : ""}` : "Not downloaded yet — happens on the first firmware check."; };
  loadCat();
  $("#catup").onclick = async () => { const file = $("#catfile").files[0]; if (!file) return toast("Choose Catalog.xml.gz first", 1);
    const send = () => fetch("/api/firmware/catalog", {method: "POST", body: file});
    let r = await send();
    if (r.status === 403 && r.headers.get("X-Hub-Auth") === "sudo") { if (!await sudoPrompt()) return; r = await send(); }
    const j = await r.json(); r.ok ? (toast("Catalog uploaded"), loadCat()) : toast(j.detail, 1); };
  $("#savep").onclick = async () => { try { await api("PUT", "/api/settings", {poll_interval: +$("#pi").value}); toast("Saved"); } catch (e) { toast(e.message, 1); } };
}

route();

$("#addbtn").onclick = () => openAddServer();
$("#logoutbtn").onclick = () => logout();
