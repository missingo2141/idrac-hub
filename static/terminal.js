// In-browser SSH / Telnet terminal. The ticket comes from the opener (fresh after password + 2FA confirmation).
const sid = location.pathname.split("/")[2];
const q = new URLSearchParams(location.hash.slice(1));
const $ = s => document.querySelector(s);
const term = new Terminal({cursorBlink: true, fontSize: 14, scrollback: 5000, convertEol: false,
  fontFamily: "ui-monospace, Consolas, 'Cascadia Mono', monospace", theme: {background: "#0b0d10"}});
const fit = new FitAddon.FitAddon();
term.loadAddon(fit); term.open($("#term")); fit.fit();
$("#title").textContent = `${q.get("name") || "Device"} · ${(q.get("proto") || "ssh").toUpperCase()}`;
document.title = `${q.get("name") || "Terminal"} - ${(q.get("proto") || "ssh").toUpperCase()}`;
let ws = null;
const status = (m, err) => { $("#st").textContent = m; $("#st").className = err ? "err" : ""; };

function connect(ticket) {
  history.replaceState(null, "", location.pathname + "#" + new URLSearchParams({name: q.get("name") || "", proto: q.get("proto") || "ssh"}));
  ws = new WebSocket(`${location.protocol === "https:" ? "wss" : "ws"}://${location.host}/ws/term/${sid}?ticket=${encodeURIComponent(ticket)}&cols=${term.cols}&rows=${term.rows}`);
  ws.binaryType = "arraybuffer";
  ws.onmessage = e => {
    if (typeof e.data === "string") {
      const m = JSON.parse(e.data);
      if (m.error) { status(m.error, true); term.writeln("\r\n\x1b[31m" + m.error + "\x1b[0m"); }
      else if (m.msg) { status(m.msg); if (!m.connected) term.writeln("\x1b[90m" + m.msg + "\x1b[0m"); }
      return;
    }
    term.write(new Uint8Array(e.data));
  };
  ws.onclose = e => { status(e.code === 4401 ? "Not allowed - open the terminal again from the Hub (it needs a fresh confirmation)." : "Disconnected.", e.code >= 4000);
    $("#reconnect").hidden = false; };
  term.focus();
}
term.onData(d => { if (ws && ws.readyState === 1) ws.send(JSON.stringify({t: "d", d})); });
const resize = () => { fit.fit(); if (ws && ws.readyState === 1) ws.send(JSON.stringify({t: "r", cols: term.cols, rows: term.rows})); };
window.addEventListener("resize", resize);
$("#paste").onclick = async () => { try { const t = await navigator.clipboard.readText(); if (ws && ws.readyState === 1) ws.send(JSON.stringify({t: "d", d: t})); } catch { status("Clipboard not available - use Ctrl+Shift+V", true); } };
$("#reconnect").onclick = () => { if (window.opener && window.opener.hubTerminal) { window.opener.hubTerminal(sid, q.get("proto"), q.get("name"), window); } else status("Open it again from the Hub.", true); };
window.hubConnect = connect;
const t = q.get("ticket"); if (t) connect(t); else status("Waiting for the Hub…");
