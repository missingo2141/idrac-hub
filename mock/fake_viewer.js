
// Stand-in for Dell's iDRAC8 HTML5 viewer: same expectations as the real one (per Rust Drac's notes)
window.addEventListener("load", function () {
  var el = document.getElementById("s");
  var title = window.opener.top.localeObj.vc_title;            // throws without the opener stand-in
  var q = new URLSearchParams(location.search);
  var ip = q.get("ipAddr"), port = q.get("kvmPort");
  el.textContent = title + " - checking certificate of " + ip + ":" + port;
  window.addEventListener("message", function (ev) {
    if (ev.data !== "accepted") return;
    var ws = new WebSocket("wss://" + ip + ":" + port + "/", ["binary"]);
    ws.binaryType = "arraybuffer";
    ws.onopen = function () { ws.send("hello from viewer aim=" + q.get("aimSession")); };
    ws.onmessage = function (m) { el.textContent = "KVM: " + (typeof m.data === "string" ? m.data : new TextDecoder().decode(m.data)); };
    ws.onerror = function () { el.textContent = "KVM socket error"; };
  });
  window.open("index.html", "_blank");   // real viewer pops the main UI
  var pop = window.open("https://" + ip + ":" + port + "/", "certcheck");
  setTimeout(function () { pop.postMessage("check", "*"); }, 200);
});
