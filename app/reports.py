"""Scan reports: CSV (one row per device), JSON (everything) and a self-contained HTML report.

Everything in a scan comes from devices on the network (page titles, banners, SNMP text...) and is treated
as untrusted: HTML is escaped, and CSV cells that a spreadsheet would run as formulas are neutralised.
"""
import csv
import html
import io
import json
import time

SEV_COLOR = {"high": "#e5484d", "medium": "#f5a524", "low": "#8fb3ff", "info": "#9aa4b2"}


def _cell(v):
    s = "" if v is None else str(v)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


def to_csv(scan):
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["IP", "Name", "Type", "Manufacturer", "Product", "OS", "MAC", "MAC vendor", "Hostname (DNS)",
                "NetBIOS", "Open ports", "Web title", "Web server", "TLS subject", "TLS issuer", "TLS expires",
                "SSH", "SMB", "Windows domain", "SNMP description", "SNMP location", "UPnP model", "UPnP serial",
                "Service tag", "IPMI", "Findings (high/med)", "All findings"])
    for r in scan["results"]:
        t, web, smb, sn, up = r.get("tls") or {}, r.get("web") or {}, r.get("smb") or {}, r.get("snmp") or {}, r.get("upnp") or {}
        f = r.get("findings") or []
        w.writerow([_cell(x) for x in (
            r["ip"], r.get("name"), r.get("type"), r.get("manufacturer"), r.get("product"), r.get("os"), r.get("mac"),
            r.get("vendor"), r.get("hostname"), r.get("netbios"),
            " ".join(f"{p}/{(r.get('services') or {}).get(str(p), '')}".rstrip("/") for p in r["ports"]),
            web.get("title"), web.get("server"), t.get("cn"), t.get("issuer"), t.get("not_after"),
            (r.get("banners") or {}).get("22"), smb.get("smb"), smb.get("dns_domain") or smb.get("netbios_domain"),
            sn.get("descr"), sn.get("location"), up.get("model"), up.get("serial"), r.get("service_tag"),
            "yes" if r.get("ipmi") else "", sum(1 for x in f if x["severity"] in ("high", "medium")),
            "; ".join(f"[{x['severity']}] {x['text']}" for x in f))])
    return buf.getvalue()


def to_json(scan):
    return json.dumps({"generator": "BMC Hub", "scan": {k: scan[k] for k in scan if k != "results"},
                       "results": scan["results"]}, indent=2, default=str)


def _e(v):
    return html.escape("" if v is None else str(v), quote=True)


def to_html(scan):
    S = scan.get("summary") or {}
    res = scan["results"]
    when = time.strftime("%d %b %Y %H:%M", time.localtime(scan.get("started") or 0))
    took = int((scan.get("finished") or 0) - (scan.get("started") or 0))
    fsum = S.get("findings") or {}
    all_f = [(r, f) for r in res for f in (r.get("findings") or []) if f["severity"] != "info"]

    def detail(r):
        rows = []
        t, web, smb, sn, up, md, ipc = (r.get("tls") or {}, r.get("web") or {}, r.get("smb") or {}, r.get("snmp") or {},
                                        r.get("upnp") or {}, r.get("mdns") or {}, r.get("ipmi_caps") or {})
        def row(k, v):
            if v not in (None, "", [], {}):
                rows.append(f"<tr><th>{_e(k)}</th><td>{_e(v)}</td></tr>")
        row("Hostname (DNS)", r.get("hostname")); row("NetBIOS", f"{r.get('netbios') or ''} {('/ ' + r['workgroup']) if r.get('workgroup') else ''}".strip())
        row("MAC", f"{r.get('mac') or ''} {('(' + r['vendor'] + ')') if r.get('vendor') else ''}".strip())
        row("Web", " · ".join(x for x in (web.get("title"), web.get("server"), web.get("powered_by"), web.get("final_url")) if x))
        if t:
            row("TLS certificate", f"{t.get('cn') or ''} · O={t.get('org') or ''} · issuer {t.get('issuer') or ''} · "
                                   f"{t.get('not_before')} → {t.get('not_after')} · {t.get('key') or ''} · {t.get('tls') or ''}"
                                   + (" · self-signed" if t.get("self_signed") else ""))
            row("Certificate names", ", ".join(t.get("sans") or []))
        for p, b in (r.get("banners") or {}).items():
            row(f"Banner :{p}", b)
        if smb:
            row("SMB / Windows", " · ".join(str(x) for x in (smb.get("smb"), smb.get("os"), smb.get("os_build"),
                                                              smb.get("netbios_name"), smb.get("dns_name"),
                                                              smb.get("dns_domain") or smb.get("netbios_domain")) if x))
        if sn:
            row("SNMP", " · ".join(f"{k}: {v}" for k, v in sn.items() if k in ("descr", "name", "location", "contact", "uptime", "community")))
        if up:
            row("UPnP", " · ".join(f"{k}: {v}" for k, v in up.items()))
        if md:
            row("mDNS", " · ".join(md.get("names", []) + md.get("services", [])))
        if ipc:
            row("IPMI", f"IPMI {'2.0' if ipc.get('ipmi2') else '1.5'} · auth {', '.join(ipc.get('auth', []))}"
                        + (" · anonymous login ON" if ipc.get("anonymous") else ""))
        row("Service tag", r.get("service_tag"))
        return "<table class='kv'>" + "".join(rows) + "</table>" if rows else ""

    host_rows = []
    for r in res:
        f = r.get("findings") or []
        worst = next((x["severity"] for x in f if x["severity"] != "info"), "")
        ports = " ".join(f"<span class='p' title='{_e((r.get('services') or {}).get(str(p), ''))}'>{p}</span>" for p in r["ports"])
        host_rows.append(f"""<tr class="h" data-s="{_e(' '.join(str(v) for v in (r['ip'], r.get('name'), r.get('type'), r.get('manufacturer'), r.get('mac'), r.get('os'))).lower())}">
<td class="mono">{_e(r['ip'])}</td><td>{_e(r.get('name'))}</td><td>{_e(r.get('type'))}{' <b class=bmc>BMC</b>' if r.get('is_bmc') else ''}</td>
<td>{_e(r.get('manufacturer'))}</td><td>{_e(r.get('os'))}</td><td class="mono">{_e(r.get('mac'))}</td><td>{ports}</td>
<td>{f"<span class='sev' style='background:{SEV_COLOR[worst]}'>{len([x for x in f if x['severity'] != 'info'])}</span>" if worst else ''}</td></tr>
<tr class="d"><td colspan="8">{detail(r)}{''.join(f"<div class='f'><span class='sev' style='background:{SEV_COLOR[x['severity']]}'>{_e(x['severity'])}</span> {_e(x['text'])}</div>" for x in f)}</td></tr>""")
    types = "".join(f"<tr><td>{_e(k)}</td><td>{v}</td></tr>" for k, v in (S.get("types") or {}).items())
    bmcs = [r for r in res if r.get("is_bmc")]
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Network scan {_e(when)}</title>
<meta name="viewport" content="width=device-width,initial-scale=1"><style>
body{{font:14px/1.45 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;margin:24px;color:#1b1f24;background:#fff}}
h1{{margin:0 0 4px}} h2{{margin:28px 0 8px;border-bottom:1px solid #ddd;padding-bottom:4px}}
.muted{{color:#667}} .mono{{font-family:ui-monospace,Consolas,monospace}} table{{border-collapse:collapse;width:100%}}
th,td{{text-align:left;padding:5px 8px;border-bottom:1px solid #eee;vertical-align:top}} th{{background:#f6f7f9;font-weight:600}}
.tiles{{display:flex;gap:12px;flex-wrap:wrap}} .tile{{border:1px solid #e3e5e8;border-radius:8px;padding:10px 14px;min-width:120px}}
.tile b{{display:block;font-size:22px}} .p{{display:inline-block;background:#eef1f5;border-radius:4px;padding:0 5px;margin:1px;font:12px ui-monospace,monospace}}
.sev{{display:inline-block;color:#fff;border-radius:10px;padding:0 8px;font-size:12px;font-weight:600}}
.bmc{{background:#3b82f6;color:#fff;border-radius:4px;padding:0 4px;font-size:11px}} tr.h{{cursor:pointer}} tr.h:hover{{background:#f8fafc}}
tr.d{{display:none}} tr.d.open{{display:table-row}} tr.d td{{background:#fafbfc}} .kv th{{width:170px;background:none;color:#556}}
.f{{margin:3px 0}} input{{padding:6px 10px;width:320px;border:1px solid #ccd;border-radius:6px}}
@media print{{tr.d{{display:table-row}} input{{display:none}}}}
</style></head><body>
<h1>Network scan report</h1>
<div class="muted">{_e(scan.get('targets'))} · {_e(when)} · {took}s · profile {_e(scan.get('profile'))} · by {_e(scan.get('user') or '')} · generated by BMC Hub</div>
<div class="tiles" style="margin-top:14px">
<div class="tile"><b>{S.get('hosts', 0)}</b>devices</div><div class="tile"><b>{S.get('bmcs', 0)}</b>server BMCs</div>
<div class="tile"><b>{S.get('open_ports', 0)}</b>open ports</div>
<div class="tile"><b style="color:{SEV_COLOR['high']}">{fsum.get('high', 0)}</b>high findings</div>
<div class="tile"><b style="color:{SEV_COLOR['medium']}">{fsum.get('medium', 0)}</b>medium</div>
<div class="tile"><b style="color:{SEV_COLOR['low']}">{fsum.get('low', 0)}</b>low</div></div>
<h2>Findings</h2>{"<table><tr><th>Severity</th><th>Device</th><th>Finding</th></tr>" + "".join(
        f"<tr><td><span class='sev' style='background:{SEV_COLOR[f['severity']]}'>{_e(f['severity'])}</span></td><td class='mono'>{_e(r['ip'])} {_e(r.get('name') or '')}</td><td>{_e(f['text'])}</td></tr>"
        for r, f in sorted(all_f, key=lambda x: ['high', 'medium', 'low'].index(x[1]['severity']))) + "</table>" if all_f else "<p class=muted>None.</p>"}
<h2>Server management controllers</h2>{"<table><tr><th>IP</th><th>Vendor / product</th><th>Name</th><th>Service tag</th><th>Web</th></tr>" + "".join(
        f"<tr><td class='mono'>{_e(r['ip'])}</td><td>{_e(r.get('manufacturer'))} {_e(r.get('product'))}</td><td>{_e(r.get('name'))}</td><td>{_e(r.get('service_tag'))}</td><td>{_e((r.get('web') or {}).get('title'))}</td></tr>"
        for r in bmcs) + "</table>" if bmcs else "<p class=muted>None found.</p>"}
<h2>Device types</h2><table style="max-width:520px"><tr><th>Type</th><th>Count</th></tr>{types}</table>
<h2>All devices <span class="muted" style="font-size:13px;font-weight:normal">(click a row for details)</span></h2>
<input id="q" placeholder="Filter by IP, name, type, manufacturer, MAC…">
<table id="t" style="margin-top:8px"><tr><th>IP</th><th>Name</th><th>Type</th><th>Manufacturer</th><th>OS</th><th>MAC</th><th>Open ports</th><th>Findings</th></tr>
{''.join(host_rows)}</table>
<script>
document.querySelectorAll("tr.h").forEach(function(r){{r.onclick=function(){{r.nextElementSibling.classList.toggle("open")}}}});
document.getElementById("q").oninput=function(e){{var q=e.target.value.toLowerCase();document.querySelectorAll("tr.h").forEach(function(r){{
var m=!q||r.dataset.s.indexOf(q)>=0;r.style.display=m?"":"none";if(!m)r.nextElementSibling.classList.remove("open")}})}};
</script></body></html>"""
