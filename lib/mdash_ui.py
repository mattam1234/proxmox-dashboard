"""The application shell: sidebar, host plate, theme switch and static assets.

Every page in the dashboard calls nav(active, user, admin) from the web script
and drops the result at the top of its body. That call is delegated here, so
the shell - its own CSS included - is defined once and reaches every page,
including the status page, which the collector writes as a static file and the
web service grafts this onto.

The sidebar has three layers and they are the whole of the role model as far
as navigation goes:

  everyone   Home, Overview, Library, Files, Dashboards, Topology, Fleet
  admins     + Infrastructure (Proxmox, Routing, Terminal)
             + Administration (App store, Users, User sync, Credentials, ...)

Hiding a link is a convenience, not a control - every admin route checks the
role itself.

The host plate at the top is the one deliberately loud element: the host's
name and one indicator per guest, coloured by state, read from the topology
file the collector already writes. Nothing here is specific to one box.
"""

import base64
import html
import json
import os
import sys

import mdash_fontdata

TOPO_FILE = "/var/lib/media-dashboard/topology.json"

_topo_cache = {"mtime": 0, "data": None}


def _main_attr(name, default=None):
    return getattr(sys.modules.get("__main__"), name, default)


def topology():
    """The collector's topology, re-read only when the file changes."""
    try:
        m = os.path.getmtime(TOPO_FILE)
    except OSError:
        return {}
    if m != _topo_cache["mtime"]:
        try:
            with open(TOPO_FILE) as f:
                _topo_cache["data"] = json.load(f)
            _topo_cache["mtime"] = m
        except (OSError, ValueError):
            pass
    return _topo_cache["data"] or {}


def plate():
    """(host label, sub line, [(vmid, name, kind, state)], issue count)."""
    t = topology()
    host, sub, guests = "", "", []
    for n in t.get("nodes") or []:
        kind = n.get("kind")
        if kind == "host" and not host:
            host, sub = n.get("label") or "", n.get("sub") or ""
        elif kind in ("ct", "vm"):
            label = str(n.get("label") or "")
            vmid, _, name = label.partition(" ")
            meta = dict((m[0], m[1]) for m in (n.get("meta") or [])
                        if isinstance(m, (list, tuple)) and len(m) == 2)
            state = str(meta.get("Status") or "").lower()
            if not state:
                state = "running" if n.get("status") == "ok" else "stopped"
            # A running guest the collector flagged is amber, not green.
            if state == "running" and n.get("status") in ("warn", "bad"):
                state = "degraded"
            guests.append((vmid, name or label, kind, state))
    guests.sort(key=lambda g: int(g[0]) if g[0].isdigit() else 1 << 30)
    if not host:
        host = os.uname().nodename.split(".")[0]
    return host, sub, guests, len(t.get("issues") or [])


# ------------------------------------------------------------------ icons
# 20x20 line icons, stroke only, drawn for this shell. Kept as path data so the
# sidebar costs no requests.
_ICONS = {
    "home": "M3 9.5 10 4l7 5.5V16a1 1 0 0 1-1 1h-3.5v-4.5h-5V17H4a1 1 0 0 1-1-1z",
    "pulse": "M2 10h3.5l2-5 3 10 2-5H18",
    "film": "M3 4h14v12H3zM6.5 4v12M13.5 4v12M3 8h3.5M3 12h3.5M13.5 8H17M13.5 12H17",
    "folder": "M2.5 5.5a1 1 0 0 1 1-1h4l1.5 2h7.5a1 1 0 0 1 1 1V15a1 1 0 0 1-1 1h-13a1 1 0 0 1-1-1z",
    "panels": "M3 3.5h6v6H3zM11 3.5h6v4h-6zM11 9.5h6v7h-6zM3 11.5h6v5H3z",
    "graph": "M5 5.5a2 2 0 1 0 0 .01M15 4a2 2 0 1 0 0 .01M15 16a2 2 0 1 0 0 .01M6.8 6.6l6.4 8M6.9 5.2l6.2-1",
    "fleet": "M3 4h14v4H3zM3 12h14v4H3zM6 6h.01M6 14h.01",
    "server": "M4 3h12v6H4zM4 11h12v6H4zM7 6h.01M7 14h.01M11 6h3M11 14h3",
    "route": "M4 16V9a4 4 0 0 1 4-4h6M11 2l3 3-3 3M14 16h2M4 16h6",
    "term": "M3 4h14v12H3zM6 8l2.5 2L6 12M10 12.5h4",
    "store": "M3.5 7.5 5 3.5h10l1.5 4M3.5 7.5h13V16a1 1 0 0 1-1 1h-11a1 1 0 0 1-1-1zM8 11h4",
    "users": "M7.5 9a3 3 0 1 0 0-.01M2.5 16.5c.6-2.6 2.6-4 5-4s4.4 1.4 5 4M13 4.2a3 3 0 0 1 0 5.6M14.5 12.7c1.5.6 2.6 1.9 3 3.8",
    "sync": "M4 8a6 6 0 0 1 10.5-2.5L16 7M16 3.5V7h-3.5M16 12a6 6 0 0 1-10.5 2.5L4 13M4 16.5V13h3.5",
    "key": "M12.5 3.5a4 4 0 1 1-3.2 6.4L4 15.2V17h2.5v-1.5H8V14l1.6-1.6A4 4 0 0 1 12.5 3.5zM13.5 6.5h.01",
    "spark": "M10 2.5v4M10 13.5v4M2.5 10h4M13.5 10h4M5 5l2 2M13 13l2 2M15 5l-2 2M7 13l-2 2",
    "meter": "M3 14a7 7 0 1 1 14 0M10 14l3.5-4.5M3 17h14",
    "gear": "M10 7a3 3 0 1 0 0 6 3 3 0 0 0 0-6zM10 2v2.2M10 15.8V18M2 10h2.2M15.8 10H18M4.3 4.3l1.6 1.6M14.1 14.1l1.6 1.6M4.3 15.7l1.6-1.6M14.1 5.9l1.6-1.6",
    "out": "M8 4H4v12h4M12 6.5 15.5 10 12 13.5M15.5 10H7.5",
    "theme": "M10 3a7 7 0 1 0 0 14zM10 3a7 7 0 0 1 0 14",
    "menu": "M3 6h14M3 10h14M3 14h14",
}


def icon(name, size=18):
    d = _ICONS.get(name, "")
    return (f'<svg class="ic" width="{size}" height="{size}" viewBox="0 0 20 20" '
            f'fill="none" stroke="currentColor" stroke-width="1.5" '
            f'stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
            f'<path d="{d}"/></svg>')


# ------------------------------------------------------------------ shell CSS
SHELL_CSS = """
:root{--side:248px}
body{max-width:none;margin:0;
padding:calc(var(--pad) + 4px) var(--pad) 56px calc(var(--side) + var(--pad) + 8px)}
.mdside{position:fixed;inset:0 auto 0 0;width:var(--side);z-index:60;
display:flex;flex-direction:column;background:var(--rail);color:var(--rail-fg);
border-right:1px solid var(--rail-line);overflow-y:auto;overscroll-behavior:contain;
scrollbar-width:thin}
.mdside a{color:inherit;text-decoration:none}
.mdside a:hover{text-decoration:none}

/* The host plate. */
.plate{margin:12px;padding:14px 14px 12px;border-radius:12px;
background:var(--plate);border:1px solid var(--rail-line);position:relative}
.plate .brand{display:flex;align-items:center;gap:9px}
.plate .mark{width:22px;height:22px;border-radius:6px;flex:0 0 auto;
background:var(--brand);display:grid;place-items:center}
.plate .mark svg{display:block}
.plate .host{font-size:19px;font-weight:600;letter-spacing:-.015em;line-height:1.1;
overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.plate .pv{font-size:12px;color:var(--rail-mut);margin:6px 0 10px}
.leds{display:flex;flex-wrap:wrap;gap:5px}
.led{display:block;width:22px;height:9px;border-radius:2px;
background:var(--rail-line);position:relative}
.led.running{background:var(--ok);box-shadow:0 0 0 1px color-mix(in srgb,var(--ok) 40%,transparent),
0 0 8px color-mix(in srgb,var(--ok) 45%,transparent)}
.led.degraded{background:var(--warn);box-shadow:0 0 8px color-mix(in srgb,var(--warn) 50%,transparent)}
.led.paused,.led.suspended{background:var(--warn)}
.led.stopped{background:transparent;outline:1px solid var(--rail-mut);outline-offset:-1px}
.led:hover{transform:scaleY(1.35)}
.plate .tally{display:flex;justify-content:space-between;margin-top:10px;
font-size:12px;color:var(--rail-mut);font-variant-numeric:tabular-nums}
.plate .tally a{color:var(--warn)}

.mdside nav{padding:4px 10px 10px;flex:1}
.mdside .grp{font-size:12px;font-weight:500;color:var(--rail-mut);
padding:14px 10px 5px}
.mdside nav a{display:flex;align-items:center;gap:10px;min-height:34px;
padding:0 10px;border-radius:7px;font-size:14px;font-weight:500;
color:var(--rail-fg2)}
.mdside nav a .ic{color:var(--rail-mut);flex:0 0 auto}
.mdside nav a:hover{background:var(--rail-hov);color:var(--rail-fg)}
.mdside nav a.on{background:var(--rail-on);color:var(--rail-fg)}
.mdside nav a.on .ic{color:var(--accent)}
.mdside nav a.on::before{content:"";position:absolute;left:0;width:3px;height:18px;
border-radius:0 3px 3px 0;background:var(--accent)}
.mdside nav a{position:relative}
.mdside .me{display:flex;align-items:center;gap:8px;margin:0 12px 12px;padding:10px;
border-top:1px solid var(--rail-line)}
.mdside .me .av{width:30px;height:30px;border-radius:50%;display:grid;place-items:center;
background:var(--rail-on);font-size:13px;font-weight:600;flex:0 0 auto}
.mdside .me .nm{flex:1;min-width:0;line-height:1.2}
.mdside .me .nm b{display:block;font-size:13px;font-weight:600;overflow:hidden;
text-overflow:ellipsis;white-space:nowrap}
.mdside .me .nm span{font-size:12px;color:var(--rail-mut)}
.mdside .me button,.mdside .me a.ib{all:unset;cursor:pointer;width:30px;height:30px;
display:grid;place-items:center;border-radius:7px;color:var(--rail-mut)}
.mdside .me button:hover,.mdside .me a.ib:hover{background:var(--rail-hov);color:var(--rail-fg)}
.mdside :focus-visible,.mbar :focus-visible{outline:2px solid var(--accent);outline-offset:1px}

/* Phones and narrow windows: the rail slides in over the page. */
.mdnav-t{display:none}
.mbar,.scrim{display:none}
@media (max-width:900px){
body{padding:0 var(--pad) 48px}
.mbar{display:flex;align-items:center;gap:10px;position:sticky;top:0;z-index:50;
margin:0 calc(var(--pad)*-1) 16px;padding:8px var(--pad);
background:color-mix(in srgb,var(--bg) 86%,transparent);
-webkit-backdrop-filter:blur(12px);backdrop-filter:blur(12px);
border-bottom:1px solid var(--line)}
.mbar label{cursor:pointer;width:40px;height:40px;display:grid;place-items:center;
border-radius:8px;color:var(--fg)}
.mbar b{font-weight:600;font-size:15px}
.mbar .leds{margin-left:auto;max-width:50%;justify-content:flex-end}
.mbar .led{width:12px;height:8px}
.mbar .led.stopped{outline-color:var(--muted)}
.mdside{transform:translateX(-102%);transition:transform .22s ease;
box-shadow:0 0 40px rgba(0,0,0,.25)}
.mdnav-t:checked~.mdside{transform:none}
.mdnav-t:checked~.scrim{display:block;position:fixed;inset:0;z-index:55;
background:rgba(10,16,24,.45)}}
@media (prefers-reduced-motion:reduce){.mdside{transition:none}.led:hover{transform:none}}
@media print{.mdside,.mbar{display:none}body{padding:0}}
"""

# Sets the theme before first paint, so a dark-mode user never sees a flash.
THEME_JS = """<script>
(function(){var t=localStorage.getItem('md-theme');
if(t==='light'||t==='dark')document.documentElement.dataset.theme=t;
window.mdTheme=function(){var c=document.documentElement.dataset.theme||'auto',
n=c==='auto'?'dark':c==='dark'?'light':'auto';
if(n==='auto'){delete document.documentElement.dataset.theme;localStorage.removeItem('md-theme')}
else{document.documentElement.dataset.theme=n;localStorage.setItem('md-theme',n)}
var b=document.getElementById('mdthemeb');if(b)b.title='Theme: '+n;};})();
</script>"""

_MARK = ('<svg width="14" height="14" viewBox="0 0 20 20" fill="none" stroke="#fff" '
         'stroke-width="2.2" stroke-linecap="round"><path d="M4 4l12 12M16 4L4 16"/></svg>')


def _items(admin, has_addons):
    """(group, [(href, label, icon)]) in display order."""
    out = [("", [("/home", "Home", "home"),
                 ("/", "Overview", "pulse"),
                 ("/catalog", "Library", "film"),
                 ("/files", "Files", "folder")]
            + ([("/addons", "Dashboards", "panels")] if has_addons else []))]
    infra = [("/topology", "Topology", "graph"), ("/fleet", "Fleet", "fleet")]
    if admin:
        infra = [("/proxmox", "Proxmox", "server")] + infra + [
            ("/tunnel", "Routing", "route"), ("/tmux", "Terminal", "term")]
    out.append(("Infrastructure", infra))
    if admin:
        out.append(("Administration", [
            ("/appstore", "App store", "store"),
            ("/users", "Users", "users"),
            ("/usersync", "User sync", "sync"),
            ("/credentials", "Credentials", "key"),
            ("/claude", "Claude", "spark"),
            ("/usage", "Usage", "meter"),
            ("/settings", "Settings", "gear"),
        ]))
    return out


def sidebar(active, user=None, admin=False, has_addons=False):
    host, sub, guests, issues = plate()
    esc = html.escape

    def leds(cls="leds"):
        out = [f'<div class="{cls}" role="list" aria-label="Guests">']
        for vmid, name, kind, state in guests:
            tip = esc(f"{vmid} {name} - {state}")
            tag = "a" if admin else "span"
            href = f' href="/proxmox#g{esc(vmid)}"' if admin else ""
            out.append(f'<{tag} role="listitem" class="led {esc(state)}"{href} '
                       f'title="{tip}" aria-label="{tip}"></{tag}>')
        return "".join(out) + "</div>"

    running = sum(1 for g in guests if g[3] in ("running", "degraded"))
    p = [f"<style>{SHELL_CSS}</style>", THEME_JS,
         '<input type="checkbox" id="mdnav-t" class="mdnav-t" aria-hidden="true">',
         '<header class="mbar"><label for="mdnav-t" aria-label="Open menu">'
         + icon("menu", 22) + f'</label><b>{esc(host)}</b>' + leds() + '</header>',
         '<label class="scrim" for="mdnav-t" aria-hidden="true"></label>',
         '<aside class="mdside" aria-label="Main navigation">',
         '<div class="plate"><a class="brand" href="/home">'
         f'<span class="mark">{_MARK}</span>'
         f'<span class="host">{esc(host)}</span></a>'
         f'<div class="pv">{esc(sub or "Proxmox VE")}</div>', leds(),
         f'<div class="tally"><span>{running} of {len(guests)} guests up</span>']
    if issues and admin:
        p.append(f'<a href="/home">{issues} issue{"s" if issues != 1 else ""}</a>')
    elif issues:
        p.append(f'<span>{issues} issue{"s" if issues != 1 else ""}</span>')
    p.append('</div></div><nav>')
    for group, links in _items(admin, has_addons):
        if group:
            p.append(f'<div class="grp">{esc(group)}</div>')
        for href, label, ic in links:
            on = href == active
            p.append(f'<a href="{href}"{" class=on aria-current=page" if on else ""}>'
                     f'{icon(ic)}<span>{esc(label)}</span></a>')
    p.append('</nav>')
    name = user or ""
    p.append('<div class="me">'
             f'<span class="av" aria-hidden="true">{esc((name[:1] or "?").upper())}</span>'
             f'<span class="nm"><b>{esc(name)}</b>'
             f'<span>{"Administrator" if admin else "Member"}</span></span>'
             '<button type="button" id="mdthemeb" title="Theme" aria-label="Switch theme" '
             f'onclick="mdTheme()">{icon("theme")}</button>'
             f'<a class="ib" href="/logout" title="Sign out" aria-label="Sign out">{icon("out")}</a>'
             '</div></aside>')
    return "".join(p)


# ------------------------------------------------------------------ assets

def handle_get(h, path, qs):
    """/assets/font/plex-<weight>.woff2 - public, cacheable, no session."""
    if not path.startswith("/assets/font/"):
        return False
    name = path.rsplit("/", 1)[-1]
    weight = {"plex-400.woff2": 400, "plex-500.woff2": 500,
              "plex-600.woff2": 600}.get(name)
    if not weight:
        h.send_body("not found", 404, "text/plain")
        return True
    data = base64.b64decode("".join(mdash_fontdata.PLEX[weight]))
    h.send_body(data, 200, "font/woff2",
                [("Cache-Control", "public, max-age=2592000, immutable")])
    return True
