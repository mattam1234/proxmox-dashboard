"""/home - where everyone lands. The member layer of the dashboard.

A member wants three things from this box: open an app, see what is
downloading, see what is new. An admin wants the same, plus what needs
attention. Everything comes from detection (site.json, topology.json) and the
APIs the dashboard already serves, so nothing here names a service.

Which apps a member sees is decided by the app's *role* from the portable APPS
table (a media server is for everyone, an indexer is not), plus a public
hostname to reach it by. Admins see every detected service; one without a
public hostname links to its internal address. An override list in
/etc/media-dashboard/home.json ({"everyone": ["Name", ...], "hide": [...]})
covers the apps the role guess gets wrong.

Wired in with handle_get() in do_GET and the "/home" entry in mdash_ui.
"""

import html
import json
import os
import sys

import mdash_site as site

OVERRIDES = "/etc/media-dashboard/home.json"

# Roles from mdash_site.APPS that a household member has a reason to open.
EVERYONE_ROLES = {"media server", "requests", "photos", "game library",
                  "rom library", "iptv", "audiobooks", "books", "music",
                  "documents", "recipes", "quests"}


def _main_attr(name, default=None):
    return getattr(sys.modules.get("__main__"), name, default)


def _overrides():
    try:
        with open(OVERRIDES) as f:
            d = json.load(f)
        return ({str(x).lower() for x in d.get("everyone") or []},
                {str(x).lower() for x in d.get("hide") or []})
    except (OSError, ValueError, AttributeError):
        return set(), set()


def apps(admin):
    """[{name, role, icon, href, public, everyone}] for this viewer."""
    extra, hide = _overrides()
    seen, out = set(), []
    for s in site.services_list():
        name = s.get("name") or ""
        key = name.lower()
        if not name or key in hide:
            continue
        href = f"https://{s['host']}" if s.get("host") else (s.get("url") or "")
        if not href:
            continue
        everyone = bool(s.get("host")) and (
            (s.get("role") or "") in EVERYONE_ROLES or key in extra)
        if not (everyone or admin):
            continue
        # One card per destination: two detections of one app (a native unit
        # and its docker twin) must not show twice.
        if href in seen:
            continue
        seen.add(href)
        out.append({"name": name, "role": s.get("role") or "",
                    "icon": s.get("icon") or name, "href": href,
                    "public": bool(s.get("host")), "everyone": everyone})
    out.sort(key=lambda a: (not a["everyone"], a["name"].lower()))
    return out


def _jellyfin_base():
    jf = site.find("Jellyfin") or {}
    return f"https://{jf['host']}" if jf.get("host") else jf.get("url") or ""


def handle_get(h, path, qs):
    if path not in ("/home", "/api/home"):
        return False
    admin = h.is_admin()
    if path == "/api/home":
        h.send_body(json.dumps({"apps": apps(admin)}), 200, "application/json")
        return True
    user = h.current_user() or ""
    topo = {}
    try:
        import mdash_ui
        topo = mdash_ui.topology()
    except Exception:
        pass
    issues = (topo.get("issues") or []) if admin else []
    updates = (topo.get("updates") or []) if admin else []
    data = {"apps": apps(admin), "admin": admin, "jf": _jellyfin_base(),
            "issues": issues[:12], "updates": len(updates)}
    nav = _main_attr("nav")
    page = PAGE.replace("__CSS__", _main_attr("CSS", "") + CSS)
    page = page.replace("__NAV__", nav("/home", user, admin) if nav else "")
    page = page.replace("__USER__", html.escape(user))
    page = page.replace("__DATA__", json.dumps(data).replace("</", "<\\/"))
    page = page.replace("__JS__", JS)
    h.send_body(page)
    return True


CSS = """
.hello{display:flex;align-items:flex-end;justify-content:space-between;gap:16px;
flex-wrap:wrap;margin:6px 0 24px}
.hello h1{font-size:clamp(26px,3.4vw,34px)}
.hello .sub{margin:0}
.hs{margin:0 0 28px}
.hs>h2{font-size:16px;font-weight:600;margin:0 0 12px;display:flex;align-items:baseline;gap:10px}
.hs>h2 a{font-size:14px;font-weight:500;margin-left:auto}
.apps{display:grid;grid-template-columns:repeat(auto-fill,minmax(min(200px,100%),1fr));gap:10px}
.app{display:flex;align-items:center;gap:12px;padding:12px 14px;border-radius:var(--r);
background:var(--card);border:1px solid var(--line);color:var(--fg);min-width:0}
.app:hover{text-decoration:none;border-color:var(--accent)}
.app img,.app .ph{width:36px;height:36px;flex:0 0 auto;border-radius:8px;object-fit:contain}
.app .ph{background:var(--sunk);display:grid;place-items:center;font-weight:600;color:var(--muted)}
.app b{display:block;font-weight:600;font-size:15px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.app small{display:block;font-size:13px;color:var(--muted);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.app.int small::after{content:" (LAN only)"}
.shelf{display:grid;grid-auto-flow:column;grid-auto-columns:minmax(128px,148px);gap:12px;
overflow-x:auto;padding-bottom:8px;scroll-snap-type:x proximity;scrollbar-width:thin}
.shelf a{scroll-snap-align:start;color:var(--fg);min-width:0}
.shelf a:hover{text-decoration:none}
.shelf .po{aspect-ratio:2/3;border-radius:8px;background:var(--sunk) center/cover no-repeat;
border:1px solid var(--line)}
.shelf b{display:block;font-size:13px;font-weight:500;margin-top:7px;overflow:hidden;
text-overflow:ellipsis;white-space:nowrap}
.shelf small{color:var(--muted);font-size:12px}
.dl{background:var(--card);border:1px solid var(--line);border-radius:var(--r)}
.dlr{display:grid;grid-template-columns:1fr 160px 110px;gap:14px;align-items:center;
padding:10px 14px;border-bottom:1px solid var(--line);font-size:14px}
.dlr:last-child{border-bottom:0}
.dlr .n{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.dlr .r{text-align:right;color:var(--muted);font-variant-numeric:tabular-nums;font-size:13px}
@media (max-width:620px){.dlr{grid-template-columns:1fr 90px}.dlr .r{display:none}}
.att{background:var(--card);border:1px solid var(--line);border-radius:var(--r)}
.att div{display:flex;gap:10px;padding:10px 14px;border-bottom:1px solid var(--line);font-size:14px}
.att div:last-child{border-bottom:0}
.att i{width:8px;height:8px;border-radius:50%;margin-top:7px;flex:0 0 auto;background:var(--warn)}
.att i.bad{background:var(--bad)}
.quiet{color:var(--muted);font-size:14px;padding:14px;background:var(--card);
border:1px dashed var(--line);border-radius:var(--r)}
"""

PAGE = """<!doctype html><html><head><meta charset="utf-8"><title>Home</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>__CSS__</style></head><body>
__NAV__
<div class="hello"><div><h1 id="hi">Hello, __USER__</h1>
<div class="sub" id="summary"></div></div></div>
<section class="hs" id="s-att" hidden><h2>Needs attention<a href="/">Overview</a></h2><div class="att" id="att"></div></section>
<section class="hs"><h2>Apps</h2><div class="apps" id="apps"></div></section>
<section class="hs" id="s-new" hidden><h2>Recently added<a href="/catalog">Library</a></h2><div class="shelf" id="new"></div></section>
<section class="hs"><h2>Downloading</h2><div id="dls"><div class="quiet">Checking the download client&hellip;</div></div></section>
<script>const D=__DATA__;</script>
<script>__JS__</script>
</body></html>"""

JS = r"""
const $=s=>document.querySelector(s);
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
(function(){const h=new Date().getHours();const g=h<6?'Good night':h<12?'Good morning':h<18?'Good afternoon':'Good evening';
  $('#hi').textContent=g+', '+$('#hi').textContent.replace(/^Hello, /,'');})();
const role=r=>r?r.replace(/\b(iptv|rom|tv)\b/gi,m=>m.toUpperCase()).replace(/^./,c=>c.toUpperCase()):'Service';
$('#apps').innerHTML=D.apps.map(a=>'<a class="app'+(a.public?'':' int')+'" href="'+esc(a.href)+'" target="_blank" rel="noopener">'
  +'<img alt="" src="/api/svcicon?name='+encodeURIComponent(a.icon)+'" onerror="this.outerHTML=\'<span class=ph>'+esc(a.name[0])+'</span>\'">'
  +'<span style="min-width:0"><b>'+esc(a.name)+'</b><small>'+esc(role(a.role))+'</small></span></a>').join('')
  ||'<div class="quiet">No apps are published yet. An admin can publish one on the Routing page.</div>';
if(D.admin){
  const n=D.issues.length;
  $('#summary').textContent=(n?n+(n>1?' things need':' thing needs')+' attention':'Everything is running')+(D.updates?', '+D.updates+' update'+(D.updates>1?'s':'')+' available':'')+'.';
  if(n){$('#s-att').hidden=false;$('#att').innerHTML=D.issues.map(i=>{const t=typeof i==='string'?i:(i.text||i.msg||i.title||JSON.stringify(i));const lv=(i&&i.level)||(i&&i.status)||'warn';return '<div><i class="'+esc(lv)+'"></i><span>'+esc(t)+'</span></div>'}).join('')}
}else $('#summary').textContent='Pick up where you left off, or see what is new.';
(async()=>{try{const r=await fetch('/api/catalog?kind=movies&sort=added&limit=14',{cache:'no-store'});const d=await r.json();
  if(!d.items||!d.items.length)return;$('#s-new').hidden=false;
  const link=id=>D.jf?D.jf+'/web/#/details?id='+id+(d.server?'&serverId='+d.server:''):'/catalog';
  $('#new').innerHTML=d.items.map(i=>'<a href="'+esc(link(i.id))+'" target="_blank" rel="noopener"><div class="po" style="background-image:url(/api/poster?id='+encodeURIComponent(i.id)+')"></div><b>'+esc(i.name)+'</b><small>'+esc(i.year)+(i.runtime?', '+i.runtime+' min':'')+'</small></a>').join('');
}catch(e){}})();
async function dls(){try{const r=await fetch('/api/downloads',{cache:'no-store'});const d=await r.json();
  const it=(d.items||[]).filter(x=>x.progress<100);
  const el=$('#dls');if(d.error){if(D.admin)el.innerHTML='<div class="quiet">The dashboard cannot sign in to qBittorrent. Store its login on <a href="/credentials">Credentials</a> to see downloads here.</div>';else el.closest("section").hidden=true;return}
  if(!it.length){el.innerHTML='<div class="quiet">Nothing is downloading.</div>';return}
  el.innerHTML='<div class="dl">'+it.slice(0,12).map(x=>{const p=Math.round(x.progress||0);
    return '<div class="dlr"><span class="n" title="'+esc(x.name)+'">'+esc(x.name)+'</span><div class="bar" style="margin:0"><i style="width:'+p+'%"></i></div><span class="r">'+p+'%'+(x.eta&&x.eta!=='—'?', '+esc(x.eta)+' left':'')+'</span></div>'}).join('')+'</div>';
}catch(e){}}
dls();setInterval(()=>{if(document.visibilityState==='visible')dls()},10000);
"""
