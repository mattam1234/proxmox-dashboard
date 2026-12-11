"""/proxmox - the hypervisor itself: nodes, guests, storage, tasks, backups.

Admin only. Reads go through the runner's pve.get / pve.many queries (the web
service cannot run pvesh, see the runner's header); writes are spooled jobs
(pve.guest, pve.snapshot, pve.backup) that the runner validates again against
what the cluster says exists. Nothing here knows a node name, a guest id or a
storage name in advance - a single node, a cluster, LXC-only or VM-only hosts
all render from what /cluster/resources reports.

Wired into the web script with:
    mdash_pve.handle_get(self, path, qs)   in do_GET
    mdash_pve.handle_post(self, path)      in do_POST
    ("/proxmox", ...)                      in mdash_ui._items (admin)
"""

import json
import re
import sys
import threading
import time
from urllib.parse import parse_qs

import mdash_packages

NODE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,62}$")
STORE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,64}$")
UPID_RE = re.compile(r"^UPID:[A-Za-z0-9:._@!-]{10,160}$")
SNAP_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{1,39}$")
TTL = 6                       # seconds a read is shared between open tabs

_cache = {}
_lock = threading.Lock()


def _main_attr(name, default=None):
    return getattr(sys.modules.get("__main__"), name, default)


def _many(calls, key=None, ttl=TTL):
    """pve.many through the runner, shared for a few seconds between tabs."""
    key = key or json.dumps(calls, sort_keys=True)
    now = time.time()
    with _lock:
        hit = _cache.get(key)
        if hit and now - hit[0] < ttl:
            return hit[1], None
    data, err = mdash_packages.ask("pve.many", {"calls": calls}, timeout=50)
    if err:
        return None, err
    with _lock:
        if len(_cache) > 200:
            _cache.clear()
        _cache[key] = (now, data)
    return data, None


def _drop():
    with _lock:
        _cache.clear()


def _val(res, key, default=None):
    r = (res or {}).get(key) or {}
    return r.get("data", default) if r.get("ok") else default


def _err(res, key):
    r = (res or {}).get(key) or {}
    return None if r.get("ok") else r.get("error")


def _json(h, obj, code=200):
    h.send_body(json.dumps(obj), code, "application/json")
    return True


def _arg(qs, k):
    return (parse_qs(qs).get(k) or [""])[0]


# ------------------------------------------------------------------ reads

def overview():
    res, err = _many({
        "res": {"path": "/cluster/resources"},
        "tasks": {"path": "/cluster/tasks"},
        "ver": {"path": "/version"},
        "cl": {"path": "/cluster/status"},
    }, key="overview")
    if err:
        return {"error": err}
    resources = _val(res, "res", []) or []
    warns = {}
    try:
        warns = {str(k): v for k, v in (_main_attr("ct_warns", lambda: {})() or {}).items()}
    except Exception:
        pass
    cluster = None
    for c in _val(res, "cl", []) or []:
        if c.get("type") == "cluster":
            cluster = {"name": c.get("name"), "quorate": c.get("quorate"),
                       "nodes": c.get("nodes")}
    tasks = sorted(_val(res, "tasks", []) or [],
                   key=lambda t: -(t.get("starttime") or 0))[:60]
    return {
        "nodes": [r for r in resources if r.get("type") == "node"],
        "guests": [r for r in resources if r.get("type") in ("lxc", "qemu")],
        "storage": [r for r in resources if r.get("type") == "storage"],
        "pools": [r for r in resources if r.get("type") == "pool"],
        "tasks": tasks,
        "version": _val(res, "ver", {}) or {},
        "cluster": cluster,
        "warns": warns,
        "error": _err(res, "res"),
        "at": int(time.time()),
    }


def node_detail(node, timeframe):
    res, err = _many({
        "status": {"path": f"/nodes/{node}/status"},
        "rrd": {"path": f"/nodes/{node}/rrddata",
                "args": {"timeframe": timeframe, "cf": "AVERAGE"}},
    })
    if err:
        return {"error": err}
    return {"status": _val(res, "status", {}), "rrd": _val(res, "rrd", []),
            "error": _err(res, "status")}


def guest_detail(node, gtype, vmid, timeframe):
    base = f"/nodes/{node}/{gtype}/{vmid}"
    res, err = _many({
        "config": {"path": base + "/config"},
        "snap": {"path": base + "/snapshot"},
        "cur": {"path": base + "/status/current"},
        "rrd": {"path": base + "/rrddata",
                "args": {"timeframe": timeframe, "cf": "AVERAGE"}},
        "stores": {"path": f"/nodes/{node}/storage", "args": {"content": "backup"}},
    })
    if err:
        return {"error": err}
    snaps = [s for s in (_val(res, "snap", []) or []) if s.get("name") != "current"]
    snaps.sort(key=lambda s: s.get("snaptime") or 0, reverse=True)
    return {"config": _val(res, "config", {}), "snapshots": snaps,
            "current": _val(res, "cur", {}), "rrd": _val(res, "rrd", []),
            "backup_stores": [s.get("storage") for s in (_val(res, "stores", []) or [])
                              if s.get("active")],
            "error": _err(res, "config")}


def backups(node):
    first, err = _many({"stores": {"path": f"/nodes/{node}/storage",
                                   "args": {"content": "backup"}}})
    if err:
        return {"error": err}
    stores = [s for s in (_val(first, "stores", []) or []) if s.get("active")][:10]
    if not stores:
        return {"stores": [], "items": []}
    res, err = _many({f"s{i}": {"path": f"/nodes/{node}/storage/{s['storage']}/content",
                                "args": {"content": "backup"}}
                      for i, s in enumerate(stores)})
    if err:
        return {"error": err}
    items = []
    for i, s in enumerate(stores):
        for it in _val(res, f"s{i}", []) or []:
            it["storage"] = s["storage"]
            items.append(it)
    items.sort(key=lambda b: b.get("ctime") or 0, reverse=True)
    return {"stores": stores, "items": items[:400]}


def task_log(node, upid):
    res, err = _many({"log": {"path": f"/nodes/{node}/tasks/{upid}/log",
                              "args": {"limit": "1000"}},
                      "st": {"path": f"/nodes/{node}/tasks/{upid}/status"}}, ttl=2)
    if err:
        return {"error": err}
    return {"log": "\n".join(str(l.get("t", "")) for l in (_val(res, "log", []) or [])),
            "status": _val(res, "st", {}), "error": _err(res, "log")}


# ------------------------------------------------------------------ routes

def handle_get(h, path, qs):
    if path != "/proxmox" and not path.startswith("/api/pve/"):
        return False
    if not h.is_admin():
        if path.startswith("/api/"):
            return _json(h, {"error": "admins only"}, 403)
        h.send_body("<h1>403</h1><p>Admins only.</p>", 403)
        return True

    if path == "/proxmox":
        nav = _main_attr("nav")
        page = PAGE.replace("__CSS__", _main_attr("CSS", "") + CSS)
        page = page.replace("__NAV__", nav("/proxmox", h.current_user(), True) if nav else "")
        h.send_body(page.replace("__JS__", JS))
        return True

    tf = _arg(qs, "tf") or "hour"
    if tf not in ("hour", "day", "week", "month"):
        tf = "hour"
    if path == "/api/pve/overview":
        return _json(h, overview())
    node = _arg(qs, "node")
    if not NODE_RE.match(node):
        return _json(h, {"error": "bad node"}, 400)
    if path == "/api/pve/node":
        return _json(h, node_detail(node, tf))
    if path == "/api/pve/guest":
        gtype, vmid = _arg(qs, "type"), _arg(qs, "vmid")
        if gtype not in ("lxc", "qemu") or not vmid.isdigit():
            return _json(h, {"error": "bad guest"}, 400)
        return _json(h, guest_detail(node, gtype, int(vmid), tf))
    if path == "/api/pve/backups":
        return _json(h, backups(node))
    if path == "/api/pve/tasklog":
        upid = _arg(qs, "upid")
        if not UPID_RE.match(upid):
            return _json(h, {"error": "bad task id"}, 400)
        return _json(h, task_log(node, upid))
    return _json(h, {"error": "not found"}, 404)


def handle_post(h, path):
    if path != "/api/pve/action":
        return False
    if not h.is_admin():
        return _json(h, {"error": "admins only"}, 403)
    n = int(h.headers.get("Content-Length") or 0)
    if n > 4096:
        return _json(h, {"error": "too large"}, 413)
    try:
        body = json.loads(h.rfile.read(n) or b"{}")
    except ValueError:
        return _json(h, {"error": "bad json"}, 400)
    kind = body.get("kind")
    gtype = body.get("type")
    try:
        vmid = int(body.get("vmid"))
    except (TypeError, ValueError):
        return _json(h, {"error": "bad guest id"}, 400)
    if gtype not in ("lxc", "qemu"):
        return _json(h, {"error": "bad guest type"}, 400)
    params = {"type": gtype, "vmid": vmid}
    if kind == "guest":
        op = str(body.get("op") or "")
        if op not in ("start", "shutdown", "reboot", "stop", "suspend", "resume", "reset"):
            return _json(h, {"error": "bad operation"}, 400)
        params["op"] = op
        label = f"{op} {gtype} {vmid}"
    elif kind == "snapshot":
        op, name = str(body.get("op") or ""), str(body.get("name") or "")
        if op not in ("create", "rollback", "delete") or not SNAP_RE.match(name):
            return _json(h, {"error": "snapshot names are 2-40 letters, digits, - "
                                      "or _, starting with a letter"}, 400)
        params.update(op=op, name=name,
                      description=str(body.get("description") or "")[:200],
                      vmstate=bool(body.get("vmstate")))
        label = f"snapshot {op} {name} on {vmid}"
    elif kind == "backup":
        store = str(body.get("storage") or "")
        mode = str(body.get("mode") or "snapshot")
        if not STORE_RE.match(store) or mode not in ("snapshot", "suspend", "stop"):
            return _json(h, {"error": "pick a backup storage and mode"}, 400)
        params.update(storage=store, mode=mode, notes=str(body.get("notes") or "")[:80])
        label = f"backup {vmid} to {store}"
    else:
        return _json(h, {"error": "unknown action"}, 400)
    enqueue, audit = _main_attr("enqueue"), _main_attr("audit")
    user = h.current_user()
    jid = enqueue(f"pve.{kind}", params, user)
    if audit:
        audit(user, f"PVE {label} job={jid}")
    _drop()
    return _json(h, {"job": jid, "message": label})


# ------------------------------------------------------------------ page

CSS = """
.pvh{display:flex;align-items:flex-end;gap:16px;flex-wrap:wrap;margin-bottom:18px}
.pvh .t{flex:1;min-width:240px}
.pvh .sub{margin:0}
.seg{display:inline-flex;padding:3px;border-radius:9px;background:var(--sunk);gap:2px}
.seg button{all:unset;cursor:pointer;padding:6px 13px;border-radius:7px;font-size:14px;
font-weight:500;color:var(--muted)}
.seg button[aria-selected=true]{background:var(--card);color:var(--fg);
box-shadow:0 1px 2px rgba(0,0,0,.08)}
.seg button:focus-visible{outline:2px solid var(--accent)}
.nodes{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(420px,100%),1fr));
gap:var(--gap);margin-bottom:22px}
.node{background:var(--card);border:1px solid var(--line);border-radius:var(--r);padding:16px 18px}
.node .hd{display:flex;align-items:baseline;gap:10px;margin-bottom:12px}
.node .hd b{font-size:17px;font-weight:600}
.node .hd span{color:var(--muted);font-size:13px}
.node .hd .pill{margin-left:auto}
.meters{display:grid;grid-template-columns:repeat(4,1fr);gap:14px}
@media (max-width:620px){.meters{grid-template-columns:repeat(2,1fr)}}
.meter .l{font-size:13px;color:var(--muted)}
.meter .v{font-size:20px;font-weight:600;letter-spacing:-.01em;font-variant-numeric:tabular-nums}
.meter .v small{font-size:12px;font-weight:400;color:var(--muted);margin-left:3px}
.spark{display:block;width:100%;height:56px;margin-top:12px}
.spark .a{fill:color-mix(in srgb,var(--accent) 12%,transparent)}
.spark .l{fill:none;stroke:var(--accent);stroke-width:1.5;vector-effect:non-scaling-stroke}
.spark .m{fill:none;stroke:var(--ok);stroke-width:1.5;vector-effect:non-scaling-stroke;stroke-dasharray:3 3}
.legend{display:flex;gap:14px;font-size:12px;color:var(--muted);margin-top:4px}
.legend i{display:inline-block;width:12px;height:2px;vertical-align:middle;margin-right:5px;background:var(--accent)}
.legend i.m{background:var(--ok)}
.tools{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:10px}
.tools input,.tools select{padding:7px 10px;border:1px solid var(--line);border-radius:7px;
background:var(--card);color:var(--fg);font:inherit;font-size:14px}
.tools .sp{flex:1}
.gt td{vertical-align:middle}
.gt tr.g{cursor:pointer}
.gt .id{font-variant-numeric:tabular-nums;color:var(--muted)}
@media (min-width:761px){.gt .id{width:1%}}
@media (max-width:760px){
.gt tr.g{display:grid!important;grid-template-columns:auto 1fr;column-gap:10px;padding:12px 14px}
.gt tr.g td{grid-column:1/-1}
.gt tr.g td.id{grid-column:1;display:flex!important;align-items:center;margin:0}
.gt tr.g td.id::before{display:none}
.gt tr.g td.nm{grid-column:2;margin:0}
.gt .mini{min-width:0;flex:1;max-width:60%}}
.gt .nm b{font-weight:600}
.gt .nm small{display:block;color:var(--muted);font-size:12px}
.st{display:inline-block;width:9px;height:9px;border-radius:2px;margin-right:8px;vertical-align:1px;
background:var(--muted)}
.st.running{background:var(--ok)} .st.paused,.st.suspended{background:var(--warn)}
.st.stopped{background:transparent;outline:1px solid var(--muted);outline-offset:-1px}
.mini{display:flex;align-items:center;gap:8px;min-width:130px}
.mini .bar{flex:1;margin:0}
.mini span{font-size:13px;min-width:70px;text-align:right;color:var(--muted)}
.tag{display:inline-block;font-size:12px;padding:0 7px;border-radius:5px;margin-right:4px;
background:var(--sunk);color:var(--muted)}
.kind{font-size:12px;padding:1px 7px;border-radius:5px;border:1px solid var(--line);color:var(--muted)}
.btn{display:inline-flex;align-items:center;gap:6px;padding:6px 12px;border-radius:7px;
border:1px solid var(--line);background:var(--card);color:var(--fg);font:inherit;
font-size:14px;font-weight:500;cursor:pointer;text-decoration:none;white-space:nowrap}
.btn:hover{border-color:var(--accent);text-decoration:none}
.btn.pri{background:var(--accent);border-color:var(--accent);color:#fff}
.btn.danger{color:var(--bad)}
.btn.danger.solid{background:var(--bad);border-color:var(--bad);color:#fff}
.btn:disabled{opacity:.5;cursor:not-allowed}
.acts{display:flex;gap:6px;flex-wrap:wrap}
.stores{display:grid;grid-template-columns:repeat(auto-fill,minmax(min(300px,100%),1fr));gap:var(--gap)}
.store{background:var(--card);border:1px solid var(--line);border-radius:var(--r);padding:14px 16px}
.store .hd{display:flex;justify-content:space-between;gap:8px;align-items:baseline}
.store .hd b{font-weight:600}
.store .meta{font-size:13px;color:var(--muted);margin:2px 0 10px}
.store .num{display:flex;justify-content:space-between;font-size:13px;margin-top:6px;
font-variant-numeric:tabular-nums}
.empty{padding:28px;text-align:center;color:var(--muted)}
.err{padding:10px 14px;border-radius:var(--r);margin-bottom:14px;font-size:14px;
background:color-mix(in srgb,var(--bad) 10%,var(--card));border:1px solid color-mix(in srgb,var(--bad) 35%,transparent)}
/* Guest drawer */
.drawer{position:fixed;inset:0 0 0 auto;width:min(560px,100%);z-index:70;background:var(--card);
border-left:1px solid var(--line);box-shadow:-20px 0 50px rgba(10,16,24,.18);
display:flex;flex-direction:column;transform:translateX(100%);visibility:hidden;
transition:transform .2s ease,visibility 0s .2s}
.drawer.open{transform:none;visibility:visible;transition:transform .2s ease}
.drawer .dh{padding:18px 20px 14px;border-bottom:1px solid var(--line)}
.drawer .dh .x{float:right}
.drawer .dh h2{margin:0;font-size:20px;font-weight:600;letter-spacing:-.01em}
.drawer .dh .m{color:var(--muted);font-size:13px;margin-top:2px}
.drawer .db{padding:16px 20px 40px;overflow-y:auto;flex:1}
.drawer h3{font-size:14px;font-weight:600;margin:22px 0 8px}
.cfg{display:grid;grid-template-columns:max-content 1fr;gap:4px 16px;font-size:13px}
.cfg dt{color:var(--muted)} .cfg dd{margin:0;overflow-wrap:anywhere;font-variant-numeric:tabular-nums}
.snaps{border:1px solid var(--line);border-radius:8px}
.snap{display:flex;gap:10px;align-items:center;padding:9px 12px;border-bottom:1px solid var(--line)}
.snap:last-child{border-bottom:0}
.snap .n{flex:1;min-width:0}
.snap .n b{font-weight:600;font-size:14px}
.snap .n small{display:block;color:var(--muted);font-size:12px}
.row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
.row input,.row select{padding:7px 10px;border:1px solid var(--line);border-radius:7px;
background:var(--bg);color:var(--fg);font:inherit;font-size:14px;min-width:0}
.row input{flex:1}
.veil{position:fixed;inset:0;z-index:65;background:rgba(10,16,24,.35);display:none}
.veil.open{display:block}
dialog{border:1px solid var(--line);border-radius:12px;background:var(--card);color:var(--fg);
padding:20px;width:min(440px,calc(100% - 32px));box-shadow:0 30px 60px rgba(10,16,24,.3)}
dialog::backdrop{background:rgba(10,16,24,.45)}
dialog h3{margin:0 0 6px;font-size:17px;font-weight:600}
dialog p{margin:0 0 16px;color:var(--muted);font-size:14px}
dialog .w{padding:8px 12px;border-radius:8px;margin-bottom:14px;font-size:13px;
background:color-mix(in srgb,var(--warn) 12%,transparent);color:var(--fg)}
dialog .acts{justify-content:flex-end}
.toast{position:fixed;right:20px;bottom:20px;z-index:90;max-width:min(420px,calc(100% - 40px));
background:var(--fg);color:var(--bg);padding:11px 15px;border-radius:9px;font-size:14px;
box-shadow:0 12px 30px rgba(0,0,0,.25);display:none}
.toast.on{display:block}
.toast a{color:inherit;text-decoration:underline}
pre.log{background:var(--sunk);border-radius:8px;padding:12px;font-size:12px;max-height:50vh;
overflow:auto;white-space:pre-wrap;margin:0}
.tk td{font-size:13px}
.dk.warn{color:var(--warn);font-weight:600}.dk.bad{color:var(--bad);font-weight:600}
.ago{color:var(--muted);font-size:13px}
@media (prefers-reduced-motion:reduce){.drawer{transition:none}}
"""

PAGE = """<!doctype html><html><head><meta charset="utf-8"><title>Proxmox</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>__CSS__</style></head><body>
__NAV__
<div class="pvh"><div class="t"><h1>Proxmox</h1>
<div class="sub" id="sub">Reading the cluster&hellip;</div></div>
<div class="seg" role="tablist" id="tabs">
<button role="tab" data-t="guests" aria-selected="true">Guests</button>
<button role="tab" data-t="storage" aria-selected="false">Storage</button>
<button role="tab" data-t="backups" aria-selected="false">Backups</button>
<button role="tab" data-t="tasks" aria-selected="false">Tasks</button>
</div></div>
<div id="err"></div>
<div class="nodes" id="nodes"></div>
<section id="v-guests"></section>
<section id="v-storage" hidden></section>
<section id="v-backups" hidden></section>
<section id="v-tasks" hidden></section>
<div class="veil" id="veil"></div>
<aside class="drawer" id="drawer" aria-hidden="true"></aside>
<dialog id="dlg"></dialog>
<div class="toast" id="toast" role="status"></div>
<script>__JS__</script>
</body></html>"""

JS = r"""
const $=s=>document.querySelector(s);
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const B=n=>{n=+n||0;const u=['B','KiB','MiB','GiB','TiB','PiB'];let i=0;while(n>=1024&&i<u.length-1){n/=1024;i++}return (i?n.toFixed(n<10?1:0):n)+' '+u[i]};
const pct=(a,b)=>b?Math.round(100*a/b):0;
const lvl=p=>p>=90?'bad':p>=75?'warn':'';
const up=s=>{s=+s||0;if(!s)return '';const d=Math.floor(s/86400),h=Math.floor(s%86400/3600),m=Math.floor(s%3600/60);return d?d+'d '+h+'h':h?h+'h '+m+'m':m+'m'};
const ago=t=>{const s=Date.now()/1000-t;return s<60?'just now':s<3600?Math.floor(s/60)+' min ago':s<86400?Math.floor(s/3600)+' h ago':Math.floor(s/86400)+' d ago'};
const when=t=>new Date(t*1000).toLocaleString([], {dateStyle:'medium',timeStyle:'short'});
async function J(u,o){const r=await fetch(u,Object.assign({cache:'no-store'},o||{}));return r.json()}
let O=null,TAB=location.hash.startsWith('#t-')?location.hash.slice(3):'guests',Q='',CUR=null;

function toast(msg,job){const t=$('#toast');t.innerHTML=esc(msg)+(job?' &middot; <a href="#" data-job="'+esc(job)+'">view log</a>':'');t.classList.add('on');clearTimeout(t._h);t._h=setTimeout(()=>t.classList.remove('on'),7000)}
$('#toast').addEventListener('click',e=>{const a=e.target.closest('[data-job]');if(a){e.preventDefault();jobLog(a.dataset.job)}});

function spark(rows,keyA,keyB,maxB){
  rows=(rows||[]).filter(r=>r[keyA]!=null);if(rows.length<2)return '';
  const W=400,H=56,n=rows.length,x=i=>(i/(n-1)*W).toFixed(1);
  const ya=v=>(H-2-(Math.min(1,v)*(H-4))).toFixed(1);
  let la='',lb='';rows.forEach((r,i)=>{la+=(i?'L':'M')+x(i)+' '+ya(r[keyA]);if(keyB&&r[keyB]!=null&&r[maxB])lb+=(lb?'L':'M')+x(i)+' '+ya(r[keyB]/r[maxB])});
  return '<svg class="spark" viewBox="0 0 '+W+' '+H+'" preserveAspectRatio="none" role="img" aria-label="Last hour"><path class="a" d="'+la+'L'+W+' '+H+'L0 '+H+'Z"/><path class="l" d="'+la+'"/>'+(lb?'<path class="m" d="'+lb+'"/>':'')+'</svg>'+
   '<div class="legend"><span><i></i>CPU</span>'+(lb?'<span><i class="m"></i>Memory</span>':'')+'<span style="margin-left:auto">last hour</span></div>';
}

async function load(){
  let d;try{d=await J('/api/pve/overview')}catch(e){d={error:'The dashboard did not answer.'}}
  if(d.error&&!d.nodes){$('#err').innerHTML='<div class="err">'+esc(d.error)+'</div>';return}
  $('#err').innerHTML=d.error?'<div class="err">'+esc(d.error)+'</div>':'';
  O=d;
  const v=d.version||{};
  $('#sub').textContent=(d.cluster?'Cluster '+d.cluster.name+', '+d.nodes.length+' nodes'+(d.cluster.quorate?'':' (no quorum)'):'Single node')
    +(v.version?', Proxmox VE '+v.version:'')+', '+d.guests.length+' guests';
  renderNodes();render();
}

const nodeRRD={};
async function nodeSpark(n){try{const r=await J('/api/pve/node?node='+encodeURIComponent(n));nodeRRD[n]=r.rrd||[];const el=document.getElementById('sp-'+n);if(el)el.innerHTML=spark(nodeRRD[n],'cpu','memused','memtotal')}catch(e){}}
function renderNodes(){
  $('#nodes').innerHTML=O.nodes.map(n=>{
    const on=n.status==='online',mp=pct(n.mem,n.maxmem),dp=pct(n.disk,n.maxdisk),cp=Math.round((n.cpu||0)*100);
    const g=O.guests.filter(x=>x.node===n.node),run=g.filter(x=>x.status==='running').length;
    return '<div class="node"><div class="hd"><b>'+esc(n.node)+'</b><span>'+(on?'up '+up(n.uptime):'')+'</span>'
     +'<span class="pill '+(on?'ok':'bad')+'">'+(on?'Online':esc(n.status||'offline'))+'</span></div>'
     +'<div class="meters">'
     +m('CPU',cp+'<small>% of '+(n.maxcpu||'?')+'</small>',cp)
     +m('Memory',B(n.mem)+'<small>of '+B(n.maxmem)+'</small>',mp)
     +m('Root disk',dp+'<small>% of '+B(n.maxdisk)+'</small>',dp)
     +m('Guests',run+'<small>of '+g.length+' running</small>',-1)
     +'</div><div id="sp-'+esc(n.node)+'">'+(nodeRRD[n.node]?spark(nodeRRD[n.node],'cpu','memused','memtotal'):'')+'</div></div>'}).join('');
  function m(l,v,p){return '<div class="meter"><div class="l">'+l+'</div><div class="v">'+v+'</div>'+(p>=0?'<div class="bar"><i class="'+lvl(p)+'" style="width:'+p+'%"></i></div>':'')+'</div>'}
}

function render(){
  document.querySelectorAll('#tabs button').forEach(b=>b.setAttribute('aria-selected',b.dataset.t===TAB));
  ['guests','storage','backups','tasks'].forEach(t=>$('#v-'+t).hidden=t!==TAB);
  ({guests:rGuests,storage:rStorage,backups:rBackups,tasks:rTasks})[TAB]();
}
$('#tabs').addEventListener('click',e=>{const b=e.target.closest('button');if(!b)return;TAB=b.dataset.t;history.replaceState(null,'','#t-'+TAB);render()});

function rGuests(){
  const el=$('#v-guests');
  if(!el.querySelector('table')){
    el.innerHTML='<div class="tools"><input id="q" type="search" placeholder="Filter by name, id or tag" aria-label="Filter guests">'
     +'<select id="fs" aria-label="State"><option value="">Any state</option><option>running</option><option>stopped</option></select>'
     +'<span class="sp"></span><span class="ago" id="age"></span></div>'
     +'<div class="tablewrap"><table class="gt resp"><thead><tr class="hd"><th></th><th>Name</th><th>Type</th><th>Node</th><th>CPU</th><th>Memory</th><th>Disk</th><th>Uptime</th><th></th></tr></thead><tbody id="gb"></tbody></table></div>';
    $('#q').addEventListener('input',e=>{Q=e.target.value.toLowerCase();rGuests()});
    $('#fs').addEventListener('change',rGuests);
  }
  const fs=$('#fs').value;
  const rows=O.guests.filter(g=>(!fs||g.status===fs)&&(!Q||(g.vmid+' '+(g.name||'')+' '+(g.tags||'')).toLowerCase().includes(Q)))
    .sort((a,b)=>a.vmid-b.vmid);
  $('#age').textContent='Updated '+new Date(O.at*1000).toLocaleTimeString([], {timeStyle:'short'});
  $('#gb').innerHTML=rows.map(g=>{
    const run=g.status==='running',cp=Math.round((g.cpu||0)*100),mp=pct(g.mem,g.maxmem),dp=pct(g.disk,g.maxdisk);
    const tags=(g.tags||'').split(/[;,]/).filter(Boolean).map(t=>'<span class="tag">'+esc(t)+'</span>').join('');
    return '<tr class="g" id="g'+g.vmid+'" data-id="'+g.vmid+'"><td class="id" data-label="ID"><span class="st '+esc(g.status)+'"></span>'+g.vmid+'</td>'
     +'<td class="nm"><b>'+esc(g.name||'(unnamed)')+'</b>'+(g.template?'<small>template</small>':'')+(tags?'<small>'+tags+'</small>':'')+'</td>'
     +'<td data-label="Type"><span class="kind">'+(g.type==='lxc'?'Container':'VM')+'</span></td>'
     +'<td data-label="Node">'+esc(g.node)+'</td>'
     +'<td data-label="CPU">'+(run?'<div class="mini"><div class="bar"><i class="'+lvl(cp)+'" style="width:'+Math.min(100,cp)+'%"></i></div><span>'+cp+'% of '+(g.maxcpu||'?')+'</span></div>':'')+'</td>'
     +'<td data-label="Memory">'+(run?'<div class="mini"><div class="bar"><i class="'+lvl(mp)+'" style="width:'+mp+'%"></i></div><span>'+B(g.mem)+'</span></div>':'<span class="ago">'+B(g.maxmem)+'</span>')+'</td>'
     +'<td data-label="Disk">'+(g.maxdisk?(g.disk?'<span class="dk '+lvl(dp)+'">'+dp+'%</span> of ':'')+B(g.maxdisk):'')+'</td>'
     +'<td data-label="Uptime">'+(run?up(g.uptime):'<span class="ago">'+esc(g.status)+'</span>')+'</td>'
     +'<td><div class="acts">'+(run?'<button class="btn" data-op="shutdown">Shut down</button>':'<button class="btn" data-op="start">Start</button>')+'</div></td></tr>'}).join('')
     ||'<tr><td colspan="9" class="empty">No guests match.</td></tr>';
}
$('#v-guests').addEventListener('click',e=>{
  const tr=e.target.closest('tr.g');if(!tr)return;const g=O.guests.find(x=>x.vmid==tr.dataset.id);
  const b=e.target.closest('[data-op]');if(b){e.stopPropagation();return guestOp(g,b.dataset.op)}
  openGuest(g);
});

function rStorage(){
  const s=O.storage.slice().sort((a,b)=>(a.node+a.storage).localeCompare(b.node+b.storage));
  $('#v-storage').innerHTML=s.length?'<div class="stores">'+s.map(x=>{const p=pct(x.disk,x.maxdisk);
    return '<div class="store"><div class="hd"><b>'+esc(x.storage)+'</b><span class="pill '+(x.status==='available'?'ok':'bad')+'">'+esc(x.status||'?')+'</span></div>'
     +'<div class="meta">'+esc(x.plugintype||'')+' on '+esc(x.node)+(x.shared?', shared':'')+'</div>'
     +'<div class="bar"><i class="'+lvl(p)+'" style="width:'+p+'%"></i></div>'
     +'<div class="num"><span>'+B(x.disk)+' used</span><span>'+B((x.maxdisk||0)-(x.disk||0))+' free of '+B(x.maxdisk)+'</span></div>'
     +'<div class="meta" style="margin:8px 0 0">'+esc((x.content||'').split(',').join(', '))+'</div></div>'}).join('')+'</div>'
   :'<div class="empty">No storage reported.</div>';
}

async function rBackups(){
  const el=$('#v-backups');const node=(O.nodes.find(n=>n.status==='online')||O.nodes[0]||{}).node;
  if(!node){el.innerHTML='<div class="empty">No node online.</div>';return}
  if(!el.dataset.loaded)el.innerHTML='<div class="empty">Listing backups&hellip;</div>';
  const d=await J('/api/pve/backups?node='+encodeURIComponent(node));el.dataset.loaded=1;
  if(d.error){el.innerHTML='<div class="err">'+esc(d.error)+'</div>';return}
  if(!d.stores.length){el.innerHTML='<div class="empty">No storage on '+esc(node)+' accepts backups. Add backup to a storage\'s content types in Proxmox to use this.</div>';return}
  const name=id=>{const g=O.guests.find(x=>x.vmid==id);return g?g.name:''};
  el.innerHTML='<div class="tablewrap"><table class="resp"><thead><tr class="hd"><th>Guest</th><th>Taken</th><th>Size</th><th>Storage</th><th>Notes</th></tr></thead><tbody>'
   +(d.items.map(b=>'<tr><td>'+esc(b.vmid)+' '+esc(name(b.vmid))+(b.protected?' <span class="tag">protected</span>':'')+'</td><td data-label="Taken">'+(b.ctime?when(b.ctime):'')+'</td><td data-label="Size">'+B(b.size)+'</td><td data-label="Storage">'+esc(b.storage)+'</td><td data-label="Notes">'+esc(b.notes||'')+'</td></tr>').join('')
     ||'<tr><td colspan="5" class="empty">No backups yet. Open a guest and choose Back up now.</td></tr>')+'</tbody></table></div>';
}

function rTasks(){
  $('#v-tasks').innerHTML='<div class="tablewrap"><table class="tk resp"><thead><tr class="hd"><th>Started</th><th>Task</th><th>Guest</th><th>Node</th><th>User</th><th>Took</th><th>Result</th></tr></thead><tbody>'
   +(O.tasks.map(t=>{const ok=!t.status||t.status==='OK',run=!t.endtime;
     return '<tr class="g" data-upid="'+esc(t.upid)+'" data-node="'+esc(t.node)+'" style="cursor:pointer"><td>'+when(t.starttime)+'</td><td data-label="Task">'+esc(t.type)+'</td><td data-label="Guest">'+esc(t.id||'')+'</td><td data-label="Node">'+esc(t.node)+'</td><td data-label="User">'+esc(t.user)+'</td><td data-label="Took">'+(t.endtime?up(Math.max(60,t.endtime-t.starttime)).replace(/^1m$/,'< 1m'):'')+'</td>'
      +'<td data-label="Result"><span class="pill '+(run?'warn':ok?'ok':'bad')+'">'+(run?'Running':ok?'OK':esc(t.status))+'</span></td></tr>'}).join('')
    ||'<tr><td colspan="7" class="empty">No recent tasks.</td></tr>')+'</tbody></table></div>';
}
$('#v-tasks').addEventListener('click',async e=>{const tr=e.target.closest('tr[data-upid]');if(!tr)return;
  const d=await J('/api/pve/tasklog?node='+encodeURIComponent(tr.dataset.node)+'&upid='+encodeURIComponent(tr.dataset.upid));
  dialog('Task log',null,'<pre class="log">'+esc(d.error||d.log||'(empty)')+'</pre>',[['Close','']]);
});

/* ---- dialogs and actions */
function dialog(title,text,html,buttons){
  return new Promise(res=>{const d=$('#dlg');
    d.innerHTML='<h3>'+esc(title)+'</h3>'+(text?'<p>'+esc(text)+'</p>':'')+(html||'')+'<div class="acts" style="margin-top:14px">'
     +buttons.map((b,i)=>'<button class="btn '+(b[1]||'')+'" value="'+i+'">'+esc(b[0])+'</button>').join('')+'</div>';
    d.querySelectorAll('button').forEach(b=>b.onclick=()=>{d.close();res(+b.value)});
    d.onclose=()=>res(-1);d.showModal();d.querySelector('button.pri,button.solid,button')?.focus();
  });
}
const OPS={start:['Start','pri','starts'],shutdown:['Shut down','','asks the guest to shut down cleanly (up to two minutes)'],
  reboot:['Reboot','','restarts the guest cleanly'],stop:['Force stop','danger solid','cuts power to the guest immediately, like pulling the plug. Unsaved data inside it is lost'],
  suspend:['Suspend','','pauses the guest in memory'],resume:['Resume','pri','resumes the paused guest'],reset:['Reset','danger solid','hard-resets the VM']};
async function post(body){const r=await fetch('/api/pve/action',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});return r.json()}
async function guestOp(g,op){
  const o=OPS[op];const w=O.warns[g.vmid];
  const pick=await dialog(o[0]+' '+(g.name||g.vmid)+'?','This '+o[2]+'.',(w&&op!=='start'&&op!=='resume')?'<div class="w">'+esc(w)+'</div>':'',[['Cancel',''],[o[0],o[1]||'pri']]);
  if(pick!==1)return;
  const r=await post({kind:'guest',type:g.type,vmid:g.vmid,op});
  if(r.error)return toast(r.error);toast('Queued: '+r.message,r.job);watch(r.job);
}
async function watch(jid){for(let i=0;i<90;i++){await new Promise(r=>setTimeout(r,2000));
  const d=await J('/api/runner/jobs');const j=(d.jobs||[]).find(x=>x.id===jid);
  if(j&&(j.status==='done'||j.status==='failed')){toast((j.status==='done'?'Finished: ':'Failed: ')+(j.error||j.action),jid);load();if(CUR)openGuest(CUR,true);return}}}
async function jobLog(jid){const d=await J('/api/runner/joblog?id='+encodeURIComponent(jid));dialog('Job log',null,'<pre class="log">'+esc(d.log||d.error||'')+'</pre>',[['Close','']])}

/* ---- guest drawer */
function closeDrawer(){$('#drawer').classList.remove('open');$('#veil').classList.remove('open');$('#drawer').setAttribute('aria-hidden','true');CUR=null;if(location.hash.startsWith('#g'))history.replaceState(null,'','#t-'+TAB)}
$('#veil').onclick=closeDrawer;document.addEventListener('keydown',e=>{if(e.key==='Escape'&&CUR&&!$('#dlg').open)closeDrawer()});
async function openGuest(g,refresh){
  CUR=g;const dr=$('#drawer');const run=g.status==='running';
  history.replaceState(null,'','#g'+g.vmid);
  const btns=(run?['shutdown','reboot',g.type==='qemu'?'suspend':null,'stop']:g.status==='paused'||g.status==='suspended'?['resume','stop']:['start']).filter(Boolean)
    .map(op=>'<button class="btn '+(op==='stop'?'danger':op==='start'||op==='resume'?'pri':'')+'" data-op="'+op+'">'+OPS[op][0]+'</button>').join('');
  const con='https://'+location.hostname+':8006/?console='+g.type+'&vmid='+g.vmid+'&node='+encodeURIComponent(g.node)+'&novnc=1';
  if(!refresh)dr.innerHTML='<div class="dh"><button class="btn x" id="dx" aria-label="Close">Close</button><h2>'+esc(g.name||g.vmid)+'</h2><div class="m">'+(g.type==='lxc'?'Container':'Virtual machine')+' '+g.vmid+' on '+esc(g.node)+', '+esc(g.status)+(run?' for '+up(g.uptime):'')+'</div>'
    +'<div class="acts" style="margin-top:12px" id="dacts">'+btns+'<a class="btn" target="_blank" rel="noopener" href="'+esc(con)+'">Console</a></div></div><div class="db" id="db"><div class="empty">Loading&hellip;</div></div>';
  else $('#dacts').innerHTML=btns+'<a class="btn" target="_blank" rel="noopener" href="'+esc(con)+'">Console</a>';
  $('#dx').onclick=closeDrawer;
  dr.classList.add('open');$('#veil').classList.add('open');dr.setAttribute('aria-hidden','false');
  const d=await J('/api/pve/guest?node='+encodeURIComponent(g.node)+'&type='+g.type+'&vmid='+g.vmid);
  if(CUR!==g)return;
  if(d.error&&!d.config){$('#db').innerHTML='<div class="err">'+esc(d.error)+'</div>';return}
  const c=d.config||{};const rows=[];
  const add=(k,v)=>{if(v!==undefined&&v!==''&&v!==null)rows.push('<dt>'+esc(k)+'</dt><dd>'+esc(v)+'</dd>')};
  add('OS',c.ostype);add('Cores',c.cores||c.sockets&&(c.sockets*(c.cores||1)));add('Memory',c.memory?c.memory+' MiB':'');add('Swap',c.swap!==undefined?c.swap+' MiB':'');
  add('Start at boot',c.onboot?'yes':'no');add('Startup order',c.startup);add('Unprivileged',c.unprivileged===undefined?undefined:c.unprivileged?'yes':'no');add('Features',c.features);
  Object.keys(c).filter(k=>/^(net|rootfs|mp|scsi|virtio|sata|ide|efidisk|hostpci|dev)\d*$/.test(k)).sort().forEach(k=>add(k,c[k]));
  add('Description',(c.description||'').slice(0,300));
  const snaps=d.snapshots||[];
  $('#db').innerHTML=spark(d.rrd,'cpu','mem','maxmem')
   +'<h3>Configuration</h3><dl class="cfg">'+rows.join('')+'</dl>'
   +'<h3>Snapshots</h3><div class="snaps">'+(snaps.map(s=>'<div class="snap"><div class="n"><b>'+esc(s.name)+'</b><small>'+(s.snaptime?when(s.snaptime):'')+(s.description?' &ndash; '+esc(s.description.trim()):'')+(s.vmstate?', with RAM':'')+'</small></div>'
      +'<button class="btn" data-snap="rollback" data-n="'+esc(s.name)+'">Roll back</button><button class="btn danger" data-snap="delete" data-n="'+esc(s.name)+'">Delete</button></div>').join('')||'<div class="empty">No snapshots.</div>')+'</div>'
   +'<div class="row" style="margin-top:10px"><input id="sn" placeholder="Snapshot name, e.g. before-upgrade" maxlength="40" aria-label="Snapshot name"><button class="btn pri" id="snb">Take snapshot</button></div>'
   +'<h3>Back up now</h3>'+(d.backup_stores.length?'<div class="row"><select id="bs" aria-label="Backup storage">'+d.backup_stores.map(s=>'<option>'+esc(s)+'</option>').join('')+'</select>'
      +'<select id="bm" aria-label="Backup mode"><option value="snapshot">Live (snapshot)</option><option value="suspend">Suspend</option><option value="stop">Stop during backup</option></select>'
      +'<button class="btn pri" id="bb">Back up</button></div>':'<div class="ago">No storage on '+esc(g.node)+' accepts backups.</div>');
  $('#db').onclick=async e=>{
    const b=e.target.closest('[data-snap]');if(!b)return;const op=b.dataset.snap,n=b.dataset.n;
    const p=await dialog(op==='rollback'?'Roll back to '+n+'?':'Delete snapshot '+n+'?',op==='rollback'?'The guest returns to exactly how it was when this snapshot was taken. Everything since is lost.':'The snapshot is removed. The guest itself is not changed.','',[['Cancel',''],[op==='rollback'?'Roll back':'Delete','danger solid']]);
    if(p!==1)return;const r=await post({kind:'snapshot',type:g.type,vmid:g.vmid,op,name:n});if(r.error)return toast(r.error);toast('Queued: '+r.message,r.job);watch(r.job)};
  $('#snb').onclick=async()=>{const n=$('#sn').value.trim();if(!/^[A-Za-z][A-Za-z0-9_-]{1,39}$/.test(n))return toast('Snapshot names are 2-40 letters, digits, - or _, starting with a letter.');
    const r=await post({kind:'snapshot',type:g.type,vmid:g.vmid,op:'create',name:n});if(r.error)return toast(r.error);$('#sn').value='';toast('Queued: '+r.message,r.job);watch(r.job)};
  if($('#bb'))$('#bb').onclick=async()=>{const r=await post({kind:'backup',type:g.type,vmid:g.vmid,storage:$('#bs').value,mode:$('#bm').value});if(r.error)return toast(r.error);toast('Queued: '+r.message+'. Large guests take a while.',r.job);watch(r.job)};
}
$('#drawer').addEventListener('click',e=>{const b=e.target.closest('#dacts [data-op]');if(b&&CUR)guestOp(CUR,b.dataset.op)});

(async()=>{await load();if(!O)return;O.nodes.forEach(n=>n.status==='online'&&nodeSpark(n.node));
  const m=location.hash.match(/^#g(\d+)$/);if(m){const g=O.guests.find(x=>x.vmid==m[1]);if(g)openGuest(g)}})();
setInterval(()=>{if(document.visibilityState==='visible')load()},15000);
setInterval(()=>{if(document.visibilityState==='visible'&&O)O.nodes.forEach(n=>n.status==='online'&&nodeSpark(n.node))},60000);
"""
