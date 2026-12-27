#!/usr/bin/env python3
"""Collects status + version for the stack on this host and renders a static page.

Runs on the PVE host (needs pct/pveversion/nvidia-smi). Output: /var/www/dashboard/index.html

Nothing here knows which containers exist, what runs in them, or what the
internal subnet is. All of that comes from mdash_site, which works it out from
the live host on every run, so this collector is the same file on any Proxmox
box - see that module's docstring for the split between portable knowledge and
site facts.
"""
import json
import re
import shlex
import shutil
import socket
import subprocess
import datetime
import html
import os
import sys
import time
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, "/usr/local/lib/mdash")
import mdash_site as site                                # noqa: E402
import mdash_fleet as fleet                              # noqa: E402
# Only for jellyfin_key(): user sync owns the config the API key is stored in,
# and this file needs the same key to read the library.
import mdash_usersync as usersync                        # noqa: E402

OUT_DIR = "/var/www/dashboard"
OUT_FILE = os.path.join(OUT_DIR, "index.html")

_GUESTS = None


def guests():
    """Every guest on this host, discovered at run time - LXC and VMs alike.

    Nothing about the stack is hardcoded here, so creating a container or a VM
    makes it appear on the next collection run without touching this file.
    """
    global _GUESTS
    if _GUESTS is not None:
        return _GUESTS
    rows = []
    out = run("pvesh get /cluster/resources --type vm --output-format json", timeout=25)
    try:
        for g in json.loads(out or "[]"):
            if g.get("template"):
                continue
            rows.append({"id": g.get("vmid"), "name": g.get("name") or str(g.get("vmid")),
                         "type": g.get("type") or "lxc", "status": g.get("status") or "unknown",
                         "maxmem": g.get("maxmem") or 0, "mem": g.get("mem") or 0,
                         "uptime": g.get("uptime") or 0, "maxcpu": g.get("maxcpu") or 0})
    except Exception:
        pass
    if not rows:                       # pvesh unavailable - fall back to the CLIs
        for kind, cmd in (("lxc", "pct list"), ("qemu", "qm list")):
            for line in run(cmd).splitlines()[1:]:
                p = line.split()
                if p and p[0].isdigit():
                    rows.append({"id": int(p[0]), "name": p[-1] if kind == "lxc" else p[1],
                                 "type": kind, "status": p[1] if kind == "lxc" else p[2],
                                 "maxmem": 0, "mem": 0, "uptime": 0, "maxcpu": 0})
    rows.sort(key=lambda r: r["id"])
    _GUESTS = rows
    return rows


def lxc_ids():
    return [g["id"] for g in guests() if g["type"] == "lxc"]


def run(cmd, timeout=15):
    """Run a command, return stdout or '' on any failure."""
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return r.stdout.strip() if r.returncode == 0 else ""
    except Exception:
        return ""


def curl_json(url, headers=None, timeout=8):
    h = f"-H '{headers}'" if headers else ""
    out = run(f"curl -sf --max-time {timeout} {h} '{url}'", timeout=timeout + 4)
    if not out:
        return None
    try:
        return json.loads(out)
    except Exception:
        return None


def http_code(url, timeout=6):
    return run(f"curl -s -o /dev/null -w '%{{http_code}}' --max-time {timeout} '{url}'",
               timeout=timeout + 4) or "000"


# ---------------------------------------------------------------- host facts
def host_info():
    pve = run("pveversion").replace("pve-manager/", "").split("/")[0]
    kernel = run("uname -r")
    uptime = run("uptime -p").replace("up ", "")
    load = run("cut -d' ' -f1-3 /proc/loadavg")

    mem = run("free -m | awk '/^Mem:/{print $3\" \"$2}'").split()
    mem_str = f"{int(mem[0])/1024:.1f} / {int(mem[1])/1024:.1f} GiB" if len(mem) == 2 else "?"
    mem_pct = round(int(mem[0]) / int(mem[1]) * 100) if len(mem) == 2 else 0

    disk = run("df -h / | awk 'NR==2{print $3\" \"$2\" \"$5}'").split()
    disk_str = f"{disk[0]} / {disk[1]} ({disk[2]})" if len(disk) == 3 else "?"
    disk_pct = int(disk[2].rstrip("%")) if len(disk) == 3 else 0

    thin = run("lvs --noheadings -o data_percent pve/data 2>/dev/null")
    thin_pct = round(float(thin)) if thin else 0

    gpus = []
    nv = run("nvidia-smi --query-gpu=name,driver_version,temperature.gpu,utilization.gpu,memory.used,memory.total "
             "--format=csv,noheader,nounits")
    for line in nv.splitlines():
        p = [x.strip() for x in line.split(",")]
        if len(p) >= 6:
            gpus.append({"name": p[0], "driver": p[1], "temp": p[2],
                         "util": p[3], "mem_used": p[4], "mem_total": p[5]})

    reboot_required = os.path.exists("/var/run/reboot-required")
    upd = run("apt-get -s -o Debug::NoLocking=1 upgrade 2>/dev/null | grep -c '^Inst '")
    pending = int(upd) if upd.isdigit() else 0

    return {"pve": pve, "kernel": kernel, "uptime": uptime, "load": load,
            "mem": mem_str, "mem_pct": mem_pct, "disk": disk_str, "disk_pct": disk_pct,
            "thin_pct": thin_pct, "gpus": gpus,
            "reboot_required": reboot_required, "pending_updates": pending}


def human(n):
    n = float(n)
    for u in ("B", "K", "M", "G", "T"):
        if n < 1024 or u == "T":
            return f"{n:.1f}{u}"
        n /= 1024.0


def media_disks():
    """Bulk media volumes, with a SMART verdict per device.

    Which directory holds them is detected rather than assumed: a bulk root is
    a directory whose children are separate mounted filesystems shared into the
    guests. On this host that is /srv/disks; on another it is wherever the
    admin put it.
    """
    rows = []
    roots = site.bulk_roots()
    if not roots:
        return rows
    globs = " ".join(f"{r}/*" for r in roots)
    out = run(f"df -B1 --output=source,target,size,used,avail,pcent {globs} "
              f"2>/dev/null | tail -n +2")

    smart_cache = {}

    def smart(disk):
        """(health, [warnings]) for one physical disk, queried once per run."""
        if disk not in smart_cache:
            h = run(f"smartctl -H /dev/{disk} 2>/dev/null | grep -iE 'overall-health|SMART Health' "
                    f"| awk -F: '{{print $2}}'", timeout=20).strip()
            attrs = run(f"smartctl -A /dev/{disk} 2>/dev/null", timeout=20)
            w = []
            for attr, label in (("Reallocated_Sector_Ct", "realloc"),
                                ("Current_Pending_Sector", "pending")):
                m = re.search(rf"^\s*\d+\s+{attr}\s+(?:\S+\s+){{7}}(\d+)", attrs, re.M)
                if m and int(m.group(1)) > 0:
                    w.append(f"{m.group(1)} {label}")
            smart_cache[disk] = (h, w)
        return smart_cache[disk]

    pools = None
    for line in out.splitlines():
        p = line.split()
        if len(p) < 6:
            continue
        dev = p[0]
        if dev.startswith("/dev/"):
            members = [_base_disk(dev) or re.sub(r"\d+$", "", dev[5:])]
        else:
            # A ZFS dataset ("tank/movies1"): its health is that of every disk
            # in the pool it lives on.
            if pools is None:
                pools = _zpools()
            pool = pools.get(dev.split("/")[0], {})
            members = []
            for v in pool.get("vdevs", []):
                for path, _st in v["devs"]:
                    b = _base_disk(path)
                    if b and b not in members:
                        members.append(b)
        results = [(d, *smart(d)) for d in members]
        healths = [h for _d, h, _w in results if h]
        if not healths:
            health = "?"
        elif len(results) == 1:
            health = healths[0]
        else:
            bad = [d for d, h, _w in results if h and h.upper() != "PASSED"]
            unknown = [d for d, h, _w in results if not h]
            health = (f"PASSED ({len(results)} disks)" if not bad and not unknown
                      else "; ".join([f"{d}: FAILED" for d in bad] + [f"{d}: ?" for d in unknown]))
        warn = [(f"{d} " if len(results) > 1 else "") + x
                for d, _h, ws in results for x in ws]
        rows.append({"dev": dev, "mount": os.path.basename(p[1].rstrip("/")),
                     "size": human(p[2]), "used": human(p[3]), "avail": human(p[4]),
                     "pct": int(p[5].rstrip("%")), "health": health,
                     "warn": ", ".join(warn)})
    return rows


def jellyfin_base():
    """Where Jellyfin answers on this host, or '' if it does not run here."""
    return site.base_url("Jellyfin")


def recently_added(limit=18):
    """Newest items Jellyfin has indexed. Empty when there is no Jellyfin."""
    base = jellyfin_base()
    if not base:
        return []
    key = usersync.jellyfin_key()
    if not key:
        return []
    users = curl_json(f"{base}/Users", headers="%s: %s" % usersync.jellyfin_auth(key))
    if not users:
        return []
    uid = users[0]["Id"]
    pub = curl_json(f"{base}/System/Info/Public") or {}
    server_id = pub.get("Id", "")
    items = curl_json(
        f"{base}/Users/{uid}/Items/Latest?Limit={limit}"
        f"&Fields=DateCreated,ProductionYear,RunTimeTicks",
        headers="%s: %s" % usersync.jellyfin_auth(key), timeout=12)
    out = []
    for i in items or []:
        added = (i.get("DateCreated") or "")[:16].replace("T", " ")
        ticks = i.get("RunTimeTicks") or 0
        mins = int(ticks / 600000000) if ticks else 0
        out.append({"name": i.get("Name") or "?",
                    "type": i.get("Type") or "",
                    "year": i.get("ProductionYear") or "",
                    "runtime": f"{mins} min" if mins else "",
                    "added": added,
                    "id": i.get("Id") or "",
                    "server": server_id})
    return out


def _dur(seconds):
    """Seconds -> '3 days, 4 hours' style string, matching `uptime -p`."""
    seconds = int(seconds or 0)
    if seconds <= 0:
        return "-"
    d, rem = divmod(seconds, 86400)
    h, rem = divmod(rem, 3600)
    m = rem // 60
    parts = [f"{d} day{'s' if d != 1 else ''}" if d else "",
             f"{h} hour{'s' if h != 1 else ''}" if h else "",
             f"{m} min" if m and not d else ""]
    return ", ".join(p for p in parts if p) or "just started"


def _ct_inside(cid):
    """(uptime, [used MiB, total MiB]) as the container itself sees them.

    One `pct exec` for both: each one is about a second of perl start-up.
    """
    out = run(f"pct exec {cid} -- sh -c 'uptime -p; free -m'", timeout=10).splitlines()
    up = out[0].replace("up ", "") if out and out[0].startswith("up ") else ""
    mem = next((l.split()[1:3] for l in out if l.startswith("Mem:")), [])
    return up, mem[::-1]               # free prints total then used


def ct_info():
    """Status of every guest, whatever it is and however many there are."""
    gs = guests()
    # Prefer the guest's own view; fall back to what the hypervisor reports so
    # VMs (which we cannot pct exec into) still get real numbers. Containers
    # are asked in parallel, so the wait is the slowest one, not the sum.
    want = [g["id"] for g in gs if g["status"] == "running" and g["type"] == "lxc"]
    with ThreadPoolExecutor(max_workers=8) as pool:
        inside = dict(zip(want, pool.map(_ct_inside, want)))
    rows = []
    for g in gs:
        running = g["status"] == "running"
        up = mem = "-"
        if running:
            if g["id"] in inside:
                up, m = inside[g["id"]]
                if len(m) == 2:
                    mem = f"{int(m[0])}/{int(m[1])} MiB"
            if up in ("", "-"):
                up = _dur(g["uptime"])
            if mem == "-" and g["maxmem"]:
                mem = f"{g['mem'] // 1048576}/{g['maxmem'] // 1048576} MiB"
        rows.append({"id": g["id"], "name": g["name"], "status": g["status"],
                     "uptime": up or "-", "mem": mem, "type": g["type"]})
    return rows


# ------------------------------------------------------------ service facts
#
# There is no list of services here. mdash_site walks the host - Docker
# inventories, systemd units, listening sockets - matches what it finds against
# its portable app table, and reports what is actually installed. This function
# only reshapes that into the rows the page and the graph expect.
def services():
    """Every service on this host, discovered and version-probed."""
    out = []
    for s in site.services_list():
        # Something found through the tunnel runs somewhere this host cannot
        # look inside, so it is labelled by where it answers instead of by a
        # container it does not have.
        where = (f"{s['cid']} {s['ct']}" if s.get("cid") is not None
                 else s.get("ip") or "remote")
        row = {"name": s["name"], "ct": where, "remote": bool(s.get("remote")),
               "found_by": s.get("found_by", ""), "ip": s.get("ip") or "",
               "url": s.get("url") or "-",
               "host": s.get("host") or ("internal only" if s.get("url")
                                         else s.get("role") or ""),
               "version": site.probe_version(s),
               "code": site.health_code(s),
               "icon": s.get("icon") or "generic",
               "cid": s["cid"], "port": s.get("port")}
        if not s.get("known"):
            # An unrecognised listener is reported as found, not as broken -
            # see topology(), which renders it "idle" rather than "down".
            row["discovered"] = True
        out.append(row)

    # The tunnel connector has no web UI, so its useful signal is how often it
    # has had to re-register rather than an HTTP code.
    t = site.tunnel_info()
    if t.get("cid"):
        cf = next((r for r in out if r["name"] == "cloudflared"), None)
        if cf:
            conns = run(f"pct exec {t['cid']} -- journalctl -u cloudflared "
                        f"--since '-24h' --no-pager 2>/dev/null "
                        f"| grep -c 'Registered tunnel connection'", timeout=15)
            cf["host"] = "tunnel"
            if conns:
                cf["note"] = f"{conns} conns/24h"
    # A service found through the tunnel has no container id to sort by, so it
    # sorts after everything that does, by name.
    out.sort(key=lambda r: (r["cid"] is None, r["cid"] or 0, r["name"]))
    return out


def _arr_keys():
    """Each *arr app on this host, with its API key and base URL.

    Found wherever it happens to run, so moving one to a different container
    does not silently break the dependency graph.
    """
    found = {}
    for s in site.services_list():
        if s.get("manage") != "arr":
            continue
        key = site.arr_key(s)
        if key and s.get("url"):
            found[s["name"].lower()] = {"key": key, "cid": s["cid"],
                                        "base": s["url"]}
    return found


# ------------------------------------------------------------ update checks
# "Up to date" here means the version the service itself reports matches the
# newest release its project has published - both halves are probed, neither is
# inferred from an image tag. A service whose version could not be read is
# reported as unknown rather than quietly assumed current.
UPDATE_FILE = "/var/lib/media-dashboard/updates.json"
UPDATE_TTL = 6 * 3600       # how long a fetched release stays fresh
UPDATE_FAIL_TTL = 30 * 60   # back off this long after a lookup fails
UPDATE_BUDGET = 4           # API calls per run - see check_updates()

# Which repo publishes a project's releases is portable knowledge, so it lives
# in the APPS table in mdash_site alongside the icon and the version probe.
# UPSTREAM is that table narrowed to the apps this host actually runs; track=
# pins a project to one release line where it ships more than one (InfluxDB 3
# is a different product from the InfluxDB 2 that is installed, not an upgrade
# of it, so offering it would be wrong).
UPSTREAM = site.upstream_map()


_VER_RE = re.compile(r"(\d+(?:\.\d+)*)")
_PRE_RE = re.compile(r"alpha|beta|\brc\b|-rc|nightly|preview|snapshot|develop", re.I)


def _vnorm(s):
    """The numeric core of a version string.

    Copes with "v10.11.11", "release-5.2.3", Debian's "5.1.0-2" and Threadfin's
    bare "1.2" alike: everything around the first dotted numeric run is
    packaging noise rather than the upstream version.
    """
    if not s:
        return None
    m = _VER_RE.search(str(s))
    return m.group(1) if m else None


def _vcmp(a, b):
    """Compare two normalised versions at the precision both actually report.

    A source that only gives major.minor must not be compared against a full
    major.minor.patch tag - it would read as permanently out of date. Trimming
    to the shorter side can miss a patch bump, but it never invents one.
    """
    pa = [int(x) for x in a.split(".")]
    pb = [int(x) for x in b.split(".")]
    n = min(len(pa), len(pb))
    pa, pb = pa[:n], pb[:n]
    return (pa > pb) - (pa < pb)


def _gh_latest(repo, track=None):
    """Newest stable release of a GitHub repo, optionally pinned to a line.

    Without a track this is the project's own "latest release" pointer, which
    is what the project considers current. With one, releases are not usable -
    an old line stops being "latest" - so the tag list is filtered instead.
    """
    if track:
        d = curl_json(f"https://api.github.com/repos/{repo}/tags?per_page=100", timeout=15)
        if not isinstance(d, list):
            return None
        best = None
        for t in d:
            name = t.get("name") or ""
            v = _vnorm(name)
            if not v or not v.startswith(track) or _PRE_RE.search(name):
                continue
            if best is None or _vcmp(v, best) > 0:
                best = v
        return best
    d = curl_json(f"https://api.github.com/repos/{repo}/releases/latest", timeout=15)
    if not isinstance(d, dict) or d.get("prerelease"):
        return None
    return _vnorm(d.get("tag_name"))


def check_updates(svcs):
    """Latest upstream release per service, refreshed a few entries at a time.

    The collector runs every two minutes but the unauthenticated GitHub API
    allows 60 calls an hour, so each run refreshes only the UPDATE_BUDGET
    stalest entries and everything else is served from the cache on disk. In
    the steady state that is ~13 calls per six hours; a cold start fills in
    over a handful of runs rather than tripping the limit on the first one.
    """
    cache = {}
    try:
        with open(UPDATE_FILE) as f:
            cache = json.load(f)
    except Exception:
        pass
    if not isinstance(cache, dict):
        cache = {}

    now = time.time()
    stale = []
    for s in svcs:
        src = UPSTREAM.get(s["name"])
        if not src:
            continue
        hit = cache.get(s["name"]) or {}
        # A failed lookup is retried sooner than a good one is refreshed, but
        # not so soon that a repo that has gone away burns the whole budget.
        ttl = UPDATE_TTL if hit.get("latest") else UPDATE_FAIL_TTL
        if now - hit.get("checked", 0) >= ttl:
            stale.append((hit.get("checked", 0), s["name"], src))
    stale.sort()

    for _, name, src in stale[:UPDATE_BUDGET]:
        latest = _gh_latest(src["repo"], src.get("track"))
        entry = dict(cache.get(name) or {})
        entry["checked"] = now
        entry["repo"] = src["repo"]
        if latest:
            # Only overwrite on success: a transient failure should leave the
            # last known release in place rather than blank the column.
            entry["latest"] = latest
            entry.pop("error", None)
        else:
            entry["error"] = "lookup failed"
        cache[name] = entry

    try:
        os.makedirs(os.path.dirname(UPDATE_FILE), exist_ok=True)
        tmp = UPDATE_FILE + ".tmp"
        with open(tmp, "w") as f:
            json.dump(cache, f)
        shutil.move(tmp, UPDATE_FILE)
        os.chmod(UPDATE_FILE, 0o644)
    except Exception:
        pass
    return cache


def update_state(installed, latest):
    """One of current / update / ahead / unknown.

    "ahead" is a real outcome, not an error: a service tracking a develop or
    nightly build legitimately sits in front of the newest stable release.
    """
    a, b = _vnorm(installed), _vnorm(latest)
    if not a or not b:
        return "unknown"
    c = _vcmp(a, b)
    return "current" if c == 0 else ("update" if c < 0 else "ahead")


# ----------------------------------------------------------------- topology
# A machine-readable map of the stack: containers, the services inside them,
# the volumes those services use and the physical disks underneath - plus the
# links between them. Everything here is *probed*, never assumed, so a link
# that is missing from the graph is genuinely missing from the config.
TOPO_FILE = "/var/lib/media-dashboard/topology.json"

def _base_disk(dev):
    """Walk a device node down to the physical disk backing it."""
    out = run(f"lsblk -snlo NAME,TYPE {dev} 2>/dev/null", timeout=10)
    for line in out.splitlines():
        p = line.split()
        if len(p) == 2 and p[1] == "disk":
            return p[0]
    return None


def _ct_mounts():
    """host path -> list of (ct id, in-CT path, read-only) from the pct configs."""
    out = {}
    for cid in lxc_ids():
        cfg = site.pct_config(cid)
        for line in cfg.splitlines():
            if not re.match(r"^mp\d+:", line):
                continue
            spec = line.split(":", 1)[1].strip()
            parts = spec.split(",")
            host_path = parts[0]
            ro = any(p.strip() == "ro=1" for p in parts)
            ct_path = host_path
            for p in parts:
                if p.startswith("mp="):
                    ct_path = p[3:]
            out.setdefault(host_path, []).append((cid, ct_path, ro))
    return out


def _fstab():
    """Mountpoint -> declared (source, fstype, options) for everything in /etc/fstab."""
    tab = {}
    try:
        with open("/etc/fstab") as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                p = line.split()
                if len(p) >= 4 and p[1].startswith("/"):
                    # fstab spells a space in a path as \040.
                    tab[p[1].replace("\\040", " ")] = {
                        "source": p[0].replace("\\040", " "),
                        "fstype": p[2], "opts": p[3]}
    except Exception:
        pass
    return tab


NET_FS = ("nfs", "nfs4", "cifs", "smb3")


def _covering_mount(path, tab):
    """The fstab mountpoint a path is supposed to live under, if any.

    A guest is often handed a folder *inside* a mount - a show directory on a
    network share, say - and that folder is healthy exactly when its parent
    mount is up, not when it is a mountpoint itself.
    """
    best = None
    for m in tab or {}:
        if m == "/":
            continue
        if path == m or path.startswith(m.rstrip("/") + "/"):
            if best is None or len(m) > len(best):
                best = m
    return best


def _volume_facts(host_path, tab=None):
    """Resolve a host path to its mountpoint, device, filesystem and options."""
    out = run(f"findmnt -J -o TARGET,SOURCE,FSTYPE,OPTIONS --target "
              f"{shlex.quote(host_path)} 2>/dev/null", timeout=10)
    fs = {}
    try:
        fs = (json.loads(out).get("filesystems") or [{}])[0] if out else {}
    except Exception:
        pass
    mp = fs.get("target") or ""
    dev, fstype, opts = fs.get("source") or "", fs.get("fstype") or "", fs.get("options") or ""
    cover = _covering_mount(host_path, tab)
    declared = (tab or {}).get(cover) if cover else None
    return {"mountpoint": mp, "dev": dev, "fstype": fstype, "opts": opts,
            "mounted": mp == (cover or host_path), "declared": declared,
            "expected": cover or host_path,
            "ro": opts.split(",")[0] == "ro" if opts else False}


def _zpools():
    """pool -> size, fill, health and the vdev tree, from zpool itself.

    A dataset's "device" is the pool's name, not a block device, so lsblk
    cannot walk it down to a disk. The pool's own vdev list is the only place
    that says which disks a dataset really lives on, and in what layout.
    """
    pools = {}
    for line in run("zpool list -H -p -o name,size,alloc,free,health,frag,cap "
                    "2>/dev/null", timeout=10).splitlines():
        p = line.split("\t")
        if len(p) < 7:
            continue
        pools[p[0]] = {"size": int(p[1]), "alloc": int(p[2]), "free": int(p[3]),
                       "health": p[4], "frag": p[5], "cap": p[6],
                       "vdevs": [], "scan": ""}
    for name, pool in pools.items():
        st = run(f"zpool status -P -L {shlex.quote(name)} 2>/dev/null", timeout=10)
        m = re.search(r"^\s*scan:\s*(.+)$", st, re.M)
        pool["scan"] = m.group(1).strip() if m else ""
        cur, section = None, None
        for line in st.splitlines():
            m = re.match(r"^\t(\s*)(\S+)(?:\s+(\S+))?", line)
            if not m:
                continue
            depth, item, state = len(m.group(1)) // 2, m.group(2), m.group(3)
            if item == "NAME":
                continue
            if depth == 0:
                # "logs", "cache", "spares", "special" head their own sections;
                # the pool name heads the data vdevs.
                section = "data" if item == name else item
                continue
            if depth == 1 and not item.startswith("/"):
                cur = {"name": item if section == "data" else f"{section}: {item}",
                       "state": state, "devs": [], "aux": section != "data"}
                pool["vdevs"].append(cur)
            elif item.startswith("/"):
                if depth == 1 or cur is None:
                    # A disk straight under the pool (or a section) is a
                    # single-disk vdev of its own - no redundancy.
                    cur = {"name": "stripe" if section == "data" else section,
                           "state": state, "devs": [], "aux": section != "data"}
                    pool["vdevs"].append(cur)
                cur["devs"].append((item, state))
                if depth == 1:
                    cur = None
    return pools


def _net_source(src, fstype):
    """(server, share) from a network mount's source: //srv/share or srv:/path."""
    if fstype.startswith(("cifs", "smb")) and src.startswith("//"):
        server, _, share = src[2:].partition("/")
        return server, "/" + share
    if ":" in src:
        if src.startswith("["):                     # [v6::addr]:/export
            server, _, share = src[1:].partition("]:")
        else:
            server, _, share = src.partition(":")
        return server, share
    return src, ""


def _route_to(server, fstype):
    """How the host reaches a file server right now: interface, source, gateway.

    Asked of the kernel at collection time, so it follows the uplinks when
    the box moves networks instead of describing how it was set up once.
    """
    try:
        ip = socket.gethostbyname(server)
    except Exception:
        return {"ip": "", "dev": "", "src": "", "via": "", "reachable": False}
    r = {}
    try:
        r = (json.loads(run(f"ip -j route get {shlex.quote(ip)} 2>/dev/null",
                            timeout=5) or "[]") or [{}])[0]
    except Exception:
        pass
    port = 445 if fstype.startswith(("cifs", "smb")) else 2049
    ok = False
    try:
        with socket.create_connection((ip, port), timeout=2):
            ok = True
    except Exception:
        pass
    return {"ip": ip, "dev": r.get("dev", ""), "src": r.get("prefsrc", ""),
            "via": r.get("gateway", ""), "port": port, "reachable": ok}


def _service_volumes(keys):
    """Which host paths each service actually reads or writes, from live config."""
    use = {}

    def add(svc, path, role):
        if path:
            use.setdefault(svc, []).append((path, role))

    # Jellyfin: every library location it has been given.
    jk = usersync.jellyfin_key()
    if jk:
        for lib in curl_json(f"{jellyfin_base()}/Library/VirtualFolders",
                             headers="%s: %s" % usersync.jellyfin_auth(jk)) or []:
            for loc in lib.get("Locations") or []:
                add("Jellyfin", loc, f"library: {lib.get('Name')}")

    # Radarr / Sonarr: their root folders.
    for app in ("radarr", "sonarr"):
        a = keys.get(app)
        if not a:
            continue
        for rf in curl_json(f"{a['base']}/api/v3/rootfolder",
                            headers=f"X-Api-Key: {a['key']}") or []:
            add(app.capitalize(), rf.get("path"), "root folder")

    # qBittorrent: the global save path plus every category override.
    qp = _qbit("app/preferences")
    if qp:
        add("qBittorrent", qp.get("save_path"), "save path")
        if qp.get("temp_path_enabled"):
            add("qBittorrent", qp.get("temp_path"), "incomplete")
    for cat in (_qbit("torrents/categories") or {}).values():
        add("qBittorrent", cat.get("savePath"), f"category: {cat.get('name')}")

    # Immich's external library, read from the volumes its stack declares
    # rather than assumed to be a particular disk.
    im = site.find("Immich")
    if im and im.get("container"):
        binds = run(f"pct exec {im['cid']} -- docker inspect -f "
                    f"'{{{{range .HostConfig.Binds}}}}{{{{println .}}}}{{{{end}}}}' "
                    f"{im['container']}", timeout=12)
        for b in binds.splitlines():
            host_path = b.split(":")[0]
            if host_path.startswith("/") and any(
                    host_path.startswith(r) for r in site.bulk_roots()):
                add("Immich", host_path, "external library")
    return use


def _qbit(endpoint):
    """qBittorrent API call. The host subnet is whitelisted, so no login needed."""
    base = site.base_url("qBittorrent")
    return curl_json(f"{base}/api/v2/{endpoint}", timeout=6) if base else None


def _service_links(keys):
    """Service-to-service links, read from each app's own configuration."""
    links = []

    def link(a, b, label):
        links.append({"from": f"svc:{a}", "to": f"svc:{b}",
                      "kind": "net", "label": label})

    # Prowlarr pushes indexers into the apps it has registered.
    p = keys.get("prowlarr")
    if p:
        base, hdr = f"{p['base']}/api/v1", f"X-Api-Key: {p['key']}"
        idx = curl_json(f"{base}/indexer", headers=hdr) or []
        for app in curl_json(f"{base}/applications", headers=hdr) or []:
            impl = app.get("implementation")
            if impl in ("Radarr", "Sonarr"):
                link("Prowlarr", impl,
                     f"{len(idx)} indexer(s), {app.get('syncLevel')}")
        for dc in curl_json(f"{base}/downloadclient", headers=hdr) or []:
            if dc.get("enable"):
                link("Prowlarr", "qBittorrent", "manual grabs")

    # Radarr / Sonarr -> download client, and -> Jellyfin for library refresh.
    for app in ("radarr", "sonarr"):
        a = keys.get(app)
        if not a:
            continue
        svc = app.capitalize()
        base, hdr = f"{a['base']}/api/v3", f"X-Api-Key: {a['key']}"
        for dc in curl_json(f"{base}/downloadclient", headers=hdr) or []:
            if dc.get("enable") and dc.get("implementation") == "QBittorrent":
                cat = next((f.get("value") for f in dc.get("fields", [])
                            if f["name"] in ("movieCategory", "tvCategory")), "")
                link(svc, "qBittorrent", f"sends torrents ({cat})" if cat else "sends torrents")
        for n in curl_json(f"{base}/notification", headers=hdr) or []:
            if n.get("implementation") == "MediaBrowser":
                link(svc, "Jellyfin", "library refresh on import")

    # Jellyseerr fans requests out to the arrs and reads Jellyfin's libraries.
    js = {}
    for cid in lxc_ids():
        st = run(f"pct exec {cid} -- cat /var/lib/jellyseerr/settings.json 2>/dev/null",
                 timeout=10)
        if st:
            try:
                js = json.loads(st)
                break
            except Exception:
                pass
    if js.get("jellyfin", {}).get("apiKey"):
        link("Jellyseerr", "Jellyfin", "library + user auth")
    for r in js.get("radarr") or []:
        link("Jellyseerr", "Radarr", f"movie requests -> {r.get('activeDirectory') or '?'}")
    for r in js.get("sonarr") or []:
        link("Jellyseerr", "Sonarr", f"TV requests -> {r.get('activeDirectory') or '?'}")

    # Grafana reads from InfluxDB; the host pushes its metrics in.
    gf = site.find("Grafana")
    if gf and run(f"pct exec {gf['cid']} -- grep -rl influxdb "
                  f"/etc/grafana/provisioning/datasources 2>/dev/null", timeout=10):
        link("Grafana", "InfluxDB", "datasource")
    if run("pvesh get /cluster/metrics/server --output-format json 2>/dev/null", timeout=15):
        links.append({"from": "host", "to": "svc:InfluxDB", "kind": "net",
                      "label": "PVE metrics push"})
    return links


def topology(h, cts, svcs, disks):
    keys = _arr_keys()
    nodes, edges, issues, updates = [], [], [], []
    upstream = check_updates(svcs)

    def node(**kw):
        nodes.append(kw)

    # --- the internet edge ------------------------------------------------
    node(id="internet", kind="internet", label="Internet", sub="via Cloudflare",
         zone="edge", status="ok", icon="cloudflare",
         meta=[["Zone", site.tunnel_info().get("zone") or "-"],
               ["Transport", "Cloudflare Tunnel (outbound only)"]])

    # --- the host ---------------------------------------------------------
    gpus = h.get("gpus") or []
    # The host's "update" is apt's pending package count, not a version compare,
    # so it gets the same badge but keeps its own wording.
    pending = h.get("pending_updates", 0)
    hostname = run("hostname") or "pve"
    node(id="host", kind="host", label=hostname, sub=f"Proxmox {h['pve']}",
         zone="edge", status="warn" if h.get("reboot_required") else "ok", icon="proxmox",
         update="update" if pending else "current",
         meta=[["Kernel", h["kernel"]], ["Uptime", h["uptime"]], ["Load", h["load"]],
               ["Memory", h["mem"]], ["Root disk", h["disk"]],
               ["Pending updates", str(pending)],
               ["Reboot required", "yes" if h.get("reboot_required") else "no"]])
    if pending:
        updates.append({"id": "host", "name": f"{hostname} (apt)",
                        "detail": f"{pending} package{'s' if pending != 1 else ''} pending",
                        "url": None})
    # One node per card; the first keeps the bare "gpu" id it always had.
    gpu_ids = ["gpu" if i == 0 else f"gpu{i}" for i in range(len(gpus))]
    for i, gpu in enumerate(gpus):
        sub = f"driver {gpu['driver']}"
        node(id=gpu_ids[i], kind="gpu", label=gpu["name"],
             sub=f"GPU {i} · {sub}" if len(gpus) > 1 else sub,
             zone="edge", status="ok", icon="nvidia",
             meta=[["Temp", f"{gpu['temp']} C"], ["Utilisation", f"{gpu['util']} %"],
                   ["VRAM", f"{gpu['mem_used']} / {gpu['mem_total']} MiB"]])

    # --- guests -----------------------------------------------------------
    gmap = {g["id"]: g for g in guests()}
    for c in cts:
        running = c["status"] == "running"
        g = gmap.get(c["id"], {})
        # Detection already asked every guest for its address this run.
        ip = site.ct_ip(c["id"]) if g else ""
        kind_label = "VM" if c.get("type") == "qemu" else "LXC"
        node(id=f"ct:{c['id']}", kind="ct", label=f"{c['id']} {c['name']}",
             sub=ip or kind_label, zone="compute",
             status="ok" if running else "bad",
             icon="vm" if c.get("type") == "qemu" else "lxc",
             meta=[["Type", kind_label], ["Status", c["status"]],
                   ["Uptime", c["uptime"]], ["Memory", c["mem"]],
                   ["vCPU", str(g.get("maxcpu") or "-")],
                   ["IP", ip or "unknown"]])
        edges.append({"from": "host", "to": f"ct:{c['id']}", "kind": "host",
                      "label": f"hosts ({kind_label})"})
        if not running:
            issues.append(f"{kind_label} {c['id']} ({c['name']}) is {c['status']}")

    # --- services, each pinned inside its guest ----------------------------
    known_ids = {c["id"] for c in cts}
    for s in svcs:
        cid = s.get("cid")
        if cid is None:
            # Published through the tunnel, running somewhere this host cannot
            # enter. Group it under the address it answers on, so it is drawn
            # in the graph as what it is rather than dropped for having no
            # container - which is why the catalogue and downloads pages used
            # to come up empty.
            ip = s.get("ip") or "elsewhere"
            gid = f"remote:{ip}"
            if gid not in {n["id"] for n in nodes}:
                node(id=gid, kind="ct", label=ip, sub="reached over the network",
                     zone="compute", status="ok", icon="generic",
                     meta=[["Address", ip],
                           ["Seen via", "Cloudflare tunnel route"],
                           ["Identified", "no - not a guest this host can "
                                          "inspect"]])
                edges.append({"from": "host", "to": gid, "kind": "net",
                              "label": "reaches"})
        elif cid not in known_ids:
            continue
        else:
            gid = f"ct:{cid}"
        up = s["code"] in ("200", "301", "302", "307", "308", "401", "403")
        # A discovered port that does not speak HTTP is not broken - it is just
        # not a web service (a BitTorrent listener, say). Never call it down.
        status = "ok" if up else ("idle" if s.get("discovered") else "bad")
        sub = s.get("version") or ("non-HTTP port" if not up and s.get("discovered")
                                   else "discovered" if s.get("discovered") else "?")

        # A service nobody publishes releases for (a discovered port, say) has
        # no upstream to compare against - that is "not tracked", not "current".
        up_src = upstream.get(s["name"]) or {}
        latest = up_src.get("latest")
        ustate = update_state(s.get("version"), latest) if latest else "unknown"
        umeta = [["Latest", latest or ("not tracked" if s["name"] not in UPSTREAM
                                       else "lookup pending")]]
        if ustate == "update":
            # Report the version the service actually reports, Debian revision
            # and all - the normalised form is only used for the comparison.
            umeta.append(["Update", f"{s.get('version')} → {latest}"])
        elif ustate == "ahead":
            umeta.append(["Update", "running ahead of the latest stable release"])

        node(id=f"svc:{s['name']}", kind="service", label=s["name"], sub=sub,
             zone="compute", group=gid,
             status=status, icon=s.get("icon") or "generic",
             link=s["url"] if s["url"].startswith("http") else None,
             discovered=bool(s.get("discovered")),
             update=ustate, latest=latest,
             meta=[["Version", s.get("version") or "unknown"]] + umeta +
                  [["HTTP", s["code"]], ["Local", s["url"]],
                   ["Public", s.get("host") or "-"]]
                  + ([["Note", s["note"]]] if s.get("note") else []))
        if status == "bad":
            issues.append(f"{s['name']} is not responding (HTTP {s['code']})")
        if ustate == "update":
            updates.append({"id": f"svc:{s['name']}", "name": s["name"],
                            "detail": f"{s.get('version')} → {latest}",
                            "url": f"https://github.com/{up_src['repo']}/releases"
                                   if up_src.get("repo") else None})
        # Anything with a real public hostname is reachable through the tunnel.
        host = s.get("host") or ""
        if "." in host and host != "internal only":
            edges.append({"from": "svc:cloudflared", "to": f"svc:{s['name']}",
                          "kind": "tunnel", "label": host})

    edges.append({"from": "internet", "to": "svc:cloudflared", "kind": "tunnel",
                  "label": "outbound tunnel"})
    for gid in gpu_ids:
        edges.append({"from": gid, "to": "svc:Jellyfin", "kind": "gpu",
                      "label": "NVENC transcode"})

    # --- volumes and the disks under them ---------------------------------
    ctm = _ct_mounts()
    svc_vol = _service_volumes(keys)
    tab = _fstab()
    seen_disk = set()

    # Every host path a CT is given, plus any path a service actually uses,
    # plus everything /etc/fstab says should be there - so a volume that failed
    # to mount is still drawn, rather than quietly vanishing from the graph.
    roots = tuple(r for r in ([site.shared_root()] + site.bulk_roots()) if r)
    vol_paths = set(ctm) | {m for m in tab if roots and m.startswith(roots)}
    # Network shares the host has mounted, however they got there - fstab, a
    # Proxmox nfs/cifs storage under /mnt/pve, or by hand - plus any fstab
    # share that should be mounted and is not.
    try:
        live = json.loads(run("findmnt -J -o TARGET -t " + ",".join(NET_FS) +
                              " 2>/dev/null", timeout=10) or "{}")
        vol_paths |= {f["target"] for f in live.get("filesystems") or []}
    except Exception:
        pass
    vol_paths |= {m for m, t in tab.items() if t["fstype"] in NET_FS}
    for uses in svc_vol.values():
        for path, _ in uses:
            # Collapse a library path down to the volume that holds it.
            for root in list(ctm) + [r for r in [site.shared_root()] if r]:
                if path == root or path.startswith(root.rstrip("/") + "/"):
                    vol_paths.add(root)
                    break

    zpools = _zpools()
    pool_use = {}       # pool -> [dataset, ...] that the graph routes through it
    shares = {}         # server -> {"fstype", "shares": {share path, ...}}

    for path in sorted(vol_paths):
        f = _volume_facts(path, tab)
        consumers = ctm.get(path, [])
        ro_all = consumers and all(ro for _, _, ro in consumers)
        status = "ok"
        sub = f["fstype"] or "?"
        net_fs = (f["declared"] or {}).get("fstype") if not f["mounted"] else f["fstype"]
        if f["mounted"] and f["fstype"] == "zfs":
            sub = f"zfs dataset {f['dev']}"
        elif f["mounted"] and f["fstype"] in NET_FS:
            sub = f"{f['fstype']} {f['dev']}"
            if f["expected"] != path:
                sub += path[len(f["expected"]):]
        # Mounted, but not the way /etc/fstab asks for it - the classic symptom
        # of a volume that came up degraded and will be wrong again next boot.
        if f["mounted"] and f["declared"]:
            want_ro = "ro" in f["declared"]["opts"].split(",")
            if f["ro"] and not want_ro:
                status = "warn"
                sub = f"{f['fstype']}, READ-ONLY (fstab asks for rw)"
                issues.append(f"{path} is mounted read-only but /etc/fstab declares "
                              f"rw - it will fail again on reboot")
            elif f["declared"]["fstype"] not in ("auto", f["fstype"]) and \
                    not (f["declared"]["fstype"] == "ntfs-3g" and f["fstype"] == "fuseblk"):
                status = "warn"
                sub = f"{f['fstype']} (fstab says {f['declared']['fstype']})"
        if not f["mounted"]:
            # A path that resolves to / has no disk of its own: it is a plain
            # directory on the boot volume. That may be intentional, but it is
            # worth flagging because the boot SSD is small. Unless fstab says
            # something should be mounted there - then it is simply down.
            if f["mountpoint"] == "/" and not f["declared"]:
                status = "warn"
                sub = f"on the boot volume ({f['fstype']})"
                issues.append(f"{path} has no disk of its own - it lives on the "
                              f"root filesystem ({h['disk']})")
            else:
                status = "bad"
                want = f["expected"]
                sub = f"NOT MOUNTED (falls back to {f['mountpoint'] or '?'})"
                issues.append(f"{path} is not mounted"
                              + (f" ({want} is down)" if want != path else "")
                              + f" - writes land on {f['mountpoint'] or '?'}")
        elif ro_all:
            status = "warn"
        node(id=f"vol:{path}", kind="mount",
             label=os.path.basename(path.rstrip("/")) or path,
             sub=sub, zone="storage", status=status, icon="folder",
             meta=[["Host path", path], ["Mountpoint", f["mountpoint"] or "-"],
                   ["Device", f["dev"] or "-"], ["Filesystem", f["fstype"] or "-"],
                   ["Mounted", "yes" if f["mounted"] else
                    f"no (expected under {f['expected']})"],
                   ["Shared with", ", ".join(f"{c}{' (ro)' if ro else ''}"
                                             for c, _, ro in consumers) or "-"]])

        for cid, ct_path, ro in consumers:
            edges.append({"from": f"ct:{cid}", "to": f"vol:{path}", "kind": "storage",
                          "label": f"{ct_path}{' (ro)' if ro else ''}"})

        # What is underneath: a ZFS pool, a file server, or a plain disk.
        if f["mounted"] and f["fstype"] == "zfs":
            pool = f["dev"].split("/")[0]
            pool_use.setdefault(pool, []).append(f["dev"])
            edges.append({"from": f"vol:{path}", "to": f"pool:{pool}",
                          "kind": "storage", "label": f"dataset {f['dev']}"})
        elif net_fs in NET_FS:
            # Drawn even when the share is down - that is when it matters most
            # which machine it was supposed to come from.
            src = f["dev"] if f["mounted"] else f["declared"]["source"]
            server, share = _net_source(src, net_fs)
            sub_dir = path[len(f["expected"]):] if f["expected"] != path else ""
            s = shares.setdefault(server, {"fstype": net_fs, "shares": set()})
            s["shares"].add(share)
            edges.append({"from": f"vol:{path}", "to": f"share:{server}",
                          "kind": "storage",
                          "label": f"{net_fs} {share}{sub_dir}"})
        else:
            base = _base_disk(shlex.quote(f["dev"])) if f["dev"].startswith("/dev/") else None
            if base:
                did = f"disk:{base}"
                seen_disk.add(did)
                edges.append({"from": f"vol:{path}", "to": did, "kind": "storage",
                              "label": f["dev"]})

    # --- ZFS pools: dataset -> pool -> vdev -> disk ------------------------
    disk_role = {}      # disk -> what it is a member of, for the disk's detail
    for name, p in sorted(zpools.items()):
        layout = ", ".join(sorted({v["name"].rsplit("-", 1)[0] for v in p["vdevs"]
                                   if not v["aux"]})) or "?"
        degraded = p["health"] != "ONLINE"
        cap = int(p["cap"]) if p["cap"].isdigit() else 0
        status = "bad" if p["health"] in ("FAULTED", "UNAVAIL", "SUSPENDED") else \
                 "warn" if degraded or cap >= 90 else "ok"
        if degraded:
            issues.append(f"ZFS pool {name} is {p['health']}")
        elif cap >= 90:
            issues.append(f"ZFS pool {name} is {cap}% full")
        node(id=f"pool:{name}", kind="pool", label=name,
             sub=f"zfs {layout} · {human(p['size'])}, {cap}% used",
             zone="backing", status=status, icon="pool",
             meta=[["Type", "ZFS pool"], ["Layout", layout],
                   ["Health", p["health"]], ["Size", human(p["size"])],
                   ["Used", f"{human(p['alloc'])} ({cap}%)"],
                   ["Free", human(p["free"])],
                   ["Fragmentation", f"{p['frag']}%"],
                   ["Last scrub", p["scan"] or "never"],
                   ["Datasets shown", ", ".join(pool_use.get(name, [])) or "-"]]
                  + [[f"vdev {v['name']}",
                      f"{v['state']}: " + ", ".join(
                          os.path.basename(d) + ("" if st == "ONLINE" else f" {st}")
                          for d, st in v["devs"])]
                     for v in p["vdevs"]])
        for v in p["vdevs"]:
            for devpath, st in v["devs"]:
                base = _base_disk(shlex.quote(devpath))
                if not base:
                    continue
                did = f"disk:{base}"
                seen_disk.add(did)
                disk_role[base] = f"{name} ({v['name']}{'' if st == 'ONLINE' else ', ' + st})"
                edges.append({"from": f"pool:{name}", "to": did, "kind": "storage",
                              "label": f"{v['name']}: {os.path.basename(devpath)}"
                                       + ("" if st == "ONLINE" else f" {st}")})
                if st != "ONLINE":
                    issues.append(f"{base} is {st} in ZFS pool {name}")

    # --- file servers behind network mounts, and the route to each ----------
    guest_at = {g.get("ip"): g for g in (site.load().get("guests") or [])
                if g.get("ip")}
    for server, s in sorted(shares.items()):
        r = _route_to(server, s["fstype"])
        g = guest_at.get(r["ip"])
        path = (f"via {r['dev']} from {r['src']}" if r["dev"] else "no route") + \
               (f", gateway {r['via']}" if r["via"] else ", same subnet" if r["dev"] else "")
        status = "ok" if r["reachable"] else "bad"
        if not r["reachable"]:
            issues.append(f"file server {server} is not answering on port "
                          f"{r.get('port', '?')} ({path})")
        node(id=f"share:{server}", kind="share", label=server,
             sub=f"{s['fstype']} · {path}", zone="backing", status=status,
             icon="share",
             meta=[["Type", f"{s['fstype']} file server"],
                   ["Address", r["ip"] or "does not resolve"],
                   ["Guest", f"CT {g['id']}" if g else "no - another machine"],
                   ["Shares", ", ".join(sorted(s["shares"]))],
                   ["Route", path],
                   ["Interface", r["dev"] or "-"],
                   ["Source address", r["src"] or "-"],
                   ["Gateway", r["via"] or ("none (on-link)" if r["dev"] else "-")],
                   ["Answering", f"yes (tcp/{r['port']})" if r["reachable"]
                    else f"no (tcp/{r.get('port', '?')})"]])

    # --- the pool, its branches, and who has it mounted --------------------
    stor = site.storage_info()
    guest_by_ip = {g.get("ip"): g for g in (site.load().get("guests") or [])
                   if g.get("ip")}
    for pool in stor.get("pools", []):
        pid = f"vol:{pool['target']}"
        if pid not in {n["id"] for n in nodes}:
            continue
        # A union pool's mount source is its own abbreviation, so the link to
        # the disks underneath has to be drawn from the branch list instead -
        # without this the pool floats unattached and the disks look idle.
        for b in pool.get("branches", []):
            bid = f"vol:{b['target']}"
            if bid in {n["id"] for n in nodes}:
                edges.append({"from": pid, "to": bid, "kind": "storage",
                              "label": "branch"})

    # An export says who may mount; a live connection says who has. Only the
    # second is drawn, so this stays a picture of the system and not of the
    # config.
    exports = stor.get("exports", {})
    for ip in stor.get("nfs_clients", []):
        g = guest_by_ip.get(ip)
        for path in exports:
            vid = f"vol:{path}"
            if vid not in {n["id"] for n in nodes}:
                continue
            if g:
                edges.append({"from": f"ct:{g['id']}", "to": vid,
                              "kind": "storage", "label": "NFS"})
            else:
                # A client we cannot name: it answers on the export but is not
                # a guest this host can see into - a VM without a guest agent,
                # or a machine elsewhere on the network. It shares an id with
                # the services published from the same address, so a machine
                # that both mounts the share and serves something is one node
                # with both sets of links, not two nodes telling half a story.
                rid = f"remote:{ip}"
                if rid not in {n["id"] for n in nodes}:
                    node(id=rid, kind="ct", label=ip,
                         sub="reached over the network", zone="compute",
                         status="ok", icon="generic",
                         meta=[["Address", ip],
                               ["Seen via", "NFS connection to this host"],
                               ["Identified", "no - not a guest this host can "
                                              "inspect"]])
                    edges.append({"from": "host", "to": rid, "kind": "net",
                                  "label": "reaches"})
                edges.append({"from": rid, "to": vid, "kind": "storage",
                              "label": "NFS"})

    # Services pointed at a volume.
    for svc, uses in svc_vol.items():
        for path, role in uses:
            for root in sorted(vol_paths, key=len, reverse=True):
                if path == root or path.startswith(root.rstrip("/") + "/"):
                    edges.append({"from": f"svc:{svc}", "to": f"vol:{root}",
                                  "kind": "storage", "label": f"{role}: {path}"})
                    break

    # --- every physical disk, mounted or not ------------------------------
    disk_pct = {d["dev"]: d for d in disks}
    inv = run("lsblk -dnpo NAME,SIZE,MODEL,ROTA 2>/dev/null", timeout=15)
    for line in inv.splitlines():
        p = line.split(None, 1)
        if len(p) != 2:
            continue
        devpath = p[0]
        rest = p[1].rsplit(None, 1)
        size = rest[0].split()[0] if rest else "?"
        model = " ".join(rest[0].split()[1:]) if rest else ""
        rota = rest[1] if len(rest) > 1 else "1"
        base = os.path.basename(devpath)
        did = f"disk:{base}"

        health = run(f"smartctl -H {devpath} 2>/dev/null | grep -iE 'overall-health|SMART Health' "
                     f"| awk -F: '{{print $2}}'", timeout=25).strip()
        realloc = run(f"smartctl -A {devpath} 2>/dev/null | "
                      f"awk '/Reallocated_Sector_Ct/{{print $10}}'", timeout=25).strip()
        pend = run(f"smartctl -A {devpath} 2>/dev/null | "
                   f"awk '/Current_Pending_Sector/{{print $10}}'", timeout=25).strip()
        hours = run(f"smartctl -A {devpath} 2>/dev/null | "
                    f"awk '/Power_On_Hours/{{print $10}}'", timeout=25).strip()

        status, notes = "ok", []
        if realloc.isdigit() and int(realloc) > 0:
            notes.append(f"{realloc} reallocated sectors")
            status = "bad" if int(realloc) > 100 else "warn"
        if pend.isdigit() and int(pend) > 0:
            notes.append(f"{pend} pending sectors")
            status = "bad"
        if health and "PASSED" not in health.upper() and "OK" not in health.upper():
            status = "bad"
            notes.append(f"SMART: {health}")
        # A disk is busy if the graph routes through it, or if the host itself
        # has something on it - the boot disk carries / and swap but no guest
        # volume, and is anything but idle.
        own = [m for m in run(f"lsblk -nro MOUNTPOINTS {devpath} 2>/dev/null",
                              timeout=10).split() if m]
        in_use = did in seen_disk or bool(own)
        if not in_use and status == "ok":
            status = "idle"

        # Fullness of whichever volume sits on this disk.
        fill = ""
        if base in disk_role:
            fill = f"member of ZFS pool {disk_role[base]}"
        elif own:
            fill = "host: " + ", ".join(own)
        for d in disks:
            if _base_disk(d["dev"]) == base:
                fill = f"{d['pct']}% full, {d['avail']} free"
                if d["pct"] >= 95:
                    status = "warn" if status == "ok" else status
                    issues.append(f"{d['mount']} is {d['pct']}% full ({d['avail']} free)")
                break

        node(id=did, kind="disk", label=base, sub=f"{size} {'HDD' if rota == '1' else 'SSD'}",
             zone="device", status=status, icon="disk",
             meta=[["Model", model or "-"], ["Size", size],
                   ["SMART", health or "unknown"],
                   ["Power-on hours", hours or "-"],
                   ["Usage", fill or ("in use" if in_use else "not mounted")],
                   ["Notes", "; ".join(notes) or "-"]])
        if status == "bad" and notes:
            issues.append(f"{base}: {'; '.join(notes)}")

    edges.extend(_service_links(keys))

    # Drop edges whose endpoints did not materialise.
    ids = {n["id"] for n in nodes}
    edges = [e for e in edges if e["from"] in ids and e["to"] in ids]

    return {"generated": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "nodes": nodes, "edges": edges, "issues": issues, "updates": updates}


# ------------------------------------------------------------------- render
CSS = """
/* ===== SHARED CORE =========================================================
   This block is duplicated byte-for-byte in media-dashboard.py (which writes
   the static status page) and media-dashboard-web.py (which serves every
   other page and grafts the nav onto the status page). Both have to agree or
   the pages drift apart, so edit it in one file and copy it to the other:
     diff <(sed -n '/SHARED CORE ===/,/END SHARED CORE/p' media-dashboard.py) \
          <(sed -n '/SHARED CORE ===/,/END SHARED CORE/p' media-dashboard-web.py)
   The sidebar's own CSS lives in mdash_ui.py and travels with the nav.
   ========================================================================= */
@font-face{font-family:"Plex";font-weight:400;font-display:swap;src:url(/assets/font/plex-400.woff2) format("woff2")}
@font-face{font-family:"Plex";font-weight:500;font-display:swap;src:url(/assets/font/plex-500.woff2) format("woff2")}
@font-face{font-family:"Plex";font-weight:600 700;font-display:swap;src:url(/assets/font/plex-600.woff2) format("woff2")}
/* Steel and slate. Cobalt is the only interactive colour; Proxmox orange is
   reserved for the brand mark, so status colours never compete with it. */
:root{color-scheme:light;
--bg:#eef1f4;--card:#fff;--sunk:#e6eaef;--fg:#16202a;--muted:#5b6773;--line:#d9dfe6;
--ok:#1f9d55;--warn:#b7791f;--bad:#d64545;--accent:#2f5bea;--brand:#e57000;
--rail:#1b2530;--plate:#232f3b;--rail-fg:#f2f5f8;--rail-fg2:#c5ced8;--rail-mut:#8593a1;
--rail-line:#2e3b48;--rail-hov:#26323e;--rail-on:#2c3a48;
--pad:24px;--gap:14px;--r:10px;--maxw:1900px;
--shadow:0 1px 0 rgba(22,32,42,.04)}
:root[data-theme=dark]{color-scheme:dark;
--bg:#151b22;--card:#1c242d;--sunk:#121820;--fg:#e4e9ee;--muted:#8d99a6;--line:#2a3440;
--ok:#3cc47c;--warn:#e0a43a;--bad:#f06a6a;--accent:#6a88fa;--brand:#ff8a2a;
--rail:#10161d;--plate:#18212a;--rail-fg:#eef2f6;--rail-fg2:#b9c3ce;--rail-mut:#7a8794;
--rail-line:#232d38;--rail-hov:#1a232c;--rail-on:#222c37;--shadow:none}
@media (prefers-color-scheme:dark){:root:not([data-theme=light]){color-scheme:dark;
--bg:#151b22;--card:#1c242d;--sunk:#121820;--fg:#e4e9ee;--muted:#8d99a6;--line:#2a3440;
--ok:#3cc47c;--warn:#e0a43a;--bad:#f06a6a;--accent:#6a88fa;--brand:#ff8a2a;
--rail:#10161d;--plate:#18212a;--rail-fg:#eef2f6;--rail-fg2:#b9c3ce;--rail-mut:#7a8794;
--rail-line:#232d38;--rail-hov:#1a232c;--rail-on:#222c37;--shadow:none}}
@media (max-width:900px){:root{--pad:14px;--gap:12px}}
@media (max-width:520px){:root{--pad:12px;--r:9px}}
*{box-sizing:border-box}
body{margin:0 auto;padding:var(--pad);max-width:calc(var(--maxw) + var(--pad)*2);
background:var(--bg);color:var(--fg);
font:15px/1.55 "Plex",ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;
font-feature-settings:"ss02";-webkit-font-smoothing:antialiased;-webkit-text-size-adjust:100%}
.wrap{max-width:none;margin:0}
button,input,select,textarea{font-family:inherit}
h1{font-size:clamp(22px,3vw,28px);font-weight:600;margin:4px 0 4px;letter-spacing:-.02em;line-height:1.2}
.sub{color:var(--muted);font-size:14px;margin-bottom:22px;max-width:78ch}
a{color:var(--accent);text-decoration:none} a:hover{text-decoration:underline}
:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
.banner{border-radius:var(--r);padding:10px 14px;margin-bottom:16px;font-size:14px;
background:color-mix(in srgb,var(--warn) 12%,var(--card));
border:1px solid color-mix(in srgb,var(--warn) 35%,transparent)}

/* The old top bar. nav() now returns the sidebar instead, but a page that
   still builds its own .nav row keeps working. */
.nav{display:flex;gap:6px;align-items:center;flex-wrap:wrap;margin:0 0 18px}
.nav a{display:inline-flex;align-items:center;min-height:34px;padding:0 12px;
border-radius:7px;border:1px solid var(--line);background:var(--card);font-size:14px}
.nav a.on{background:var(--accent);color:#fff;border-color:var(--accent)}
.nav .sp{flex:1}

/* Panels */
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(240px,100%),1fr));
gap:var(--gap);margin-bottom:22px}
.card{background:var(--card);border:1px solid var(--line);border-radius:var(--r);
padding:16px;box-shadow:var(--shadow)}
.card h2{font-size:14px;font-weight:600;color:var(--fg);margin:0 0 10px;letter-spacing:0}
.kv{display:flex;justify-content:space-between;gap:12px;padding:3px 0;font-size:14px}
.kv span:first-child{color:var(--muted)}
.kv span:last-child{text-align:right;font-variant-numeric:tabular-nums;overflow-wrap:anywhere}
.bar{height:6px;background:var(--sunk);border-radius:3px;overflow:hidden;margin-top:6px}
.bar i{display:block;height:100%;background:var(--accent);border-radius:3px}
.bar i.warn{background:var(--warn)} .bar i.bad{background:var(--bad)}

/* Tables */
.tablewrap{background:var(--card);border:1px solid var(--line);border-radius:var(--r);
overflow-x:auto;box-shadow:var(--shadow)}
table{border-collapse:collapse;width:100%;font-size:14px;font-variant-numeric:tabular-nums}
th{text-align:left;font-size:13px;font-weight:500;color:var(--muted);
padding:10px 14px;border-bottom:1px solid var(--line);background:color-mix(in srgb,var(--sunk) 45%,var(--card))}
td{padding:10px 14px;border-bottom:1px solid var(--line);white-space:nowrap}
tr:last-child td{border-bottom:none}
tbody tr:hover td,table tr:not(.hd):hover>td{background:color-mix(in srgb,var(--sunk) 35%,transparent)}
.pill{display:inline-flex;align-items:center;gap:6px;padding:1px 9px 1px 8px;border-radius:20px;
font-size:12px;font-weight:500;line-height:20px}
.pill::before{content:"";width:6px;height:6px;border-radius:50%;background:currentColor}
.pill.ok{background:color-mix(in srgb,var(--ok) 13%,transparent);color:var(--ok)}
.pill.warn{background:color-mix(in srgb,var(--warn) 15%,transparent);color:var(--warn)}
.pill.bad{background:color-mix(in srgb,var(--bad) 13%,transparent);color:var(--bad)}
.ver{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:13px}

/* Below 760px a six-column table can only be read by dragging it sideways, so
   table.resp turns every row into a stacked card and each cell re-prints the
   header it lost as a data-label. Rows are tagged tr.hd so the header hides. */
@media (max-width:760px){
table.resp,table.resp tbody,table.resp tr,table.resp td{display:block;width:auto}
table.resp tr.hd{display:none}
table.resp tr{padding:11px 14px;border-bottom:1px solid var(--line)}
table.resp tr:last-child{border-bottom:0}
table.resp td{padding:2px 0;border:0;white-space:normal;overflow-wrap:anywhere;
display:flex;gap:14px;align-items:baseline;justify-content:space-between}
table.resp td[data-label]::before{content:attr(data-label);color:var(--muted);
font-size:13px;font-weight:500;flex:0 0 auto}
table.resp td:empty{display:none}
table.resp td:first-child,table.resp td[colspan]{display:block;font-size:15px}
table.resp td:first-child{margin-bottom:5px}
table.resp td .bar{flex:1;min-width:70px;margin-top:0}
table.wrapcells td{white-space:normal;overflow-wrap:anywhere}}

/* Touch input: 16px keeps iOS Safari from zooming the page on focus, and
   finger-sized hit areas replace the 24px-tall mouse buttons.
   The :not() pairs are load-bearing, not decoration: they lift each selector
   to (0,2,1), which outranks any single-class rule in the page CSS. Keep them. */
@media (pointer:coarse){
input:not([type=checkbox]):not([type=radio]),
select:not([multiple]):not([size]),
textarea:not([readonly]):not([disabled]){font-size:16px}
button:not(.carobtn),.nav a,.fb{min-height:40px}}
/* ===== END SHARED CORE ===== */

/* ===== Overview ===== */
.ovh{display:flex;align-items:flex-end;justify-content:space-between;gap:16px;flex-wrap:wrap;margin:4px 0 20px}
.ovh .sub{margin:0}
.fresh{font-size:13px;color:var(--muted)}
.fresh.stale{color:var(--warn)}
.blk{margin:0 0 26px;min-width:0}
.bh{display:flex;align-items:center;gap:12px;margin:0 0 10px;min-height:32px}
.bh h2{font-size:16px;font-weight:600;margin:0}
.bh .more{margin-left:auto;font-size:14px}
span.more{color:var(--muted)}
.pan{background:var(--card);border:1px solid var(--line);border-radius:var(--r)}
.empty{padding:16px;color:var(--muted);font-size:14px}
.sic{display:inline-block;width:18px;height:18px}

/* Needs attention */
.att{background:var(--card);border:1px solid var(--line);border-left:3px solid var(--warn);
border-radius:var(--r);margin:0 0 20px;padding:12px 16px 6px}
.att h2{font-size:15px;font-weight:600;margin:0 0 4px}
.att ul{list-style:none;margin:0;padding:0}
.att li{display:flex;align-items:baseline;gap:10px;padding:7px 0;font-size:14px;
border-top:1px solid var(--line)}
.att li:first-child{border-top:0}
.att li i{width:8px;height:8px;border-radius:50%;flex:0 0 auto;background:var(--warn);transform:translateY(-1px)}
.att li.bad i{background:var(--bad)} .att li.info i{background:var(--accent)}
.att li span{flex:1;min-width:0}
.att li b{font-weight:500}
.att li em{font-style:normal;color:var(--muted)}
.att li a{font-size:13px;white-space:nowrap}
.grid.xfers:empty{display:none}

/* Host strip */
.hoststrip{display:grid;grid-template-columns:minmax(170px,210px) 1fr;gap:24px;align-items:center;
background:var(--card);border:1px solid var(--line);border-radius:var(--r);padding:16px 20px;margin:0 0 26px}
.hid{display:flex;gap:12px;align-items:flex-start}
.hid .sic svg,.hid svg{width:26px;height:26px;margin:0}
.hid b{font-size:18px;font-weight:600;display:block;line-height:1.2}
.hid small{color:var(--muted);font-size:13px;line-height:1.45;display:block;margin-top:3px}
.mts{display:grid;grid-template-columns:repeat(auto-fit,minmax(118px,1fr));gap:18px}
.mt .l{font-size:13px;color:var(--muted);display:flex;align-items:center}
.mt .l svg{width:14px;height:14px;margin-right:6px}
.mt .v{font-size:22px;font-weight:600;letter-spacing:-.01em;font-variant-numeric:tabular-nums;line-height:1.3}
.mt .v small{font-size:12px;font-weight:400;color:var(--muted);margin-left:5px;letter-spacing:0}
.mt .gn{font-size:12px;color:var(--muted);margin-top:4px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
@media (max-width:900px){.hoststrip{grid-template-columns:1fr;gap:14px}}

/* Services */
.seg{display:inline-flex;padding:3px;border-radius:9px;background:var(--sunk);gap:2px;margin-left:auto}
.seg button{all:unset;cursor:pointer;padding:4px 11px;border-radius:7px;font-size:13px;font-weight:500;color:var(--muted)}
.seg button[aria-pressed=true]{background:var(--card);color:var(--fg);box-shadow:0 1px 2px rgba(0,0,0,.08)}
.seg button:disabled{opacity:.45;cursor:default}
.seg button:focus-visible{outline:2px solid var(--accent)}
.svcs{display:grid;grid-template-columns:repeat(auto-fill,minmax(min(270px,100%),1fr));gap:10px}
.svc{background:var(--card);border:1px solid var(--line);border-radius:var(--r);padding:12px 14px 10px;
display:flex;flex-direction:column;gap:8px;min-width:0}
.svc[hidden]{display:none}
.svc.down{border-color:color-mix(in srgb,var(--bad) 45%,var(--line));
background:color-mix(in srgb,var(--bad) 4%,var(--card))}
.svc .st{display:flex;align-items:center;gap:11px;min-width:0}
.svc .st .sic,.svc .st .ic16,.svc .st .icw{width:30px;height:30px;flex:0 0 auto;margin:0}
.svc .st .ic16,.svc .st .icw img{width:30px;height:30px}
.svc .nm{flex:1;min-width:0;line-height:1.3}
.svc .nm b{display:block;font-weight:600;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.svc .nm small{display:block;font-size:12px;color:var(--muted);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.svc .ub{font-size:12px;padding:3px 8px;border-radius:6px;align-self:flex-start;
background:color-mix(in srgb,var(--accent) 10%,transparent);color:var(--fg)}
.svc .sf{display:flex;align-items:center;gap:10px;font-size:13px;margin-top:auto;
border-top:1px solid var(--line);padding-top:8px;flex-wrap:wrap}
.svc .where{color:var(--muted);margin-right:auto}
.svc .sf a{font-weight:500}
.svc .sf a.lan{color:var(--muted)}
.ctl{position:relative}
.gr .ctl:empty{display:block}
.svc .ctl:empty{display:none}

/* Storage + guests */
.two{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:20px}
@media (max-width:1100px){.two{grid-template-columns:1fr}}
.vol{display:grid;grid-template-columns:auto minmax(90px,140px) 1fr auto;gap:12px;align-items:center;
padding:11px 14px;border-bottom:1px solid var(--line)}
.vol .ic16{margin:0}
.vn b{display:block;font-weight:600;font-size:14px}
.vn small,.vb small{font-size:12px;color:var(--muted)}
.vb .bar{margin:0 0 3px}
.vp{font-weight:600;font-variant-numeric:tabular-nums;font-size:14px}
.smart{display:flex;gap:10px;align-items:baseline;padding:10px 14px;font-size:13px;border-bottom:1px solid var(--line)}
.smart:last-child{border-bottom:0}
.smart i{width:8px;height:8px;border-radius:50%;flex:0 0 auto;background:var(--ok)}
.smart.bad i{background:var(--bad)}
.smart.bad{background:color-mix(in srgb,var(--bad) 5%,transparent)}
.smart b{font-weight:500}
.gr{display:grid;grid-template-columns:10px 36px minmax(80px,1fr) auto 56px 30px;gap:12px;align-items:center;
padding:9px 14px;border-bottom:1px solid var(--line);font-size:14px}
.gr:last-child{border-bottom:0}
.gr .led{width:10px;height:10px;border-radius:2px;background:var(--muted)}
.gr .led.running{background:var(--ok)}
.gr .led.stopped{background:transparent;outline:1px solid var(--muted);outline-offset:-1px}
.gid{color:var(--muted);font-variant-numeric:tabular-nums}
.gname{font-weight:600;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.gm,.gu{color:var(--muted);font-size:13px;font-variant-numeric:tabular-nums;white-space:nowrap}
@media (max-width:620px){.gr{grid-template-columns:10px 32px 1fr auto 30px}.gu{display:none}
.vol{grid-template-columns:auto 1fr auto}.vp{grid-row:1;grid-column:3}.vb{grid-column:1/-1}}

/* Live panels */
.live .pan{min-height:120px}
.dl{display:grid;grid-template-columns:minmax(0,1fr) 120px 92px;gap:12px;align-items:center;
padding:9px 14px;border-bottom:1px solid var(--line);font-size:14px}
.dl:last-child{border-bottom:0}
.dl .n{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.dl .n small{display:block;font-size:12px;color:var(--muted)}
.dl .bar{margin:0}
.dl .r{text-align:right;font-size:13px;color:var(--muted);font-variant-numeric:tabular-nums}
.tadd{display:flex;gap:8px;padding:12px 14px;border-bottom:1px solid var(--line)}
.tadd input{flex:1;min-width:0;padding:8px 11px;border:1px solid var(--line);border-radius:7px;
background:var(--bg);color:var(--fg);font-size:14px}
.tadd button{padding:8px 14px;border:0;border-radius:7px;background:var(--accent);color:#fff;font-weight:600;cursor:pointer;font-size:14px}
.ti{display:flex;align-items:flex-start;gap:10px;padding:9px 14px;border-bottom:1px solid var(--line);font-size:14px}
.ti:last-child{border-bottom:0}
.ti input{width:16px;height:16px;margin:3px 0 0;accent-color:var(--accent);flex:0 0 auto}
.ti label{flex:1;min-width:0;overflow-wrap:anywhere;cursor:pointer}
.ti label small{display:block;font-size:12px;color:var(--muted)}
.ti.done label{color:var(--muted);text-decoration:line-through}
.ti button{all:unset;cursor:pointer;color:var(--muted);font-size:18px;line-height:1;padding:0 4px;border-radius:5px}
.ti button:hover{color:var(--bad)}
.tmore{all:unset;cursor:pointer;display:block;padding:9px 14px;font-size:13px;color:var(--accent)}

/* Recently added */
.carousel{position:relative}
.ptrack{display:flex;gap:14px;overflow-x:auto;scroll-behavior:smooth;scroll-snap-type:x proximity;
padding:4px 2px 12px;scrollbar-width:thin;scrollbar-color:var(--line) transparent}
.poster{flex:0 0 clamp(112px,30vw,148px);scroll-snap-align:start;display:block;color:var(--fg);text-decoration:none}
.poster:hover{text-decoration:none}
.poster img{display:block;width:100%;aspect-ratio:2/3;object-fit:cover;background:var(--sunk);
border-radius:8px;border:1px solid var(--line)}
.poster:hover img{border-color:var(--accent)}
.poster .pt{display:block;padding-top:7px;font-size:13px;font-weight:500;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.poster .pm{display:block;font-size:12px;color:var(--muted)}
.carobtn{position:absolute;top:34%;z-index:2;width:36px;height:36px;border-radius:50%;
border:1px solid var(--line);background:var(--card);color:var(--fg);cursor:pointer;font-size:20px;line-height:1;
display:grid;place-items:center}
.carobtn.prev{left:-8px}.carobtn.next{right:-8px}
@media (hover:none){.carobtn{display:none}}
"""


def bar(pct):
    cls = "bad" if pct >= 90 else ("warn" if pct >= 75 else "")
    return f'<div class="bar"><i class="{cls}" style="width:{min(pct,100)}%"></i></div>'


def _issue_text(i):
    return i if isinstance(i, str) else (i.get("text") or i.get("msg") or str(i))


def _short_up(text):
    """'1 week, 1 day, 23 hours, 15 minutes' -> '8d 23h'."""
    n = {"week": 0, "day": 0, "hour": 0, "minute": 0}
    for num, unit in re.findall(r"(\d+)\s+(week|day|hour|min)", text or ""):
        n["minute" if unit == "min" else unit] += int(num)
    d = n["week"] * 7 + n["day"]
    if d:
        return f"{d}d {n['hour']}h"
    if n["hour"]:
        return f"{n['hour']}h {n['minute']}m"
    return f"{n['minute']}m" if n["minute"] else (text or "")


def render(h, cts, svcs, disks, latest, topo=None):
    """The Overview page. Static HTML the web service serves and decorates.

    Hooks the web service relies on (keep them if you change the markup):
      <div class="wrap">            the sprite and sidebar are grafted in after it
      <div class="grid xfers">      transfer cards are injected into it
      <span class="sic" data-k=".." data-n=".."></span>   replaced by an icon
      [data-ctl="svc:<name>"|"ct:<id>"] with a .ctl child  admin buttons go there
      #ovs                          swapped in place on the soft refresh
      #downloads, #todo             filled live by the web service
    """
    esc = html.escape
    topo = topo or {}
    stamp = int(time.time())
    updates = {u.get("id"): u for u in topo.get("updates") or []}
    issues = [_issue_text(i) for i in topo.get("issues") or []]
    host = run("hostname") or "pve"

    def sic(kind, name):
        return f'<span class="sic" data-k="{kind}" data-n="{esc(name)}"></span>'

    def meter(label, value, sub, pct):
        lv = "bad" if pct >= 90 else "warn" if pct >= 75 else ""
        return (f'<div class="mt"><div class="l">{label}</div>'
                f'<div class="v">{value}<small>{sub}</small></div>'
                f'<div class="bar"><i class="{lv}" style="width:{min(100, pct)}%"></i></div></div>')

    p = ["<!doctype html>", "<!-- generated by media-dashboard.py -->",
         '<meta charset="utf-8">',
         f"<title>Overview - {esc(host)}</title>",
         '<meta name="viewport" content="width=device-width,initial-scale=1">',
         '<meta name="color-scheme" content="light dark">',
         '<meta name="theme-color" content="#eef1f4" media="(prefers-color-scheme:light)">',
         '<meta name="theme-color" content="#151b22" media="(prefers-color-scheme:dark)">',
         f"<style>{CSS}</style>", '<div class="wrap">']

    # ---- summary
    real = [s for s in svcs if not s.get("discovered")]
    down = [s for s in real if s["code"] in ("000", "", "502", "503", "504")]
    stopped = [c for c in cts if c["status"] != "running"]
    bits = []
    bits.append(f"{len(real) - len(down)} of {len(real)} services answering"
                if down else f"All {len(real)} services answering")
    bits.append(f"{len(stopped)} guest{'s' if len(stopped) != 1 else ''} stopped"
                if stopped else f"all {len(cts)} guests running")
    svc_updates = [u for k, u in updates.items() if str(k).startswith("svc:")]
    if svc_updates:
        bits.append(f"{len(svc_updates)} app update{'s' if len(svc_updates) != 1 else ''} available")
    p.append('<div id="ovs">')
    p.append(f'<header class="ovh"><div><h1>Overview</h1>'
             f'<p class="sub">{esc(", ".join(bits)).capitalize()}.</p></div>'
             f'<span class="fresh" data-ts="{stamp}" title="Collected '
             f'{datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")}">'
             f'Updated just now</span></header>')

    # ---- needs attention: one panel instead of a stack of banners
    att = []
    if h["reboot_required"]:
        att.append(("warn", "Reboot required", "A package update needs the host restarted.",
                    '<a href="/proxmox">Proxmox</a>'))
    if h["pending_updates"]:
        n = h["pending_updates"]
        att.append(("info", f"{n} host package update{'s' if n != 1 else ''}",
                    "Pending on the Proxmox host.", '<a href="/appstore">App store</a>'))
    for t in issues:
        lv = "bad" if any(w in t for w in ("not responding", "FAILED", "DEGRADED",
                                            "not mounted", "is stopped")) else "warn"
        att.append((lv, t, "", ""))
    if att:
        p.append('<section class="att" aria-label="Needs attention"><h2>Needs attention</h2><ul>')
        for lv, title, detail, link in att:
            p.append(f'<li class="{lv}"><i></i><span><b>{esc(title)}</b>'
                     + (f' <em>{esc(detail)}</em>' if detail else "")
                     + f'</span>{link}</li>')
        p.append("</ul></section>")

    # Transfer cards are injected here by the web service.
    p.append('<div class="grid xfers"></div>')

    # ---- host strip
    cores = os.cpu_count() or 1
    try:
        load1 = float(h["load"].split()[0])
    except (ValueError, IndexError):
        load1 = 0.0
    lp = round(100 * load1 / cores)
    p.append('<section class="hoststrip">')
    p.append(f'<div class="hid">{sic("sym", "proxmox")}<div><b>{esc(host)}</b>'
             f'<small>Proxmox {esc(h["pve"])}<br>kernel {esc(h["kernel"])}<br>'
             f'up {esc(_short_up(h["uptime"]))}</small></div></div>')
    p.append('<div class="mts">')
    p.append(meter("Load", f"{load1:.2f}", f"on {cores} threads", lp))
    try:
        used, tot = [x.strip() for x in h["mem"].replace("GiB", "").split("/")]
        p.append(meter("Memory", used, f"of {tot} GiB", h["mem_pct"]))
    except ValueError:
        p.append(meter("Memory", esc(h["mem"]), "", h["mem_pct"]))
    p.append(meter("Root disk", f'{h["disk_pct"]}%', esc(h["disk"].split("(")[0].strip()),
                   h["disk_pct"]))
    if h["thin_pct"]:
        p.append(meter("LVM thin", f'{h["thin_pct"]}%', "guest disks", h["thin_pct"]))
    for i, g in enumerate(h["gpus"]):
        try:
            vp = round(100 * int(g["mem_used"]) / max(1, int(g["mem_total"])))
        except ValueError:
            vp = 0
        p.append(f'<div class="mt gpu" title="{esc(g["name"])}, driver {esc(g["driver"])}">'
                 f'<div class="l">{sic("sym", "nvidia")}GPU {i}</div>'
                 f'<div class="v">{esc(g["temp"])}&deg;<small>{esc(g["util"])}% busy</small></div>'
                 f'<div class="bar"><i style="width:{vp}%"></i></div>'
                 f'<div class="gn">{esc(g["mem_used"])} / {esc(g["mem_total"])} MiB VRAM</div></div>')
    p.append("</div></section>")

    # ---- services
    nd = len(down)
    nu = sum(1 for s in svcs if updates.get("svc:" + s["name"]))
    p.append('<section class="blk" id="services"><div class="bh"><h2>Services</h2>'
             '<div class="seg" role="group" aria-label="Show">'
             f'<button data-f="all" aria-pressed="true">All {len(svcs)}</button>'
             f'<button data-f="down" aria-pressed="false"{" disabled" if not nd else ""}>Down {nd}</button>'
             f'<button data-f="upd" aria-pressed="false"{" disabled" if not nu else ""}>Updates {nu}</button>'
             '</div></div><div class="svcs">')
    order = sorted(svcs, key=lambda s: (s["code"] not in ("000", "", "502", "503", "504"),
                                         s.get("discovered", False), s["name"].lower()))
    for s in order:
        is_down = s["code"] in ("000", "", "502", "503", "504")
        state = "found" if s.get("discovered") else "down" if is_down else "up"
        label = {"found": "Found", "down": "Down", "up": "Up"}[state]
        u = updates.get("svc:" + s["name"])
        host_ = s.get("host") or ""
        links = []
        if "." in host_:
            links.append(f'<a href="https://{esc(host_)}" target="_blank" rel="noopener">Open</a>')
        if s["url"] not in ("-", ""):
            links.append(f'<a class="lan" href="{esc(s["url"])}" target="_blank" rel="noopener" '
                         f'title="{esc(s["url"])}">LAN</a>')
        cls = f"svc {state}" + (" upd" if u else "")
        p.append(f'<article class="{cls}" data-ctl="svc:{esc(s["name"])}" '
                 f'data-running="{0 if is_down else 1}" data-name="{esc(s["name"].lower())}">'
                 f'<div class="st">{sic("svc", s["name"])}<div class="nm"><b>{esc(s["name"])}</b>'
                 f'<small>{esc(s["version"] or "version unknown")}</small></div>'
                 f'<span class="pill {"ok" if state == "up" else "bad" if state == "down" else "warn"}" '
                 f'title="HTTP {esc(s["code"] or "none")}">{label}</span></div>')
        if u:
            href = u.get("url")
            txt = esc(u.get("detail") or "update available")
            p.append('<div class="ub">Update ' + (f'<a href="{esc(href)}" target="_blank" '
                                                   f'rel="noopener">{txt}</a>' if href else txt)
                     + "</div>")
        p.append(f'<div class="sf"><span class="where">{esc(str(s["ct"]))}</span>'
                 f'{"".join(links)}<div class="ctl"></div></div></article>')
    p.append("</div></section>")

    # ---- storage + guests
    p.append('<div class="two">')
    if disks:
        p.append('<section class="blk"><div class="bh"><h2>Storage</h2></div><div class="pan">')
        # Datasets on one pool share one SMART verdict - say it once.
        groups = {}
        for d in disks:
            groups.setdefault((d["health"], d["warn"]), []).append(d)
        for (health, warn), ds in groups.items():
            for d in ds:
                p.append(f'<div class="vol">{sic("sym", "disk")}<div class="vn"><b>{esc(d["mount"])}</b>'
                         f'<small>{esc(d["dev"])}</small></div>'
                         f'<div class="vb"><div class="bar"><i class="'
                         f'{"bad" if d["pct"] >= 90 else "warn" if d["pct"] >= 75 else ""}" '
                         f'style="width:{d["pct"]}%"></i></div>'
                         f'<small>{esc(d["used"])} of {esc(d["size"])}, {esc(d["avail"])} free</small></div>'
                         f'<span class="vp">{d["pct"]}%</span></div>')
            ok = health.upper().startswith("PASSED") and not warn
            who = ds[0]["dev"].split("/")[0] if len(ds) > 1 else ds[0]["mount"]
            p.append(f'<div class="smart {"ok" if ok else "bad"}"><i></i><span>'
                     f'<b>Disk health{" for " + esc(who) if len(groups) > 1 or len(ds) > 1 else ""}:</b> '
                     f'{esc(health)}' + (f'. {esc(warn).replace("realloc", "reallocated sectors")}' if warn else "")
                     + '</span></div>')
        p.append("</div></section>")
    p.append('<section class="blk"><div class="bh"><h2>Guests</h2>'
             '<a class="more" href="/proxmox">Manage</a></div><div class="pan">')
    for c in cts:
        run_ = c["status"] == "running"
        p.append(f'<div class="gr" data-ctl="ct:{c["id"]}" data-running="{1 if run_ else 0}">'
                 f'<span class="led {esc(c["status"])}"></span>'
                 f'<span class="gid">{c["id"]}</span><b class="gname">{esc(c["name"])}</b>'
                 f'<span class="gm">{esc(c["mem"]) if run_ else esc(c["status"])}</span>'
                 f'<span class="gu" title="up {esc(c["uptime"])}">{esc(_short_up(c["uptime"])) if run_ else ""}</span>'
                 f'<div class="ctl"></div></div>')
    p.append("</div></section></div>")

    # ---- recently added
    if latest:
        jf = site.find("Jellyfin") or {}
        jf_base = f"https://{jf['host']}" if jf.get("host") else jf.get("url") or ""
        p.append('<section class="blk"><div class="bh"><h2>Recently added</h2>'
                 '<a class="more" href="/catalog">Library</a></div>'
                 '<div class="carousel"><button class="carobtn prev" aria-label="Scroll left" '
                 'onclick="ptScroll(-1)">&#8249;</button><div class="ptrack" id="ptrack">')
        for it in latest:
            play = f'{jf_base}/web/#/details?id={it["id"]}&serverId={it["server"]}'
            meta = ", ".join(x for x in (str(it["year"]), it["runtime"]) if x)
            p.append(f'<a class="poster" href="{esc(play)}" target="_blank" rel="noopener" '
                     f'title="Open {esc(it["name"])} in Jellyfin">'
                     f'<img loading="lazy" src="/api/poster?id={esc(it["id"])}" alt="">'
                     f'<span class="pt">{esc(it["name"])}</span>'
                     f'<span class="pm">{esc(meta)}</span></a>')
        p.append('</div><button class="carobtn next" aria-label="Scroll right" '
                 'onclick="ptScroll(1)">&#8250;</button></div></section>')
    p.append("</div>")   # /#ovs

    # ---- live panels, filled by the web service and left alone on refresh
    p.append('<div class="two live"><section class="blk"><div class="bh"><h2>Downloads</h2></div>'
             '<div id="downloads" class="pan"><div class="empty">Checking the download client&hellip;</div></div></section>'
             '<section class="blk"><div class="bh"><h2>To do</h2><span class="more" id="todon"></span></div>'
             '<div id="todo" class="pan"></div></section></div>')
    p.append(OV_JS)
    p.append("</div>")
    return "\n".join(p)


# Filters, the "updated" clock, and an in-place refresh that replaces only
# #ovs - the to-do box and downloads keep their state, unlike a meta refresh.
OV_JS = r"""<script>
function ptScroll(d){var t=document.getElementById('ptrack');if(t)t.scrollBy({left:d*t.clientWidth*0.8,behavior:'smooth'});}
(function(){
function ago(){var e=document.querySelector('.fresh');if(!e)return;var s=Math.round(Date.now()/1000-(+e.dataset.ts));
  e.textContent=s<90?'Updated just now':'Updated '+Math.round(s/60)+' min ago';e.classList.toggle('stale',s>600);}
var F='all';
function filt(){document.querySelectorAll('#services .seg button').forEach(function(b){b.setAttribute('aria-pressed',b.dataset.f===F)});
  document.querySelectorAll('#services .svc').forEach(function(a){a.hidden=F==='down'?!a.classList.contains('down'):F==='upd'?!a.classList.contains('upd'):false});}
document.addEventListener('click',function(e){var b=e.target.closest('#services .seg button');if(b&&!b.disabled){F=b.dataset.f;filt();}});
async function refresh(){
  if(document.visibilityState!=='visible'||document.querySelector('.smod.on'))return;
  try{var r=await fetch(location.pathname,{cache:'no-store'});if(!r.ok)return;
    var d=new DOMParser().parseFromString(await r.text(),'text/html');var n=d.getElementById('ovs'),o=document.getElementById('ovs');
    if(n&&o){o.replaceWith(n);filt();ago();if(window.ovDecorate)window.ovDecorate();}}catch(e){}}
ago();setInterval(ago,30000);setInterval(refresh,120000);
})();
</script>"""


def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    # Re-walk the host first: containers get created, services get moved, the
    # uplink gets a new lease. Everything below reads the result, and the web
    # UI reads the cache this leaves behind rather than paying for detection.
    try:
        site.load(refresh=True)
    except Exception as e:
        print(f"site detection failed, using last known: {e}")
        site.load()
    h, cts, svcs, disks = host_info(), ct_info(), services(), media_disks()

    # The topology snapshot is a bonus - never let it break the status page.
    # It runs first now because the Overview shows its issues and updates.
    topo = None
    try:
        topo = topology(h, cts, svcs, disks)
        os.makedirs(os.path.dirname(TOPO_FILE), exist_ok=True)
        tmp = TOPO_FILE + ".tmp"
        with open(tmp, "w") as f:
            json.dump(topo, f)
        shutil.move(tmp, TOPO_FILE)
        os.chmod(TOPO_FILE, 0o644)
    except Exception as e:
        print(f"topology collection failed: {e}")

    page = render(h, cts, svcs, disks, recently_added(), topo)
    tmp = OUT_FILE + ".tmp"
    with open(tmp, "w") as f:
        f.write(page)
    shutil.move(tmp, OUT_FILE)
    os.chmod(OUT_FILE, 0o644)

    # What this host publishes to any dashboard federating it. Written here
    # rather than computed on request so serving it is a file read and the web
    # service needs no extra privilege - see mdash_fleet.
    try:
        fleet.write_export(fleet.build_export(
            host=h, guests=cts, services=svcs, disks=disks,
            issues=(topo or {}).get("issues") or [],
            updates=(topo or {}).get("updates") or [],
            bridges=site.load().get("bridges", {}),
            storage=site.storage_info(), tunnel=site.tunnel_info(),
            name=run("hostname") or "pve"))
    except Exception as e:
        print(f"fleet export failed: {e}")


if __name__ == "__main__":
    main()
