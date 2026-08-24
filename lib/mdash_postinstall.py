"""The post-install jobs everyone does to a fresh Proxmox host, as buttons.

A new PVE install needs the same handful of changes almost every time: point
apt at a repository the host can actually reach, stop the subscription notice,
turn on unattended security updates, and switch off the clustering daemons on a
node that will never be in a cluster. People do this by pasting somebody's
post-install script into a root shell, which works and is also the single most
dangerous habit in the Proxmox world - an opaque script, run as root, that
nobody read.

This is the same work with the opacity removed:

*Nothing runs unless it is pressed.* There is no "harden this host" button that
does nine things. Each task is its own row with its own button.

*Every task says what it will change before it changes it.* The Changes column
is not a summary - it lists the files and units the task touches, and those are
the same paths detection reads back afterwards. A preview that lied would show
up immediately as a task that still reads "not applied" after being applied.

*Every task can be undone.* Not "you can put it back by hand" - a Revert button
that runs the inverse. Where an undo would be a lie, the button is not offered
and the row says why.

*State is read from the host, not remembered.* Nothing here keeps a record of
what it did. Each row asks the host what is true right now, so a task somebody
did by hand, or with one of those scripts, or through the Proxmox GUI, reads as
applied - because it is. That also means this page is useful on a host it has
never touched.

The last point has a consequence worth stating plainly: several of these
changes are also made by popular post-install scripts, and two things editing
the same file is how hosts break. So each task also reports its *owner* - the
mechanism that made the state true - and refuses to fight one it does not
recognise. A host where ProxMenux already patches the subscription notice on
every apt run gets told exactly that, and no second patcher is installed.

The privileged half lives in media-dashboard-runner. This module decides what
to show and what to ask for; it never runs any of it. See the module docstring
there for why that split exists.
"""
import html
import json
import os
import re
import subprocess
import sys
import threading
import time

# Where a task stashes anything it needs to be able to undo - the original of a
# vendor file it patched, and a note of what it did. Under /var/lib rather than
# /etc because it is state this software owns, not configuration a person edits.
STATE_DIR = "/var/lib/media-dashboard/postinstall"

# Files this module's tasks write all carry MARKER in their header comment,
# which is how "did we do this, or did something else" is answered - and
# therefore how the page knows whether it is entitled to offer an undo. It
# carries no comment character of its own because apt.conf and shell disagree
# about which one that is.
MARKER = "managed by media-dashboard post-install"

NAG_JS = "/usr/share/javascript/proxmox-widget-toolkit/proxmoxlib.js"
NAG_HOOK = "/etc/apt/apt.conf.d/95mdash-no-nag"
NAG_SCRIPT = "/usr/local/bin/mdash-nag-patch.sh"
AUTO_UPGRADES = "/etc/apt/apt.conf.d/20auto-upgrades"
UU_LOCAL = "/etc/apt/apt.conf.d/52unattended-upgrades-local"

# The stock test in proxmoxlib.js that raises the dialogue. Matching the source
# rather than a version number means a release that moves the line still
# matches, and a release that rewrites the check reads as "not patched" instead
# of silently claiming to be.
NAG_TEST = "res.data.status.toLowerCase() !== 'active'"

HA_UNITS = ("pve-ha-lrm", "pve-ha-crm", "corosync")

# Proxmox's own KSM tuner. Debian's "ksmtuned" package is a different
# thing that installs a unit of the same name, and pulling it onto a PVE
# host gives it two daemons fighting over /sys/kernel/mm/ksm.
KSM_UNIT = "ksmtuned"
KSM_PKG = "ksm-control-daemon"


def _main_attr(name, default=None):
    """Borrow the chrome from the web module without importing it."""
    return getattr(sys.modules.get("__main__"), name, default)


# ------------------------------------------------------------------ probing

def _run(argv, timeout=15):
    """Run a read-only probe and return its output, or "" if it did not work.

    A list, never a string: nothing on this page should be capable of
    assembling a shell word, and none of these need a shell.
    """
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
        return (r.stdout or "").strip()
    except Exception:
        return ""


def _installed(pkg):
    return _run(["dpkg-query", "-W", "-f", "${Status}", pkg]).startswith("install ok")


def _enabled(unit):
    """systemctl's own word for the unit, e.g. enabled / disabled / masked."""
    return _run(["systemctl", "is-enabled", unit]) or "unknown"


def _apt_config():
    """Effective apt configuration, as apt itself resolves it.

    Reading 20auto-upgrades directly would only find what one file says. Any of
    the twenty files in apt.conf.d can override it, and on a host where two
    post-install scripts have both been run, one of them usually does.
    """
    out = {}
    for line in _run(["apt-config", "dump"], timeout=20).splitlines():
        m = re.match(r'^(\S+)\s+"(.*)";$', line)
        if m:
            out[m.group(1)] = m.group(2)
    return out


def _repos():
    """The APT repository picture, from the API the GUI's own panel uses.

    Parsing sources.list.d by hand would mean reimplementing deb822, one-line
    format, and the Enabled: field - and getting it subtly wrong on the host
    where it matters. pvesh already knows, and its standard-repos list reports
    each well-known repository as configured-and-on, configured-and-off, or
    absent, which is exactly the three-way answer a row here needs.
    """
    node = os.uname().nodename
    txt = _run(["pvesh", "get", f"/nodes/{node}/apt/repositories",
                "--output-format", "json"], timeout=25)
    try:
        return json.loads(txt)
    except Exception:
        return {}


def _std(repos, handle):
    """Status of a standard repository: 1 on, 0 configured but off, None absent."""
    for s in repos.get("standard-repos") or []:
        if s.get("handle") == handle:
            return s.get("status")
    return None


def _ours(path):
    """True when this module wrote the file - and may therefore remove it."""
    try:
        with open(path) as f:
            return MARKER in f.read(4096)
    except OSError:
        return False


# -------------------------------------------------------------- detection
#
# Each detector answers four things:
#
#   state    on | off | partial | n/a        what is true now
#   detail   one line of evidence            why we say so
#   owner    what made it true, or ""        so nothing fights a foreign manager
#   undo     whether Revert is offered       and if not, the row says why
#
# "n/a" is a real answer, not a failure: disabling the HA stack on a clustered
# node would break the cluster, so on such a host the task refuses to exist.


def _detect_repo():
    r = _repos()
    if not r:
        return ("unknown", "could not read the repository configuration", "", False)
    ent, nosub, test = _std(r, "enterprise"), _std(r, "no-subscription"), _std(r, "test")
    extra = []
    if test == 1:
        extra.append("the test repository is also on")
    if _std(r, "ceph-squid-enterprise") == 1:
        extra.append("the Ceph enterprise repository is on")
    tail = ("; " + ", ".join(extra)) if extra else ""
    if nosub == 1 and ent != 1:
        return ("on", "no-subscription is on, enterprise is off" + tail, "", True)
    if nosub == 1 and ent == 1:
        return ("partial", "both repositories are on - apt will still fail on "
                           "enterprise without a subscription key" + tail, "", True)
    if ent == 1:
        return ("off", "enterprise is on; without a subscription key every "
                       "apt update fails against it" + tail, "", False)
    return ("off", "no Proxmox repository is enabled" + tail, "", False)


def _detect_nag():
    try:
        with open(NAG_JS, errors="replace") as f:
            js = f.read()
    except OSError:
        return ("n/a", "the web toolkit is not installed on this host", "", False)
    patched = NAG_TEST not in js
    if not patched:
        return ("off", "the subscription dialogue appears on every login", "", False)
    if _ours(NAG_HOOK):
        return ("on", "the check is patched out and reapplied after upgrades",
                "this dashboard", True)
    for mark, who in (("PROXMENUX", "ProxMenux"), ("tteck", "a tteck script"),
                      ("community-scripts", "a community post-install script")):
        if mark in js:
            return ("on", "the check is already patched out", who, False)
    return ("on", "the check is already patched out", "something else", False)


def _detect_updates():
    if not _installed("unattended-upgrades"):
        return ("off", "unattended-upgrades is not installed", "", False)
    c = _apt_config()
    on = c.get("APT::Periodic::Unattended-Upgrade") == "1"
    lists = c.get("APT::Periodic::Update-Package-Lists") == "1"
    timer = _enabled("apt-daily-upgrade.timer") == "enabled"
    owner = ""
    for p in (UU_LOCAL, AUTO_UPGRADES):
        try:
            with open(p) as f:
                head = f.read(400)
        except OSError:
            continue
        if MARKER in head:
            owner = "this dashboard"
            break
        m = re.search(r"Generated by (\S+)", head)
        if m:
            owner = m.group(1).rstrip(".,;")
            break
    if on and lists and timer:
        return ("on", "installed, enabled, and the daily timer is running",
                owner, owner == "this dashboard")
    if not timer:
        return ("partial", "configured, but apt-daily-upgrade.timer is not "
                           "enabled - so nothing actually runs", owner, False)
    return ("partial", "installed, but APT::Periodic::Unattended-Upgrade is not 1",
            owner, False)


def _detect_ha():
    if os.path.exists("/etc/pve/corosync.conf"):
        return ("n/a", "this node is in a cluster - the HA stack is required",
                "", False)
    states = {u: _enabled(u) for u in HA_UNITS}
    off = [u for u, s in states.items() if s in ("disabled", "masked")]
    if len(off) == len(HA_UNITS):
        return ("on", "pve-ha-lrm, pve-ha-crm and corosync are all disabled",
                "", True)
    if off:
        return ("partial", "still enabled: " +
                ", ".join(u for u in HA_UNITS if u not in off), "", False)
    return ("off", "all three are enabled and idling on a host with no cluster",
            "", False)


def _detect_ksm():
    # Judged by the unit, not by a package name. Proxmox ships this daemon in
    # ksm-control-daemon while Debian has an unrelated package literally called
    # ksmtuned; asking dpkg about the latter on a PVE host answers "no" about a
    # daemon that is right there and running, and acting on that answer would
    # install a second, conflicting tuner.
    st = _enabled(KSM_UNIT)
    if st == "unknown":
        return ("off", f"{KSM_PKG} is not installed", "", False)
    if st != "enabled":
        return ("off", f"{KSM_UNIT} is installed but not enabled", "", False)
    try:
        with open("/sys/kernel/mm/ksm/pages_sharing") as f:
            shared = int(f.read().strip() or 0)
    except (OSError, ValueError):
        shared = 0
    if shared:
        saved = shared * os.sysconf("SC_PAGE_SIZE") / (1024 ** 3)
        return ("on", f"running, currently sharing {saved:.1f} GiB of guest memory",
                "", True)
    return ("on", "running; nothing merged yet, which is normal until memory "
                  "gets tight", "", True)


def _cpu_microcode():
    """The microcode package for this CPU, or "" if we do not know one."""
    try:
        with open("/proc/cpuinfo") as f:
            info = f.read(4096)
    except OSError:
        return ""
    if "GenuineIntel" in info:
        return "intel-microcode"
    if "AuthenticAMD" in info:
        return "amd64-microcode"
    return ""


def _detect_microcode():
    pkg = _cpu_microcode()
    if not pkg:
        return ("n/a", "no microcode package is published for this CPU", "", False)
    if _installed(pkg):
        return ("on", f"{pkg} is installed and loaded at boot", "", True)
    return ("off", f"{pkg} is not installed - the CPU runs the microcode "
                   f"burned into it at the factory", "", False)


# ------------------------------------------------------------------- tasks
#
# changes[] is the preview, and it is deliberately written as paths and values
# rather than as commands. The runner owns the commands; if this listed them it
# would be a second copy of them, free to drift, and the whole point of the
# split is that the web half never describes a command line.
#
# It is kept honest by construction instead: every path named here is a path
# the detector above reads back. A change that did not happen leaves the row
# saying "not applied", which is a great deal louder than a stale comment.

TASKS = [
    {
        "id": "repo",
        "title": "Use the no-subscription repository",
        "why": "A host with no subscription key still points at the enterprise "
               "repository, so every apt update ends in 401 and the host quietly "
               "stops receiving updates - including security ones. Switching to "
               "the no-subscription repository is what makes updates work at all.",
        "changes": [
            "adds the pve-no-subscription repository if it is missing, through "
            "the same API the GUI's Repositories panel uses",
            "disables every enabled enterprise repository entry, PVE and Ceph",
            "leaves the Debian and third-party repositories alone",
        ],
        "undoes": "puts the PVE enterprise repository back on and the "
                  "no-subscription one off. Ceph repositories are left alone - "
                  "turning one back on would break apt a second way",
        "detect": _detect_repo,
    },
    {
        "id": "nag",
        "title": "Remove the subscription notice",
        "why": "The 'no valid subscription' dialogue appears on every single "
               "login to the web GUI. It is cosmetic, and this does not create "
               "or fake a subscription - it turns off the check that raises the "
               "dialogue.",
        "changes": [
            f"patches one test out of {NAG_JS}",
            f"keeps the untouched original in {STATE_DIR}",
            f"installs {NAG_SCRIPT} and an apt hook at {NAG_HOOK}, so a "
            "toolkit upgrade that restores the file gets re-patched",
        ],
        "undoes": "restores the original file and removes both the hook and "
                  "the script",
        "detect": _detect_nag,
    },
    {
        "id": "updates",
        "title": "Install security updates automatically",
        "why": "Otherwise updates happen when somebody remembers. This installs "
               "them on the schedule apt already runs on, and mails a report. It "
               "will not reboot the host, and it will not remove a package - a "
               "resolver that decided to drop proxmox-ve would take the "
               "hypervisor with it, so removals are refused rather than trusted.",
        "changes": [
            "installs unattended-upgrades if it is missing",
            f"writes {AUTO_UPGRADES} - the daily update and upgrade switches",
            f"writes {UU_LOCAL} - no removals, no downgrades, no automatic "
            "reboot, mail to root on change",
            "enables apt-daily.timer and apt-daily-upgrade.timer",
        ],
        "undoes": "removes both files, restoring anything they replaced, which "
                  "turns the periodic upgrade back off. The package stays "
                  "installed and the apt timers stay enabled - those are Debian "
                  "defaults, not something this task introduced",
        "detect": _detect_updates,
    },
    {
        "id": "ha",
        "title": "Stop the cluster daemons on a single node",
        "why": "pve-ha-lrm, pve-ha-crm and corosync run by default, ready for a "
               "cluster this host is not in. On a single node they do nothing "
               "but write to the journal and hold memory. This task hides itself "
               "on a node that is clustered.",
        "changes": [
            "stops and disables pve-ha-lrm, pve-ha-crm and corosync",
            "refuses outright if /etc/pve/corosync.conf exists",
        ],
        "undoes": "enables and starts all three again",
        "detect": _detect_ha,
    },
    {
        "id": "ksm",
        "title": "Share identical memory between guests",
        "why": "KSM merges identical memory pages across VMs, which on a host "
               "running several similar guests is worth real gigabytes. It costs "
               "some CPU to scan, and ksmtuned only starts merging once the host "
               "is actually short of memory.",
        "changes": [
            f"installs {KSM_PKG} - Proxmox's own tuner - if the unit is missing",
            f"enables and starts {KSM_UNIT}",
        ],
        "undoes": "stops and disables it, and unmerges the pages it had shared",
        "detect": _detect_ksm,
    },
    {
        "id": "microcode",
        "title": "Keep CPU microcode up to date",
        "why": "Microcode updates are how CPU errata and speculative-execution "
               "vulnerabilities are actually fixed. The package matching this "
               "host's CPU vendor is installed and loaded by the bootloader at "
               "every boot.",
        "changes": [
            "installs intel-microcode or amd64-microcode, whichever matches "
            "this CPU",
            "needs the non-free-firmware component, which stock Debian 13 "
            "already enables",
            "takes effect at the next boot",
        ],
        "undoes": "removes the package again",
        "detect": _detect_microcode,
    },
]

_BY_ID = {t["id"]: t for t in TASKS}

# Detection is six probes, two of which fork perl, so the page would take a
# second and a half to render if every request repeated them. Cached briefly,
# and dropped outright when a job is submitted so the next load reflects it.
_cache = {"at": 0.0, "rows": None}
_cache_lock = threading.Lock()
CACHE_TTL = 10


def status(force=False):
    """Every task with its current state. Cheap to call; see _cache."""
    with _cache_lock:
        if not force and _cache["rows"] and time.time() - _cache["at"] < CACHE_TTL:
            return _cache["rows"]
    rows = []
    for t in TASKS:
        try:
            state, detail, owner, undo = t["detect"]()
        except Exception as e:                       # a probe must never 500 the page
            state, detail, owner, undo = "unknown", f"detection failed: {e}", "", False
        rows.append(dict(t, state=state, detail=detail, owner=owner, undo=undo))
    with _cache_lock:
        _cache.update(at=time.time(), rows=rows)
    return rows


def invalidate():
    with _cache_lock:
        _cache["rows"] = None


# ----------------------------------------------------------------- rendering

CSS = """
.pirow{padding:14px;border-bottom:1px solid var(--line)}
.pirow:last-child{border-bottom:0}
.pihead{display:flex;gap:12px;align-items:baseline;flex-wrap:wrap}
.pihead .t{font-weight:600}
.pistate{font-size:12px;padding:2px 8px;border-radius:999px;white-space:nowrap}
.pi-on{background:rgba(60,180,110,.16);color:#3cb46e}
.pi-off{background:rgba(190,190,190,.14);color:var(--muted)}
.pi-partial{background:rgba(220,160,40,.16);color:#dca028}
.pi-na,.pi-unknown{background:rgba(190,190,190,.10);color:var(--muted)}
.piwhy{color:var(--muted);font-size:13px;margin-top:6px;max-width:80ch}
.pidetail{font-size:13px;margin-top:6px}
.piowner{color:var(--muted);font-size:12px;margin-top:4px}
.pichg{margin:8px 0 0;padding-left:18px;color:var(--muted);font-size:13px;
max-width:80ch}
.pichg li{margin:2px 0}
.piact{display:flex;gap:8px;margin-top:10px;flex-wrap:wrap}
.piact form{display:inline}
.pinote{color:var(--muted);font-size:12px;align-self:center}
.pilog{margin:10px 0 0;padding:10px;background:var(--bg);
border:1px solid var(--line);border-radius:8px;max-height:320px;
overflow:auto;font-size:12.5px;line-height:1.45;white-space:pre-wrap;
overflow-wrap:anywhere}
"""

# Job ids are generated by the web module and only ever come back here through
# a redirect this module wrote, but the shape is checked anyway - it is about to
# be interpolated into a page and handed to an endpoint that opens a file.
_JOB_RE = re.compile(r"^[0-9]{10,}-[0-9a-f]{8}$")

_LABEL = {"on": "applied", "off": "not applied", "partial": "partly applied",
          "n/a": "does not apply", "unknown": "unknown"}


def _button(task_id, op, label, confirm):
    # json.dumps for the JavaScript layer, then escape for the HTML layer -
    # the string is a JS literal inside a quoted attribute, so both apply. Skip
    # the second and the first double quote ends the attribute instead of the
    # string, which silently turns the confirmation into no confirmation.
    js = html.escape(json.dumps(confirm), quote=True)
    return (f'<form method="post" action="/settings/postinstall">'
            f'<input type="hidden" name="task" value="{html.escape(task_id)}">'
            f'<input type="hidden" name="op" value="{op}">'
            f'<button type="submit" class="fb" '
            f'onclick="return confirm({js})">'
            f'{html.escape(label)}</button></form>')


def _row(r):
    st = r["state"]
    out = ['<div class="pirow">',
           '<div class="pihead"><span class="t">%s</span>'
           '<span class="pistate pi-%s">%s</span></div>'
           % (html.escape(r["title"]), st.replace("/", ""), _LABEL.get(st, st)),
           f'<div class="piwhy">{html.escape(r["why"])}</div>',
           f'<div class="pidetail">{html.escape(r["detail"])}</div>']
    if r["owner"]:
        out.append(f'<div class="piowner">Set up by {html.escape(r["owner"])}.</div>')
    out.append('<ul class="pichg">' + "".join(
        f'<li>{html.escape(c)}</li>' for c in r["changes"]) + '</ul>')

    acts = []
    if st in ("off", "partial"):
        acts.append(_button(r["id"], "apply", "Apply",
                            "Apply “%s”?\n\n%s" %
                            (r["title"], "\n".join("- " + c for c in r["changes"]))))
    if st == "on" and r["undo"]:
        acts.append(_button(r["id"], "revert", "Revert",
                            "Revert “%s”?\n\nThis %s." %
                            (r["title"], r["undoes"])))
    # An undo is only offered where it is real. Somebody else's patcher will
    # simply put its change back on the next apt run, and a task that claimed
    # to have undone that would be lying to the person who pressed it.
    elif st == "on":
        acts.append('<span class="pinote">Undo is not offered here%s.</span>'
                    % (" - " + html.escape(r["owner"]) + " owns this change"
                       if r["owner"] else ""))
    elif st == "n/a":
        acts.append('<span class="pinote">Nothing to do on this host.</span>')
    out.append('<div class="piact">' + "".join(acts) + '</div>')
    out.append('</div>')
    return "\n".join(out)


def _job_panel(jid):
    """A live view of the task that was just started.

    The page reloads itself once the runner is finished rather than trying to
    patch the row in place: every state on this page is read from the host, so
    a reload is the only thing that can honestly say what changed.
    """
    return (
        '<div class="tablewrap pijob"><div class="pirow">'
        '<div class="pihead"><span class="t">Running</span>'
        '<span class="pistate pi-partial" id="pjs">queued</span></div>'
        '<pre class="pilog" id="pjl">waiting for output...</pre>'
        '</div></div>'
        '<script>(function(){'
        'var J=' + json.dumps(jid) + ',done=false;'
        'function esc(t){var d=document.createElement("div");d.textContent=t;'
        'return d.innerHTML;}'
        'function tick(){'
        ' fetch("/api/runner/joblog?id="+encodeURIComponent(J))'
        '  .then(function(r){return r.json();}).then(function(d){'
        '   var el=document.getElementById("pjl"); if(!el)return;'
        '   var end=el.scrollTop+el.clientHeight>=el.scrollHeight-30;'
        '   el.textContent=d.log||"waiting for output...";'
        '   if(end)el.scrollTop=el.scrollHeight;});'
        ' fetch("/api/runner/jobs").then(function(r){return r.json();})'
        '  .then(function(d){'
        '   var j=(d.jobs||[]).filter(function(x){return x.id===J;})[0];'
        '   if(!j)return;'
        '   var s=document.getElementById("pjs");'
        '   if(s){s.textContent=j.status;'
        '     s.className="pistate pi-"+(j.status==="done"?"on":'
        '       (j.status==="failed"?"partial":"partial"));}'
        '   if(j.status==="done"||j.status==="failed"){'
        # Give the runner a moment to finish writing before re-probing the
        # host, otherwise the reload can race the last command in the job.
        '     if(!done){done=true;setTimeout(function(){'
        '       location.replace("/settings#postinstall");},2500);}'
        '     return;}'
        '   setTimeout(tick,2000);})'
        '  .catch(function(){setTimeout(tick,4000);});'
        '}tick();})();</script>')

def section(job=""):
    """The post-install block, for the settings page to drop in."""
    rows = status()
    head = ['<div class="sec">Proxmox post-install</div>',
            '<div class="sub">The changes a fresh Proxmox host usually needs, '
            'one button each. Every row reads the host to decide what it says, '
            'so a change made by hand or by another script shows as applied. '
            'Nothing here runs until you press it, and what it runs is shown '
            'here as it happens.</div>']
    if job and _JOB_RE.match(job):
        head.append(_job_panel(job))
    head.append('<div class="tablewrap">')
    return "\n".join(head + [_row(r) for r in rows] + ['</div>'])


# ------------------------------------------------------------------ handling

def handle_post(h, path):
    """Run one post-install task. Returns True when it took the request."""
    if path != "/settings/postinstall":
        return False
    if not h.session_ok():
        h.send_body("<h1>401</h1>", 401)
        return True
    if not h.is_admin():
        h.send_body("<h1>403</h1><p>Admins only.</p>", 403)
        return True
    n = int(h.headers.get("Content-Length") or 0)
    if n > 8192:
        h.send_body("<h1>413</h1><p>Too much.</p>", 413)
        return True
    from urllib.parse import parse_qs, quote
    form = parse_qs(h.rfile.read(n).decode("utf-8", "replace"))
    tid = (form.get("task") or [""])[0]
    op = (form.get("op") or [""])[0]
    task = _BY_ID.get(tid)
    if not task or op not in ("apply", "revert"):
        h.redirect("/settings?msg=" + quote("unknown post-install task"))
        return True

    # The state the page was rendered from is re-read here, so a button that
    # was already stale when it was drawn cannot act on the old answer. The
    # runner checks the host again as well, for the same reason.
    cur = next(r for r in status(force=True) if r["id"] == tid)
    if op == "apply" and cur["state"] in ("on", "n/a"):
        h.redirect("/settings?msg=" + quote(
            f"{task['title']}: nothing to do - {cur['detail']}"))
        return True
    if op == "revert" and not (cur["state"] == "on" and cur["undo"]):
        h.redirect("/settings?msg=" + quote(
            f"{task['title']}: cannot be reverted from here - {cur['detail']}"))
        return True

    enqueue = _main_attr("enqueue")
    if not enqueue:
        h.redirect("/settings?msg=" + quote("job queue unavailable"))
        return True
    jid = enqueue("postinstall.run", {"task": tid, "op": op},
                  h.current_user() or "?")
    invalidate()
    h.redirect("/settings?job=" + quote(jid) + "#postinstall")
    return True
