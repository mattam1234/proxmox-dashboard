#!/usr/bin/env python3
"""Updating the dashboard itself, from the git repository it came from.

Every other thing the dashboard updates is something else - a container, a
package, a compose stack. This is the one that updates the code currently
answering the request, which makes two things different:

  * **The web service cannot do it.** It runs under ProtectSystem=strict and
    could not write to a checkout even if we wanted it to. So this module only
    ever *reads* state and describes work; the runner does the pulling and the
    installing, exactly as it does for every other update.
  * **The last step restarts the thing that asked.** install.sh restarts the
    web service, and restarts the runner detached a couple of seconds later so
    a self-update does not kill its own job mid-step. The browser sees the
    connection drop and reconnects to the new code; the job log survives on
    disk, so reloading /appstore shows how it went.

Where the source lives is discovered rather than fixed. A host installed from
a git clone already has one, and updating in place there means `git pull` on
the working copy the admin actually edits. A host installed from a bundle has
no checkout at all, so the runner clones one into
/var/lib/media-dashboard/src the first time it is asked to update.

Both are recorded in /etc/media-dashboard/source.json once known, so the answer
does not change between runs:

    {"repo": "https://github.com/...", "branch": "main", "path": "/root/..."}
"""

import json
import os
import shutil
import subprocess
import time

CONF_FILE = "/etc/media-dashboard/source.json"
STATE_FILE = "/var/lib/media-dashboard/dashboard-version.json"
MANAGED_SRC = "/var/lib/media-dashboard/src"

# Where this project is published. Only used when nothing else is known - a
# fork or a private mirror is configured in CONF_FILE and wins.
DEFAULT_REPO = "https://github.com/mattam1234/proxmox-dashboard.git"
DEFAULT_BRANCH = "main"

# Checkouts to look for on a host that was installed from a clone. The managed
# path is first so a bundle-installed host that later gained one is stable.
CANDIDATES = (MANAGED_SRC, "/root/proxmox-dashboard", "/opt/proxmox-dashboard",
              "/usr/local/src/proxmox-dashboard")


def _run(cmd, cwd=None, timeout=20):
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True,
                           timeout=timeout, cwd=cwd)
        return r.stdout.strip() if r.returncode == 0 else ""
    except Exception:
        return ""


def _read(path, default=None):
    try:
        with open(path) as f:
            return json.load(f)
    except Exception:
        return {} if default is None else default


def _write(path, data, mode=0o644):
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = path + ".tmp"
        with open(tmp, "w") as f:
            json.dump(data, f, indent=1)
        os.chmod(tmp, mode)
        shutil.move(tmp, path)
        return True
    except Exception:
        return False


def is_repo(path):
    return bool(path) and os.path.isdir(os.path.join(path, ".git"))


def config():
    """Repo, branch and checkout path - configured, else discovered."""
    c = _read(CONF_FILE)
    # An explicitly configured path wins even when nothing is checked out there
    # yet - that is precisely the "clone it here" case, and silently falling
    # back to a discovered checkout would ignore the admin and update the wrong
    # tree. Discovery only applies when nothing is configured.
    path = (c.get("path") or "").strip()
    configured = bool(path)
    if not configured:
        path = next((p for p in CANDIDATES if is_repo(p)), "")
    repo = c.get("repo") or ""
    if not repo and path:
        repo = _run("git config --get remote.origin.url", cwd=path)
    branch = c.get("branch") or ""
    if not branch and path:
        branch = _run("git rev-parse --abbrev-ref HEAD", cwd=path) or ""
    resolved = path or MANAGED_SRC
    return {"repo": repo or DEFAULT_REPO,
            "branch": branch if branch and branch != "HEAD" else DEFAULT_BRANCH,
            "path": resolved,
            # Whether there is actually a checkout there, not merely whether we
            # have a path in mind - the UI uses this to say "no checkout yet".
            "have_checkout": is_repo(resolved)}


def save_config(repo=None, branch=None, path=None):
    c = _read(CONF_FILE)
    if repo:
        c["repo"] = repo
    if branch:
        c["branch"] = branch
    if path:
        c["path"] = path
    _write(CONF_FILE, c)
    return c


def local_state():
    """What is checked out right now. Read-only, so the web service can do it.

    `dirty` matters: a host where someone edited the working copy cannot be
    fast-forwarded, and saying so up front is better than a pull that fails
    halfway through an update.
    """
    c = config()
    path = c["path"]
    out = {"repo": c["repo"], "branch": c["branch"], "path": path,
           "have_checkout": c["have_checkout"], "commit": "", "subject": "",
           "date": "", "dirty": False, "behind": None, "ahead": None}
    if not is_repo(path):
        return out
    out["commit"] = _run("git rev-parse --short HEAD", cwd=path)
    out["subject"] = _run("git log -1 --format=%s", cwd=path)[:120]
    out["date"] = _run("git log -1 --format=%cI", cwd=path)
    out["dirty"] = bool(_run("git status --porcelain", cwd=path))
    # How far behind the last fetch left us. This is local bookkeeping, not a
    # network call - the runner refreshes it when it fetches.
    counts = _run(f"git rev-list --left-right --count "
                  f"HEAD...origin/{c['branch']}", cwd=path)
    parts = counts.split()
    if len(parts) == 2 and parts[0].isdigit() and parts[1].isdigit():
        out["ahead"], out["behind"] = int(parts[0]), int(parts[1])
    return out


def state():
    """Everything the update card shows: local checkout plus last check."""
    s = local_state()
    last = _read(STATE_FILE)
    s["checked"] = last.get("checked")
    s["check_error"] = last.get("error")
    s["remote_commit"] = last.get("remote_commit", "")
    s["remote_subject"] = last.get("remote_subject", "")
    if s.get("behind"):
        s["status"] = "update"
    elif not s["have_checkout"]:
        s["status"] = "no-checkout"
    elif s.get("behind") == 0:
        s["status"] = "current"
    else:
        s["status"] = "unknown"
    now = int(time.time())
    s["check_age"] = (now - s["checked"]) if s.get("checked") else None
    return s


def record_check(error=None):
    """Called by the runner after a fetch, so the UI can say when it last looked."""
    c = config()
    path = c["path"]
    d = {"checked": int(time.time()), "error": error}
    if is_repo(path) and not error:
        d["remote_commit"] = _run(f"git rev-parse --short origin/{c['branch']}",
                                  cwd=path)
        d["remote_subject"] = _run(f"git log -1 --format=%s origin/{c['branch']}",
                                   cwd=path)[:120]
    _write(STATE_FILE, d)
    return d


# -------------------------------------------------------------------- panel
#
# Self-contained like mdash_packages.PANEL and mdash_addons.PANEL: markup,
# styles and one IIFE, dropped into the app store page. It sits above the tabs
# rather than inside one, because "is the thing I am looking at up to date" is
# not something you should have to go and find.
PANEL = """
<style>
.du{background:var(--card);border:1px solid var(--line);border-radius:11px;
  padding:13px 15px;margin-bottom:16px;display:flex;gap:13px;align-items:center;
  flex-wrap:wrap}
.du.upd{border-color:color-mix(in srgb,#d97706 50%,var(--line))}
.du .dot{width:9px;height:9px;border-radius:50%;flex:0 0 9px;background:#16a34a}
.du .dot.upd{background:#d97706}
.du .dot.unk{background:var(--muted)}
.du .who{font-weight:650;font-size:14px}
.du .meta{font-size:12px;color:var(--muted);flex:1 1 240px;min-width:0}
.du .meta code{font-family:ui-monospace,Menlo,monospace;font-size:11px}
.du .acts{display:flex;gap:7px;flex-wrap:wrap}
.du button{padding:7px 13px;border:1px solid var(--line);border-radius:8px;
  background:var(--bg);color:var(--fg);font:inherit;font-size:12px;cursor:pointer}
.du button.go{background:var(--accent);color:#fff;border:0;font-weight:600}
.du button:disabled{opacity:.5;cursor:default}
.du .msg{font-size:12px;color:var(--muted);flex-basis:100%}
.du .msg.bad{color:var(--bad)}
@media (max-width:760px){.du{gap:9px}.du .acts{width:100%}.du .acts button{flex:1}}
@media (pointer:coarse){.du button{min-height:38px}}
</style>
<div class="du" id="du">
  <span class="dot unk" id="du-dot"></span>
  <span class="who">This dashboard</span>
  <span class="meta" id="du-meta">checking...</span>
  <span class="acts">
    <button id="du-check">Check for updates</button>
    <button class="go" id="du-go" style="display:none">Update now</button>
  </span>
  <span class="msg" id="du-msg"></span>
</div>
<script>
(function(){
  var $=function(i){return document.getElementById(i);};
  var esc=function(s){return String(s==null?'':s).replace(/[&<>"']/g,function(c){
    return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c];});};
  function ago(s){
    if(s==null)return 'never';
    if(s<90)return 'just now';
    if(s<5400)return Math.round(s/60)+'m ago';
    if(s<172800)return Math.round(s/3600)+'h ago';
    return Math.round(s/86400)+'d ago';
  }
  function msg(t,bad){$('du-msg').textContent=t||'';
    $('du-msg').className='msg'+(bad?' bad':'');}

  function render(d){
    var dot=$('du-dot'), meta=$('du-meta'), go=$('du-go');
    $('du').className='du'+(d.status==='update'?' upd':'');
    dot.className='dot'+(d.status==='update'?' upd':d.status==='current'?'':' unk');
    go.style.display=(d.status==='update')?'':'none';

    var bits=[];
    if(d.commit)bits.push('<code>'+esc(d.commit)+'</code>'
      +(d.branch?' on '+esc(d.branch):''));
    if(d.status==='update'){
      bits.push('<b>'+d.behind+' commit'+(d.behind===1?'':'s')+' behind</b>');
      if(d.remote_subject)bits.push(esc(d.remote_subject));
    }else if(d.status==='current'){bits.push('up to date');}
    else if(d.status==='no-checkout'){
      bits.push('installed from a bundle - no source checkout yet. '
        +'Updating clones one into /var/lib/media-dashboard/src.');
      go.style.display='';
    }else{bits.push('not checked yet');}
    if(d.dirty)bits.push('<b>local edits present</b> - update will refuse to '
      +'overwrite them');
    if(d.checked)bits.push('checked '+ago(d.check_age));
    if(d.check_error)bits.push('<span style="color:var(--bad)">'
      +esc(d.check_error)+'</span>');
    meta.innerHTML=bits.join(' &middot; ');
  }

  function load(){
    fetch('/api/dashboard/version').then(function(r){return r.json();})
      .then(render).catch(function(e){msg(String(e),true);});
  }

  function job(url, body, what){
    $('du-check').disabled=true; $('du-go').disabled=true;
    msg(what+'...');
    fetch(url,{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify(body||{})})
      .then(function(r){return r.json();}).then(function(d){
        $('du-check').disabled=false; $('du-go').disabled=false;
        if(d.error){msg(d.error,true);return;}
        msg(d.message||'queued - see the Activity tab');
        setTimeout(load, 4000);
      }).catch(function(e){
        $('du-check').disabled=false; $('du-go').disabled=false;
        msg(String(e),true);
      });
  }

  $('du-check').onclick=function(){job('/api/dashboard/check',{},'checking');};
  $('du-go').onclick=function(){
    if(!confirm('Update this dashboard from git and reinstall?\\n\\n'
      +'The web service restarts at the end, so this page will drop for a few '
      +'seconds. Running containers and services are not touched.'))return;
    job('/api/dashboard/update',{},'updating');
  };
  load();
})();
</script>
"""
