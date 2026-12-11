"""Long-running transfers (bulk copies, migrations) as cards on the status page.

Wiring (in media-dashboard-web.py):

    import mdash_transfers

    # in page_status(), on the collector's page before it is sent:
    page = mdash_transfers.inject(page, self.is_admin())

    # in do_POST, with the other module hooks:
    if mdash_transfers.handle_post(self, p):
        return

Two kinds of transfer show up here, and the card does not care which:

* **Managed** ones belong to `media-dashboard-transfer` (bin/). The file
  manager's paste creates them through POST /api/transfers/new; each runs as
  its own resumable unit, and admins get Pause / Resume / Cancel / Dismiss on
  the card. Those buttons only ever spool a runner job naming the transfer id
  - the web service cannot start or stop units itself, and the transfer tool
  re-checks the spec against the storage roots before doing anything.
* **Foreign** ones are any other job that wants a progress card: it writes
  STATE_DIR/<name>.json itself and keeps it fresh. No controls.

Status file shape (written by either):

    {
      "title":   "Copy from old server",
      "state":   "queued" | "running" | "waiting" | "paused" | "done"
                 | "failed" | "cancelled",
      "items":   [{"name": "Movies", "done": <bytes>, "total": <bytes>}, ...],
      "rate":    <bytes per second, optional>,
      "updated": <unix time>,
      "note":    "free text, optional",
      "controls": true            # managed by media-dashboard-transfer
    }

A running transfer that stops updating shows as stale rather than as
progress, so a dead job never looks alive. Finished, failed and cancelled
transfers drop off after a day; Dismiss removes one sooner. Everything from a
file is escaped before it reaches the page.
"""

import glob
import html
import json
import os
import re
import sys
import time
from urllib.parse import parse_qs

STATE_DIR = "/var/lib/media-dashboard/transfers"
SPEC_DIR = os.path.join(STATE_DIR, "spec")
STALE_AFTER = 15 * 60          # running, but no update for this long
KEEP_DONE = 24 * 3600          # finished transfers stay visible this long
ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,39}$")
OPS = ("pause", "resume", "cancel", "dismiss")
ACTIVE = ("queued", "running", "waiting")
# Files above this go through a managed transfer even on their own; smaller
# single files are copied directly by the file manager, which is instant.
BIG_FILE = 1 << 30


def _main_attr(name, default=None):
    """Borrow enqueue()/audit()/safe_path() from the dashboard without importing it."""
    return getattr(sys.modules.get("__main__"), name, default)


def _size(n):
    n = float(n or 0)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1000 or unit == "TB":
            return f"{n:.0f} {unit}" if unit in ("B", "KB", "MB") else f"{n:.1f} {unit}"
        n /= 1000


def _duration(s):
    s = int(s)
    if s < 3600:
        return f"{max(1, s // 60)} min"
    if s < 48 * 3600:
        return f"{s // 3600} h {s % 3600 // 60:02d} min"
    return f"{s // 86400} d {s % 86400 // 3600} h"


def load():
    """Every transfer worth showing: active ones first, then newest."""
    now = time.time()
    out = []
    for path in glob.glob(os.path.join(STATE_DIR, "*.json")):
        try:
            with open(path) as f:
                t = json.load(f)
            if not isinstance(t, dict):
                continue
        except Exception:
            continue
        updated = float(t.get("updated") or os.path.getmtime(path))
        state = str(t.get("state") or "running")
        t["state"] = state
        t["id"] = os.path.basename(path)[:-5]
        if state not in ACTIVE + ("paused",) and now - updated > KEEP_DONE:
            continue
        t["_age"] = now - updated
        t["_stale"] = state == "running" and t["_age"] > STALE_AFTER
        out.append(t)
    out.sort(key=lambda t: (t["state"] not in ACTIVE, t["_age"]))
    return out


CSS = """<style>
.xfer form{display:inline;margin:0}
.xfer .acts{display:flex;gap:6px;flex-wrap:wrap;margin-top:10px}
.xfer .acts button{padding:5px 11px;border:1px solid var(--line);border-radius:7px;
  background:var(--bg);color:var(--fg);font:inherit;font-size:12px;cursor:pointer}
.xfer .acts button.go{background:var(--accent);color:#fff;border:0;font-weight:600}
.xfer .acts button.bad{color:var(--bad)}
.xfer .st-paused{color:var(--warn)}
.xfer .st-waiting{color:var(--warn)}
.xfer .st-done{color:var(--ok)}
.xfer .st-bad{color:var(--bad)}
@media (pointer:coarse){.xfer .acts button{min-height:36px}}
</style>"""


def _bar(pct, cls=""):
    return (f'<div class="bar"><i class="{cls}" '
            f'style="width:{max(0, min(100, pct)):.0f}%"></i></div>')


def _button(tid, op, label, cls="", confirm=""):
    onsubmit = (f' onsubmit="return confirm(\'{html.escape(confirm)}\')"'
                if confirm else "")
    return (f'<form method="post" action="/api/transfers"{onsubmit}>'
            f'<input type="hidden" name="id" value="{html.escape(tid)}">'
            f'<input type="hidden" name="op" value="{op}">'
            f'<button type="submit" class="{cls}">{label}</button></form>')


def _controls(t):
    tid, state = t["id"], t["state"]
    b = []
    if state in ACTIVE:
        b.append(_button(tid, "pause", "Pause"))
    if state in ("paused", "failed", "cancelled"):
        b.append(_button(tid, "resume", "Resume", "go"))
    if state in ACTIVE + ("paused",):
        b.append(_button(tid, "cancel", "Cancel", "bad",
                         "Cancel this transfer? Files copied so far are kept, "
                         "and Resume can still finish it later."))
    if state not in ACTIVE:
        b.append(_button(tid, "dismiss", "Dismiss"))
    return f'<div class="acts">{"".join(b)}</div>'


def card(t, admin=False):
    e = html.escape
    items = [i for i in (t.get("items") or []) if isinstance(i, dict)]
    done = sum(float(i.get("done") or 0) for i in items)
    total = sum(float(i.get("total") or 0) for i in items)
    pct = 100.0 * done / total if total else 0.0
    state = t["state"]
    bad = state in ("failed", "cancelled") or t["_stale"]
    cls = "bad" if bad else ("warn" if state in ("paused", "waiting") else "")

    if t["_stale"]:
        status = f'<span class="st-bad">no update for {_duration(t["_age"])}</span>'
    elif state == "running":
        rate = float(t.get("rate") or 0)
        status = f"{_size(rate)}/s" if rate else "running"
        if rate and total > done:
            status += f" &middot; ~{_duration((total - done) / rate)} left"
    else:
        sc = "st-bad" if bad else f"st-{state}"
        status = f'<span class="{sc}">{e(state)}</span>'

    rows = [f'<div class="card xfer"><h2>{e(str(t.get("title") or "Transfer"))}</h2>',
            f'<div class="kv"><span>Progress</span><span>{pct:.1f}% '
            f'&middot; {_size(done)} / {_size(total) if total else "measuring"}'
            f'</span></div>',
            _bar(pct, cls),
            f'<div class="kv"><span>Status</span><span>{status}</span></div>']
    if len(items) > 1:
        for i in items:
            d, tot = float(i.get("done") or 0), float(i.get("total") or 0)
            p = 100.0 * d / tot if tot else 0.0
            rows.append(f'<div class="kv"><span>{e(str(i.get("name") or ""))}'
                        f'</span><span>{p:.0f}% &middot; {_size(tot)}</span></div>')
    if t.get("note"):
        rows.append(f'<div class="kv"><span>Note</span>'
                    f'<span>{e(str(t["note"]))}</span></div>')
    if admin and t.get("controls") and ID_RE.match(t["id"]):
        rows.append(_controls(t))
    rows.append("</div>")
    return "\n".join(rows)


def inject(page, admin=False):
    """Put one card per transfer at the front of the status page's grid."""
    try:
        cards = "".join(card(t, admin) for t in load())
    except Exception:
        return page
    if not cards:
        return page
    # The Overview leaves an empty <div class="grid xfers"> for these; older
    # pages only had the stat-card grid.
    for anchor in ('<div class="grid xfers">', '<div class="grid">'):
        if anchor in page:
            return page.replace(anchor, CSS + anchor + "\n" + cards, 1)
    return page


# ------------------------------------------------------------------ creating
def _write_spec(spec):
    os.makedirs(SPEC_DIR, exist_ok=True)
    path = os.path.join(SPEC_DIR, spec["id"] + ".json")
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(spec, f)
    os.replace(tmp, path)


def create(src, dst, user):
    """Spec one copy (src into dst) and ask the runner to start it.
    Paths are already checked by the caller; the transfer tool checks again."""
    enqueue = _main_attr("enqueue")
    if not enqueue:
        raise RuntimeError("dashboard internals unavailable")
    tid = f"t{int(time.time())}-{os.urandom(2).hex()}"
    name = os.path.basename(src.rstrip("/"))
    spec = {"id": tid, "title": f"Copy {name}", "lanes": 1,
            "created": time.time(), "user": user,
            "items": [{"name": name, "src": src, "dst": dst}]}
    _write_spec(spec)
    # A first status file, so the card appears before the runner gets to it.
    with open(os.path.join(STATE_DIR, tid + ".json"), "w") as f:
        json.dump({"title": spec["title"], "state": "queued", "controls": True,
                   "items": [{"name": name, "done": 0, "total": 0}],
                   "updated": time.time(), "note": "waiting for the runner"}, f)
    enqueue("transfer.start", {"id": tid}, user)
    return tid


def wants_transfer(src):
    """Should a paste of src run as a managed transfer rather than in-process?"""
    try:
        return os.path.isdir(src) or os.path.getsize(src) >= BIG_FILE
    except OSError:
        return True


# ------------------------------------------------------------------ requests
def handle_post(h, path):
    if path != "/api/transfers":
        return False
    if not h.is_admin():
        h.send_body("<h1>403</h1><p>Admins only.</p>", 403)
        return True
    n = int(h.headers.get("Content-Length") or 0)
    if n > 1024:
        h.send_body("<h1>413</h1>", 413)
        return True
    f = parse_qs(h.rfile.read(n).decode("utf-8", "replace"))
    tid = (f.get("id") or [""])[0]
    op = (f.get("op") or [""])[0]
    if op not in OPS or not ID_RE.match(tid) \
            or not os.path.exists(os.path.join(SPEC_DIR, tid + ".json")):
        h.send_body("<h1>400</h1><p>Unknown transfer or action.</p>", 400)
        return True
    enqueue, audit = _main_attr("enqueue"), _main_attr("audit")
    user = h.current_user()
    enqueue(f"transfer.{op}", {"id": tid}, user)
    if audit:
        audit(user, f"TRANSFER {op.upper()} {tid}")
    # The runner answers within about a second; give it that long so the
    # page the browser lands on already shows the new state.
    time.sleep(1.5)
    h.redirect("/")
    return True
