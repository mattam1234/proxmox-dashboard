"""Dashboard settings: the knobs, in one place.

Every value here used to be a constant in the source. Changing how long a
login lasts, how hard the lockout bites, or where icons are fetched from meant
editing a file and restarting a unit - fine for the person who wrote it, no use
to anyone else running this. They are now read from
/etc/media-dashboard/settings.json, which this page writes.

Three rules keep that from turning into a second source of truth:

*The defaults live in the code, not in the file.* The file only ever holds what
somebody deliberately changed, so an upgrade that moves a default moves it for
everyone who never touched it, and a file that is deleted is a clean reset.

*Every value is clamped on the way in.* The bounds are part of the field spec
below, so a hand-edited file cannot put a nonsensical number into the running
process - a poll interval of 0 would spin, a session length of 0 would lock
everyone out of the dashboard permanently.

*The page renders itself from the same spec.* Adding a knob means adding one
row to FIELDS; there is no second list to keep in step.

Integrations are shown but not edited here. Cloudflare, user sync, the app
store sources and the fleet peers all hold credentials and all already have an
editor that understands them; duplicating those forms would mean two ways to
write the same secret. This page reports what is configured and links to the
page that owns it.

Wiring (in media-dashboard-web.py):

    import mdash_settings

    # in do_GET, after the session check:
    if mdash_settings.handle_get(self, path, qs):
        return

    # at the top of do_POST (it checks the session itself):
    if mdash_settings.handle_post(self, p):
        return

    # in nav(), admin only:
    if admin:
        out += a("/settings", "Settings")

Consumers read a value with get("key") at the point of use rather than binding
it to a module constant at import, so a save takes effect on the next request
without a restart.
"""
import html
import json
import os
import re
import shutil
import sys
import time
from urllib.parse import parse_qs, quote

import mdash_postinstall
import mdash_update

SETTINGS_FILE = "/etc/media-dashboard/settings.json"

# key, group, label, kind, default, lo, hi, help
#
# kind is one of:
#   int    a whole number, clamped to [lo, hi]
#   url    an http(s) base URL, no trailing slash
#   ports  a comma-separated set of port numbers
#   map    "name = value" lines, both sides slug-ish
FIELDS = [
    ("session_hours", "Sessions and access", "Session length (hours)",
     "int", 12, 1, 168,
     "How long a login lasts before it has to be repeated."),
    ("lock_after", "Sessions and access", "Lock out after (failures)",
     "int", 5, 3, 50,
     "Failed logins from one address before it is refused outright."),
    ("lock_minutes", "Sessions and access", "Lockout length (minutes)",
     "int", 5, 1, 1440,
     "How long that address stays locked out."),

    ("fleet_poll_seconds", "Collection and fleet", "Fleet poll interval (seconds)",
     "int", 60, 15, 3600,
     "How often peer hosts are asked for their status. Applies at the next "
     "sweep, so a change can take up to the old interval to show."),
    ("fleet_stale_seconds", "Collection and fleet", "Call a peer stale after (seconds)",
     "int", 300, 60, 86400,
     "An answer older than this is flagged rather than trusted."),
    ("thumb_px", "Collection and fleet", "Thumbnail size (pixels)",
     "int", 96, 32, 512,
     "Longest edge of the file browser's thumbnails. Existing thumbnails are "
     "kept; only newly generated ones use the new size."),
    ("ignore_ports", "Collection and fleet", "Ports to ignore",
     "ports", [22, 25, 53, 111, 323, 631, 5355], 0, 65535,
     "Listening ports the scan never reports as a service. Infrastructure "
     "that every guest runs, and that nobody wants a dashboard row for."),

    ("icon_cdn", "Icons and detection", "Icon source",
     "url", "https://cdn.jsdelivr.net/gh/selfhst/icons/svg", 0, 0,
     "Base URL icons are fetched from, once each, and then served from here. "
     "Point it at a mirror if this host cannot reach the default."),
    ("icon_aliases", "Icons and detection", "Icon name aliases",
     "map", {}, 0, 0,
     "For projects whose process is named differently from their logo - "
     "\"postgres = postgresql\". Added to the built-in list, and tried before "
     "the name is trimmed."),
    ("service_icons", "Icons and detection", "Force an icon",
     "map", {}, 0, 0,
     "Pin one service to one icon - \"Wings = pterodactyl\". Use this when a "
     "service is named after something the icon set has never heard of. The "
     "left side is the service name exactly as the dashboard shows it."),
]

_BY_KEY = {f[0]: f for f in FIELDS}
GROUPS = list(dict.fromkeys(f[1] for f in FIELDS))

# Both sides of a map field, and any icon name, have to survive being put in a
# URL path - the same shape the icon fetcher already insists on.
_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_URL_RE = re.compile(r"^https?://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?$")

_cache = None
_cache_mtime = -1.0


def _main_attr(name, default=None):
    """Borrow nav()/audit()/CSS from the dashboard without importing it."""
    return getattr(sys.modules.get("__main__"), name, default)


def _audit(user, msg):
    fn = _main_attr("audit")
    if fn:
        try:
            fn(user, msg)
        except Exception:
            pass


# ---------------------------------------------------------------- storage

def defaults():
    """Every knob at its shipped value."""
    return {f[0]: (dict(f[4]) if isinstance(f[4], dict)
                   else list(f[4]) if isinstance(f[4], list) else f[4])
            for f in FIELDS}


def load():
    """Defaults with the saved overrides applied, re-read when the file moves.

    Cached on mtime because this is called from request paths that run several
    times per page - re-reading and re-validating for each would be silly, and
    never re-reading would mean a restart after every save.
    """
    global _cache, _cache_mtime
    try:
        mt = os.path.getmtime(SETTINGS_FILE)
    except OSError:
        mt = 0.0
    if _cache is not None and mt == _cache_mtime:
        return _cache
    out = defaults()
    try:
        with open(SETTINGS_FILE) as f:
            raw = json.load(f)
        if isinstance(raw, dict):
            for k, v in raw.items():
                if k in _BY_KEY:
                    ok, val = _clean(k, v)
                    if ok:
                        out[k] = val
    except Exception:
        # A corrupt or unreadable file must not take the dashboard down with
        # it - the defaults are always a working configuration.
        pass
    _cache, _cache_mtime = out, mt
    return out


def get(key):
    """One setting, already validated and clamped."""
    return load().get(key, _BY_KEY[key][4] if key in _BY_KEY else None)


def save(values, user="?"):
    """Write the overrides that differ from the defaults. Returns a message."""
    base, changed = defaults(), {}
    for k, v in values.items():
        if k not in _BY_KEY:
            continue
        ok, val = _clean(k, v)
        if ok and val != base[k]:
            changed[k] = val
    tmp = SETTINGS_FILE + ".tmp"
    os.makedirs(os.path.dirname(SETTINGS_FILE), exist_ok=True)
    with open(tmp, "w") as f:
        json.dump(changed, f, indent=2, sort_keys=True)
        f.write("\n")
    os.chmod(tmp, 0o644)
    shutil.move(tmp, SETTINGS_FILE)
    global _cache_mtime
    _cache_mtime = -1.0                  # force the next load() to re-read
    _audit(user, f"SETTINGS saved ({len(changed)} non-default)")
    return (f"Saved. {len(changed)} setting{'' if len(changed) == 1 else 's'} "
            f"differ from the defaults." if changed
            else "Saved. Everything is back at its default.")


def _clean(key, raw):
    """Coerce one submitted value to its type and bounds -> (ok, value)."""
    _, _, _, kind, dflt, lo, hi = _BY_KEY[key][:7]
    if kind == "int":
        try:
            n = int(str(raw).strip())
        except Exception:
            return False, dflt
        return True, max(lo, min(hi, n))
    if kind == "url":
        s = str(raw).strip().rstrip("/")
        return (True, s) if _URL_RE.match(s) else (False, dflt)
    if kind == "ports":
        vals = raw if isinstance(raw, list) else re.split(r"[,\s]+", str(raw))
        out = []
        for v in vals:
            try:
                n = int(str(v).strip())
            except Exception:
                continue
            if lo <= n <= hi and n not in out:
                out.append(n)
        return True, sorted(out)
    if kind == "map":
        pairs = {}
        items = (raw.items() if isinstance(raw, dict)
                 else (ln.split("=", 1) for ln in str(raw).splitlines() if "=" in ln))
        for k, v in items:
            k, v = str(k).strip().lower(), str(v).strip().lower()
            # The left side of "Force an icon" is a service name as displayed,
            # so it keeps its spaces; everything else has to be a slug.
            k_ok = _SLUG_RE.match(k) or (key == "service_icons" and 0 < len(k) <= 64)
            if k_ok and _SLUG_RE.match(v):
                pairs[k] = v
        return True, pairs
    return False, dflt


# ------------------------------------------------------------ integrations

# file, label, what it is, where it is edited
INTEGRATIONS = [
    ("/etc/media-dashboard/cloudflare.json", "Cloudflare",
     "API credentials for the tunnel route editor.", "/tunnel", "Tunnel"),
    ("/etc/media-dashboard/usersync.json", "User sync",
     "Which services each account is pushed to.", "/usersync", "User sync"),
    ("/etc/media-dashboard/sources.json", "App store sources",
     "Where deployable apps and compose stacks are listed from.",
     "/appstore", "App store"),
    ("/etc/media-dashboard/addons.json", "Dashboards",
     "Other web UIs embedded into this one.", "/addons", "Dashboards"),
    ("/etc/media-dashboard/peers.json", "Fleet peers",
     "Other dashboards polled for the Fleet page.", "/fleet", "Fleet"),
    ("/etc/media-dashboard/auth.json", "Accounts",
     "Who can sign in, and as what.", "/users", "Users"),
]


def _integration_rows():
    """One row per integration: configured or not, and who owns it."""
    rows = []
    for path, label, what, href, owner in INTEGRATIONS:
        try:
            st = os.stat(path)
            with open(path) as f:
                body = json.load(f)
            n = len(body) if isinstance(body, (dict, list)) else 0
            state = "configured" if n else "empty"
            when = time.strftime("%Y-%m-%d %H:%M", time.localtime(st.st_mtime))
        except FileNotFoundError:
            state, when = "not set up", "-"
        except Exception:
            state, when = "unreadable", "-"
        rows.append((label, what, state, when, href, owner))
    return rows


# ------------------------------------------------------------------- page

CSS = """
/* minmax(0,...), not a bare 1fr. 1fr is minmax(auto,1fr) and that auto floor
   is the column's min-content width - the icon CDN default is a ~320px
   unbreakable URL, which gave every row a ~610px minimum and overflowed a
   phone even once the row had stacked. */
.setrow{display:grid;grid-template-columns:minmax(0,1fr) 220px;gap:14px;
align-items:start;padding:14px;border-bottom:1px solid var(--line)}
.setrow>*{min-width:0}
.setrow:last-child{border-bottom:0}
.setrow .lbl{font-weight:600}
.setrow .hlp{color:var(--muted);font-size:13px;margin-top:3px;max-width:62ch}
.setrow input.fi,.setrow textarea.fi{width:100%;box-sizing:border-box}
.setrow textarea.fi{min-height:76px;font-family:ui-monospace,SFMono-Regular,
Menlo,monospace;font-size:13px;resize:vertical}
/* Shrinking the track only helps if the URL can actually break. Safe here in
   a way it is not in a table: this is a standalone line of secondary text, not
   a column competing for width, so there are no ragged row heights. */
.setrow .dflt{color:var(--muted);font-size:12px;margin-top:4px;
overflow-wrap:anywhere}
.setact{display:flex;gap:10px;align-items:center;padding:14px}
@media(max-width:760px){.setrow{grid-template-columns:minmax(0,1fr)}}
"""

PAGE = """<!doctype html><meta charset="utf-8"><title>Settings</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>__CSS__</style>
__NAV__
<h1>Settings</h1>
<div class="sub">Written to /etc/media-dashboard/settings.json. Only what you
change is stored, so anything left alone keeps following the shipped default.
Changes apply on the next request - no restart.</div>
__MSG__
__UPD__
<form method="post" action="/settings">
__BODY__
<div class="tablewrap"><div class="setact">
  <button type="submit" class="fb">Save settings</button>
  <button type="submit" name="action" value="reset" class="fb"
    onclick="return confirm('Reset every setting to its default?')">Reset to defaults</button>
</div></div>
</form>
__INT__
<a id="postinstall"></a>
__POST__
"""


def _field_html(f, cur):
    key, _, label, kind, dflt, lo, hi, helptext = f
    v = cur.get(key, dflt)
    if kind == "map":
        text = "\n".join(f"{k} = {val}" for k, val in sorted(v.items()))
        ctl = (f'<textarea name="{key}" class="fi" spellcheck="false" '
               f'placeholder="name = icon">{html.escape(text)}</textarea>')
        shown = "none set" if not v else f"{len(v)} set"
    elif kind == "ports":
        ctl = (f'<input name="{key}" class="fi" spellcheck="false" '
               f'value="{html.escape(", ".join(str(p) for p in v))}">')
        shown = ", ".join(str(p) for p in dflt)
    else:
        typ = "number" if kind == "int" else "text"
        rng = f' min="{lo}" max="{hi}"' if kind == "int" else ""
        ctl = (f'<input name="{key}" type="{typ}"{rng} class="fi" '
               f'spellcheck="false" value="{html.escape(str(v))}">')
        shown = str(dflt)
    return (f'<div class="setrow"><div>'
            f'<div class="lbl">{html.escape(label)}</div>'
            f'<div class="hlp">{html.escape(helptext)}</div>'
            f'<div class="dflt">default: {html.escape(shown)}</div>'
            f'</div><div>{ctl}</div></div>')


def page(h, msg="", job=""):
    cur = load()
    nav = _main_attr("nav")
    css = _main_attr("CSS", "") + CSS + mdash_postinstall.CSS
    body = []
    for g in GROUPS:
        body.append(f'<div class="sec">{html.escape(g)}</div>')
        body.append('<div class="tablewrap">')
        body.extend(_field_html(f, cur) for f in FIELDS if f[1] == g)
        body.append('</div>')

    int_rows = ['<div class="sec">Integrations</div>',
                '<div class="sub">Configured elsewhere, because each of these '
                'holds credentials and already has an editor that understands '
                'them. Shown here so there is one place to see what is wired '
                'up.</div>',
                '<div class="tablewrap"><table class="resp">'
                '<tr class="hd"><th>Integration</th><th>What it holds</th>'
                '<th>State</th><th>Changed</th><th>Edited on</th></tr>']
    for label, what, state, when, href, owner in _integration_rows():
        int_rows.append(
            f'<tr><td><b>{html.escape(label)}</b></td>'
            f'<td>{html.escape(what)}</td><td>{html.escape(state)}</td>'
            f'<td class="ver">{html.escape(when)}</td>'
            f'<td><a href="{html.escape(href)}">{html.escape(owner)}</a></td></tr>')
    int_rows.append('</table></div>')

    out = PAGE.replace("__CSS__", css)
    out = out.replace("__NAV__", nav("/settings", h.current_user(), True) if nav else "")
    out = out.replace("__MSG__",
                      f'<div class="warnbox">{html.escape(msg)}</div>' if msg else "")
    out = out.replace("__BODY__", "\n".join(body))
    # Which version this dashboard is on, at the top of the page people open
    # when they want to change something about the dashboard itself. The same
    # panel also sits above the app store's tabs; it is self-contained - its
    # own styles, its own ids, its own script - so it costs nothing to answer
    # the question in both of the places it gets asked. This page is admin-only
    # already, which is the gate the app store applies to it by hand.
    out = out.replace("__UPD__", mdash_update.PANEL)
    out = out.replace("__INT__", "\n".join(int_rows))
    return out.replace("__POST__", mdash_postinstall.section(job))


# --------------------------------------------------------------- handlers

def handle_get(h, path, qs):
    """Handle /settings. Returns True when it took the request."""
    if path != "/settings":
        return False
    if not h.is_admin():
        h.send_body("<h1>403</h1><p>Admins only.</p>", 403)
        return True
    q = parse_qs(qs)
    h.send_body(page(h, (q.get("msg") or [""])[0][:200],
                     (q.get("job") or [""])[0][:64]))
    return True


def handle_post(h, path):
    """Handle a settings save. Returns True when it took the request."""
    # The post-install tasks live on this page but are their own thing: they
    # ask the runner to change the host rather than writing a settings file.
    if mdash_postinstall.handle_post(h, path):
        return True
    if path != "/settings":
        return False
    if not h.session_ok():
        h.send_body("<h1>401</h1>", 401)
        return True
    if not h.is_admin():
        h.send_body("<h1>403</h1><p>Admins only.</p>", 403)
        return True
    n = int(h.headers.get("Content-Length") or 0)
    if n > 64 * 1024:
        h.send_body("<h1>413</h1><p>Too much.</p>", 413)
        return True
    form = parse_qs(h.rfile.read(n).decode("utf-8", "replace"))
    user = h.current_user() or "?"
    if (form.get("action") or [""])[0] == "reset":
        msg = save({}, user)
    else:
        msg = save({k: (form.get(k) or [""])[0] for k in _BY_KEY}, user)
    h.redirect("/settings?msg=" + quote(msg))
    return True
