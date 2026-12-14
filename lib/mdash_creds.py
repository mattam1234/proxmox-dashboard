#!/usr/bin/env python3
"""The Credentials tab: a small editable store, plus whatever text file existed.

The original page rendered one hardcoded text file and nothing else, which had
two problems. It was the last hardcoded path in the dashboard, so a fresh host
- which has no such file - answered 500 rather than an empty page. And there
was no way to put anything *into* it from the UI, so the one place you look for
a password was a place you could only ever read.

So this module adds a real store at /etc/media-dashboard/credentials.json
(0600, admin-only) and keeps rendering the legacy text file underneath when one
exists, marked read-only, with a per-line button to copy one into the store.

**These are stored in plain text and that is deliberate.** A vault you cannot
read back is not useful for "what is the Grafana admin password"; encrypting it
with a key sitting next to it on the same disk would be theatre. The honest
protections are the ones that actually hold: 0600 on the file, admin-only on
every route, values never written to the audit log, never included in the fleet
export, and never in the bundle or the git repo. The page says so plainly
rather than implying more safety than there is.
"""

import html
import json
import os
import re
import shutil
import sys
import time

sys.path.insert(0, "/usr/local/lib/mdash")

STORE = "/etc/media-dashboard/credentials.json"

# The text file the original page read. Still shown when present so this host's
# existing notes do not vanish, but nothing writes to it.
LEGACY_FILE = "/root/media-stack-credentials.txt"

MAX_FIELD = 4096
MAX_ENTRIES = 2000
ID_RE = re.compile(r"^[0-9a-f]{12}$")


def _main_attr(name, default=None):
    return getattr(sys.modules.get("__main__"), name, default)


def _audit(user, msg):
    fn = _main_attr("audit")
    if fn:
        try:
            fn(user, msg)
        except Exception:
            pass


def _json(h, obj, code=200):
    h.send_body(json.dumps(obj), code, "application/json")


def _body(h):
    n = int(h.headers.get("Content-Length") or 0)
    if n <= 0 or n > 256 * 1024:
        return {}
    try:
        return json.loads(h.rfile.read(n).decode("utf-8", "replace"))
    except Exception:
        return {}


# ------------------------------------------------------------------- store
def load():
    try:
        with open(STORE) as f:
            d = json.load(f)
    except Exception:
        return {"entries": []}
    if not isinstance(d, dict) or not isinstance(d.get("entries"), list):
        return {"entries": []}
    return d


def save(d):
    os.makedirs(os.path.dirname(STORE), mode=0o700, exist_ok=True)
    tmp = STORE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(d, f, indent=1)
    os.chmod(tmp, 0o600)
    shutil.move(tmp, STORE)
    # shutil.move can carry the source mode across filesystems; be certain.
    os.chmod(STORE, 0o600)


def _clean(v):
    """Trim a submitted field and refuse anything implausible."""
    v = str(v if v is not None else "").strip()
    if len(v) > MAX_FIELD:
        raise ValueError("that value is too long")
    # Control characters would corrupt the rendering and serve no purpose here.
    return "".join(c for c in v if c == "\n" or c == "\t" or ord(c) >= 32)


def entries(reveal=False):
    """Stored entries. Without reveal the secret is replaced by its length.

    The list view never needs the actual value, so it never receives one - a
    shoulder-surfer or a cached response gets nothing, and revealing is an
    explicit per-entry request that is audited.
    """
    out = []
    for e in load().get("entries", []):
        row = {k: e.get(k, "") for k in
               ("id", "title", "category", "username", "url", "notes",
                "updated", "updated_by")}
        pw = e.get("password") or ""
        row["has_password"] = bool(pw)
        row["password"] = pw if reveal else ""
        row["password_len"] = len(pw)
        out.append(row)
    out.sort(key=lambda r: ((r.get("category") or "~").lower(),
                            (r.get("title") or "").lower()))
    return out


def get(eid):
    return next((e for e in load().get("entries", []) if e.get("id") == eid), None)


def upsert(user, data):
    """Create or update one entry. Returns its id."""
    d = load()
    rows = d.setdefault("entries", [])
    eid = str(data.get("id") or "")
    title = _clean(data.get("title"))
    if not title:
        raise ValueError("a title is required")
    fields = {
        "title": title,
        "category": _clean(data.get("category")) or "General",
        "username": _clean(data.get("username")),
        "url": _clean(data.get("url")),
        "notes": _clean(data.get("notes")),
    }
    if fields["url"] and not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", fields["url"]):
        fields["url"] = "https://" + fields["url"]

    if eid:
        if not ID_RE.match(eid):
            raise ValueError("bad id")
        cur = next((e for e in rows if e.get("id") == eid), None)
        if not cur:
            raise ValueError("no such entry")
        cur.update(fields)
        # An absent password field means "leave it alone"; an empty string
        # means "clear it". Distinguishing the two is what lets the edit form
        # avoid round-tripping the secret through the browser.
        if "password" in data and data["password"] is not None:
            cur["password"] = _clean(data["password"])
        cur["updated"] = int(time.time())
        cur["updated_by"] = user
        action = "updated"
    else:
        if len(rows) >= MAX_ENTRIES:
            raise ValueError("too many entries")
        eid = os.urandom(6).hex()
        rows.append(dict(fields, id=eid,
                         password=_clean(data.get("password")),
                         updated=int(time.time()), updated_by=user))
        action = "added"
    save(d)
    # The title identifies the entry; the secret never reaches the log.
    _audit(user, f"CREDENTIAL {action} {title!r}")
    return eid


def delete(user, eid):
    if not ID_RE.match(eid or ""):
        raise ValueError("bad id")
    d = load()
    rows = d.get("entries", [])
    hit = next((e for e in rows if e.get("id") == eid), None)
    if not hit:
        raise ValueError("no such entry")
    d["entries"] = [e for e in rows if e.get("id") != eid]
    save(d)
    _audit(user, f"CREDENTIAL deleted {hit.get('title')!r}")


# ------------------------------------------------------------------ legacy
def legacy_blocks():
    """The old text file, parsed into (section, [lines]) as before."""
    try:
        with open(LEGACY_FILE) as f:
            raw = f.read()
    except Exception:
        return []
    blocks, title, rows = [], None, []

    def flush():
        if title is None and not rows:
            return
        blocks.append((title or "General", list(rows)))

    for line in raw.splitlines():
        st = line.strip()
        if st.startswith("===") and st.endswith("==="):
            flush()
            rows = []
            title = st.strip("= ").strip()
        elif st and not st.startswith("#"):
            rows.append(st)
    flush()
    return [(t, r) for t, r in blocks if r]


# Deliberately no bulk import. The legacy file is free-form notes with a
# handful of real credentials scattered through it - importing every line
# produced hundreds of entries like "TOPOLOGY: HOW IT STAYS CURRENT", which
# makes the store worse than useless. The page instead puts a button on each
# legacy line that opens the add form pre-filled with that line's cells, so
# what ends up stored is what someone chose to store.


# -------------------------------------------------------------------- page
CSS = """
/* The shared core has its own .bar - a 6px progress track with overflow hidden.
   This toolbar shares the name, so undo those three properties or the search
   box and the Add button are clipped down to a sliver. */
.cr .bar{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin:0 0 14px;
  height:auto;overflow:visible;background:none;border-radius:0}
.cr .search{flex:1 1 220px;min-width:0;padding:9px 11px;border:1px solid var(--line);
  border-radius:9px;background:var(--card);color:var(--fg);font:inherit;font-size:14px}
.cr .search:focus{outline:2px solid var(--accent);outline-offset:1px}
.cr .btn{padding:9px 15px;border:0;border-radius:9px;background:var(--accent);
  color:#fff;font:inherit;font-weight:600;cursor:pointer;white-space:nowrap}
.cr .btn.ghost{background:transparent;color:var(--fg);border:1px solid var(--line)}
.cr .btn:disabled{opacity:.5;cursor:default}
.cr .grp{margin-bottom:20px}
.cr .grp h2{font-size:13px;text-transform:none;letter-spacing:0;
  color:var(--muted);margin:0 0 8px}
.cr .items{display:grid;gap:9px;
  grid-template-columns:repeat(auto-fill,minmax(300px,1fr))}
.cr .item{background:var(--card);border:1px solid var(--line);border-radius:10px;
  padding:12px 13px;display:flex;flex-direction:column;gap:7px;min-width:0}
.cr .item h3{margin:0;font-size:14px;font-weight:650;min-width:0;overflow:hidden;
  text-overflow:ellipsis;white-space:nowrap}
.cr .fld{display:grid;grid-template-columns:64px minmax(0,1fr) auto;gap:7px;
  align-items:center;font-size:12px}
.cr .fld label{color:var(--muted)}
.cr .val{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
  font-size:12px;min-width:0;overflow:hidden;text-overflow:ellipsis;
  white-space:nowrap}
.cr .val a{color:var(--accent);text-decoration:none}
.cr .val a:hover{text-decoration:underline}
.cr .dots{letter-spacing:2px;color:var(--muted)}
.cr .mini{padding:3px 8px;border:1px solid var(--line);border-radius:6px;
  background:var(--bg);color:var(--fg);font:inherit;font-size:11px;cursor:pointer;
  white-space:nowrap}
.cr .mini:hover{border-color:var(--accent)}
.cr .mini.del:hover{border-color:var(--bad);color:var(--bad)}
.cr .note{font-size:12px;color:var(--muted);white-space:pre-wrap;word-break:break-word}
.cr .foot{display:flex;gap:7px;margin-top:auto;padding-top:7px;
  border-top:1px solid var(--line)}
.cr .meta{font-size:11px;color:var(--muted);margin-right:auto;align-self:center}
.cr .empty{color:var(--muted);font-size:13px;padding:26px;text-align:center;
  background:var(--card);border:1px solid var(--line);border-radius:11px}

.cr .legacy table{width:100%;border-collapse:collapse;background:var(--card);
  border:1px solid var(--line);border-radius:9px;overflow:hidden}
/* white-space:normal because the core makes every td nowrap, which pushed
   these rows - long keys and all - off the side of a phone. */
.cr .legacy td{padding:7px 10px;border-bottom:1px solid var(--line);font-size:12px;
  font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
  white-space:normal;overflow-wrap:anywhere;word-break:break-word}
.cr .legacy tr:last-child td{border-bottom:0}

/* The dialog is <div class="modal cr"> - it is the .cr element, not inside
   one - so these are compound selectors, not descendant ones. */
.cr.modal{position:fixed;inset:0;background:rgba(0,0,0,.5);display:none;
  align-items:center;justify-content:center;padding:16px;z-index:80}
.cr.modal.on{display:flex}
.cr .box{background:var(--card);border:1px solid var(--line);border-radius:13px;
  padding:18px;width:min(460px,100%);max-height:92vh;overflow:auto}
.cr .box h2{margin:0 0 12px;font-size:16px}
.cr .row{margin-bottom:10px}
.cr .row label{display:block;font-size:12px;color:var(--muted);margin-bottom:4px}
.cr .row input,.cr .row textarea{width:100%;padding:9px 10px;
  border:1px solid var(--line);border-radius:8px;background:var(--bg);
  color:var(--fg);font:inherit;font-size:14px}
.cr .row textarea{min-height:70px;resize:vertical}
.cr .acts{display:flex;gap:8px;justify-content:flex-end;margin-top:14px}
.cr .warnbox{font-size:12px;color:var(--muted);border-left:3px solid #d97706;
  padding:7px 11px;margin-bottom:14px}

@media (max-width:760px){
.cr .items{grid-template-columns:1fr}
.cr .btn{flex:1 1 auto}
.cr .fld{grid-template-columns:58px minmax(0,1fr) auto}
}
@media (max-width:620px){
.cr.modal{padding:0;align-items:flex-end}
.cr .box{border-radius:16px 16px 0 0;border-width:1px 0 0;
  padding:18px 16px calc(18px + env(safe-area-inset-bottom))}
.cr .acts{flex-direction:column-reverse}
.cr .acts .btn{width:100%}
}
@media (pointer:coarse){
.cr .mini{min-height:32px}
.cr .btn{min-height:42px}
.cr .row input,.cr .row textarea{font-size:16px}
}
"""

PAGE = """<!doctype html>
<meta charset="utf-8"><title>Credentials</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>__CSS__</style>
<div class="wrap">
__NAV__
<h1>Credentials</h1>
<div class="warnbox">Stored in plain text in
<code>/etc/media-dashboard/credentials.json</code> (mode 0600, admins only).
Anyone who gets past this login gets all of them, so keep an access policy in
front of this host. Values are never written to the audit log, the fleet
export, a bundle or the git repository.</div>
<div class="cr">
  <div class="bar">
    <input id="q" class="search" placeholder="Search titles, users, URLs and notes"
           autocomplete="off">
    <button class="btn" id="add">Add credential</button>
  </div>
  <div id="list"></div>
  <div id="legacy"></div>
</div>

<div class="modal cr" id="modal">
  <div class="box">
    <h2 id="mtitle">Add credential</h2>
    <div class="row"><label for="f-title">Title</label>
      <input id="f-title" autocomplete="off" placeholder="Grafana admin"></div>
    <div class="row"><label for="f-cat">Category</label>
      <input id="f-cat" autocomplete="off" placeholder="General" list="cats">
      <datalist id="cats"></datalist></div>
    <div class="row"><label for="f-user">Username</label>
      <input id="f-user" autocomplete="off"></div>
    <div class="row"><label for="f-pass">Password</label>
      <input id="f-pass" type="password" autocomplete="new-password"></div>
    <div class="row"><label for="f-url">URL</label>
      <input id="f-url" autocomplete="off" placeholder="10.0.0.5:3000"></div>
    <div class="row"><label for="f-notes">Notes</label>
      <textarea id="f-notes"></textarea></div>
    <div class="acts">
      <button class="btn ghost" id="cancel">Cancel</button>
      <button class="btn" id="save">Save</button>
    </div>
    <div class="note" id="mnote" style="margin-top:8px"></div>
  </div>
</div>
<script>__JS__</script>
"""

JS = """
let DATA = {entries: [], legacy: []};
let EDIT = null;
let LEGACY_ROWS = [];

function $(id){return document.getElementById(id);}
function esc(s){return String(s==null?'':s).replace(/[&<>"']/g,c=>({'&':'&amp;',
  '<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}

function ago(ts){
  if(!ts)return '';
  const s=Math.floor(Date.now()/1000)-ts;
  if(s<90)return 'just now';
  if(s<5400)return Math.round(s/60)+'m ago';
  if(s<172800)return Math.round(s/3600)+'h ago';
  return Math.round(s/86400)+'d ago';
}

/* clipboard.writeText needs a secure context; over plain HTTP on the LAN it is
   undefined, so fall back to a hidden textarea and execCommand. */
function copy(text, btn){
  const done=()=>{const t=btn.textContent;btn.textContent='copied';
    setTimeout(()=>{btn.textContent=t;},1200);};
  if(navigator.clipboard&&window.isSecureContext){
    navigator.clipboard.writeText(text).then(done,()=>fallback(text,done));
  }else fallback(text,done);
}
function fallback(text,done){
  const ta=document.createElement('textarea');
  ta.value=text; ta.style.position='fixed'; ta.style.opacity='0';
  document.body.appendChild(ta); ta.select();
  try{document.execCommand('copy');done();}catch(e){alert('Copy failed');}
  document.body.removeChild(ta);
}

function reveal(id, btn){
  const cell=document.querySelector('[data-pw="'+id+'"]');
  if(!cell)return;
  if(cell.dataset.shown==='1'){
    cell.textContent='\\u2022'.repeat(Math.min(16, +cell.dataset.len||8));
    cell.className='val dots'; cell.dataset.shown='0'; btn.textContent='Show';
    return;
  }
  fetch('/api/credentials/reveal',{method:'POST',
    headers:{'Content-Type':'application/json'},body:JSON.stringify({id:id})})
    .then(r=>r.json()).then(d=>{
      if(d.error){alert(d.error);return;}
      cell.textContent=d.password; cell.className='val';
      cell.dataset.shown='1'; btn.textContent='Hide';
    });
}

function copyPw(id, btn){
  fetch('/api/credentials/reveal',{method:'POST',
    headers:{'Content-Type':'application/json'},body:JSON.stringify({id:id})})
    .then(r=>r.json()).then(d=>{
      if(d.error){alert(d.error);return;}
      copy(d.password, btn);
    });
}

function match(e, q){
  if(!q)return true;
  return [e.title,e.category,e.username,e.url,e.notes]
    .join(' ').toLowerCase().includes(q);
}

function render(){
  const q=$('q').value.trim().toLowerCase();
  const rows=DATA.entries.filter(e=>match(e,q));
  const cats=[...new Set(DATA.entries.map(e=>e.category||'General'))].sort();
  $('cats').innerHTML=cats.map(c=>'<option value="'+esc(c)+'">').join('');

  if(!rows.length){
    $('list').innerHTML='<div class="empty">'
      +(DATA.entries.length?'Nothing matches that search.'
        :'No credentials stored yet. Use <b>Add credential</b> to put one in.')
      +'</div>';
  }else{
    const groups={};
    rows.forEach(e=>{(groups[e.category||'General']=groups[e.category||'General']||[]).push(e);});
    $('list').innerHTML=Object.keys(groups).sort().map(cat=>
      '<div class="grp"><h2>'+esc(cat)+'</h2><div class="items">'
      + groups[cat].map(card).join('') + '</div></div>').join('');
  }

  $('list').querySelectorAll('[data-rev]').forEach(b=>
    b.onclick=()=>reveal(b.dataset.rev,b));
  $('list').querySelectorAll('[data-cpw]').forEach(b=>
    b.onclick=()=>copyPw(b.dataset.cpw,b));
  $('list').querySelectorAll('[data-cp]').forEach(b=>
    b.onclick=()=>copy(b.dataset.cp,b));
  $('list').querySelectorAll('[data-edit]').forEach(b=>
    b.onclick=()=>open_(b.dataset.edit));
  $('list').querySelectorAll('[data-del]').forEach(b=>b.onclick=()=>{
    const e=DATA.entries.find(x=>x.id===b.dataset.del);
    if(confirm('Delete "'+(e?e.title:'')+'"? This cannot be undone.'))
      post('/api/credentials/delete',{id:b.dataset.del});
  });
  renderLegacy();
}

function card(e){
  let s='<div class="item"><h3>'+esc(e.title)+'</h3>';
  if(e.username){
    s+='<div class="fld"><label>user</label><span class="val">'+esc(e.username)
      +'</span><button class="mini" data-cp="'+esc(e.username)+'">Copy</button></div>';
  }
  if(e.has_password){
    s+='<div class="fld"><label>pass</label>'
      +'<span class="val dots" data-pw="'+esc(e.id)+'" data-len="'+e.password_len
      +'" data-shown="0">'+'\\u2022'.repeat(Math.min(16,e.password_len||8))+'</span>'
      +'<span style="display:flex;gap:5px">'
      +'<button class="mini" data-rev="'+esc(e.id)+'">Show</button>'
      +'<button class="mini" data-cpw="'+esc(e.id)+'">Copy</button></span></div>';
  }
  if(e.url){
    s+='<div class="fld"><label>url</label><span class="val">'
      +'<a href="'+esc(e.url)+'" target="_blank" rel="noopener">'+esc(e.url)+'</a>'
      +'</span><button class="mini" data-cp="'+esc(e.url)+'">Copy</button></div>';
  }
  if(e.notes)s+='<div class="note">'+esc(e.notes)+'</div>';
  s+='<div class="foot"><span class="meta">'
    +(e.updated?esc(ago(e.updated))+(e.updated_by?' by '+esc(e.updated_by):''):'')
    +'</span>'
    +'<button class="mini" data-edit="'+esc(e.id)+'">Edit</button>'
    +'<button class="mini del" data-del="'+esc(e.id)+'">Delete</button></div>';
  return s+'</div>';
}

/* The legacy file is notes with credentials scattered through it, so there is
   no bulk import - every line would become an entry and most of them are prose.
   Each row instead gets a button that opens the add form pre-filled from that
   row, and you decide what is worth keeping. */
function renderLegacy(){
  if(!DATA.legacy.length){$('legacy').innerHTML='';return;}
  LEGACY_ROWS=[];
  let s='<div class="grp legacy"><h2>From '+esc(DATA.legacy_path)
    +' &middot; read-only</h2>'
    +'<div class="note" style="margin-bottom:8px">Notes that predate the store '
    +'above; nothing here writes to this file. Use <b>+</b> on a line to copy it '
    +'into the store as an entry you can then edit.</div>';
  DATA.legacy.forEach(b=>{
    s+='<h2 style="margin-top:12px">'+esc(b[0])+'</h2><table>';
    b[1].forEach(ln=>{
      const cells=ln.split('  ').map(c=>c.trim()).filter(c=>c);
      const idx=LEGACY_ROWS.push({section:b[0], cells:cells, raw:ln})-1;
      s+='<tr>'+(cells.length>1
        ? cells.map(c=>'<td>'+esc(c)+'</td>').join('')
        : '<td colspan="4">'+esc(ln)+'</td>')
        +'<td style="width:1%"><button class="mini" data-adopt="'+idx
        +'" title="Add this to the store">+</button></td></tr>';
    });
    s+='</table>';
  });
  $('legacy').innerHTML=s+'</div>';
  $('legacy').querySelectorAll('[data-adopt]').forEach(btn=>
    btn.onclick=()=>adopt(LEGACY_ROWS[+btn.dataset.adopt]));
}

/* Guess which cell is which, then let the form be the final say. */
function adopt(row){
  if(!row)return;
  const cells=row.cells.slice();
  const title=cells.shift()||row.raw.slice(0,80);
  const url=cells.find(c=>c.indexOf('http://')===0||c.indexOf('https://')===0)||'';
  const rest=cells.filter(c=>c!==url);
  open_(null);
  $('f-title').value=title;
  $('f-cat').value=row.section;
  $('f-url').value=url;
  if(rest.length>=2){$('f-user').value=rest[0];$('f-pass').value=rest[1];
    $('f-notes').value=rest.slice(2).join('  ');}
  else{$('f-notes').value=rest.join('  ');}
  $('mnote').textContent='Pre-filled from the notes file - check the fields '
    +'before saving. The file itself is not changed.';
}

function open_(id){
  EDIT = id ? DATA.entries.find(e=>e.id===id) : null;
  $('mtitle').textContent = EDIT ? 'Edit credential' : 'Add credential';
  $('f-title').value = EDIT ? EDIT.title : '';
  $('f-cat').value   = EDIT ? (EDIT.category||'') : '';
  $('f-user').value  = EDIT ? (EDIT.username||'') : '';
  /* The stored secret is deliberately not sent to the browser to populate this.
     Blank means "leave it as it is"; typing replaces it. */
  $('f-pass').value  = '';
  $('f-pass').placeholder = EDIT && EDIT.has_password
    ? 'unchanged - type to replace' : '';
  $('f-url').value   = EDIT ? (EDIT.url||'') : '';
  $('f-notes').value = EDIT ? (EDIT.notes||'') : '';
  $('mnote').textContent = '';
  $('modal').classList.add('on');
  $('f-title').focus();
}
function close_(){$('modal').classList.remove('on');EDIT=null;}

function saveEntry(){
  const body={
    id: EDIT ? EDIT.id : '',
    title: $('f-title').value, category: $('f-cat').value,
    username: $('f-user').value, url: $('f-url').value,
    notes: $('f-notes').value,
  };
  const pw=$('f-pass').value;
  /* Only send the password when the field was actually typed into, so an edit
     that does not touch it cannot blank it. */
  if(!EDIT || pw!=='') body.password = pw;
  if(!body.title.trim()){$('mnote').textContent='A title is required.';return;}
  $('save').disabled=true;
  fetch('/api/credentials/save',{method:'POST',
    headers:{'Content-Type':'application/json'},body:JSON.stringify(body)})
    .then(r=>r.json()).then(d=>{
      $('save').disabled=false;
      if(d.error){$('mnote').textContent=d.error;return;}
      close_(); load();
    }).catch(e=>{$('save').disabled=false;$('mnote').textContent=String(e);});
}

function post(url, body){
  return fetch(url,{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify(body)}).then(r=>r.json()).then(d=>{
      if(d.error){alert(d.error);return;}
      load();
    });
}

function load(){
  fetch('/api/credentials').then(r=>r.json()).then(d=>{DATA=d;render();});
}

$('q').oninput=render;
$('add').onclick=()=>open_(null);
$('cancel').onclick=close_;
$('save').onclick=saveEntry;
$('modal').onclick=ev=>{if(ev.target===$('modal'))close_();};
document.addEventListener('keydown',ev=>{
  if(ev.key==='Escape'&&$('modal').classList.contains('on'))close_();
});
load();
"""


def handle_get(h, path, qs):
    """/credentials and /api/credentials. Admin-only, checked here."""
    if path not in ("/credentials", "/api/credentials"):
        return False
    if not h.is_admin():
        if path.startswith("/api/"):
            _json(h, {"error": "admins only"}, 403)
        else:
            h.send_body("<h1>403</h1><p>Admins only.</p>", 403)
        return True

    if path == "/credentials":
        nav = _main_attr("nav")
        base_css = _main_attr("CSS", "")
        page = PAGE.replace("__CSS__", base_css + CSS)
        page = page.replace("__NAV__",
                            nav("/credentials", h.current_user(), True) if nav else "")
        page = page.replace("__JS__", JS)
        h.send_body(page)
        return True

    blocks = legacy_blocks()
    _json(h, {"entries": entries(), "legacy": blocks,
              "legacy_path": LEGACY_FILE if blocks else ""})
    return True


def handle_post(h, path):
    """Credential mutations. Returns True when it took the request."""
    routes = ("/api/credentials/save", "/api/credentials/delete",
              "/api/credentials/reveal")
    if path not in routes:
        return False
    if not h.is_admin():
        _json(h, {"error": "admins only"}, 403)
        return True

    me = h.current_user()
    b = _body(h)
    try:
        if path == "/api/credentials/save":
            eid = upsert(me, b)
            return _json(h, {"id": eid})
        if path == "/api/credentials/delete":
            delete(me, str(b.get("id") or ""))
            return _json(h, {"ok": True})
        if path == "/api/credentials/reveal":
            eid = str(b.get("id") or "")
            if not ID_RE.match(eid):
                return _json(h, {"error": "bad id"}, 400)
            e = get(eid)
            if not e:
                return _json(h, {"error": "no such entry"}, 404)
            _audit(me, f"CREDENTIAL revealed {e.get('title')!r}")
            return _json(h, {"password": e.get("password") or ""})
    except ValueError as e:
        return _json(h, {"error": str(e)}, 400)
    except Exception as e:
        return _json(h, {"error": f"{type(e).__name__}: {e}"}, 500)
    return True
