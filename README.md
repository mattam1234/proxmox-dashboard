# Proxmox stack dashboard

A single web dashboard for a Proxmox VE host and everything running on it —
status, topology graph, app store, file browser, user provisioning, Cloudflare
Tunnel route editor, and a fleet view that puts several hosts on one screen.

**There is no configuration file describing your stack.** It works out what the
host is on every run — containers, addresses, ports, storage, what service is in
which container and how it was installed — so the same code runs unmodified on
any Proxmox box.

---

## Install

On any Proxmox VE host:

```bash
git clone https://github.com/mattam1234/proxmox-dashboard.git
cd proxmox-dashboard
sudo ./install.sh
```

It checks it is really on Proxmox, installs the program files, modules and
systemd units, creates an admin account, detects the host, and starts
everything. It prints the URL and login when it finishes.

Re-running it upgrades in place — it never touches `/etc/media-dashboard`, so
accounts, tokens and overrides survive.

Uninstall with `sudo ./install.sh --uninstall` (leaves your data behind).

### Updating

From the **App store** tab: a card at the top shows the commit you are on and
whether the branch has moved. **Check for updates** fetches; **Update now**
fast-forwards the checkout and reinstalls. The web service restarts at the end,
so the page drops for a few seconds and comes back on the new code — running
containers and services are untouched.

Or from a shell, which does exactly the same thing:

```bash
cd /path/to/proxmox-dashboard && git pull && sudo ./install.sh
```

A host installed from a bundle has no checkout; the first update clones one
into `/var/lib/media-dashboard/src`. Point it at a fork or a private mirror
with `/etc/media-dashboard/source.json`:

```json
{"repo": "https://github.com/you/fork.git", "branch": "main"}
```

Updating **refuses to run on a checkout with uncommitted changes** rather than
resetting them away — on the machine you develop on, that is the difference
between an update and losing an afternoon. Commit, stash or discard first.

### Onto another host, in one command

From a host that already runs it:

```bash
media-dashboard-deploy.sh root@10.20.0.1 --federate
```

Bundles the current code, copies it over SSH, installs it there, and with
`--federate` adds the new host to this dashboard's Fleet tab. Needs root SSH to
the target; it reuses one connection so password auth is typed once.

`media-dashboard-bundle.sh` produces the same tarball on its own if you would
rather move it by hand — the bundle has the same layout as this repo, so a
tarball and a clone install identically.

### Requirements

Proxmox VE, Python 3.9+, `curl`. Optional: `smartmontools` for disk health,
`iproute2` (`ss`) inside guests for port discovery. Neither is fatal — their
absence degrades one feature rather than breaking the page. No Python packages,
no database, no container.

---

## What you get

Navigation is a sidebar in three layers. **Everyone** gets Home, Overview,
Library, Files, Dashboards, Topology and Fleet. **Admins** also get an
Infrastructure group (Proxmox, Routing, Terminal) and an Administration group.
Hiding a link is only a convenience: every admin route checks the role itself.
The top of the sidebar is a *host plate* with the host's name and one light per
guest, coloured by state. It is read from the topology the collector already
writes, so it is right on any host.

| Tab | What it does |
|---|---|
| **Home** | Where everyone lands: the apps they can open (chosen by app role and public hostname), what is downloading, what is new in the library, and for admins what needs attention |
| **Proxmox** | Admin only. Nodes with live CPU and memory history; every LXC and VM with start, shut down, reboot, force stop, suspend, console, snapshots (take, roll back, delete) and back up now; storage; backups per storage; the cluster task log |
| **Overview** | Host, guests, services with live versions, disks with SMART verdicts |
| **Topology** | Interactive graph of hosts, guests, services, storage and the links between them — every edge probed, never assumed |
| **Fleet** | Several Proxmox hosts on one page, led by the union of everything wrong on any of them |
| **Library** | Your Jellyfin library, browsable and searchable |
| **App store** | Deploy helper scripts and Docker stacks; browse and install apt packages on the host or in any container |
| **Files** | Browse and download from the storage this host shares into its guests |
| **Users / User sync** | One account list, provisioned out to Jellyfin, Jellyseerr, Grafana, Immich and others - including logins for the host's own SMB shares, per-share access and new shares, when Samba is installed |
| **Credentials** | A small store for your own logins — add, edit, reveal, copy — grouped by category and searchable |
| **Dashboards** | Other web UIs plugged into this one — embedded, or served through it so they need no public URL at all |
| **Routing** | Read and edit Cloudflare Tunnel routes, with each route shown as the service it publishes |
| **Terminal / Claude / Usage** | Admin tmux terminal, an assistant pane, and resource history |

### Proxmox, without giving the web page root

The Proxmox tab reads through `pvesh` and acts through spooled jobs, like the
rest of the dashboard. The web service still cannot run either. Reads are
runner *queries* (`pve.get`, `pve.many`) matched against an allow-list of node,
guest, storage and task paths, and nothing under `/access` is on it. Writes
are runner *jobs* (`pve.guest`, `pve.snapshot`, `pve.backup`). The runner checks
each one again against `/cluster/resources` before it runs anything. A single
node, a cluster, LXC-only and VM-only hosts all render from what the API
reports; no node or guest is named anywhere in the code.

### Which apps a member sees on Home

An app appears for everyone when it has a public hostname *and* its role in
the `APPS` table is something a household member opens (media server,
requests, photos, game library and the like). Admins see every detected
service, and one with no public hostname links to its internal address.
Correct the guess in `/etc/media-dashboard/home.json`:

```json
{ "everyone": ["Grafana"], "hide": ["Questarr"] }
```

### Look and feel

One stylesheet core (`SHARED CORE`, in both the collector and the web script)
plus the shell CSS in `lib/mdash_ui.py`. Light and dark follow the system, and
the sidebar has a toggle stored per browser. The type is IBM Plex Sans,
embedded in `lib/mdash_fontdata.py` (SIL OFL), so no browser ever fetches a
font from a third party.

### Reaching a service you have not published

An add-on normally points your *browser* at a service, which means it needs an
address your browser can route — a port forward, or a public hostname. Plenty
of things do not want either.

Switch an add-on to **Proxy** and the dashboard fetches it for you instead,
from its address on the internal network, and serves it at `/x/<add-on>/` on
the dashboard's own origin. That gets you four things at once:

- **No public URL and no port forward.** Anything the host can reach becomes
  reachable through a page you are already signed in to. Services with neither
  a forward nor a hostname are now offered as add-on suggestions, because for
  the first time there is a way to open them.
- **It embeds.** `X-Frame-Options` is stripped and `frame-ancestors` relaxed to
  `'self'` on the way past, and same-origin is now true rather than wishful —
  so the ones that used to bounce you into a new tab open in place.
- **One URL everywhere.** It is a path, so the LAN and the tunnel get the same
  one, and an https dashboard embedding an http service stops being a problem.
- **Per-add-on visibility still applies**, and each app's cookies are scoped to
  its own prefix so they cannot collide.

Two things it changes, both surfaced in the UI before you switch it on:

- Requests now arrive **from the host**, so any service that trusts the host's
  address stops asking who you are. Proxying an add-on that everyone signed in
  can see therefore has to be confirmed.
- A proxied page runs **on this origin**. Its scripts cannot read your session
  cookie, but they can call the dashboard's own API with it. Proxy services you
  would trust with an admin session — normally exactly the ones on your own box.

Websockets are tunnelled, so the live parts work — the upgrade is replayed
upstream and the two ends then talk without the proxy interpreting a single
frame, which is the only way not to break whatever extensions they negotiated.
The `Origin` is checked first, the same guard the built-in terminal uses.

**Apps that emit absolute URLs.** The dashboard does not rewrite HTML. Three
things make that survivable, in order of preference:

1. `X-Forwarded-Prefix` is sent, and apps that honour it need nothing else.
2. Failing that, a request that lands at the origin root is recognised by its
   referrer and redirected back under the right prefix — so the app works
   as-is, at one extra round trip per stray URL. The check on enable tells you
   which apps are in this case and how many references it found.
3. Setting the app's own base path (Grafana `root_url` + `serve_from_sub_path`,
   the *arr stack's `UrlBase`, Jellyfin's base URL) removes the redirects
   entirely — but only do that if the app is not *also* published at the root
   of a hostname, because it is the same setting and it cannot be both.

One thing no amount of prefixing fixes: a proxied app whose own routes collide
with the dashboard's (`/api/…`, `/files`, `/settings`, `/users`, `/login`) will
lose those requests to the dashboard, because the dashboard's routes are
matched first and the referrer fallback only ever rescues what would have been
a 404. Apps in that position need option 1 or 3.

---

## How it knows what your stack is

The design splits two kinds of knowledge that are usually tangled together
(`lib/mdash_site.py`):

**Portable knowledge** — the `APPS` table. How to recognise Jellyfin, where its
version lives, which repo publishes its releases, which icon is its. True on
every host, ships with the code.

**Site facts** — which container Jellyfin is in, what address it answers on,
which compose directory it came from, what hostname the tunnel gives it. True
only on your host, detected on every run, written down nowhere.

Detection reads, in order of how much each source knows:

| Source | Gives |
|---|---|
| `pvesh get /cluster/resources` | every guest, its name and state |
| `pct config` / QEMU guest agent | each guest's address; bind mounts |
| `docker ps` labels | image, published ports, **compose working directory** |
| `systemctl list-units` | running service units |
| `ss -lntpH` | anything else holding a port, and the process holding it |
| the tunnel connector's `/config` | public hostname per origin, and the zone |
| `ip addr` + default route | which bridge is uplink and which is internal |

From that it derives the service list, their versions and icons, their update
recipes (a compose stack updates by pulling in its own working directory, an
\*arr through its own API, anything else through apt in its container), the
storage roots, the trusted proxy and the address to bind to.

An app not in the `APPS` table still appears — found by its listening port,
drawn with a placeholder icon, reported as found rather than as broken. The
table only makes the result prettier and the version checks sharper.

### Teaching it a new app

One table entry, no code:

```python
"Bazarr": {
    "match": {"unit": ["bazarr"], "proc": ["bazarr"], "image": ["bazarr"]},
    "icon": "bazarr", "repo": "morpheus65535/bazarr",
    "version": {"http": "/api/system/status", "field": "version"},
    "role": "subtitles",
},
```

`match` is how an instance is recognised; any one hit identifies it. Version
recipes are `http` (+ `field`, optional `join`/`strip`), `arr`, `dpkg`,
`docker`, `exec` (+ `re`), `jar` or `threadfin`. Nothing about your host goes in
here.

### Overriding detection

Detection writes `/var/lib/media-dashboard/site.json` every run — that file is a
cache, so editing it achieves nothing. Put just the key you want changed in
`/etc/media-dashboard/site.json` and it is merged over the detected picture:

```json
{
  "bridges": { "internal": { "ip": "10.10.10.1" } },
  "storage": { "bulk_roots": ["/mnt/tank"] }
}
```

---

## Several hosts, one dashboard

Install on each host, then point one at the others from its **Fleet** tab. On
each host you want watched:

```bash
media-dashboard-fleet-token
```

Paste that plus the host's URL into the watching dashboard. It polls every 60
seconds and reports a bad URL or token immediately rather than silently.

The Fleet page leads with the **roll-up** — unreachable hosts, then every issue,
then every available update, each tagged with the host it came from. That union
is the point of one page instead of *n* tabs; per-host cards sit underneath.

**This is federation, not a cluster.** Every host keeps running its own
dashboard and executing its own jobs. The only addition is a read-only export
that the collector writes to a file and the web service serves to a bearer
token.

- **Read-only by design.** A peer token reads one JSON file. It cannot spool a
  job, read credentials, open a terminal or change a route. Losing one is an
  information disclosure, not a compromise. To *act* on another host, follow the
  "open ›" link on its card and sign in there — the host that owns the container
  is the host that runs the job, and it applies its own checks.
- **Why not reach in directly?** `pct exec` is local: what actually runs inside
  a container cannot be detected remotely through the Proxmox API. The useful
  unit to share is each host's finished picture, not its credentials.
- **Peers stay independent.** A host that is down shows as stale and keeps its
  last known card. No shared database, no leader election.
- **Nothing sensitive is published.** Host stats, guests, service names,
  versions and health, disk usage, issues. No keys, no credentials, no job
  history, no compose contents.

Tokens live in `/etc/media-dashboard/fleet-token` and peer tokens in
`peers.json`, both `0600` and never sent to a browser.

---

## Credentials

The Credentials tab is an editable store at
`/etc/media-dashboard/credentials.json` (mode 0600, admins only). Add an entry
with a title, category, username, password, URL and notes; search across all of
them; reveal or copy a password one at a time.

**Values are stored in plain text, deliberately.** A vault you cannot read back
does not answer "what is the Grafana admin password", and encrypting it with a
key sitting next to it on the same disk would be theatre. The protections that
actually hold are the ones in place: `0600` on the file, admin-only on every
route, the list API returns the password *length* and never the value, revealing
is a separate audited request, and values never reach the audit log, the fleet
export, a bundle or this repository.

If a host has an older free-form `/root/media-stack-credentials.txt`, it is
still shown underneath, read-only, with a **+** on each line that opens the add
form pre-filled from it. There is no bulk import: that file is mostly prose with
a few credentials in it, so importing every line just fills the store with
rubbish.

---

## Security model

Three units, split by privilege — this is the part worth understanding before
you expose it anywhere:

- **`media-dashboard.timer`** → the collector, every 2 minutes. Detects, probes
  versions, renders the status page and topology snapshot.
- **`media-dashboard-web.service`** → the UI. Runs under `ProtectSystem=strict`
  and **can never touch `pct`**. It only ever *describes* privileged work.
- **`media-dashboard-runner.service`** → carries that work out, re-validating
  every parameter against the live host before building a command.

The browser posts a service *name* — never a container, package, unit or
directory. Recipes are resolved server-side from detected facts, so a client
cannot choose what gets updated or restarted.

The login is session-cookie based with scrypt password hashes, per-IP lockout
after repeated failures, and a forwarded-for header believed only from the
tunnel connector's own address. Publishing any of this to the internet without
an auth layer in front is your call, not the dashboard's.

The add-on proxy sits behind that same session and adds no listener of its own —
it answers on the port the dashboard was already on. It will only connect to
private address space, checked when you enable an add-on and again on every
request, against the address it actually connects to; it strips the session
cookie before forwarding; and it refuses to proxy an everyone-visible add-on
without an explicit confirmation, because proxying moves the request's apparent
source to the host. Read [Reaching a service you have not
published](#reaching-a-service-you-have-not-published) before turning it on for
anything.

---

## Layout

```
install.sh          install / upgrade / uninstall
bin/                programs installed to /usr/local/bin
lib/                modules installed to /usr/local/lib/mdash
docs/DESIGN.md      longer design notes
```

State on an installed host:

```
/etc/media-dashboard/       accounts, tokens, overrides  (0600, never in git)
/var/lib/media-dashboard/   detected facts, caches, job spool, fleet cache
/var/www/dashboard/         the generated status page
```

---

## Origin

Written for a single six-container Proxmox media host, then generalised: the
service list, addresses and container ids that were once spelled out in five
files are now all detected. Contributions that re-introduce a hardcoded address
or a per-host service list will be politely declined.

## License

MIT — see [LICENSE](LICENSE).
