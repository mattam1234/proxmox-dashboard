"""Reverse proxy for add-ons, mounted inside the dashboard's own origin.

An add-on normally points the *browser* at a service - which means the URL has
to be one the browser can route, the service has to permit framing, and an
https dashboard cannot embed an http service. Half the stack fails at least one
of those (see mdash_addons for the gory details), so those add-ons degrade to
"opens in a new tab".

Turning proxying on for an add-on flips that around: the browser asks *us* for
/x/<id>/... and we fetch it from the service's internal address and stream it
back. Everything the browser sees is the dashboard's own origin, so:

  * framing works - we strip X-Frame-Options and relax frame-ancestors to
    'self' on the way out, and same-origin is now true rather than a lie;
  * {host} stops mattering - there is one URL and it is a path, so a LAN reader
    on http and a tunnel reader on https both get the same one;
  * mixed content stops mattering, for the same reason;
  * the service needs no port forward and no public hostname to be reachable.

Wiring (in media-dashboard-web.py):

    import mdash_proxy

    # in do_GET, after the session check:
    if mdash_proxy.handle_get(self, path, qs):
        return

    # at the top of do_POST (it checks the session itself):
    if mdash_proxy.handle_post(self, p):
        return

    # and the other verbs, which the dashboard has no other use for:
    def do_PUT(self):     mdash_proxy.handle_verb(self) or self.send_error(405)
    ... same for DELETE, PATCH, HEAD, OPTIONS

Three things to understand before enabling this on anything.

*The upstream sees the request as coming from the host.* That is the whole
point - the proxy sits on the internal bridge - but it also means any service
that trusts the host's address stops asking who you are. qBittorrent is the
example on this box: WebUI\\AuthSubnetWhitelist=10.10.10.1/32 hands the host an
unauthenticated admin WebUI. Proxying it therefore hands *every dashboard user
the add-on is visible to* the same thing. That is why proxying is refused
unless the add-on is admin-only, unless the admin overrides it deliberately.

*Proxied pages run on our origin.* Their JavaScript cannot read the session
cookie (it is HttpOnly), but it can call this dashboard's own APIs with the
cookie attached, because the browser cannot tell the two apart. Only proxy
services you would trust with an admin session - which is normally exactly the
self-hosted services on this box, but it is a real trade and worth knowing.

*We do not rewrite HTML.* An app that emits absolute URLs like /static/app.js
will reach past the prefix and 404 against this dashboard. The fix is the app's
own base-path setting (Grafana root_url + serve_from_sub_path, the *arr stack's
UrlBase, Jellyfin's base URL), and we send X-Forwarded-Prefix so the ones that
honour it need no configuration at all. check() reports which case an add-on is
in so the UI can say so rather than showing a broken page.
"""
import http.client
import ipaddress
import json
import re
import select
import socket
import ssl
import sys
import threading
import time
from urllib.parse import urlsplit

import mdash_addons

PREFIX = "/x/"
UPSTREAM_TIMEOUT = 120          # generous: some of these long-poll
CHUNK = 64 * 1024
MAX_UPLOAD = 8 * 1024 * 1024 * 1024
MAX_INFLIGHT = 24               # ThreadingHTTPServer spawns a thread per request
MAX_WEBSOCKETS = 12             # these hold their thread for as long as they live
WS_IDLE = 3600                  # a quiet websocket is normal; a dead one is not
CHECK_TIMEOUT = 8

# Neither end's business but the hop's own. RFC 9110 7.6.1.
HOP_BY_HOP = {"connection", "keep-alive", "proxy-authenticate",
              "proxy-authorization", "te", "trailer", "trailers",
              "transfer-encoding", "upgrade"}

# Ours to answer, never the upstream's to dictate. Date and Server because
# BaseHTTPRequestHandler emits its own and two Dates is malformed; the framing
# headers because relaxing them is the point of proxying at all.
DROP_FROM_UPSTREAM = HOP_BY_HOP | {"x-frame-options", "date", "server",
                                   "content-security-policy-report-only"}

# Set by us per response; must not be forwarded twice.
DROP_FROM_CLIENT = HOP_BY_HOP | {"host", "x-forwarded-for", "x-forwarded-proto",
                                 "x-forwarded-host", "x-forwarded-prefix"}

_inflight = [0]
_ws_count = [0]
_inflight_lock = threading.Lock()


def _main_attr(name, default=None):
    """Borrow audit()/COOKIE from the dashboard without importing it."""
    return getattr(sys.modules.get("__main__"), name, default)


def _audit(user, msg):
    fn = _main_attr("audit")
    if fn:
        try:
            fn(user, msg)
        except Exception:
            pass


# ------------------------------------------------------------------ targets

def target_for(row):
    """The internal address to proxy an add-on to.

    proxy_url if the admin set one, else the probe_url discovery already
    recorded - that is the service's address on the internal bridge, which is
    exactly what we want and is never a {host} template.
    """
    for u in (row.get("proxy_url") or "", row.get("probe_url") or ""):
        if u and "{host}" not in u:
            return u
    return ""


def _is_private(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.is_private or a.is_loopback or a.is_link_local


def resolve(url):
    """(scheme, ip, port, host_header, base_path) for a target, or (None, why).

    The address is resolved here and connected to by address, with the original
    name sent as the Host header. That keeps the check and the connection from
    disagreeing, which is what DNS rebinding relies on. Everything must land in
    private space: this proxy authenticates its callers but it must never
    become a way to reach the internet from inside the dashboard's session.
    """
    try:
        u = urlsplit(url)
    except ValueError:
        return None, "unparseable address"
    if u.scheme not in ("http", "https"):
        return None, "only http and https targets are proxied"
    host = u.hostname or ""
    if not host:
        return None, "no host in the target address"
    port = u.port or (443 if u.scheme == "https" else 80)
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as e:
        return None, f"cannot resolve {host}: {e}"
    addrs = [i[4][0] for i in infos]
    if not addrs:
        return None, f"cannot resolve {host}"
    bad = [a for a in addrs if not _is_private(a)]
    if bad:
        return None, (f"{host} resolves to {bad[0]}, which is not a private "
                      f"address - the proxy only reaches this box's own networks")
    base = u.path.rstrip("/")
    return (u.scheme, addrs[0], port, u.netloc, base), None


def _origins(scheme, netloc):
    """The upstream's own origin spellings, for rewriting Location back."""
    return (f"{scheme}://{netloc}",)


# ------------------------------------------------------------------ policy

def _lookup(h, aid):
    """(row, target, error) for a request, with the role check applied."""
    if not mdash_addons.ID_RE.match(aid):
        return None, None, (404, "no such dashboard")
    row = next((r for r in mdash_addons.load() if r.get("id") == aid), None)
    if not row or not row.get("enabled", True):
        return None, None, (404, "no such dashboard")
    if not row.get("proxy"):
        return None, None, (404, "this dashboard is not proxied")
    if row.get("roles", "admin") != "all" and not h.is_admin():
        return None, None, (403, "this dashboard is admins only")
    target = target_for(row)
    if not target:
        return None, None, (502, "this dashboard has no internal address to "
                                 "proxy to")
    return row, target, None


def _deny(h, code, why):
    body = json.dumps({"error": why}).encode()
    h.send_response(code)
    h.send_header("Content-Type", "application/json")
    h.send_header("Content-Length", str(len(body)))
    h.send_header("Cache-Control", "no-store")
    h.end_headers()
    h.wfile.write(body)


# ------------------------------------------------------------------ headers

class _Limited:
    """Exactly n bytes of a socket, for handing a request body to http.client."""

    def __init__(self, fp, n):
        self.fp, self.n = fp, n

    def read(self, size=-1):
        if self.n <= 0:
            return b""
        if size is None or size < 0:
            size = self.n
        b = self.fp.read(min(size, self.n))
        self.n -= len(b)
        return b


def _request_headers(h, scheme, netloc, prefix):
    """What to send upstream: the client's headers, minus the ones that are
    about this hop and minus anything that would leak the dashboard session."""
    cookie_name = _main_attr("COOKIE", "mdsession")
    out = {}
    for k, v in h.headers.items():
        lk = k.lower()
        if lk in DROP_FROM_CLIENT:
            continue
        if lk == "cookie":
            v = _strip_cookie(v, cookie_name)
            if not v:
                continue
        elif lk in ("origin", "referer"):
            # Apps that check these for CSRF would see the dashboard's origin
            # and refuse. Point them at the upstream's own, which is what a
            # direct browser would have sent.
            v = _rebase(v, scheme, netloc, prefix)
        out[k] = v
    out["Host"] = netloc
    out["Connection"] = "close"
    fwd = h.headers.get("X-Forwarded-For")
    peer = h.client_address[0] if h.client_address else ""
    out["X-Forwarded-For"] = f"{fwd}, {peer}" if fwd else peer
    out["X-Forwarded-Proto"] = _client_scheme(h)
    out["X-Forwarded-Host"] = (h.headers.get("Host") or "").strip()
    # The apps that support being served under a subpath read this one, which
    # is what lets Grafana and the *arr stack work with no rewriting at all.
    out["X-Forwarded-Prefix"] = prefix
    return out


def _client_scheme(h):
    """http or https as the *browser* sees it. Over the tunnel cloudflared
    terminates TLS and tells us so; on the LAN we are plain http."""
    xf = (h.headers.get("X-Forwarded-Proto") or "").split(",")[0].strip().lower()
    return xf if xf in ("http", "https") else "http"


def _strip_cookie(value, name):
    """Drop the dashboard's session cookie from a Cookie header.

    The upstream has no use for it and every reason not to see it - an app that
    logs request headers would be writing valid dashboard sessions to disk.
    """
    keep = []
    for part in value.split(";"):
        n = part.strip().split("=", 1)[0]
        if n != name:
            keep.append(part.strip())
    return "; ".join(keep)


def _rebase(value, scheme, netloc, prefix):
    """Turn a dashboard-origin URL back into an upstream-origin one."""
    try:
        u = urlsplit(value)
    except ValueError:
        return value
    if not u.scheme:
        return value
    path = u.path
    if path.startswith(prefix):
        path = "/" + path[len(prefix):]     # the prefix carries the slash
    rest = f"?{u.query}" if u.query else ""
    return f"{scheme}://{netloc}{path}{rest}"


_CSP_ANCESTORS = re.compile(r"frame-ancestors[^;]*", re.I)


def _response_headers(resp, prefix, scheme, netloc, secure):
    """Rewrite the upstream's headers for our origin.

    Returns (list of (k, v), length) where length is None when the body has to
    be streamed to EOF.
    """
    out, length = [], None
    for k, v in resp.getheaders():
        lk = k.lower()
        if lk in DROP_FROM_UPSTREAM:
            continue
        if lk == "content-length":
            try:
                length = int(v)
            except ValueError:
                continue
            out.append((k, v))
        elif lk == "content-security-policy":
            # We are the origin now, so 'self' is the honest answer where the
            # app meant "nobody but me".
            v = _CSP_ANCESTORS.sub("frame-ancestors 'self'", v)
            if "frame-ancestors" not in v.lower():
                v = (v.rstrip("; ") + "; frame-ancestors 'self'").lstrip("; ")
            out.append((k, v))
        elif lk == "location":
            out.append((k, _reprefix(v, prefix, scheme, netloc)))
        elif lk == "set-cookie":
            out.append((k, _recookie(v, prefix, secure)))
        else:
            out.append((k, v))
    return out, length


def _reprefix(value, prefix, scheme, netloc):
    """Bring a redirect back inside our prefix when it points at the upstream."""
    v = value.strip()
    for origin in _origins(scheme, netloc):
        if v.lower().startswith(origin.lower() + "/") or v.lower() == origin.lower():
            return prefix + v[len(origin):].lstrip("/")
    if v.startswith("//") or "://" in v.split("/", 1)[0]:
        return v                            # somewhere else entirely; leave it
    if v.startswith("/"):
        return prefix + v.lstrip("/")
    return v                                # relative; already resolves right


_COOKIE_PATH = re.compile(r";\s*path\s*=\s*[^;]*", re.I)
_COOKIE_DOMAIN = re.compile(r";\s*domain\s*=\s*[^;]*", re.I)
_COOKIE_SECURE = re.compile(r";\s*secure\s*(?=;|$)", re.I)


def _recookie(value, prefix, secure):
    """Scope an upstream cookie to this add-on's prefix.

    Without this every proxied app writes cookies at the same origin and they
    collide by name - logging into one signs you out of another. Path-scoping
    also means the browser never sends app A's cookies to app B.
    """
    m = _COOKIE_PATH.search(value)
    upstream_path = ""
    if m:
        upstream_path = m.group(0).split("=", 1)[1].strip()
    v = _COOKIE_PATH.sub("", value)
    v = _COOKIE_DOMAIN.sub("", v)
    if not secure:
        # A Secure cookie is silently dropped on a plain-http LAN session, which
        # looks exactly like the app refusing to log you in.
        v = _COOKIE_SECURE.sub("", v)
    # Trailing slash kept: Path=/x/gf/ is what "this add-on and below" means,
    # and it is what stops app A's cookies being offered to app B.
    path = prefix.rstrip("/") + "/" + upstream_path.lstrip("/")
    return f"{v.rstrip('; ')}; Path={path}"


# ------------------------------------------------------------------ the proxy

def _split(path):
    """/x/<id>/rest -> (id, '/rest'), or (None, None)."""
    if not path.startswith(PREFIX):
        return None, None
    rest = path[len(PREFIX):]
    aid, _, tail = rest.partition("/")
    if not aid:
        return None, None
    return aid, ("/" + tail if tail or rest.endswith("/") else "")


def proxy(h, method, path, qs):
    """Take one request through to the add-on. The session is already checked."""
    aid, tail = _split(path)
    if aid is None:
        return False
    user = h.current_user() or "?"

    _row, target, err = _lookup(h, aid)
    if err:
        _audit(user, f"PROXY REFUSED {aid} {err[1]}")
        _deny(h, err[0], err[1])
        return True

    prefix = PREFIX + aid + "/"
    if tail == "":
        # /x/<id> with no trailing slash: every relative URL in the app would
        # resolve one level too high.
        h.send_response(302)
        h.send_header("Location", prefix + (f"?{qs}" if qs else ""))
        h.send_header("Content-Length", "0")
        h.end_headers()
        return True
    if ".." in tail.split("/"):
        _deny(h, 400, "bad path")
        return True

    got, why = resolve(target)
    if not got:
        _audit(user, f"PROXY REFUSED {aid} {why}")
        _deny(h, 502, why)
        return True
    scheme, ip, port, netloc, base = got

    if "websocket" in (h.headers.get("Upgrade") or "").lower():
        _tunnel(h, base + tail, qs, scheme, ip, port, netloc, prefix, aid, user)
        return True

    with _inflight_lock:
        if _inflight[0] >= MAX_INFLIGHT:
            _deny(h, 503, "too many proxied requests in flight")
            return True
        _inflight[0] += 1
    try:
        _forward(h, method, aid, prefix, base + tail, qs,
                 scheme, ip, port, netloc, user)
    finally:
        with _inflight_lock:
            _inflight[0] -= 1
    return True


def _raw_connect(scheme, ip, port):
    """A plain socket to the upstream, for the cases http.client cannot model."""
    s = socket.create_connection((ip, port), timeout=UPSTREAM_TIMEOUT)
    if scheme == "https":
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        s = ctx.wrap_socket(s)
    return s


def _read_head(sock, limit=64 * 1024):
    """Everything up to the end of an HTTP header block, plus whatever of the
    body arrived in the same read."""
    buf = b""
    while b"\r\n\r\n" not in buf:
        if len(buf) > limit:
            raise ValueError("upstream sent an oversized header block")
        chunk = sock.recv(8192)
        if not chunk:
            raise ValueError("upstream closed during the handshake")
        buf += chunk
    head, _, rest = buf.partition(b"\r\n\r\n")
    return head, rest


def _tunnel(h, upath, qs, scheme, ip, port, netloc, prefix, aid, user):
    """Relay a websocket to the add-on.

    Deliberately not a frame-level proxy: once both ends have agreed on the
    upgrade there is nothing left in the stream that is ours to interpret, and
    parsing it would only break the extensions they negotiated. So we replay
    the handshake, hand back whatever the upstream answered, and then move
    bytes until one side stops.
    """
    # The same cross-site hijacking hole mdash_tmux guards: a browser will open
    # a websocket from any origin and attach our cookies, so the Origin has to
    # be this dashboard.
    origin = h.headers.get("Origin") or ""
    if origin:
        want = (h.headers.get("Host") or "").split(":")[0].lower()
        got = origin.split("://")[-1].split("/")[0].split(":")[0].lower()
        if not want or got != want:
            _audit(user, f"PROXY ws REFUSED bad origin {origin!r} for {aid}")
            return _deny(h, 403, "bad origin")

    with _inflight_lock:
        if _ws_count[0] >= MAX_WEBSOCKETS:
            return _deny(h, 503, "too many proxied websockets are already open")
        _ws_count[0] += 1

    up, handed_over = None, False
    try:
        headers = _request_headers(h, scheme, netloc, prefix)
        # Connection and Upgrade are hop-by-hop, so _request_headers dropped
        # them - and this is the one request where they are the whole point.
        headers["Connection"] = "Upgrade"
        headers["Upgrade"] = "websocket"
        req = f"GET {upath}{'?' + qs if qs else ''} HTTP/1.1\r\n" + "".join(
            f"{k}: {v}\r\n" for k, v in headers.items()) + "\r\n"

        up = _raw_connect(scheme, ip, port)
        up.sendall(req.encode("latin-1", "replace"))
        head, rest = _read_head(up)

        # Forwarded verbatim, including the hop-by-hop headers: Sec-WebSocket-
        # Accept is computed from the client's own key, so only the two ends
        # can agree on it. A non-101 answer goes back untouched too - the
        # client is better placed to explain it than we are.
        h.close_connection = True
        h.wfile.write(head + b"\r\n\r\n")
        if rest:
            h.wfile.write(rest)
        h.wfile.flush()
        handed_over = True
        if not head.split(b" ", 2)[1:2] == [b"101"]:
            return

        cli = h.connection
        # Anything the client pipelined behind the handshake, before we take
        # the socket back off the buffered reader.
        try:
            pending = h.rfile.peek(0)
        except Exception:
            pending = b""
        if pending:
            up.sendall(h.rfile.read(len(pending)))

        cli.setblocking(True)
        up.setblocking(True)
        socks = [cli, up]
        _audit(user, f"PROXY ws OPEN {aid} -> {netloc}{upath}")
        while True:
            r, _w, x = select.select(socks, [], socks, WS_IDLE)
            if x or not r:
                break                        # idle out, or one side errored
            for s in r:
                other = up if s is cli else cli
                data = s.recv(CHUNK)
                if not data:
                    return
                other.sendall(data)
    except (BrokenPipeError, ConnectionResetError, TimeoutError):
        pass
    except Exception as e:
        _audit(user, f"PROXY ws {aid} failed: {e}")
        if not handed_over:
            # Only safe before the 101 - after it, the socket is theirs.
            try:
                _deny(h, 502, f"websocket to {netloc} failed: {str(e)[:100]}")
            except Exception:
                pass
    finally:
        if up is not None:
            try:
                up.close()
            except OSError:
                pass
        with _inflight_lock:
            _ws_count[0] -= 1


def _connect(scheme, ip, port):
    if scheme == "https":
        ctx = ssl.create_default_context()
        # Everything on this box is self-signed and reached by address; we are
        # relaying bytes over the internal bridge, not authenticating a stranger.
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return http.client.HTTPSConnection(ip, port, timeout=UPSTREAM_TIMEOUT,
                                           context=ctx)
    return http.client.HTTPConnection(ip, port, timeout=UPSTREAM_TIMEOUT)


def _forward(h, method, aid, prefix, upath, qs, scheme, ip, port, netloc, user):
    headers = _request_headers(h, scheme, netloc, prefix)
    try:
        n = int(h.headers.get("Content-Length") or 0)
    except ValueError:
        n = 0
    if n > MAX_UPLOAD:
        return _deny(h, 413, "that upload is too large to proxy")
    body = _Limited(h.rfile, n) if n else None
    if n:
        headers["Content-Length"] = str(n)   # keeps http.client off chunked

    conn = _connect(scheme, ip, port)
    try:
        conn.request(method, upath + (f"?{qs}" if qs else ""), body=body,
                     headers=headers)
        resp = conn.getresponse()
    except Exception as e:
        conn.close()
        _audit(user, f"PROXY {aid} upstream error: {e}")
        return _deny(h, 502, f"{netloc} did not answer: {str(e)[:120]}")

    try:
        secure = _client_scheme(h) == "https"
        out, length = _response_headers(resp, prefix, scheme, netloc, secure)
        h.send_response(resp.status)
        for k, v in out:
            h.send_header(k, v)
        if length is None and method != "HEAD" and resp.status not in (204, 304):
            # De-chunked by http.client and we have no length to offer, so the
            # only honest framing left is end-of-connection.
            h.close_connection = True
        h.end_headers()
        if method == "HEAD" or resp.status in (204, 304):
            return
        while True:
            buf = resp.read(CHUNK)
            if not buf:
                break
            h.wfile.write(buf)
    except (BrokenPipeError, ConnectionResetError):
        pass                                 # the reader navigated away
    except Exception as e:
        _audit(user, f"PROXY {aid} relay failed: {e}")
    finally:
        conn.close()


# ------------------------------------------------------------------ check

_ABS_REF = re.compile(rb"""(?:src|href|action)\s*=\s*["']/(?!/)""", re.I)


def check(row):
    """How cleanly does this add-on take being served under a prefix?

    Fetches its front page the way the browser will and looks for references
    that start at the origin root. Those land outside the prefix, where
    handle_stray catches them by referrer and redirects them back - so they
    work, but each costs a round trip, and knowing in advance is the difference
    between "this app is fine" and "this app is fine but could be quicker".

    It cannot prove an app works: most of the damage these apps do is in
    JavaScript we do not execute. It is a hint, and says so.
    """
    target = target_for(row)
    if not target:
        return {"state": "no-target", "why": "no internal address to proxy to",
                "at": int(time.time())}
    got, why = resolve(target)
    if not got:
        return {"state": "refused", "why": why, "at": int(time.time())}
    scheme, ip, port, netloc, base = got
    prefix = PREFIX + row.get("id", "") + "/"
    path, head, code = (base or "") + "/", b"", 0
    # Most of these answer / with a redirect to a login page, and a redirect
    # has no body to look at - so follow our own nose a few times rather than
    # reporting "nothing escapes the prefix" about an empty response.
    for _ in range(4):
        conn = _connect(scheme, ip, port)
        try:
            conn.request("GET", path, headers={
                "Host": netloc, "Connection": "close",
                "User-Agent": "media-dashboard/proxy",
                "X-Forwarded-Prefix": prefix})
            resp = conn.getresponse()
            code = resp.status
            head = resp.read(256 * 1024)
            loc = resp.getheader("Location") or ""
        except Exception as e:
            return {"state": "unreachable", "why": str(e)[:160],
                    "at": int(time.time())}
        finally:
            conn.close()
        if code not in (301, 302, 303, 307, 308) or not loc:
            break
        nxt = urlsplit(loc)
        if nxt.netloc and nxt.netloc != netloc:
            return {"state": "ok", "code": code,
                    "why": f"it redirects to {nxt.netloc}, which is off this "
                           f"box - nothing here to check",
                    "at": int(time.time())}
        path = nxt.path or "/"
        if nxt.query:
            path += "?" + nxt.query

    if code >= 500:
        return {"state": "unreachable", "why": f"it answered HTTP {code}",
                "code": code, "at": int(time.time())}
    hits = len(_ABS_REF.findall(head))
    if hits:
        return {"state": "via-redirect", "code": code,
                "why": (f"its front page has {hits} reference(s) starting at /, "
                        f"which land outside the prefix - they are recognised by "
                        f"their referrer and redirected back in, so it works, at "
                        f"one extra round trip each. Setting this app's own base "
                        f"path ({PREFIX}{row.get('id', '')} in Grafana's root_url, "
                        f"the *arr UrlBase, Jellyfin's base URL) removes them - "
                        f"but only do that if the app is not also published at a "
                        f"hostname root, which the same setting would break."),
                "at": int(time.time())}
    if code >= 400:
        # An error page tells us nothing about the real one. Saying "fine" here
        # would be the check's own fault when it then is not.
        return {"state": "unknown", "code": code,
                "why": f"it answered HTTP {code} with no page to inspect - open "
                       f"it through the proxy and re-check once you are signed in",
                "at": int(time.time())}
    if hits:
        return {"state": "needs-base",
                "why": (f"its front page has {hits} link(s) starting at /, which "
                        f"would miss the proxy prefix - set this app's own base "
                        f"path (Grafana root_url, *arr UrlBase, Jellyfin base "
                        f"URL) to {PREFIX}{row.get('id', '')} and re-check"),
                "code": code, "at": int(time.time())}
    return {"state": "ok", "why": "nothing on its front page escapes the prefix",
            "code": code, "at": int(time.time())}


# ------------------------------------------------------------------ routing

def handle_get(h, path, qs):
    """Handle a proxied GET. Returns True when it took the request.

    The caller has already checked the session; the add-on's own role is
    checked per request in _lookup, because an add-on can be visible to
    everyone or to admins only.
    """
    if not path.startswith(PREFIX):
        return False
    return proxy(h, "GET", path, qs)


def handle_post(h, path):
    """Handle a proxied POST. Checks the session itself, like the others."""
    if not path.startswith(PREFIX):
        return False
    if not h.session_ok():
        _deny(h, 401, "unauthenticated")
        return True
    from urllib.parse import urlparse
    return proxy(h, "POST", path, urlparse(h.path).query)


def handle_verb(h):
    """PUT/DELETE/PATCH/HEAD/OPTIONS, which only the proxy has any use for."""
    from urllib.parse import urlparse
    u = urlparse(h.path)
    if not u.path.startswith(PREFIX):
        return False
    if not h.session_ok():
        _deny(h, 401, "unauthenticated")
        return True
    return proxy(h, h.command, u.path, u.query)


def handle_stray(h, path, qs):
    """A root-absolute request from a proxied page, sent back where it belongs.

    An app that writes /static/app.js instead of a relative path asks *this*
    dashboard for /static/app.js, which is nothing of ours. The Referer says
    which add-on the page came from, so the request can be pointed at the right
    place rather than 404ing - which is what makes the apps that cannot be
    given a base path usable at all.

    A redirect rather than serving it here directly, because the app's cookies
    are scoped to its own prefix: only a real request to that prefix carries
    them, so only a real request can come back authenticated.

    Wired in at the 404 and 405 fallthroughs, deliberately last. It can turn a
    request this dashboard was going to refuse into a proxied one; it can never
    take a request that any real route wanted.
    """
    if path.startswith(PREFIX):
        return False
    try:
        ref = urlsplit(h.headers.get("Referer") or "").path
    except ValueError:
        return False
    if not ref.startswith(PREFIX):
        return False
    aid = ref[len(PREFIX):].split("/", 1)[0]
    _row, _target, err = _lookup(h, aid)
    if err:
        return False

    # The client will resend the body to the new location; leaving this one on
    # the socket would have it read as the next request.
    try:
        n = int(h.headers.get("Content-Length") or 0)
    except ValueError:
        n = 0
    if n:
        h.rfile.read(min(n, MAX_UPLOAD))
        h.close_connection = True

    # 307 rather than 302: it keeps the method and the body, so an XHR POST
    # from a proxied page survives the trip.
    h.send_response(307)
    h.send_header("Location", PREFIX + aid + path + (f"?{qs}" if qs else ""))
    h.send_header("Content-Length", "0")
    h.send_header("Cache-Control", "no-store")
    h.end_headers()
    return True
