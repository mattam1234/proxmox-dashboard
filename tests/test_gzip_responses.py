"""send_body compresses pages and JSON for clients that accept gzip.

No server is started: the handler's header and write calls are recorded.
Run with:
    python3 -m unittest discover -s tests
"""
import gzip
import importlib.util
import io
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "lib"))

_spec = importlib.util.spec_from_file_location(
    "web", os.path.join(ROOT, "bin", "media-dashboard-web.py"))
web = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(web)

import mdash_pve                                            # noqa: E402


class _Rec(web.Handler):
    def __init__(self, accept):
        self.headers = {"Accept-Encoding": accept} if accept else {}
        self.sent = {}
        self.wfile = io.BytesIO()

    def send_response(self, code, message=None):
        self.code = code

    def send_header(self, k, v):
        self.sent[k] = v

    def end_headers(self):
        pass


def send(body, ctype="text/html; charset=utf-8", accept="gzip, deflate, br"):
    h = _Rec(accept)
    h.send_body(body, 200, ctype)
    return h


def proxmox_page():
    return mdash_pve.PAGE.replace("__CSS__", web.CSS + mdash_pve.CSS) \
        .replace("__NAV__", "").replace("__JS__", mdash_pve.JS)


class GzipResponses(unittest.TestCase):
    def test_page_is_compressed_and_intact(self):
        page = proxmox_page()
        h = send(page)
        body = h.wfile.getvalue()
        self.assertEqual(h.sent["Content-Encoding"], "gzip")
        self.assertEqual(h.sent["Vary"], "Accept-Encoding")
        self.assertEqual(int(h.sent["Content-Length"]), len(body))
        self.assertEqual(gzip.decompress(body).decode(), page)
        self.assertLess(len(body), len(page.encode()) / 2)

    def test_json_is_compressed(self):
        h = send('{"x": "' + "a" * 2000 + '"}', "application/json")
        self.assertEqual(h.sent.get("Content-Encoding"), "gzip")

    def test_plain_when_client_does_not_accept_gzip(self):
        page = proxmox_page()
        h = send(page, accept="")
        self.assertNotIn("Content-Encoding", h.sent)
        self.assertEqual(h.wfile.getvalue(), page.encode())

    def test_small_and_binary_bodies_left_alone(self):
        self.assertNotIn("Content-Encoding", send("<p>hi</p>").sent)
        self.assertNotIn("Content-Encoding",
                         send(b"\xff" * 4096, "image/jpeg").sent)
        self.assertNotIn("Content-Encoding",
                         send(b"\x00" * 4096, "font/woff2").sent)


if __name__ == "__main__":
    unittest.main()
