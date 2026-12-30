"""HTTP and HTTPS access on the same AgentGuard port."""

from base64 import b64encode
from http.client import HTTPConnection, HTTPSConnection
from ipaddress import ip_address
from pathlib import Path
import shutil
import socket
import ssl
from tempfile import TemporaryDirectory
from threading import Thread
from unittest import TestCase, skipUnless
from unittest.mock import patch

from guard.access import RemoteAccess
from server import create_server


@skipUnless(shutil.which("openssl"), "OpenSSL required to create a temporary certificate")
class WebAccess(TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        remote = RemoteAccess(self.root / "remote")
        self.ctx = ssl.create_default_context(cafile=str(self.root / "remote/cert.pem"))
        password = remote.password_file.read_bytes().strip()
        self.auth = {"Authorization": "Basic " + b64encode(b"agentguard:" + password).decode()}
        self.server = create_server(0, self.root / "apps.json", remote=remote)
        self.addCleanup(self.server.server_close)
        Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.shutdown)
        self.port = self.server.server_port

    def request(self, path="/", headers=None, tls=True, ip="127.0.0.1"):
        conn = (HTTPSConnection(ip, self.port, timeout=4, context=self.ctx)
                if tls else HTTPConnection(ip, self.port, timeout=4))
        try:
            post = path.startswith("/api/")
            conn.request(
                "POST" if post else "GET", path, b"{}" if post else None,
                {"Content-Type": "application/json", **(headers or {})},
            )
            result = conn.getresponse()
            return result.status, result.headers, result.read()
        finally:
            conn.close()

    def test_local_and_dual_stack(self):
        self.assertEqual(self.request(tls=False)[0], 200)
        self.assertEqual(self.server.server_address[0], "::" if socket.has_dualstack_ipv6() else "0.0.0.0")
        if socket.has_dualstack_ipv6():
            self.assertEqual(self.request(tls=False, ip="::1")[0], 200)
            self.assertEqual(self.request(headers=self.auth, ip="::1")[0], 200)
        with create_server(0, self.root / "apps.json") as local:
            self.assertEqual(local.server_address[0], "127.0.0.1")

    def test_login_protects_page_assets_and_api(self):
        for path in (
            "/", "/main.js", "/api/apps", "/api/network/stop",
            "/api/scan/rules", "/api/scan/rules/check", "/api/scan/rules/save",
        ):
            for header in ({}, {"Authorization": "Basic invalid"}):
                status, headers, body = self.request(
                    path, {**header, "X-Local-Token": self.server.nonce}
                )
                self.assertEqual(status, 401)
                self.assertIn("Basic", headers["WWW-Authenticate"])
                self.assertNotIn(self.server.nonce.encode(), body)
        status, _, body = self.request(headers=self.auth)
        self.assertEqual(status, 200)
        self.assertIn(self.server.nonce.encode(), body)
        self.assertEqual(self.request("/api/apps", self.auth)[0], 403)
        again = RemoteAccess(self.root / "remote")
        self.assertEqual(again.fingerprint, self.server.remote.fingerprint)
        self.assertTrue(again.accepts(self.auth["Authorization"]))

    def test_origin_and_port(self):
        for hostname in ("192.0.2.8", "[2001:db8::2]", "guard.example"):
            host = f"{hostname}:{self.port}"
            headers = {**self.auth, "Host": host, "Origin": f"https://{host}",
                       "X-Local-Token": self.server.nonce}
            self.assertEqual(self.request("/api/apps", headers)[0], 200)
            for substitute in (
                {"Origin": f"http://{host}"}, {"Host": "guard.example:1"},
                {"Origin": "https://other.example"}, {"Sec-Fetch-Site": "cross-site"},
            ):
                self.assertEqual(self.request("/api/apps", {**headers, **substitute})[0], 403)

    def test_plain_http_does_not_trust_headers(self):
        headers = {"Host": f"localhost:{self.port}", "X-Forwarded-For": "127.0.0.1",
                   "X-Local-Token": self.server.nonce, **self.auth}
        with patch("server.address", return_value=ip_address("192.0.2.8")):
            self.assertEqual(self.request(headers=headers, tls=False)[0], 403)
            self.assertEqual(self.request("/api/apps", headers, tls=False)[0], 403)
            headers["Host"] = f"192.0.2.8:{self.port}"
            status, response, _ = self.request(headers=headers, tls=False)
            self.assertEqual(status, 307)
            self.assertEqual(response["Location"], f"https://192.0.2.8:{self.port}/")
