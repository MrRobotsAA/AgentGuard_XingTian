import gzip
import io
import json
import tarfile
import tempfile
import unittest
from http.client import HTTPConnection
from pathlib import Path
from threading import Thread
from unittest.mock import patch
from zipfile import ZipFile

from guard.scan_worker import Package
from guard.scan import ScanService, execute, MAX_UPLOAD
from server import create_server


# Inert marker strings only. No credentials, executable scripts or live endpoints.
PROFILE = b"os.hostname( os.userInfo( os.networkInterfaces("
OAST = b".oast.pro http.request( base64"
DISCORD = b"discord.com /api/webhooks/ https.request( POST"


def markers(*features):
    return b"/* synthetic only: " + b" | ".join(features) + b" */"


def bundle(files):
    out = io.BytesIO()
    with tarfile.open(mode="w:gz", fileobj=out) as t:
        for name, content in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(content)
            t.addfile(info, io.BytesIO(content))
    return out.getvalue()


def sample():
    return bundle(
        {
            "package/package.json": json.dumps(
                {
                    "name": "fixture",
                    "version": "0.1",
                    "main": "absent.js",
                    "dependencies": {"Example": "https://example.org/sample.tgz"},
                }
            ).encode(),
            "package/example.js": markers(PROFILE, OAST),
        }
    )


def empty_match(name, body):
    return []


class StaticScanTests(unittest.TestCase):
    def test_tar_limits_and_path(self):
        p = Package("example.tgz", empty_match)
        p.process(
            "example.tgz",
            bundle({"../out": b"abc", "/abs": b"f", "package/a.js": b"xx"}),
        )
        self.assertTrue(p.row["issues"])
        self.assertEqual(p.row["members"], 1)
        p = Package("broken.tgz", empty_match)
        p.process("broken.tgz", b"not gzip")
        self.assertTrue(p.row["issues"])
        p = Package("big.tgz", empty_match)
        p.remaining = 20
        p.process("big.tgz", gzip.compress(b"x" * 21))
        self.assertTrue(p.row["issues"])
        self.assertEqual(p.row["members"], 0)

    def test_different_sources_and_no_raw_text(self):
        def match(name, data):
            if b"synthetic" in data:
                return [("original", "Fixture_Rule")]
            return []

        pkg = Package("sample.tgz", match)
        pkg.process("sample.tgz", sample())
        row = pkg.finish()
        self.assertEqual(row["package"], "fixture")
        self.assertEqual(row["scanned"], 3)
        self.assertEqual(row["issues"], [])
        self.assertEqual([v["source"] for v in row["hits"]], ["original", "structure"])
        self.assertNotIn("synthetic", json.dumps(row))

    def test_zip_layers_and_member_limit(self):
        def zipped(raw):
            out = io.BytesIO()
            with ZipFile(out, "w") as z:
                z.writestr("next.zip", raw)
            return out.getvalue()

        pkg = Package("file.zip", empty_match)
        pkg.process("file.zip", zipped(zipped(zipped(b""))))
        self.assertTrue(pkg.row["issues"])
        self.assertEqual(pkg.row["members"], 2)
        pkg = Package("sample.tgz", empty_match)
        pkg.items = 1
        pkg.process("sample.tgz", sample())
        self.assertTrue(pkg.row["issues"])
        self.assertEqual(pkg.row["members"], 1)

    def test_match_timeout_is_partial(self):
        def fail(name, data):
            raise RuntimeError("timeout")

        pkg = Package("test.js", fail)
        pkg.process("test.js", b"text")
        self.assertTrue(pkg.row["issues"])
        self.assertEqual(pkg.row["scanned"], 0)

    def test_api_validation(self):
        with (
            tempfile.TemporaryDirectory() as tmp,
            create_server(0, Path(tmp) / "settings.json") as srv,
        ):
            Thread(target=srv.serve_forever, daemon=True).start()

            def post(route, body=b"{}", auth=True):
                conn = HTTPConnection("127.0.0.1", srv.server_port, timeout=3)
                headers = {"Content-Type": "application/json"}
                if route == "file":
                    headers.update(
                        {
                            "Content-Type": "application/octet-stream",
                            "X-File-Name": "..%2Ffake.js",
                        }
                    )
                if auth:
                    headers["X-Local-Token"] = srv.nonce
                conn.request("POST", "/api/scan/" + route, body, headers)
                response = conn.getresponse()
                data = json.loads(response.read())
                conn.close()
                return response.status, data

            try:
                self.assertEqual(post("run", auth=False)[0], 403)
                self.assertEqual(post("file", auth=False)[0], 403)
                self.assertFalse(post("status")[1]["ready"])
                self.assertEqual(post("run", b'{"path":"x"}')[0], 400)
                self.assertEqual(post("run")[0], 400)
                with patch.object(srv.scans, "config", return_value={"samples": tmp}):
                    self.assertEqual(post("file")[0], 400)
                    srv.scans.running = "upload"
                    self.assertEqual(post("run")[0], 400)
                    with self.assertRaises(ValueError):
                        srv.scans.start("upload", "test.bin", b"x" * (MAX_UPLOAD + 1))
            finally:
                srv.shutdown()

    def test_local_binding(self):
        config = ScanService().config()
        if not config:
            self.skipTest("AIYara offline installation required")
        doc = execute(config, "upload", "fixture.tgz", sample())
        self.assertTrue(doc["selfTest"])
        self.assertEqual(doc["rules"], 1704 if config.get("archive") else 0)
        self.assertEqual(doc["supplement"], 3)
        self.assertEqual(doc["rows"][0]["members"], 2)
        self.assertEqual(
            [(s["source"], s["rule"]) for s in doc["rows"][0]["hits"]],
            [("npm", "NPM_Athena_OAST_Profile"), ("structure", "NPM_Main_Not_Found")],
        )

    def test_athena_file_scopes_and_controls(self):
        config = ScanService().config()
        if not config:
            self.skipTest("YARA offline installation required")
        manifest = {
            "name": "@athena-ui-components/hooks",
            "version": "0.2.14",
            "main": "index.js",
            "scripts": {"postinstall": "node index.js", "preinstall": "node index.js"},
        }
        raw = json.dumps(manifest, separators=(",", ":")).encode()
        archive = io.BytesIO()
        with ZipFile(archive, "w") as z:
            z.writestr("snapshot/package/package.json", raw)
            z.writestr("snapshot/package/index.js", markers(PROFILE, OAST, DISCORD))
            z.writestr("other.cjs", markers(PROFILE, b".oast.pro nslookup execSync("))
            z.writestr("webhook.ts", markers(PROFILE, DISCORD))
            z.writestr("profile.js", markers(PROFILE))
            z.writestr("endpoints.js", markers(OAST, DISCORD))
            z.writestr("copy.js", raw)
            z.writestr("package_info.json", raw)
            z.writestr("other/package.json", json.dumps(dict(manifest, name="other")))
            z.writestr(
                "older/package.json", json.dumps(dict(manifest, version="0.2.13"))
            )
            z.writestr(
                "single/package.json",
                json.dumps(dict(manifest, scripts={"preinstall": "node index.js"})),
            )
            z.writestr(
                "clean/package.json",
                json.dumps({"dependencies": {"example": "https://example.org/"}}),
            )
            z.writestr(
                "clean/index.js", b"/* process.env PRIVATE_KEY fetch( POST base64 */"
            )
        row = execute(config, "upload", "fixture.zip", archive.getvalue())["rows"][0]
        self.assertEqual(row["issues"], [])
        self.assertEqual(row["package"], manifest["name"])
        self.assertCountEqual(
            [(h["path"], h["rule"]) for h in row["hits"]],
            [
                ("snapshot/package/package.json", "NPM_Athena_Hooks_Install"),
                ("snapshot/package/index.js", "NPM_Athena_OAST_Profile"),
                ("snapshot/package/index.js", "NPM_Athena_Discord_Profile"),
                ("other.cjs", "NPM_Athena_OAST_Profile"),
                ("webhook.ts", "NPM_Athena_Discord_Profile"),
            ],
        )
