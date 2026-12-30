"""End-to-end rule editing against temporary state and inert data only."""

from http.client import HTTPConnection
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
import time
from unittest import TestCase
from unittest.mock import patch
from zipfile import ZipFile
import io

from guard.scan import ScanService
from guard.scan_rules import normalize
from server import create_server
from tests.test_scan import sample


SOURCE = 'rule Marker { strings: $a = "synthetic only" condition: $a }'


def group(name="检查组", source=SOURCE, enabled=True):
    return dict(name=name, source=source, enabled=enabled)


class RuleBoundaries(TestCase):
    def test_invalid_groups(self):
        for data in (
            None, {}, [{"source": SOURCE}], [group(enabled=1)], [group("../yara")],
            [group("one"), group("ONE ")], [group(source="\0")], [group(source=" ")],
            [group(source="a" * 131073)],
            [group(str(i), "a" * 90000) for i in range(3)],
            [group(str(i)) for i in range(17)],
            [dict(group(), path="other.yar")],
        ):
            with self.assertRaises(ValueError):
                normalize(data)

    def test_corrupt_rules_fail_closed(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "yara-rules.json").write_text("invalid", encoding="utf-8")
            service = ScanService(root)
            self.assertTrue(service.status()["ruleError"])
            with self.assertRaises(ValueError):
                service.scan_config({})

    def test_failed_commit_preserves_previous_rules(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            store = ScanService(root).rules
            store.commit([group()], [1])
            with patch("guard.scan_rules.os.replace", side_effect=PermissionError()):
                with self.assertRaises(PermissionError):
                    store.commit([], [])
            self.assertEqual(store.groups, [group()])
            self.assertEqual(ScanService(root).rules.groups, [group()])
            self.assertEqual(len(list(root.iterdir())), 1)


class RuleAPI(TestCase):
    def setUp(self):
        runtime = ScanService().config()
        if not runtime:
            self.skipTest("Local YARA runtime required")
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        runtime["samples"] = temp.name
        (self.root / "scan-settings.json").write_text(json.dumps(runtime), encoding="utf-8")
        self.server = create_server(0, self.root / "apps.json")
        self.addCleanup(self.server.server_close)
        Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.shutdown)

    def post(self, route, obj=None, code=200, auth=True, headers=None):
        conn = HTTPConnection("127.0.0.1", self.server.server_port, timeout=18)
        head = {"Content-Type": "application/json", **(headers or {})}
        if auth:
            head["X-Local-Token"] = self.server.nonce
        body = obj if isinstance(obj, bytes) else json.dumps(obj or {}).encode()
        try:
            conn.request("POST", "/api/scan/" + route, body, head)
            r = conn.getresponse()
            result = json.loads(r.read())
            self.assertEqual(r.status, code, result.get("error", "unexpected status"))
            return result
        finally:
            conn.close()

    def finish(self, key):
        until = time.monotonic() + 25
        while time.monotonic() < until:
            state = self.post("status")
            if not state["running"]:
                self.assertFalse(state["error"], state["error"])
                return state[key]
            time.sleep(.08)
        self.fail("worker timeout")

    def test_auth_validation_and_stale_updates(self):
        payload = {"revision": "", "groups": [group()]}
        for route in ["rules", "rules/check", "rules/save"]:
            self.post(route, payload, 403, auth=False)
        self.post("rules/save", {**payload, "path": "invalid"}, 400)
        self.assertEqual(self.post("rules/check", payload)["counts"], [1])
        self.assertFalse((self.root / "yara-rules.json").exists())
        saved = self.post("rules/save", payload)
        self.post("rules/save", payload, 400)
        self.post("run", {"checksum": ""}, 400)
        for bad in ['include "other.yar"', "// comment", "rule Bad { condition: }"]:
            rejected = self.post("rules/save", {
                "revision": saved["revision"], "groups": [group(source=bad)]
            }, 400)
            self.assertIn("检查组", rejected["error"])
            self.assertEqual(self.post("rules")["groups"], [group()])
        self.assertEqual(ScanService(self.root).rule_config()["groups"], [group()])
        self.assertEqual(self.post("rules/save", {
            "revision": saved["revision"], "groups": []
        })["customCount"], 0)

    def test_directory_and_upload_use_their_own_snapshot(self):
        first = group(source="// " + "a" * 20000 + "\n" + SOURCE)
        groups = [first, group("second"), group("off", enabled=False)]
        saved = self.post("rules/save", {"revision": "", "groups": groups})
        self.assertEqual(saved["customCount"], 2)
        (self.root / "fixture.tgz").write_bytes(sample())
        self.post("run", {"checksum": saved["customChecksum"]})
        changed = self.post("rules/save", {
            "revision": saved["revision"], "groups": [group("second")]
        })
        report = self.finish("samples")
        self.assertEqual(report["customChecksum"], saved["customChecksum"])
        self.assertNotIn("synthetic only", json.dumps(report))
        hits = report["rows"][0]["hits"]
        self.assertEqual([h["source"] for h in hits], ["npm", "custom", "custom", "structure"])
        self.assertEqual([h["group"] for h in hits if "group" in h], ["检查组", "second"])
        self.assertEqual(hits[1]["path"], "package/example.js")
        data = io.BytesIO()
        with ZipFile(data, "w") as archive:
            archive.writestr("member.txt", b"synthetic only")
        headers = {"X-File-Name": "demo.zip", "Content-Type": "application/octet-stream",
                   "X-Rule-Checksum": saved["customChecksum"]}
        self.post("file", data.getvalue(), code=400, headers=headers)
        headers["X-Rule-Checksum"] = changed["customChecksum"]
        self.post("file", data.getvalue(), headers=headers)
        report = self.finish("upload")
        self.assertEqual(report["customCount"], 1)
        hits = report["rows"][0]["hits"]
        self.assertTrue(any(h["group"] == "second" and h["path"] == "member.txt"
                            for h in hits if h["source"] == "custom"))
        self.assertNotIn("synthetic only", json.dumps(self.post("status")))
