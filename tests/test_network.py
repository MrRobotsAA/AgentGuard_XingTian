"""RustNet fixtures use the observed v1 shape, no driver, process or capture required."""

from contextlib import closing
from http.client import HTTPConnection
from io import BytesIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch, Mock

from guard import network
from server import create_server


def snapshot():
    return {
        "schema_version": 1,
        "type": "snapshot",
        "filter": "pid:15",
        "runtime": {
            "status": "running",
            "interface": "wire",
            "capture_status": "healthy",
        },
        "stats": {"bytes_captured": 999999},
        "connections": [
            {
                "id": "first",
                "protocol": "TCP",
                "state": "ESTABLISHED",
                "local": {"ip": "192.0.2.5", "port": 50000},
                "remote": {"ip": "198.51.100.8", "port": 443},
                "process": {"pid": 15, "executable": "private"},
                "traffic": {"bytes_sent": 15, "bytes_received": 30},
                "historic": False,
                "last_activity": "2026-10-15T09:00:00Z",
            },
            {"process": {"pid": 150}, "id": "unrelated"},
            {"process": None},
        ],
    }


class TrafficTests(TestCase):
    def test_idempotent_and_only_pid_metadata(self):
        a = network.Traffic(15)
        d = snapshot()
        a.ingest("wire", d)
        a.ingest("wire", d)
        v = a.view()
        self.assertEqual((v["sent"], v["received"], v["count"]), (15, 30, 1))
        self.assertNotIn("private", json.dumps(v))
        self.assertNotIn("999999", json.dumps(v))
        r = d["connections"][0]
        r["traffic"]["bytes_sent"] = 24
        r["historic"] = True
        a.ingest("wire", d)
        a.ingest("wire", dict(d, connections=[]))
        a.ingest("wire", d)
        self.assertEqual(a.sent, 24)
        r["id"] = "new"
        a.ingest("wire", d)
        self.assertEqual(a.view()["count"], 2)
        self.assertEqual(a.sent, 48)
        at = a.last_sample[0]
        a.sample(at + 2)
        self.assertEqual(a.trend[-1][1:], [24, 30])
        for step in range(3, 80):
            a.sample(at + step)
        self.assertEqual(len(a.trend), 60)
        self.assertEqual(a.trend[-1][1:], [0, 0])

    def test_empty_and_invalid(self):
        a = network.Traffic(15)
        d = snapshot()
        for change in ({"filter": "pid:150"}, {"type": "delta"}, {"schema_version": 2}):
            with self.assertRaises(ValueError):
                a.ingest("wire", dict(d, **change))
        with self.assertRaises(ValueError):
            a.ingest("other", d)
        d["runtime"]["status"] = "starting"
        self.assertFalse(a.ingest("wire", d))
        self.assertEqual(a.sent, 0)
        d["runtime"]["capture_status"] = "failed"
        with self.assertRaises(ValueError):
            a.ingest("wire", d)

    def test_route_and_local_proxy(self):
        adapters = [
            dict(name="wire", addresses=["192.0.2.5"]),
            dict(name=network.LOOP, addresses=[]),
            dict(name="vm", addresses=["192.0.2.6"]),
            dict(name="tunnel", addresses=["2001:db8::1"]),
        ]
        chosen = network.adapters(adapters, [dict(local="2001:db8::1%4")], "192.0.2.5")
        self.assertEqual(set(chosen), {"wire", network.LOOP, "tunnel"})
        d = snapshot()
        d["connections"][0]["remote"]["ip"] = "::1"
        a = network.Traffic(15)
        a.ingest("wire", d)
        self.assertEqual(a.sent, 0)
        d["runtime"]["interface"] = network.LOOP
        a.ingest(network.LOOP, d)
        self.assertEqual(a.sent, 15)

    def test_exit_and_reuse(self):
        target = dict(pid=15, created=1000)
        p = Mock()
        p.name.return_value = "claude.exe"
        p.create_time.return_value = 2
        with patch.object(
            network, "psutil", SimpleNamespace(Process=lambda pid: p, Error=OSError)
        ):
            capture = network.Capture(target)
            capture.read(
                "wire", SimpleNamespace(stdout=BytesIO(json.dumps(snapshot()).encode()))
            )
            self.assertTrue(capture.stop.is_set())
            self.assertEqual(capture.view()["phase"], "exited")
            self.assertEqual(capture.view()["count"], 0)
            p.create_time.return_value = 1
            p.name.return_value = "other.exe"
            self.assertIsNone(network.current(target))
            p.name.return_value = "CLAUDE.EXE"
            self.assertIs(network.current(target), p)

    def test_bounded_records(self):
        a = network.Traffic(15)
        d = snapshot()
        for i in range(130):
            d["connections"][0]["id"] = str(i)
            a.ingest("wire", d)
        self.assertEqual(len(a.view()["recent"]), 100)
        self.assertEqual(a.view()["count"], 130)

    def test_local_api(self):
        with (
            TemporaryDirectory() as tmp,
            create_server(0, Path(tmp) / "apps.json") as srv,
            patch.object(network, "prerequisite", return_value=""),
            patch.object(network, "targets", return_value=[dict(pid=15, created=1000)]),
        ):
            Thread(target=srv.serve_forever, daemon=True).start()

            def post(path, body, authenticated=True):
                with closing(
                    HTTPConnection("127.0.0.1", srv.server_port, timeout=5)
                ) as conn:
                    conn.request(
                        "POST",
                        "/api/network/" + path,
                        json.dumps(body),
                        {
                            "Content-Type": "application/json",
                            "X-Local-Token": srv.nonce if authenticated else "",
                        },
                    )
                    response = conn.getresponse()
                    response.read()
                    return response.status

            try:
                self.assertEqual(post("status", {}, False), 403)
                self.assertEqual(post("status", {}), 200)
                self.assertEqual(
                    post("start", {"pid": "15", "created": "1000"}, False), 403
                )
                self.assertEqual(post("start", {"pid": "15", "created": "999"}), 400)
                self.assertEqual(post("start", {"pid": "16", "created": "1000"}), 400)
                self.assertEqual(
                    post("start", {"pid": "15", "created": "1000", "exe": "other"}), 400
                )
                self.assertEqual(post("stop", {}), 200)
            finally:
                srv.shutdown()
