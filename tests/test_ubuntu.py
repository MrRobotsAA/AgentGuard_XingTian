"""Ubuntu verification without raw sockets, external traffic or system changes."""

import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Event
import time
from unittest import TestCase, skipUnless
from unittest.mock import patch

from guard import network as net
from guard.packets import read_pcap
from guard.scan import execute
from tests.test_scan import sample


class TcpAccounting(TestCase):
    def test_tuple_owner_and_reuse(self):
        t = net.Traffic(None)
        row = dict(
            pid=1,
            local="127.0.0.1",
            remote="127.0.0.1",
            port=1234,
            remotePort=4321,
            protocol="TCP",
            state="ESTABLISHED",
        )
        t.observe_tcp([row, dict(row, pid=2)], 1000)
        t.observe_tcp([row], 1500)
        self.assertEqual(len(t.marks), 2)
        self.assertEqual(t.by_pid[1]["count"], 1)
        self.assertTrue(t.view()["recent"][1]["historic"])
        self.assertEqual(len(t.trend), 0)


@skipUnless(net.LINUX, "Linux only")
class Ubuntu(TestCase):
    def test_capability_check(self):
        with (
            patch.object(os, "access", return_value=True),
            patch.object(os, "getxattr") as attr,
        ):
            attr.return_value = struct.pack("<5I", 0x02000001, 1 << 13, 0, 0, 0)
            self.assertTrue(net.can_capture(net.EXE))
            attr.return_value = struct.pack("<5I", 0x02000000, 1 << 13, 0, 0, 0)
            self.assertFalse(net.can_capture(net.EXE))
            attr.side_effect = PermissionError()
            self.assertTrue(net.tcp_only())

    def test_loopback_child_in_tcp_mode(self):
        if not net.psutil:
            self.skipTest("psutil not installed")
        with (
            TemporaryDirectory() as tmp,
            socket.socket() as server,
            patch.object(net, "tcp_only", return_value=True),
        ):
            server.bind(("127.0.0.1", 0))
            server.listen()
            server.settimeout(5)
            port = server.getsockname()[1]
            monitor = net.NetworkMonitor(Path(tmp))
            pid = os.getpid()
            created = str(net.identify(pid)["created"])
            with self.assertRaises(ValueError):
                monitor.start(str(pid), created, packets="1")
            monitor.start(str(pid), created, follow="1", retain="1")
            try:
                script = "import socket,sys; s=socket.create_connection(('127.0.0.1', int(sys.argv[1]))); s.recv(1)"
                with subprocess.Popen(
                    [sys.executable, "-I", "-c", script, str(port)]
                ) as child:
                    try:
                        with server.accept()[0]:
                            end = time.monotonic() + 7
                            while time.monotonic() < end:
                                state = monitor.status()
                                if any(
                                    r["pid"] == child.pid and r["remotePort"] == port
                                    for r in state["recent"]
                                ):
                                    break
                                time.sleep(0.1)
                            else:
                                self.fail("child PID or loopback TCP entry missing")
                            self.assertEqual(state["phase"], "running")
                            self.assertEqual(
                                next(
                                    p
                                    for p in state["processes"]
                                    if p["pid"] == child.pid
                                )["parent"],
                                pid,
                            )
                            self.assertTrue(state["tcpOnly"])
                            self.assertFalse(state["packetMode"])
                    finally:
                        if child.poll() is None:
                            child.terminate()
            finally:
                monitor.stop()
            saved = monitor.archive.read(state["session"])
            self.assertTrue(saved["recent"])
            self.assertTrue(monitor.archive.list()[0]["tcpOnly"])
            self.assertFalse(saved["frames"])

    def test_dumpcap_stream(self):
        # Simulated Linux cooked loopback frame, no privileged capture required.
        ip = struct.pack(
            "!BBHHHBBH4s4s", 69, 0, 28, 0, 0, 64, 17, 0, bytes(4), bytes(4)
        )
        for dlt, head in [
            (113, bytes(14) + b"\x08\x00"),
            (276, b"\x08\x00" + bytes(18)),
        ]:
            frame = head + ip + struct.pack("!HHHH", 12000, 40000, 8, 0)
            data = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 8192, dlt)
            data += struct.pack("<IIII", 42, 2999, len(frame), len(frame)) + frame
            stop = Event()
            rows = []
            rd, wr = os.pipe()
            with (
                os.fdopen(rd, "rb", buffering=0) as src,
                os.fdopen(wr, "wb", buffering=0) as dst,
            ):
                dst.write(data)
                read_pcap(
                    src, stop, lambda row: (rows.append(row), stop.set()), lambda: None
                )
            self.assertEqual(
                (rows[0]["time"], rows[0]["sp"], rows[0]["dp"]), (42002, 12000, 40000)
            )

    def test_no_feed_and_wrong_feed(self):
        try:
            import yara
        except ImportError:
            self.skipTest("yara-python not installed")
        result = execute({"archive": ""}, "upload", "demo.tgz", sample())
        self.assertEqual(result["engine"], yara.__version__)
        self.assertEqual(result["rules"], 0)
        self.assertTrue(any(h["source"] == "npm" for h in result["rows"][0]["hits"]))
        with TemporaryDirectory() as tmp:
            from zipfile import ZipFile

            path = Path(tmp) / "feed.zip"
            with ZipFile(path, "w") as archive:
                archive.writestr("AIYara/.local/active.yar", "invalid")
            with self.assertRaises(RuntimeError):
                execute({"archive": str(path)}, "upload", "demo.tgz", sample())
