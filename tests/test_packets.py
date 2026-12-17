from pathlib import Path
import socket
import ssl
import struct
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from guard import network as n
from guard.packets import decode, protocol_summary
from tests.test_network import snapshot


class PacketTests(TestCase):
    def test_plain_request_and_path_redaction(self):
        http = b"GET /api/auth/secret?key=drop HTTP/1.1\r\nHost: Docs.Example.org:80\r\nAuthorization: Bearer private\r\n\r\nbody"
        r = protocol_summary("TCP", 45022, 80, http)
        self.assertEqual(
            r, dict(domain="docs.example.org", app="HTTP", info="GET /api/auth/…")
        )
        self.assertEqual(
            protocol_summary("TCP", 80, 45022, b"HTTP/1.1 200 OK\r\n\r\n")["info"],
            "响应 200",
        )

    def test_tls_clienthello(self):
        out = ssl.MemoryBIO()
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        tls = ctx.wrap_bio(ssl.MemoryBIO(), out, server_hostname="api.example.org")
        with self.assertRaises(ssl.SSLWantReadError):
            tls.do_handshake()
        data = out.read()
        r = protocol_summary("TCP", 51230, 443, data)
        self.assertEqual(r["domain"], "api.example.org")
        self.assertEqual(r["app"], "TLS")
        self.assertNotIn(
            "domain", protocol_summary("TCP", 51230, 443, b"\x17\x03\x03encrypted")
        )
        for i in range(50):
            protocol_summary("TCP", 50000, 443, data[:i])

    def test_ipv4_dns_and_vlan(self):
        q = (
            bytes.fromhex("002201000001000000000000")
            + b"\x03www\x07example\x03org\x00\x00\x01\x00\x01"
        )
        udp = struct.pack("!HHHH", 58999, 53, 8 + len(q), 0) + q
        ip = struct.pack(
            "!BBHHHBBH4s4s",
            69,
            0,
            20 + len(udp),
            0,
            0,
            128,
            17,
            0,
            socket.inet_aton("192.0.2.1"),
            socket.inet_aton("198.51.100.1"),
        )
        frame = bytes(12) + b"\x81\x00\x00\x80\x08\x00" + ip + udp
        row = decode(frame, 1, 120, 204)
        self.assertEqual(
            (row["src"], row["sp"], row["dst"], row["dp"]),
            ("192.0.2.1", 58999, "198.51.100.1", 53),
        )
        self.assertEqual(
            (row["app"], row["domain"], row["info"], row["size"]),
            ("DNS", "www.example.org", "查询 A", 204),
        )
        for i in range(len(frame)):
            decode(frame[:i], 1, 0, 100)

    def test_ipv6_loopback(self):
        tcp = struct.pack("!HHIIHHHH", 10001, 443, 0, 0, 0x5012, 0, 0, 0)
        ip = struct.pack(
            "!IHBB16s16s",
            6 << 28,
            len(tcp),
            6,
            64,
            bytes(15) + b"\x01",
            bytes(15) + b"\x01",
        )
        row = decode(bytes(4) + ip + tcp, 0, 99, 64)
        self.assertEqual((row["src"], row["dp"], row["flags"]), ("::1", 443, "SYN ACK"))

    def test_identity_and_late_join(self):
        t = n.Traffic(None, True)
        d = snapshot()
        d["filter"] = None
        r = d["connections"][0]
        r["created_at"] = "2026-10-15T08:59:58Z"
        stamp = n.millis(r["last_activity"])
        frame = dict(
            time=stamp,
            size=120,
            protocol="TCP",
            dst="192.0.2.5",
            dp=50000,
            src="198.51.100.8",
            sp=443,
            domain="test.example.org",
        )
        for pkt in (frame, dict(frame, time=stamp - 6000), dict(frame, sp=442)):
            t.window.add("wire", pkt)
        with patch.object(n, "time", return_value=stamp / 1000):
            t.ingest("wire", d, {15: stamp + 100})
            self.assertEqual(t.sent, 0)
            t.ingest("wire", d, {15: stamp - 4000, 16: stamp - 4000})
            t.ingest("wire", d, {15: stamp - 4000, 16: stamp - 4000})
        self.assertEqual(t.window.serial, 1)
        self.assertEqual(t.window.rows[0]["direction"], "收")
        self.assertEqual(t.window.by_pid[15], 1)
        self.assertEqual(t.view()["recent"][0]["domain"], "test.example.org")
        t.sample(t.last_sample[0] + 1)
        self.assertEqual(t.pid_trends[15][-1][1:], [15, 30])

    def test_archive_rotation_and_scope(self):
        with TemporaryDirectory() as tmp:
            mon = n.NetworkMonitor(Path(tmp))
            self.assertEqual(mon.archive.list(), [])
            self.assertFalse(mon.archive.root.exists())
            for k in range(11):
                c = n.Capture(
                    dict(name="test", created=k, pid=9),
                    packets=True,
                    archive=mon.archive,
                )
                c.traffic.window.rows.append(
                    dict(id=1, time=900, pid=9, flow=3, app="TLS", protocol="TCP")
                )
                c.save()
            self.assertEqual(len(mon.archive.list()), 10)
            key = mon.archive.list()[0]["session"]
            self.assertEqual(mon.packets(key, saved="1", pid="10"), [])
            self.assertEqual(
                len(mon.packets(key, saved="1", pid="9", flow="3", protocol="TLS")), 1
            )
            with self.assertRaises(ValueError):
                mon.delete("../other")
            mon.delete(key)
            self.assertEqual(len(mon.archive.list()), 9)

    def test_manual_pids(self):
        with (
            patch.object(n, "prerequisite", return_value=""),
            patch.object(
                n,
                "identify",
                side_effect=lambda pid: dict(pid=pid, created=1, name="demo.exe"),
            ),
        ):
            self.assertEqual(
                [p["pid"] for p in n.resolve("1234, 2345 4567")], [1234, 2345, 4567]
            )
            for invalid in (
                "-1",
                "0",
                "01",
                "2,2",
                "4;cmd",
                "999999999999",
                " ".join(map(str, range(1, 18))),
            ):
                with self.assertRaises(ValueError):
                    n.resolve(invalid)
            with self.assertRaises(ValueError):
                n.NetworkMonitor().start("12,13", "1,2")

    def test_packet_off(self):
        t = n.Traffic(15)
        self.assertIsNone(t.window)
        t.ingest("wire", snapshot())
        self.assertNotIn("frames", t.view())
