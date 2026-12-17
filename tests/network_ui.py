"""Browser test with synthetic process, connection and packet metadata."""

import os
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from time import time
from unittest.mock import patch

from playwright.sync_api import sync_playwright, expect
from tests.ui_smoke import seed
from server import create_server
from guard.network import Archive

roots = [
    dict(pid=1234, created=1700000000000, name="claude.exe"),
    dict(pid=2345, created=1700000001000, name="codex.exe"),
]


def lookup(pid):
    return [t for t in roots if str(t["pid"]) in pid.replace(" ", "").split(",")]


class Demo:
    active = False
    session = "abc123" * 4

    def __init__(self, root):
        self.archive = Archive(root)

    def start(self, pid, created, follow, packets, retain):
        assert (
            pid == "1234,2345"
            and created == "1700000000000,1700000001000"
            and follow == packets == retain == "1"
        )
        self.active = True
        self.started = int(time() * 1000) - 64000
        return {"ok": True}

    def stop(self):
        if self.active:
            self.archive.save(dict(self.status(), frames=self.packets(self.session)))
        self.active = False
        return {"ok": True}

    def delete(self, session):
        self.archive.delete(session)
        return {"ok": True}

    def packets(self, session, pid="", flow="", protocol="", saved="0"):
        rows = [
            dict(
                id=i,
                flow=f,
                pid=p,
                time=self.started + 62000 - i,
                src="192.0.2.1",
                sp=41000 + i,
                dst="203.0.113.1",
                dp=443,
                size=251 + i,
                protocol="TCP",
                app=app,
                domain=name,
                info=note,
                flags="PSH ACK",
                direction="发",
            )
            for i, (f, p, app, name, note) in enumerate(
                [
                    (1, 1234, "TLS", "api.example.org", "ClientHello · SNI"),
                    (2, 4567, "HTTP", "repo.example.org", "GET /index.html"),
                    (3, 2345, "DNS", "lib.example.org", "查询 A"),
                ]
            )
        ]
        return [
            r
            for r in rows
            if (not pid or pid == str(r["pid"]))
            and (not flow or flow == str(r["flow"]))
            and (not protocol or protocol == r["app"])
        ]

    def status(self):
        base = dict(targets=roots, requirement="")
        if not self.active:
            return dict(phase="idle", **base)
        now = int(time() * 1000)
        members = [
            dict(t, parent=None, alive=True, count=1, received=12800, sent=3200)
            for t in roots
        ] + [
            dict(
                name="node.exe",
                pid=4567,
                parent=1234,
                created=1700000002000,
                count=1,
                alive=True,
                received=30000,
                sent=1456,
            )
        ]
        row = dict(
            local="192.0.2.1",
            port=41002,
            remote="203.0.113.1",
            remotePort=443,
            protocol="TCP",
            state="ESTABLISHED",
        )
        return dict(
            phase="running",
            target=roots[0],
            roots=roots,
            processes=members,
            session=self.session,
            started=self.started,
            stamp=now,
            interfaces=["Wi-Fi", "本机回环"],
            degraded=True,
            tcp=[dict(row, remote="127.0.0.1", remotePort=8000, pid=1234)],
            follow=True,
            retain=True,
            packetMode=True,
            packetCount=3,
            trend=[
                [
                    now - (59 - i) * 1000,
                    i % 13 * 3140 + (50000 if i in (14, 34) else 0),
                    i % 19 * 8430,
                ]
                for i in range(60)
            ],
            recent=[
                dict(
                    row,
                    historic=False,
                    received=240100,
                    sent=9030,
                    at="2026-10-15T09:00:00Z",
                    flow=1,
                    pid=1234,
                    domain="api.example.org",
                    app="TLS",
                    packets=160,
                ),
                dict(
                    row,
                    historic=True,
                    received=2010,
                    sent=120,
                    at="2026-10-15T08:59:00Z",
                    remote="2001:db8::1",
                    flow=2,
                    pid=4567,
                    domain="repo.example.org",
                    app="HTTP",
                    packets=24,
                ),
                dict(
                    row,
                    historic=False,
                    received=120,
                    sent=80,
                    at="2026-10-15T08:59:00Z",
                    flow=3,
                    pid=2345,
                    app="DNS",
                    remotePort=53,
                    protocol="UDP",
                    packets=2,
                ),
            ],
            received=242230,
            sent=9230,
            count=3,
            **base,
        )


def run(root):
    seed(root)
    with (
        patch("server.resolve", lookup),
        create_server(0, root / "apps.json") as srv,
        sync_playwright() as pw,
    ):
        srv.network = Demo(root)
        Thread(target=srv.serve_forever, daemon=True).start()
        try:
            browser = pw.chromium.launch(
                channel=os.getenv("BROWSER_CHANNEL", "msedge") or None
            )
            page = browser.new_page(viewport=dict(width=1440, height=1080))
            page.set_default_timeout(9000)
            errors = []
            page.on("pageerror", lambda e: errors.append(str(e)))
            page.goto(f"http://127.0.0.1:{srv.server_port}/")
            page.locator(".featureGrid button").filter(has_text="网络监控").click()
            expect(page.locator(".netState")).to_have_text("未启动")

            def click(name):
                page.get_by_role("button", name=name, exact=True).click()

            def layouts(tag):
                for width in (
                    1440,
                    1131,
                    1024,
                    981,
                    900,
                    871,
                    825,
                    751,
                    719,
                    680,
                    551,
                    481,
                    466,
                    390,
                    375,
                    360,
                    320,
                ):
                    page.set_viewport_size({"width": width, "height": 1080})
                    if width in (1440, 719, 390):
                        page.screenshot(path=f".testdata/network-{tag}-{width}.png")
                    for sel in (".top", ".net", ".netControls"):
                        assert page.locator(sel).evaluate(
                            "e=>e.scrollWidth<=e.clientWidth+1"
                        ), (width, sel)
                page.set_viewport_size({"width": 1440, "height": 1080})

            expect(page.get_by_role("switch", name="本地留存")).to_have_attribute(
                "aria-checked", "false"
            )
            page.get_by_label("手动 PID").fill("1234, 2345")
            expect(page.locator(".netQuick span")).to_have_count(2)
            for switch in ["采集数据包摘要", "本地留存"]:
                page.get_by_role("switch", name=switch).click()
            layouts("setup")
            click("开始监控")
            expect(page.locator(".netState")).to_have_text("监控中")
            expect(page.locator(".netTable tbody tr")).to_have_count(3)
            expect(page.locator(".netFeed tbody tr")).to_have_count(3)
            stamp = page.locator(".netSummary header small").first
            expect(stamp).not_to_have_text(stamp.inner_text())
            layouts("active")
            click("折叠子进程")
            expect(page.locator(".netProc")).to_have_count(2)
            click("展开子进程")
            page.locator(".netProc").filter(has_text="node.exe").click()
            expect(page.locator(".netSummary header").first).to_contain_text("PID 4567")
            expect(page.locator(".netStats strong").nth(2)).to_have_text("1")
            expect(page.locator(".netTable tbody tr")).to_have_count(1)
            expect(page.locator(".netFeed tbody tr")).to_have_count(1)
            page.locator(".netTable tbody button").first.click()
            expect(page.locator(".netScope button")).to_contain_text("连接 #2")
            expect(page.locator(".netFeed tbody")).to_contain_text("GET /index.html")
            page.locator(".netFeed").scroll_into_view_if_needed()
            page.screenshot(path=".testdata/network-flow.png")
            click("暂停滚动")
            click("恢复滚动")
            page.locator(".netAll").click()
            page.get_by_label("协议筛选").select_option("TLS")
            expect(page.locator(".netFeed tbody tr")).to_have_count(1)
            click("Windows TCP")
            expect(page.locator(".netTable tbody")).to_contain_text("127.0.0.1:8000")
            page.reload()
            expect(page.locator(".netState")).to_have_text("监控中")
            click("停止监控")
            expect(page.locator(".netState")).to_have_text("未启动")
            click("留存记录")
            page.locator(".netSaved button").first.click()
            expect(page.locator(".netState")).to_have_text("留存回看")
            expect(page.locator(".netFeed tbody tr")).to_have_count(3)
            click("返回监控")
            click("留存记录")
            click("删除记录")
            click("确认删除")
            expect(page.locator(".netHistory")).to_contain_text("暂无留存")
            assert not errors, errors
            browser.close()
        finally:
            srv.shutdown()
    print("Network UI passed")


if __name__ == "__main__":
    with TemporaryDirectory() as tmp:
        run(Path(tmp))
