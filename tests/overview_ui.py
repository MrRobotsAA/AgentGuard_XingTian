"""Use only disposable sessions for screenshots and interactive dashboard checks."""

from datetime import datetime, timedelta
from pathlib import Path
from threading import Thread
import tempfile
import json
import os

from playwright.sync_api import sync_playwright, expect

from server import create_server
from tests.ui_smoke import seed


def sample(root):
    seed(root)
    settings = root / "apps.json"
    apps = json.loads(settings.read_text(encoding="utf8"))
    now = datetime.now()
    actions = [
        ("git fetch origin", "Git"),
        ("npm install example", "Bash"),
        ("tar -xzf sample.tgz", "Shell"),
        ("wget --no-check-certificate https://example.org/sample", "Bash"),
        ("npm publish --dry-run", "Shell"),
        ("curl https://example.org/releases", "PowerShell"),
        ("pip install example", "Bash"),
        ("git clone https://example.org/demo", "Git"),
        ("npm install sample", "Bash"),
        ("curl https://example.org", "WebFetch"),
    ]
    for i, units in enumerate([22, 15, 6, 11, 25, 17, 8]):
        app = apps[i % 2]
        folder = Path(app["sessions"])
        folder.mkdir(exist_ok=True, parents=True)
        p = folder / f"run{i}.jsonl"
        title = [
            "分析依赖版本与下载来源",
            "检查前端组件的版本变更",
            "审查工程依赖和安装脚本",
            "检查 SDK 发布流程",
            "分析构建工具链路",
            "校验离线资源",
            "整理开发依赖",
        ][i]
        rows = [
            dict(role="user", content=title, model=["gpt-5.4", "MiniMax-M3"][i % 2])
        ]
        for j in range(units * 8):
            command, name = (
                actions[j % len(actions)]
                if j % 7 == 0
                else ("Set-Content example.md" if j % 6 == 0 else "ls", "Shell")
            )
            rows.append(
                dict(role="tool_call", id=str(j), name=name, arguments={"cmd": command})
            )
            rows.append(
                dict(
                    role="tool_result",
                    tool_call_id=str(j),
                    content="exit code " + ("1" if j % 31 == 0 else "0"),
                )
            )
        for k, row in enumerate(rows):
            row["timestamp"] = (
                now - timedelta(days=i, minutes=5, seconds=len(rows) - k)
            ).isoformat()
        p.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf8")
    return settings


def run(root, out):
    with create_server(0, sample(root)) as srv, sync_playwright() as pw:
        Thread(target=srv.serve_forever, daemon=True).start()
        try:
            browser = pw.chromium.launch(
                channel=os.getenv("BROWSER_CHANNEL", "msedge") or None
            )
            page = browser.new_page(viewport=dict(width=1440, height=990))
            page.set_default_timeout(5000)
            errors = []
            page.on("pageerror", lambda e: errors.append(str(e)))
            page.goto(f"http://127.0.0.1:{srv.server_port}/")
            expect(page.locator(".statsGrid")).to_be_visible()
            for width, height in [
                (1440, 990),
                (719, 1261),
                (390, 844),
                (1024, 768),
                (1280, 800),
                (360, 760),
            ]:
                page.set_viewport_size(dict(width=width, height=height))
                page.screenshot(path=str(out / f"home-{width}.png"))
                assert page.locator(".overview").evaluate(
                    "el=>el.scrollWidth<=el.clientWidth+1"
                ), width
            page.set_viewport_size(dict(width=719, height=1261))

            def click(selector, text):
                page.locator(selector).get_by_text(text, exact=True).click()

            click(".dashControls", "今天")
            expect(page.locator(".dayPoint")).to_have_count(12)
            click(".dashControls", "近 30 天")
            expect(page.locator(".dayPoint")).to_have_count(30)
            click(".dashControls", "近 7 天")
            page.locator(".seriesKeys button").last.click()
            expect(page.locator(".graph svg g")).to_have_count(1)
            page.locator(".dayPoint button").nth(3).hover()
            expect(page.locator(".plotCursor")).to_contain_text("供应链活动")
            page.locator(".seriesKeys button").last.click()
            page.locator(".appFilter .trigger").click()
            click(".appFilter .menu", "Pi")
            expect(page.locator(".statsGrid strong")).to_have_text(["0"] * 4)
            expect(page.locator(".reportEmpty")).to_be_visible()
            page.locator(".appFilter .trigger").click()
            click(".appFilter .menu", "全部应用")
            page.locator(".statsGrid button").nth(1).click()
            expect(page.locator(".kindSelect .trigger")).to_have_text("工具调用")
            page.get_by_label("下一页").click()
            expect(page.locator(".recentRows footer")).to_contain_text("2 /")
            click(".categoryLegend", "内容下载")
            expect(page.locator(".kindSelect .trigger")).to_have_text("内容下载")
            expect(page.locator(".recentLine .activityType span").first).to_have_text(
                "内容下载"
            )
            page.locator("button.recentLine").first.click()
            expect(page.locator(".tabs .current")).to_have_text("全部")
            expect(page.locator(".record.show").first).to_contain_text("内容下载")
            expect(page.locator(".record.show").first).to_be_in_viewport()
            click("nav", "安全总览")
            click(".dashTitle", "功能中心")
            page.locator(".featureGrid").scroll_into_view_if_needed()
            page.screenshot(path=str(out / "features.png"))
            click(".features .segment", "规划中")
            expect(page.locator(".featureGrid button")).to_have_count(6)
            page.locator(".featureGrid button").filter(has_text="告警中心").click()
            expect(page.locator(".planDialog")).to_contain_text("规划中")
            page.keyboard.press("Escape")
            click(".features .segment", "已开放")
            expect(page.locator(".featureGrid button")).to_have_count(7)
            page.get_by_label("配置 Claude Code").click()
            expect(page.locator(".panelHead h2")).to_have_text("Claude Code")
            click("nav", "安全总览")
            click(".dashTitle", "Pi 研判")
            expect(page.locator(".rvPage")).to_be_visible()
            page.locator(".rvPage select").first.select_option("claude")
            page.get_by_role("button", name="开始本地检测").click()
            expect(page.locator(".rvFinding").first).to_contain_text("证书校验")
            for width in (1280, 719, 360):
                page.set_viewport_size(dict(width=width, height=900))
                assert page.locator(".rvPage").evaluate("el=>el.scrollWidth<=el.clientWidth+1"), width
                page.screenshot(path=str(out / f"review-{width}.png"))
            with page.expect_download() as download:
                page.locator(".rvExport").click()
            result = json.loads(download.value.path().read_text(encoding="utf-8"))
            assert result["pi"]["state"] == "off" and result["findings"][0]["code"] == "weak_tls"
            page.locator(".rvFinding .rvRecord button").first.click()
            expect(page.locator(".record.show").first).to_contain_text("wget")
            assert not errors, errors
            browser.close()
        finally:
            srv.shutdown()
    print("Overview checks passed")


if __name__ == "__main__":
    out = Path(".testdata")
    out.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        run(Path(tmp), out)
