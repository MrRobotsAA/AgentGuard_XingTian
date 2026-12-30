"""Headless smoke test with a real local YARA binding and harmless in-memory packages."""

import io
import json
import os
import tempfile
from pathlib import Path
from threading import Thread
from zipfile import ZipFile
from playwright.sync_api import sync_playwright, expect
from server import create_server
from guard.scan import ScanService
from tests.ui_smoke import seed
from tests.test_scan import DISCORD, OAST, PROFILE, bundle, markers, sample


def run(root, out):
    seed(root)
    config = ScanService().config()
    assert config, "AIYara offline installation required"
    samples = root / "samples"
    samples.mkdir()
    (samples / "npm-review.tgz").write_bytes(sample())
    (samples / "clean.tgz").write_bytes(
        bundle({"package/package.json": b'{"name":"example","version":"0.0.1"}'})
    )
    (samples / "broken.tgz").write_bytes(b"broken")
    config["samples"] = str(samples)
    (root / "scan-settings.json").write_text(json.dumps(config), encoding="utf8")
    with create_server(0, root / "apps.json") as srv, sync_playwright() as pw:
        Thread(target=srv.serve_forever, daemon=True).start()
        try:
            b = pw.chromium.launch(
                channel=os.environ.get("BROWSER_CHANNEL", "msedge") or None
            )
            page = b.new_page(viewport=dict(width=719, height=1261))
            page.set_default_timeout(13000)
            errors = []
            page.on("pageerror", lambda e: errors.append(str(e)))
            page.goto(f"http://127.0.0.1:{srv.server_port}/")
            page.locator(".featureGrid button").filter(has_text="下载物扫描").click()
            page.get_by_text("扫描样本目录", exact=True).click()
            expect(page.locator(".packageRow")).to_have_count(3, timeout=20000)
            expect(page.locator(".scanMetrics strong")).to_have_text(
                ["3", "0", "1", "1", "1", "1"]
            )
            page.locator(".packageRow").filter(has_text="fixture").locator(
                "button.pkgLine"
            ).click()
            expect(page.locator(".evidence")).to_have_count(2)
            expect(page.locator(".evidence").first).to_contain_text(
                "NPM_Athena_OAST_Profile"
            )
            for w, h in [(1440, 960), (719, 1261), (390, 844), (350, 750)]:
                page.set_viewport_size(dict(width=w, height=h))
                page.screenshot(path=str(out / f"scan-{w}.png"))
                assert page.locator(".scanPage").evaluate(
                    "el=>el.scrollWidth<=el.clientWidth+1"
                ), w
                assert page.evaluate("document.body.scrollWidth") <= w
            page.locator(".scanMetrics button").nth(2).click()
            expect(page.locator(".packageRow")).to_have_count(1)
            page.locator(".scanMetrics button").first.click()
            page.get_by_label("搜索扫描结果").fill("broken")
            expect(page.locator(".pkgOutcome")).to_have_text("扫描不完整")
            page.locator(".scanStart input").set_input_files(
                dict(
                    name="unit.tgz",
                    mimeType="application/octet-stream",
                    buffer=sample(),
                )
            )
            expect(page.locator(".pkgName b")).to_have_text("fixture", timeout=18000)
            with page.expect_download() as event:
                page.get_by_text("导出 JSON").click()
            report = json.loads(event.value.path().read_text(encoding="utf8"))
            assert report["mode"] == "upload" and report["rows"][0]["scanned"] == 3
            archive = io.BytesIO()
            with ZipFile(archive, "w") as z:
                z.writestr(
                    "snapshot/package/package.json",
                    b'{"name":"zip-test","main":"index.js"}',
                )
                z.writestr("snapshot/package/index.js", markers(PROFILE, OAST, DISCORD))
            page.locator(".scanStart input").set_input_files(
                dict(
                    name="wrapped.zip",
                    mimeType="application/zip",
                    buffer=archive.getvalue(),
                )
            )
            page.get_by_label("ZIP 密码").fill("temporary-password")
            page.get_by_role("button", name="开始扫描", exact=True).click()
            expect(page.locator(".pkgName b")).to_have_text("zip-test", timeout=20000)
            expect(page.get_by_label("ZIP 密码")).to_have_count(0)
            page.locator("button.pkgLine").click()
            expect(page.locator(".evidence")).to_have_count(2)
            expect(page.locator(".pkgDetail")).to_contain_text(
                "NPM_Athena_Discord_Profile"
            )
            assert "temporary-password" not in (root / "scan-upload.json").read_text(
                encoding="utf8"
            )
            page.reload()
            expect(page.locator(".packageRow")).to_have_count(3)
            page.get_by_role("button", name="配置规则").click()
            page.get_by_text("使用无害示例").click()
            page.get_by_label("规则组名称").fill("标记测试")
            editor = page.get_by_label("YARA 规则源码")
            example = editor.input_value()
            with page.expect_download() as event:
                page.get_by_text("下载示例测试文件").click()
            marker = event.value.path().read_bytes()
            with page.expect_download() as event:
                page.get_by_label("导出当前规则组").click()
            assert event.value.path().read_text(encoding="utf8") == example
            editor.fill("rule Bad { condition: }")
            page.get_by_text("保存并应用").click()
            expect(page.get_by_role("alert")).to_contain_text("line 1")
            expect(page.get_by_text("扫描样本目录", exact=True)).to_be_disabled()
            editor.fill(example)
            page.get_by_label("导入 YARA 文件").set_input_files(
                dict(name="fixture.yar", mimeType="text/plain",
                     buffer=b'rule Fixture_Rule { strings: $s="synthetic only" condition: $s }')
            )
            page.get_by_text("校验规则").click()
            expect(page.get_by_role("status")).to_contain_text("校验通过，共 2 条")
            for w, h in [(1440, 960), (719, 1261), (390, 844), (350, 750)]:
                page.set_viewport_size(dict(width=w, height=h))
                page.screenshot(path=str(out / f"rules-{w}.png"))
                assert page.locator(".scanPage").evaluate("el=>el.scrollWidth<=el.clientWidth+1"), w
            page.get_by_text("保存并应用").click()
            expect(page.locator(".ruleSummary")).to_contain_text("2 组 · 2 条")
            expect(page.get_by_text("此报告使用的自定义规则", exact=False)).to_be_visible()
            page.get_by_text("扫描样本目录", exact=True).click()
            expect(page.locator(".scanMetrics strong")).to_have_text(
                ["3", "0", "1", "1", "1", "1", "1"], timeout=20000
            )
            page.locator(".scanMetrics button").filter(has_text="自定义命中").click()
            expect(page.locator(".packageRow")).to_have_count(1)
            page.locator("button.pkgLine").click()
            expect(page.locator(".pkgDetail")).to_contain_text("自定义 YARA · fixture")
            expect(page.locator(".pkgDetail")).to_contain_text("Fixture_Rule")
            page.locator(".scanStart input").set_input_files(
                dict(name="marker.txt", mimeType="text/plain", buffer=marker)
            )
            expect(page.locator(".pkgName b")).to_have_text("marker.txt", timeout=20000)
            page.locator("button.pkgLine").click()
            expect(page.locator(".evidence")).to_contain_text("AgentGuard_Demo")
            page.reload()
            page.get_by_role("button", name="配置规则").click()
            expect(editor).to_have_value(example)
            page.get_by_role("checkbox", name="启用", exact=True).uncheck()
            page.get_by_text("保存并应用").click()
            expect(page.locator(".ruleSummary")).to_contain_text("1 组 · 1 条")
            expect(page.get_by_text("选择文件扫描", exact=True)).to_be_enabled()
            page.locator(".scanStart input").set_input_files(
                dict(name="disabled.txt", mimeType="text/plain", buffer=marker)
            )
            expect(page.get_by_text("disabled.txt", exact=True)).to_be_visible(timeout=20000)
            expect(page.locator(".pkgOutcome")).to_have_text("未命中")
            page.get_by_role("button", name="配置规则").click()
            expect(page.get_by_role("checkbox", name="启用", exact=True)).not_to_be_checked()
            page.get_by_role("button", name="删除规则组").click()
            page.get_by_text("确认移除").click()
            page.get_by_text("保存并应用").click()
            expect(page.get_by_text("已保存，下次扫描使用新配置。")).to_be_visible()
            page.get_by_role("button", name="配置规则").click()
            expect(page.get_by_label("规则组名称")).to_have_value("fixture")
            assert not errors, errors
            b.close()
        finally:
            srv.shutdown()
    print("Scan UI checks passed")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(".testdata")
        out.mkdir(exist_ok=True)
        run(Path(tmp), out)
