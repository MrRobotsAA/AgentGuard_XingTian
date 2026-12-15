"""Headless smoke test with a real local YARA binding and harmless in-memory packages."""

import json
import os
import tempfile
from pathlib import Path
from threading import Thread
from playwright.sync_api import sync_playwright, expect
from server import create_server
from guard.scan import ScanService
from tests.ui_smoke import seed
from tests.test_scan import sample, bundle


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
            page.reload()
            expect(page.locator(".packageRow")).to_have_count(3)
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
