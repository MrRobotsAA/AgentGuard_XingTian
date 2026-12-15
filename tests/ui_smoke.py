"""Headless Edge acceptance checks with a disposable synthetic workspace."""

import json
import os
from datetime import datetime, timedelta
from pathlib import Path
import tempfile
from threading import Thread
from playwright.sync_api import sync_playwright, expect
from server import create_server


def seed(root):
    t = datetime.now().replace(microsecond=0)
    folder = root / "sessions"
    folder.mkdir()
    secret = "hidden-fixture-value"
    (root / "config.toml").write_text(
        f'model = "gpt-5.4"\nmodel_provider="OpenAI"\napi_key="{secret}"\n',
        encoding="utf-8",
    )
    a = {
        "id": "codex",
        "name": "Codex",
        "format": "codex",
        "root": str(root),
        "sessions": str(folder),
        "builtin": True,
    }
    apps = [a]
    for key, name in (("claude", "Claude Code"), ("pi", "Pi")):
        apps.append(
            dict(
                id=key,
                name=name,
                format=key,
                root=str(root / key),
                sessions=str(root / key / "sessions"),
                builtin=True,
            )
        )
    (root / "apps.json").write_text(json.dumps(apps), encoding="utf-8")
    titles = [
        "检查依赖更新与供应链风险",
        "优化用户登录页面交互",
        "修复 WebSocket 连接异常",
        "构建自动化测试流水线",
        "整理项目 API 接口文档",
        "分析服务端性能瓶颈",
        "重构用户权限管理模块",
        "审查代码中的配置项",
    ]
    index = []
    for n, title in enumerate(titles):
        sid = f"t{n}"
        index.append(dict(id=sid, thread_name=title))
        items = []

        def add(kind, **payload):
            items.append(
                dict(
                    type=kind,
                    payload=payload,
                    timestamp=(t + timedelta(seconds=len(items) * 30)).isoformat(),
                )
            )

        def say(role, text):
            add(
                "response_item",
                type="message",
                role=role,
                content=[{"type": "text", "text": text}],
            )

        def tool(name, cmd, result):
            uid = str(len(items))
            add(
                "response_item",
                type="function_call",
                name=name,
                call_id=uid,
                arguments=json.dumps(dict(cmd=cmd)),
            )
            add(
                "response_item", type="function_call_output", call_id=uid, output=result
            )

        add(
            "session_meta",
            id=sid,
            cwd="D:/repos/" + ["agent-guard", "web-console", "api-server"][n % 3],
            model_provider="OpenAI",
        )
        add("turn_context", model="gpt-5.4")
        say("user", "<environment_context>测试上下文</environment_context>")
        if n:
            say("user", title)
            say("assistant", "已完成。")
        else:
            say(
                "user",
                "帮我检查一下项目中的依赖更新情况，重点关注最近引入的第三方包，看看有没有潜在的供应链风险。",
            )
            tool("shell", "npm outdated", "exit code 0\nsynthetic-output")
            tool("shell", "npm install --dry-run", "exit code 0")
            tool("shell", "curl https://example.org/test", "exit code 0")
            tool("shell", "git fetch origin", "exit code 0")
            say(
                "assistant",
                "我检查了项目的依赖清单和锁文件。本次共涉及 **3 个依赖更新**，其中有 1 个需要重点关注。\n\n### 依赖变更概览\n\n|依赖包|当前版本|目标版本|变更类型|\n|---|---|---|---|\n|"
                + chr(96)
                + "react"
                + chr(96)
                + "|18.2.0|18.3.1|次版本更新|\n|"
                + chr(96)
                + "zod"
                + chr(96)
                + "|3.22.4|3.23.8|次版本更新|\n|"
                + chr(96)
                + "axios"
                + chr(96)
                + "|1.6.5|1.7.2|次版本更新|\n\n建议先在隔离环境中检查安装脚本，再合并锁文件变更。",
            )
            say("user", "检查一下这些包的下载来源")
            tool(
                "shell", "wget https://example.org/pkg", "exit code 0\nsecret=" + secret
            )
            tool("shell", "tar -xf pkg.tgz", "exit code 0")
            say("assistant", "以下为检查结果。\n\n" + "- 来源正常\n" * 12)
            say("user", "更新锁文件并生成审计报告")
            tool(
                "apply_patch",
                "*** Begin Patch\n*** Update File: package-lock.json\n*** End Patch",
                "exit code 0",
            )
            say("assistant", "已经生成文件。")
            say("user", "还有其他需要注意的地方吗？")
            say("assistant", "这是一个模拟会话。\n\n" + "可检查安装脚本。\n\n" * 12)
        p = folder / (sid + ".jsonl")
        p.write_text(
            "".join(json.dumps(v, ensure_ascii=False) + "\n" for v in items),
            encoding="utf8",
        )
        when = (t - timedelta(hours=n * 4)).timestamp()
        os.utime(p, (when, when))
    (root / "session_index.jsonl").write_text(
        "\n".join(map(json.dumps, index)), encoding="utf8"
    )


def check_activity_filter(page):
    trigger = page.locator(".filter .trigger")
    menu = page.locator(".filter .menu")
    options = menu.locator("button")
    expect(trigger).to_have_text("不限活动")
    for label, count in [
        ("全部供应链", 5),
        ("内容下载", 2),
        ("代码拉取", 1),
        ("依赖安装与更新", 1),
        ("解压文件", 1),
        ("发布与上传", 0),
        ("不限活动", None),
    ]:
        trigger.click()
        options.filter(has_text=label).click()
        expect(trigger).to_have_text(label)
        trigger.click()
        expect(options).to_have_count(7)
        checked = menu.locator('button[aria-pressed="true"]')
        expect(checked).to_have_count(1)
        expect(checked).to_contain_text(label)
        expect(checked.locator(".lucide-check")).to_be_visible()
        checked.click()
        expect(trigger).to_have_text(label)
        if count is None:
            expect(page.locator(".question")).to_have_count(4)
            expect(page.locator(".inlineInfo")).to_have_count(0)
        else:
            expect(page.locator(".record")).to_have_count(count)
            expect(page.locator(".inlineInfo")).to_contain_text(f"{count} 条活动")
            if label != "全部供应链" and count:
                expect(page.locator(".record .tag")).to_have_text([label] * count)


def check_live(page, root, out):
    log = root / "sessions" / "t0.jsonl"
    live = page.get_by_role("button", name="实时更新")
    panel = page.locator(".scroll")

    def append(**item):
        with log.open("a", encoding="utf8") as stream:
            stream.write(json.dumps(item) + "\n")

    expect(live).to_have_attribute("aria-pressed", "true")
    expect(page.locator(".question")).to_have_count(4)
    page.set_viewport_size(dict(width=719, height=1261))
    append(role="user", content="请继续运行测试")
    expect(page.locator(".question")).to_have_count(5)
    expect(page.locator(".jumpLatest")).to_have_text("有新内容")
    assert panel.evaluate("el => el.scrollTop") == 0
    if out:
        page.screenshot(path=str(out / "live.png"))
    page.locator(".jumpLatest").click()
    append(role="assistant", content="实时回复\n\n" + "本地模拟数据\n\n" * 25)
    expect(page.locator(".answer").last).to_contain_text("实时回复")
    assert panel.evaluate("el => el.scrollHeight - el.clientHeight - el.scrollTop") < 3

    live.click()
    expect(live).to_have_attribute("aria-pressed", "false")
    append(role="assistant", content="暂停后补读")
    # Wait longer than a poll period and check that the view is frozen.
    page.wait_for_timeout(1900)
    expect(page.locator(".answer").last).not_to_contain_text("暂停后补读")
    live.click()
    expect(page.locator(".answer").last).to_contain_text("暂停后补读")

    page.locator(".filter .trigger").click()
    page.locator(".filter .menu button").filter(has_text="内容下载").click()
    append(
        role="tool_call",
        name="shell",
        id="stream",
        arguments={"cmd": "curl https://example.org/live"},
    )
    expect(page.locator(".record")).to_have_count(3)
    expect(page.locator(".record .status").last).to_have_text("结果未知")
    append(
        role="tool_result", tool_call_id="stream", content="exit code 0\nfinished-live"
    )
    expect(page.locator(".record .status").last).to_have_text("成功")
    expect(page.locator(".record")).to_have_count(3)
    expect(page.locator(".filter .trigger")).to_have_text("内容下载")
    page.get_by_text("清除筛选", exact=True).click()

    with log.open("a", encoding="utf8") as stream:
        stream.write('{"role":"assistant","content":"partial')
    expect(page.locator(".warning").first).to_be_visible()
    with log.open("a", encoding="utf8") as stream:
        stream.write('-completed"}\n')
    expect(page.locator(".answer").last).to_contain_text("partial-completed")
    expect(page.locator(".warning")).to_have_count(0)
    new_log = root / "sessions" / "new.jsonl"
    new_log.write_text('{"role":"user","content":"another session"}\n', encoding="utf8")
    expect(page.locator(".newSession")).to_be_visible()
    expect(page.locator(".question")).to_have_count(5)
    page.locator(".newSession button").first.click()
    expect(page.locator(".question")).to_have_count(1)
    expect(page.locator(".question")).to_contain_text("another session")


def run(root, out):
    seed(root)
    with create_server(0, root / "apps.json") as server, sync_playwright() as pw:
        Thread(target=server.serve_forever, daemon=True).start()
        browser = pw.chromium.launch(
            channel=os.environ.get("BROWSER_CHANNEL", "msedge") or None
        )
        page = browser.new_page(viewport=dict(width=1440, height=930))
        errors = []
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.set_default_timeout(5000)
        page.goto(f"http://127.0.0.1:{server.server_port}")

        def click(text):
            page.get_by_text(text, exact=True).first.click()

        def snap(name):
            if out:
                page.screenshot(path=str(out / (name + ".png")))

        expect(page.locator(".statsGrid")).to_be_visible()
        page.locator("nav").get_by_text("会话浏览", exact=True).click()
        expect(page.locator(".question")).to_have_count(4)
        snap("desktop")
        page.locator(".toc button").nth(2).click()
        assert page.locator(".scroll").evaluate("(el)=>el.scrollTop") > 200
        page.locator(".tabs button").nth(1).click()
        expect(page.locator(".record")).to_have_count(1)
        click("全部")
        expect(page.locator(".record")).to_have_count(7)
        click("显示注入上下文")
        expect(page.locator(".context")).to_have_count(1)
        click("导出 MD")
        with page.expect_download() as full:
            page.locator(".export .menu button").first.click()
        contents = full.value.path().read_text(encoding="utf8")
        assert "测试上下文" in contents and "hidden-fixture-value" not in contents
        click("显示注入上下文")
        click("对话")
        click("导出 MD")
        with page.expect_download() as chat:
            page.locator(".export .menu button").last.click()
        transcript = chat.value.path().read_text(encoding="utf8")
        assert (
            "供应链风险" in transcript
            and "测试上下文" not in transcript
            and "wget" not in transcript
        )
        click("展开全部过程")
        expect(page.locator(".codeBody")).to_have_count(7)
        click("展开全部过程")
        page.locator(".supply button").first.click()
        expect(page.locator(".filter .trigger")).to_have_text("内容下载")
        expect(page.locator(".record")).to_have_count(2)
        snap("supply")
        click("导出 MD")
        with page.expect_download() as event:
            page.locator(".export .menu button").nth(1).click()
        s = event.value.path().read_text(encoding="utf8")
        assert "wget" in s and "hidden-fixture-value" not in s and "git fetch" not in s
        click("清除筛选")
        page.set_viewport_size(dict(width=719, height=1261))
        check_activity_filter(page)
        snap("activity-filter")
        page.set_viewport_size(dict(width=1440, height=930))
        page.get_by_label("会话内查找").click()
        page.get_by_label("会话内关键词").fill("synthetic-output")
        expect(page.locator("mark").first).to_be_visible()
        page.keyboard.press("Escape")
        page.get_by_label("搜索会话").fill("synthetic-output")
        expect(page.locator(".session")).to_have_count(1)
        expect(page.locator("mark").first).to_be_visible()
        page.get_by_label("搜索会话").fill("WebSocket")
        expect(page.locator(".session")).to_have_count(1)
        page.get_by_label("搜索会话").fill("")
        expect(page.locator(".session")).to_have_count(8)
        page.set_viewport_size(dict(width=390, height=844))
        expect(page.locator(".question")).to_have_count(4)
        snap("mobile")
        assert page.evaluate("document.body.scrollWidth") <= 390
        page.set_viewport_size(dict(width=1440, height=930))
        click("应用配置")
        expect(page.locator(".preview pre")).to_contain_text("已隐藏")
        assert "hidden-fixture-value" not in page.locator(".preview pre").inner_text()
        snap("settings")
        page.locator(".settingsHead .primary").click()
        page.locator("form input").first.fill("Fixture")
        page.locator("form input").nth(1).fill(str(root))
        click("保存应用")
        expect(page.locator(".panelHead h2")).to_have_text("Fixture")
        click("会话浏览")
        expect(page.locator(".session")).to_have_count(8)
        page.locator(".chooser .trigger").click()
        page.locator(".chooser .appOption").first.click()
        expect(page.locator(".chooser .trigger")).to_contain_text("Codex")
        check_live(page, root, out)
        assert not errors, errors
        browser.close()
        server.shutdown()
        print("Edge smoke test passed")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(".testdata")
        out.mkdir(exist_ok=True)
        run(Path(tmp), out)
