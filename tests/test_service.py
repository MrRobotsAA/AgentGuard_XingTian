import json
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from unittest import TestCase
from http.client import HTTPConnection

from guard.library import Library, config_text, inspect_app
from guard.readers import clean, parse, tool_info
from guard.overview import overview
from server import create_server


class Workspace(TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.sessions = self.root / "sessions"
        self.sessions.mkdir()
        self.file = self.sessions / "test.jsonl"
        self.config = self.root / "prefs" / "apps.json"
        self.lib = Library(self.config)
        self.lib.apps = {"codex": self.lib.get("codex")}
        self.form = dict(
            id="codex",
            format="codex",
            name="Codex",
            root=str(self.root),
            sessions=str(self.sessions),
        )
        self.lib.save(self.form)
        self.app = self.lib.get("codex")

    def write(self, *items):
        self.file.write_text(
            "".join(json.dumps(o) + "\n" for o in items), encoding="utf8"
        )


class ReaderTests(Workspace):
    def test_dashboard_metadata(self):
        self.write(
            dict(role="user", content="demo"),
            dict(role="assistant", content="private-answer", model="Model1"),
            dict(
                role="tool_call",
                id="abc",
                name="shell",
                arguments={"cmd": "curl https://example.org/private-path"},
            ),
            dict(
                role="tool_result",
                tool_call_id="abc",
                content="exit code 1\nprivate-tool-result",
            ),
        )
        self.lib.save({**self.form, "id": "", "name": "Other"})
        report = overview(self.lib)
        self.assertEqual(len(report["sessions"]), 1)
        s = report["sessions"][0]
        self.assertEqual(len(s["owners"]), 2)
        self.assertEqual(len(s["tools"]), 1)
        self.assertEqual(s["model"], "Model1")
        self.assertEqual(s["tools"][0]["tags"], ["download"])
        self.assertEqual(s["tools"][0]["status"], "error")
        self.assertNotIn("private-", json.dumps(report))
        ref = s["owners"][0]
        entry = self.lib.session(self.app, ref["id"])["entries"][s["tools"][0]["id"]]
        self.assertIn("private-path", entry["body"])
        with self.file.open("a", encoding="utf8") as f:
            f.write(
                json.dumps(
                    dict(
                        role="tool_call",
                        id="next",
                        name="Write",
                        arguments={"path": "demo.txt"},
                    )
                )
                + "\n"
            )
        updated = overview(self.lib)["sessions"][0]
        self.assertTrue(updated["tools"][-1]["change"])
        self.assertEqual(len(updated["tools"]), 2)

    def test_dashboard_history_and_coverage(self):
        self.write(
            dict(role="user", content="expired", timestamp="2000-01-01T08:00:00Z")
        )
        self.assertFalse(overview(self.lib)["sessions"])
        self.write(
            dict(type="session_meta", payload={"thread_source": "guardian_review"}),
            dict(role="user", content="internal"),
        )
        self.assertFalse(overview(self.lib)["sessions"])
        self.file.write_text(
            '{"role":"user","content":"demo"}\n{"unfinished"', encoding="utf8"
        )
        self.assertTrue(overview(self.lib)["sources"][0]["partial"])
        self.file.unlink()
        self.assertFalse(overview(self.lib)["sessions"])

    def test_codex(self):
        def item(kind, **data):
            return dict(type="response_item", payload=dict(type=kind, **data))

        self.write(
            dict(type="session_meta", payload=dict(id="abc", cwd="X:/src")),
            dict(type="turn_context", payload=dict(model="demo")),
            item(
                "message",
                role="user",
                content=[
                    {
                        "type": "input_text",
                        "text": "<environment_context>contextOnly</environment_context>hello",
                    },
                    {"type": "input_text", "text": "world"},
                ],
            ),
            dict(type="event_msg", payload=dict(type="user_message", message="hello")),
            item("message", role="developer", content="not-for-display"),
            item("reasoning", encrypted_content="not-for-display"),
            item(
                "function_call",
                call_id="x",
                name="shell",
                arguments=json.dumps(
                    dict(command="curl https://example.org/file?secret=fake")
                ),
            ),
            item(
                "custom_tool_call",
                call_id="y",
                name="apply_patch",
                input="*** Begin Patch\n*** Update File: main.ts\n+hello\n*** End Patch",
            ),
            item("custom_tool_call_output", call_id="y", output="exit code 0"),
            item("function_call_output", call_id="x", output="exit code 1"),
            item("message", role="assistant", content="done"),
        )
        data = parse(self.file)
        rows = data["entries"]
        self.assertEqual(
            [e["kind"] for e in rows], ["context", "user", "tool", "tool", "assistant"]
        )
        self.assertEqual(rows[1]["body"], "hello\nworld")
        self.assertEqual(rows[2]["tags"], ["download"])
        self.assertEqual(rows[2]["status"], "error")
        self.assertEqual(rows[3]["hint"], "main.ts")
        self.assertTrue(rows[3]["change"])
        self.assertEqual(rows[3]["status"], "success")
        self.assertNotIn("not-for-display", json.dumps(data))
        self.assertNotIn("fake", json.dumps(data))
        self.assertEqual(data["model"], "demo")
        self.assertEqual(self.lib.sessions(self.app, "contextOnly")["items"], [])
        self.assertEqual(len(self.lib.sessions(self.app, "main.TS")["items"]), 1)

    def test_claude_code(self):
        self.write(
            dict(
                sessionId="one",
                type="user",
                message=dict(role="user", content="请更改配置"),
            ),
            dict(
                type="assistant",
                message=dict(
                    role="assistant",
                    model="example",
                    content=[
                        dict(type="thinking", thinking="hidden"),
                        dict(type="text", text="好的"),
                        dict(
                            type="tool_use",
                            name="Edit",
                            id="foo",
                            input=dict(
                                file_path="sample.ini", old_string="a", new_string="b"
                            ),
                        ),
                    ],
                ),
            ),
            dict(
                type="user",
                message=dict(
                    role="user",
                    content=[
                        dict(
                            type="tool_result",
                            tool_use_id="foo",
                            content="edited",
                            is_error=False,
                        )
                    ],
                ),
            ),
        )
        doc = parse(self.file)
        row = doc["entries"][-1]
        self.assertEqual(doc["sessionId"], "one")
        self.assertEqual(doc["model"], "example")
        self.assertNotIn("hidden", json.dumps(doc))
        self.assertEqual(row["result"], "edited")
        self.assertEqual(row["status"], "success")
        self.assertTrue(row["change"])
        self.assertEqual(len(doc["entries"]), 3)

    def test_pi(self):
        self.write(
            dict(type="session", id="p", cwd="C:/demo"),
            dict(type="model_change", modelId="pi-model", provider="provider"),
            dict(
                type="message",
                message=dict(role="user", content=[dict(type="text", text="安装")]),
            ),
            dict(
                type="message",
                message=dict(
                    role="assistant",
                    content=[
                        dict(
                            type="toolCall",
                            name="bash",
                            id="a",
                            arguments=dict(command="npm install test"),
                        )
                    ],
                ),
            ),
            dict(
                type="message",
                message=dict(
                    role="toolResult",
                    toolCallId="a",
                    content=[dict(type="text", text="ok")],
                    isError=False,
                ),
            ),
        )
        doc = parse(self.file)
        self.assertEqual(doc["model"], "pi-model")
        self.assertEqual(doc["entries"][1]["tags"], ["install"])
        self.assertEqual(doc["entries"][1]["result"], "ok")
        self.assertEqual(len(doc["entries"]), 2)

    def test_generic_append_and_malformed_line(self):
        self.write(dict(role="user", content="first"))
        sid = self.lib.sessions(self.app)["items"][0]["id"]
        self.assertEqual(len(self.lib.session(self.app, sid)["entries"]), 1)
        with self.file.open("a", encoding="utf8") as f:
            f.write('{"role":"assistant","content":"second"}\n{"bad":')
        doc = self.lib.session(self.app, sid)
        self.assertEqual(len(doc["entries"]), 2)
        self.assertEqual(len(doc["warnings"]), 1)
        self.assertTrue(self.lib.sessions(self.app, "second")["items"])
        self.file.unlink()
        with self.assertRaises(LookupError):
            self.lib.session(self.app, sid)

    def test_guardian_is_not_a_user_session(self):
        self.write(
            dict(
                type="session_meta",
                payload=dict(id="internal", thread_source="guardian_review"),
            ),
            dict(role="user", content="test"),
        )
        self.assertEqual(self.lib.sessions(self.app)["items"], [])

    def test_supply_tags(self):
        for cmd, tag in (
            ("git clone https://example.org/r", "git"),
            ("uv pip install example", "install"),
            ("tar -xzf test.tar.gz", "extract"),
            ("npm publish", "publish"),
            ("Invoke-WebRequest https://example.org", "download"),
        ):
            self.assertIn(tag, tool_info("Bash", dict(command=cmd))["tags"])
        self.assertFalse(tool_info("Read", dict(file_path="download"))["tags"])
        self.assertFalse(tool_info("Write", dict(content="npm install dummy"))["tags"])
        self.assertEqual(
            tool_info("WebFetch", dict(url="https://example.org"))["tags"], ["download"]
        )

    def test_secret_filter(self):
        for value in (
            "api-key: FAKEVALUE",
            'token = "FAKEVALUE"',
            "Bearer FAKEVALUE",
            "cookie: session=xyz; second=FAKEVALUE",
            "https://user:FAKEVALUE@example.org/path?auth=FAKEVALUE",
            "--token FAKEVALUE",
            'api_key = ["first","FAKEVALUE"]',
            "-----BEGIN OPENSSH PRIVATE KEY-----\nFAKEVALUE\n-----END OPENSSH PRIVATE KEY-----",
        ):
            self.assertNotIn("FAKEVALUE", clean(value))

    def test_config_access(self):
        (self.root / "settings.json").write_text(
            json.dumps(
                {"env": {"ANTHROPIC_AUTH_TOKEN": "hidden", "ANTHROPIC_MODEL": "modelA"}}
            )
        )
        (self.root / "auth.json").write_text('{"id":"hidden"}')
        (self.root / "state.json").write_text("{}")
        info = inspect_app(self.app)
        self.assertEqual(info["info"]["model"], "modelA")
        self.assertEqual([f["name"] for f in info["files"]], ["settings.json"])
        self.assertNotIn(
            "hidden", config_text(self.app, info["files"][0]["id"])["text"]
        )
        with self.assertRaises(LookupError):
            config_text(self.app, "../auth.json")
        with self.assertRaises(LookupError):
            self.lib.session(self.app, "../../anything")

    def test_extra_config(self):
        (self.root / "custom.json").write_text('{"example":"ok"}')
        self.lib.save({**self.form, "extra": "custom.json"})
        app = self.lib.get("codex")
        self.assertEqual(inspect_app(app)["files"][0]["name"], "custom.json")
        for name in (
            "../other.json",
            "auth.json",
            "credentials.yaml",
            "a.exe",
            "absent.json",
        ):
            with self.assertRaises(ValueError):
                self.lib.save({**self.form, "extra": name})

    def test_registration(self):
        self.write(dict(role="user", content="demo"))
        info = {**self.form, "id": "", "name": "Example", "format": "generic"}
        k = self.lib.save(info)["id"]
        self.assertEqual(Library(self.config).get(k)["name"], "Example")
        with self.assertRaises(ValueError):
            self.lib.save(info)
        with self.assertRaises(ValueError):
            self.lib.save({**info, "name": "A", "root": "../bad"})
        self.lib.save({"id": k}, remove=True)
        self.assertTrue(self.file.exists())
        with self.assertRaises(LookupError):
            Library(self.config).get(k)
        with self.assertRaises(ValueError):
            self.lib.save({"id": "codex"}, remove=True)

    def test_http_boundary(self):
        with create_server(0, self.config) as server:
            Thread(target=server.serve_forever, daemon=True).start()

            def request(path="/api/apps", headers=None):
                conn = HTTPConnection("127.0.0.1", server.server_port, timeout=3)
                conn.request(
                    "POST",
                    path,
                    b"{}",
                    {"Content-Type": "application/json", **(headers or {})},
                )
                res = conn.getresponse()
                res.read()
                conn.close()
                return res.status

            try:
                token = {"X-Local-Token": server.nonce}
                self.assertEqual(request(), 403)
                self.assertEqual(request(headers=token), 200)
                self.assertEqual(request("/api/overview", token), 200)
                self.assertEqual(request("/api/overview"), 403)
                self.assertEqual(request(headers={**token, "Host": "example.com"}), 403)
                self.assertEqual(
                    request(headers={**token, "Origin": "https://example.org"}), 403
                )
                self.assertEqual(request("/api/other", token), 404)
            finally:
                server.shutdown()
