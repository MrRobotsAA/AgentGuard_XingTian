"""Manual Windows proof, run from the repo with python -m tests.adr_lab [--pi] [--network]."""

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from secrets import token_hex
from threading import Thread
from unittest.mock import patch

from guard import network, readers
from guard.scan import ScanService, execute
from tests.test_scan import DISCORD, OAST, PROFILE, bundle, markers

ROOT = Path(__file__).resolve().parents[1]
LAB = ROOT / ".agentguard/pi-lab"
PI = LAB / "node_modules/@earendil-works/pi-coding-agent/dist/bundle/cli.js"
EXPECTED = {"broken": "AG-NPM-001", "inert": "AG-NPM-002", "control": "NO_MATCH"}


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def verdict(row):
    rules = {h["rule"] for h in row["hits"]}
    if (row["package"], row["version"]) == (
        "faker",
        "6.6.6",
    ) and "NPM_Main_Not_Found" in rules:
        return "AG-NPM-001"
    if any(rule.startswith("NPM_Athena_") for rule in rules):
        return "AG-NPM-002"
    return "REVIEW" if rules or row["issues"] else "NO_MATCH"


def scan():
    cfg = ScanService().config()
    check(cfg, "Set up the project's offline AIYara worker first.")
    inputs = {
        # Reproduce only the missing-entry condition; no historical archive needed.
        "broken": bundle(
            {
                "package/package.json": b'{"name":"faker","version":"6.6.6","private":true,"main":"index.js"}',
            }
        ),
        "inert": bundle(
            {
                "package/package.json": b'{"name":"ag-inert","version":"0.0.0","private":true,"main":"index.js"}',
                "package/index.js": markers(PROFILE, OAST, DISCORD),
            }
        ),
        "control": bundle(
            {
                "package/package.json": b'{"name":"ag-control","version":"1.0.0","main":"index.js"}',
                "package/index.js": b"/* benign */",
            }
        ),
    }
    cases = {}
    for key, content in inputs.items():
        result = execute(cfg, "upload", key + ".tgz", content)
        row = result["rows"][0]
        check(result["selfTest"] and not row["issues"], "Incomplete scan: " + key)
        cases[key] = dict(
            package=row["package"],
            version=row["version"],
            sha256=row["sha256"],
            hits=[h["rule"] for h in row["hits"]],
            verdict=verdict(row),
        )
        print(key, json.dumps(cases[key]), flush=True)
        check(cases[key]["verdict"] == EXPECTED[key], "Unexpected scan: " + key)
    print(
        "YARA:",
        result["engine"],
        "VALHALLA:",
        result["rules"],
        "npm:",
        result["supplement"],
    )
    return cases


class LocalReplay(BaseHTTPRequestHandler):
    """Return fixed tool requests in order. Never echo or persist prompt data."""

    def log_message(self, *args):
        pass

    def do_POST(self):
        if (
            self.path != "/v1/chat/completions"
            or self.headers.get("Authorization") != "Bearer " + self.server.token
        ):
            return self.send_error(403)
        size = int(self.headers.get("Content-Length", "0"))
        if not 0 < size <= 1024 * 1024:
            return self.send_error(400)
        request = json.loads(self.rfile.read(size))
        if [t["function"]["name"] for t in request.get("tools", [])] != ["npm_preview"]:
            return self.send_error(400, "Only npm_preview may be enabled")
        i = len(self.server.ports)
        self.server.ports.append(self.client_address[1])
        # Hold the loopback flow open for the one-second RustNet sampling interval.
        if self.server.observe:
            time.sleep(3)
        delta = {"role": "assistant"}
        if i < len(EXPECTED):
            call = dict(
                name="npm_preview", arguments=json.dumps({"id": list(EXPECTED)[i]})
            )
            delta["tool_calls"] = [
                dict(index=0, id=f"case_{i}", type="function", function=call)
            ]
            finish = "tool_calls"
        else:
            delta["content"] = "Done"
            finish = "stop"
        data = ""
        for part, end in [(delta, None), ({}, finish)]:
            msg = dict(
                id=f"chatcmpl-{i}",
                model="replay",
                created=int(time.time()),
                object="chat.completion.chunk",
                choices=[dict(index=0, delta=part, finish_reason=end)],
            )
            data += "data: " + json.dumps(msg) + "\n\n"
        body = (data + "data: [DONE]\n\n").encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)


def lines(path):
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf8").splitlines()
        if line
    ]


def run_pi(work, cases, server):
    port = server.server_port
    settings = work / "agent"
    settings.mkdir()
    local = dict(
        baseUrl=f"http://127.0.0.1:{port}/v1",
        api="openai-completions",
        apiKey=server.token,
        models=[{"id": "replay", "name": "Local replay"}],
    )
    (settings / "models.json").write_text(
        json.dumps({"providers": {"lab": local}}), encoding="utf8"
    )
    (work / "cases.json").write_text(json.dumps(cases), encoding="utf8")
    shutil.copyfile(Path(__file__).with_name("adr_lab_pi.ts"), work / "extension.ts")
    env = {
        k: os.environ[k]
        for k in ("SystemRoot", "PATH", "ComSpec", "PATHEXT", "TEMP", "TMP")
        if k in os.environ
    }
    env.update(
        USERPROFILE=str(work),
        HOME=str(work),
        PI_CODING_AGENT_DIR=str(settings),
        PI_OFFLINE="1",
    )
    node = shutil.which("node")
    check(node, "Node.js is required for Pi")
    args = [
        node,
        str(PI),
        "--offline",
        "--no-approve",
        "--no-extensions",
        "--no-mcp",
        "--no-context-files",
        "--no-skills",
        "--no-themes",
        "--no-prompt-templates",
        "-e",
        str(work / "extension.ts"),
        "--tools",
        "npm_preview",
        "--model",
        "lab/replay",
        "--session-dir",
        str(work / "sessions"),
        "-p",
        "Replay local admission checks.",
    ]
    monitor = network.NetworkMonitor(work)
    with subprocess.Popen(
        args,
        env=env,
        cwd=work,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        creationflags=network.HIDDEN,
    ) as proc:
        try:
            if server.observe:
                identity = network.resolve(str(proc.pid))[0]
                monitor.start(str(proc.pid), str(identity["created"]))
            out, err = proc.communicate(timeout=55)
            check(proc.returncode == 0, (out + err).decode("utf8", "replace")[:800])
        finally:
            if proc.poll() is None:
                proc.kill()
            if server.observe:
                monitor.stop()
    (session,) = (work / "sessions").rglob("*.jsonl")
    decisions = lines(work / "decisions.jsonl")
    ran = lines(work / "executed.jsonl")
    log = lines(session)
    results = {
        x["message"]["toolCallId"]: x["message"]
        for x in log
        if x.get("message", {}).get("role") == "toolResult"
    }
    tools = [x for x in readers.parse(session)["entries"] if x["kind"] == "tool"]
    check(
        len(server.ports) == 4 and len(set(server.ports)) == 4,
        "Expected four distinct loopback connections",
    )
    check(
        len(decisions) == len(results) == len(tools) == 3,
        "Missing decisions or session events",
    )
    check([x["id"] for x in decisions] == list(EXPECTED), "Unexpected case order")
    for d in decisions:
        row = cases[d["id"]]
        check(
            d["pid"] == proc.pid and d["session"] == log[0]["id"],
            "Process/session mismatch",
        )
        check(
            d["sha256"] == row["sha256"] and d["reason"] == row["verdict"],
            "Report mismatch",
        )
        result = results[d["toolCallId"]]
        check(result["isError"] == (d["id"] != "control"), "Tool result mismatch")
        expected = d["reason"] if result["isError"] else "PREVIEW_ONLY"
        check(expected in json.dumps(result["content"]), "Unexpected reason in Pi log")
        print(
            "Pi:",
            d["id"],
            d["reason"],
            "blocked" if result["isError"] else "preview only",
        )
    check(
        ran == [{"toolCallId": decisions[-1]["toolCallId"], "id": "control"}],
        "Unexpected execution",
    )
    if server.observe:
        s = monitor.status()
        seen = {
            f["port"]
            for f in s["recent"]
            if f["pid"] == proc.pid
            and f["remote"] == "127.0.0.1"
            and f["remotePort"] == port
            and f["port"] in server.ports
        }
        print(
            "RustNet:",
            len(seen),
            "/",
            len(server.ports),
            "loopback connections, degraded:",
            s["degraded"],
        )
        check(
            len(seen) == len(server.ports),
            "Incomplete loopback observations. " + s["message"],
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--pi",
        action="store_true",
        help="run isolated Pi against a local deterministic replay",
    )
    parser.add_argument(
        "--network",
        action="store_true",
        help="also observe only the Pi PID on loopback",
    )
    args = parser.parse_args()
    cases = scan()
    if not args.pi and not args.network:
        return
    check(PI.exists(), "Install the isolated Pi CLI in .agentguard/pi-lab first.")
    if args.network:
        check(not network.prerequisite(), network.prerequisite())
        check(
            not any(
                (p.info["name"] or "").lower() == "rustnet.exe"
                for p in network.psutil.process_iter(["name"])
            ),
            "Another RustNet capture is active. Run separately.",
        )
        check(
            network.tcp_table(set()) is not None, "The Windows TCP table is unavailable"
        )
    with (
        tempfile.TemporaryDirectory(dir=LAB) as tmp,
        ThreadingHTTPServer(("127.0.0.1", 0), LocalReplay) as server,
    ):
        server.ports = []
        server.token = token_hex(24)
        server.observe = args.network
        Thread(target=server.serve_forever, daemon=True).start()
        try:
            with (
                patch.object(
                    network, "adapters", return_value={network.LOOP: "loopback"}
                ),
                patch.object(network, "default_ip", return_value=None),
            ):
                run_pi(Path(tmp), cases, server)
        finally:
            server.shutdown()


if __name__ == "__main__":
    main()
