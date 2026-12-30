"""Strict allow-list projection between local incident data and the Pi agent."""

import json
import os
from pathlib import Path
import shutil
import subprocess

from .setup_aiyara import ROOT

PI_HOME = ROOT / "pi-review"
TOOLS = ("inspect_log", "inspect_traffic", "inspect_yara")
ACTIONS = {
    "dataflow": "静态检查变量是否流向请求参数、请求头或请求体。",
    "runtime": "核查进程启动与工具返回记录，确认目标脚本是否实际执行。",
    "digest": "将制品摘要与可信发布记录及日志中的下载摘要逐一对照。",
    "source": "核实下载来源和维护者发布记录。",
    "capture": "补查同一时间范围的进程网络记录和目标域名。",
    "coverage": "补齐无法读取的归档成员并重新扫描。",
}
CHOICES = {
    "integrity": ("digest", "source"), "entry": ("source", "digest"),
    "secret_network": ("dataflow", "runtime", "capture"), "partial": ("coverage",),
    "secret_header": ("runtime", "capture", "dataflow"),
    "pipe": ("runtime", "source"), "weak_tls": ("source", "digest"),
    "yara": ("dataflow", "runtime", "digest"), "callback": ("capture", "runtime"),
    "cleartext": ("capture", "digest"),
}


def key():
    if os.environ.get("AGENTGUARD_MINIMAX_KEY"):
        return os.environ["AGENTGUARD_MINIMAX_KEY"]
    try:
        settings = Path.home() / ".claude/settings.json"
        env = json.loads(settings.read_text(encoding="utf-8-sig"))["env"]
        if env["ANTHROPIC_BASE_URL"].rstrip("/") == "https://api.minimax.cn/anthropic":
            token = env.get("ANTHROPIC_AUTH_TOKEN") or env.get("ANTHROPIC_API_KEY")
            if isinstance(token, str):
                return token
    except (KeyError, AttributeError, TypeError, ValueError, OSError):
        pass
    return ""


def capabilities():
    return dict(
        installed=bool(shutil.which("node") and all(
            (PI_HOME / "node_modules/@earendil-works" / package / "dist/index.js").is_file()
            for package in ("pi-agent-core", "pi-ai", "pi-schema")
        )),
        configured=bool(key()), model="MiniMax-M4",
    )


def project(doc):
    # No filenames, free text, URLs, timestamps, session IDs, hashes or payloads.
    c = doc["coverage"]
    out = {
        "inspect_log": {"events": c["logs"], "candidates": []},
        "inspect_traffic": {"captures": c["captures"], "joined": c["flows"], "candidates": []},
        "inspect_yara": {"packages": c["packages"], "linked": c["linked"], "candidates": []},
    }
    evidence = {e["id"]: e for e in doc["evidence"]}
    for f in doc["findings"]:
        primary = evidence[f["refs"][-1]]
        tool = {"log": TOOLS[0], "network": TOOLS[1], "package": TOOLS[2]}[primary["kind"]]
        candidate = dict(id=f["id"], refs=f["refs"], code=f["code"], actions=CHOICES[f["code"]])
        if primary.get("basis") in ("request", "package", "sha256"):
            candidate["basis"] = primary["basis"]
        if primary["kind"] == "network":
            candidate["packet"] = bool(primary.get("packet"))
        out[tool]["candidates"].append(candidate)
    return out


def verified(data, answer):
    trace = answer["trace"]
    if not isinstance(trace, list) or not all(t in trace for t in TOOLS) or trace[-1] != "submit_review":
        raise ValueError()
    items = {c["id"]: c for t in TOOLS for c in data[t]["candidates"]}
    priorities = answer["priorities"]
    if not isinstance(priorities, list) or len(priorities) > 3 or bool(items) != bool(priorities):
        raise ValueError()
    result = []
    for p in priorities:
        item = items.pop(p["id"], None)
        if not item or not isinstance(p["refs"], list) or sorted(p["refs"]) != sorted(item["refs"]) or p["action"] not in item["actions"]:
            raise ValueError()
        result.append(dict(id=p["id"], refs=item["refs"], action=ACTIONS[p["action"]]))
    return dict(state="verified", model="MiniMax-M4", priorities=result,
                tools=[t for t in trace if t in (*TOOLS, "submit_review")])


def review_with_pi(doc):
    info = capabilities()
    if not info["installed"] or not info["configured"]:
        return dict(state="unavailable", error="Pi SDK 或 MiniMax 密钥未配置，已保留本地结果。")
    data = project(doc)
    env = {k: os.environ[k] for k in (
        "SystemRoot", "TEMP", "TMP", "PATH", "HTTPS_PROXY", "https_proxy", "NO_PROXY", "no_proxy"
    ) if k in os.environ}
    env["NODE_USE_ENV_PROXY"] = "1"
    try:
        proc = subprocess.run(
            [shutil.which("node"), "main.mjs"], cwd=PI_HOME, env=env,
            input=json.dumps(dict(key=key(), data=data)).encode(),
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=90, check=True,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        answer = json.loads(proc.stdout)
        if answer.get("error") in ("400", "401", "403", "429"):
            return dict(state="failed", error="MiniMax 请求失败，HTTP " + answer["error"])
        return verified(data, answer)
    except (OSError, subprocess.SubprocessError, KeyError, ValueError, TypeError, AttributeError):
        return dict(state="failed", error="Pi 请求失败、超时或证据校验未通过，仅显示本地结果。")
