"""Read only chat, explicit context and observable tool records. Never execute a log."""

import json
import re
from pathlib import Path

LIMIT = 160_000
MAX_LINE = 16 * 1024**2
PRIVATE_KEY = re.compile(
    r"-----BEGIN [\w ]*PRIVATE KEY-----.*?(?:-----END [\w ]*PRIVATE KEY-----|\Z)", re.S
)
TOKEN = re.compile(
    r"(?i)(?:sk-[a-z0-9_-]{12,}|(?:gh[pousr]_|github_pat_|xox[baprs]-)[\w-]{12,}|AKIA[A-Z0-9]{16}|eyJ[\w-]{10,}\.[\w-]{8,}\.[\w-]{8,}|(?:bearer|basic)\s+[\w.+/=-]{6,})"
)
SENSITIVE = r"(?:api[_-]?key|secret|password|passwd|passphrase|token|cookie|authorization|credential|private[_-]?key|access[_-]?key)"
KEY = re.compile(
    r"(?i)(\b[\w.-]{0,64}"
    + SENSITIVE
    + r'[\w.-]{0,32}["\x27]?[ \t]*[:=][ \t]*)(?:"{3}[\s\S]*?(?:"{3}|\Z)|\x27{3}[\s\S]*?(?:\x27{3}|\Z)|"(?:\\.|[^"\\\n])*(?:"|$)|\x27[^\x27\n]*\x27|\[[^\]]*\]|[^\s,;}\]]+)'
)
FLAG = re.compile(
    r"(?i)(--(?:[\w-]{0,32})?" + SENSITIVE + r")[ \t]+(?:\"[^\"]*\"|'[^']*'|\S+)"
)
HEADER = re.compile(
    r"(?im)^([ \t]*(?:set-cookie|cookie|authorization|proxy-authorization):)[^\r\n]*"
)
URL = re.compile(r'(?i)(https?://)(?:[^/\s"<>@]+@)?([^?\s"<>]+)(?:\?[^\s"<>]*)?')
SENSITIVE_NAME = re.compile(SENSITIVE, re.I)
B64 = re.compile(r"[a-zA-Z0-9/+]{512,}={0,2}")


def clean(value):
    if not value:
        return ""
    s = str(value)
    if "-----BEGIN" in s:
        s = PRIVATE_KEY.sub("[私钥已隐藏]", s)
    s = B64.sub("[二进制内容已省略]", s)
    s = TOKEN.sub("[已隐藏]", s)
    if "--" in s:
        s = FLAG.sub(r"\1 [已隐藏]", s)
    if "://" in s:
        s = URL.sub(r"\1\2", s)
    if ":" in s or "=" in s:
        s = KEY.sub(r'\1"[已隐藏]"', HEADER.sub(r"\1 [已隐藏]", s))
    return s


def safe_tree(x):
    if isinstance(x, dict):
        return {
            clean(k): "[已隐藏]" if SENSITIVE_NAME.search(k) else safe_tree(v)
            for k, v in x.items()
        }
    if isinstance(x, list):
        return [safe_tree(v) for v in x]
    return clean(x) if isinstance(x, str) else x


def stringify(x):
    if isinstance(x, str):
        return x
    if x is None:
        return ""
    return json.dumps(safe_tree(x), ensure_ascii=False, indent=2)


def records(path, warnings, head=False):
    with path.open("rb") as src:
        for n in range(1, 33 if head else 10**9):
            line = src.readline(MAX_LINE + 1)
            if not line:
                return
            if len(line) > MAX_LINE:
                while line and not line.endswith(b"\n"):
                    line = src.readline(MAX_LINE)
                warnings.append(f"第 {n} 行超过 16 MiB，已跳过")
                continue
            if not line.strip():
                continue
            try:
                item = json.loads(line)
                if isinstance(item, dict):
                    yield item
                else:
                    warnings.append(f"第 {n} 行不是对象")
            except (ValueError, UnicodeError, RecursionError):
                warnings.append(f"第 {n} 行格式异常或尚未写完")


# Tags are evidence of a requested action, never a conclusion about its outcome.
PATTERNS = {
    "download": r"\b(?:curl|wget|aria2c|iwr|invoke-webrequest|invoke-restmethod|start-bitstransfer|downloadfile|urlretrieve|web_fetch|webfetch|download)(?:\.exe)?\b|\bpip\d* download\b|\bgo mod download\b|\b(?:docker|podman|ollama) pull\b|\bgh release download\b",
    "git": r"\bgit(?:\.exe)?\s+(?:-[^\n;&|]*?\s+)?(?:clone|fetch|pull|submodule\s+update)\b|\bgh repo clone\b",
    "install": r"\b(?:npm|pnpm|yarn|bun|pip\d*|pipx|uv(?: pip| tool)?|poetry|cargo|winget|scoop|choco|conda|gem|brew|apt(?:-get)?|composer|go|dotnet|npx)\s+(?:--?\S+\s+)*(?:add|i|install|ci|update|up|upgrade|sync|restore|get|dlx|tool install)\b|\b(?:npx|uvx|install-module|install-package|update-module)\s+\S|\b(?:cargo fetch|nuget restore|pip-compile)\b",
    "extract": r"\b(?:unzip|expand-archive|extractall|tar\s+[-\w]*x\w*|7z(?:\.exe)?\s+[xe])\b",
    "publish": r"\b(?:npm|pnpm|yarn|cargo|dotnet|docker|git|podman|twine)\s+(?:publish|push|upload)\b|\b(?:scp|uploadfile|upload)\b|\bcurl\s+[^\n]*?(?:--upload-file| -T )",
}
MATCHERS = {key: re.compile(expr, re.I) for key, expr in PATTERNS.items()}
CHANGE = re.compile(
    r"(?:apply_?patch|(?:^|_)(?:edit|multiedit|write|write_file|edit_file|create_file|replace|str_replace|notebookedit|file_change)$)",
    re.I,
)
SHELL = re.compile(
    r"(?:bash|powershell|shell|terminal|execute|exec|command|run_cmd|run_code)", re.I
)
CTX = re.compile(
    r"^\s*(?:<(?:environment_context|app-context|ide_opened_file|ide_selection|system-reminder|context|additional_context|local-command-caveat|environment_details|user_instructions|project_context|INSTRUCTIONS)\b|# AGENTS\.md instructions)",
    re.I,
)
INJECT = re.compile(
    r"<(environment_context|system-reminder|ide_opened_file|ide_selection|additional_context|environment_details|project_context|context|user_instructions)\b[^>]*>.*?</\1>",
    re.I | re.S,
)
SHELL_WRITE = re.compile(
    r"\b(?:set-content|add-content|out-file|new-item|remove-item|move-item|copy-item|apply_patch|tee|sed\s+-i)\b|(?:^|[\n;&|])\s*(?:rm|mv|cp|touch|mkdir)\s|(?:^|\s)>>?\s*[^&\s]",
    re.I,
)


def parts_text(content):
    if isinstance(content, list):
        return "\n".join(
            str(v.get("text") or "")
            for v in content
            if isinstance(v, dict)
            and v.get("type") in ("text", "output_text", "input_text", None)
        )
    if isinstance(content, dict):
        return str(content.get("text") or "")
    return str(content or "")


def fields(x):
    if isinstance(x, str) and x.lstrip().startswith("{"):
        try:
            x = json.loads(x)
        except (ValueError, RecursionError):
            pass
    return x if isinstance(x, dict) else {"input": x}


def tool_info(name, args):
    data = fields(args)
    path = data.get("file_path") or data.get("path") or data.get("target_file")
    cmd = (
        data.get("cmd") or data.get("command") or data.get("script") or data.get("code")
    )
    if isinstance(cmd, list):
        cmd = " ".join(map(str, cmd))
    raw = stringify(cmd or data.get("input") or data)
    is_shell = bool(SHELL.search(name))
    probe = (
        name.replace("-", " ").replace("_", " ")
        + " "
        + (
            raw
            if is_shell
            or cmd
            or re.search("fetch|download|install|git_|upload", name, re.I)
            else ""
        )
    )
    if is_shell:
        # Ignore embedded source / patch bodies passed through common writing tools.
        probe = re.sub(r"@['\"]\s*\n.*?\n['\"]@", " ", probe, flags=re.S)
        probe = probe.split("*** Begin Patch")[0]
    tags = [k for k, r in MATCHERS.items() if r.search(probe)]
    if re.search(r"web[_-]?fetch|fetch_url", name, re.I) and "download" not in tags:
        tags.append("download")
    is_change = bool(
        CHANGE.search(name)
        or "*** Begin Patch" in raw
        or (is_shell and SHELL_WRITE.search(raw))
    )
    if is_change and not path:
        patch = re.findall(r"(?m)^\*\*\* (?:Add|Update|Delete) File: (.+)", raw)
        path = ", ".join(patch)
    hint = path or cmd or data.get("url") or raw
    if isinstance(hint, str):
        hint = next((s.strip() for s in hint.splitlines() if s.strip()), "")
    return dict(
        name=clean(name)[:90],
        hint=clean(hint)[:240],
        tags=tags,
        change=is_change,
        body=raw
        if len(data) == 1
        or (
            cmd
            and set(data)
            <= {"cmd", "command", "timeout", "timeout_ms", "yield_time_ms"}
        )
        else stringify(data),
    )


def parse(path: Path, head=False, *, metadata_only=False):
    warnings, entries, pending = [], [], {}
    meta = {
        "sessionId": "",
        "cwd": "",
        "model": "",
        "provider": "",
        "started": "",
        "version": "",
        "title": "",
        "parent": "",
    }
    first, fallback = "", []

    def clip(text):
        if metadata_only:
            return ""
        if len(text) > LIMIT:
            warnings.append("单段内容超过 16 万字符，已截断")
            text = text[:LIMIT] + "\n… [内容过长，已截断]"
        return clean(text)

    def add(kind, text, **extra):
        row = dict(id=len(entries), kind=kind, time=stamp, body=clip(text), **extra)
        entries.append(row)
        return row

    def call(name, args, uid):
        info = tool_info(str(name or "工具"), args)
        row = add("tool", info.pop("body"), result="", status="unknown", **info)
        if uid:
            pending[str(uid)] = row

    def result(uid, content, error=None):
        text = parts_text(content) if isinstance(content, list) else stringify(content)
        row = pending.pop(str(uid), None)
        if row is None:
            row = add("tool", "", name="工具结果", hint="", tags=[], change=False)
        rc = re.search(
            r"(?:exit(?:ed with)?(?:[_ ]code)?|exitCode)[\x22\s:=]+(-?\d+)", text, re.I
        )
        row["status"] = (
            "error"
            if error or (rc and int(rc[1]))
            else "success"
            if error is False or rc
            else "returned"
        )
        row["result"] = clip(text)

    def message(role, text, phase=""):
        nonlocal first
        if not text.strip():
            return
        if role in ("context", "system", "developer"):
            if role == "context" or CTX.search(text):
                add("context", text)
            return
        if role == "user":
            for m in INJECT.finditer(text):
                add("context", m[0])
            text = INJECT.sub("", text).strip()
            if not text:
                return
            if CTX.search(text):
                add("context", text)
                return
            if not first:
                first = clean(text)[:180]
        if role in ("user", "assistant"):
            add("step" if role == "assistant" and phase == "commentary" else role, text)

    for obj in records(path, warnings, head):
        stamp = clean(obj.get("timestamp") or obj.get("time"))[:50]
        ty = obj.get("type")
        data = (
            obj.get("payload")
            if ty in ("response_item", "event_msg", "session_meta", "turn_context")
            else obj
        )
        if not isinstance(data, dict):
            continue
        if not meta["started"]:
            meta["started"] = stamp
        if not meta["sessionId"]:
            meta["sessionId"] = clean(
                obj.get("sessionId")
                or obj.get("session_id")
                or (data.get("id") if ty in ("session", "session_meta") else "")
            )[:160]
        if data.get("cwd"):
            meta["cwd"] = clean(data["cwd"])[:1024]
        if ty == "session_meta":
            if data.get("thread_source") == "guardian_review":
                return dict(**meta, internal=True, entries=[], warnings=[])
            meta["parent"] = clean(data.get("forked_from_id"))
            meta["version"] = clean(data.get("cli_version"))
            meta["provider"] = clean(data.get("model_provider"))
            continue
        if ty in ("session_info", "title", "custom-title"):
            meta["title"] = clean(
                data.get("name") or data.get("title") or data.get("customTitle")
            )[:160]
        if ty in ("turn_context", "model_change"):
            meta["model"] = (
                clean(data.get("model") or data.get("modelId")) or meta["model"]
            )
            meta["provider"] = clean(data.get("provider")) or meta["provider"]
            continue
        if ty == "event_msg":
            if data.get("type") == "turn_aborted" and not head:
                add("step", "本轮已中止")
            if data.get("type") in ("user_message", "agent_message") and isinstance(
                data.get("message"), str
            ):
                fallback.append((stamp, data["type"], data["message"]))
            continue
        if ty in ("compaction", "compacted", "context"):
            message(
                "context",
                parts_text(
                    data.get("summary") or data.get("content") or data.get("message")
                ),
            )
            continue
        if ty == "response_item":
            action = data.get("type")
            if action in ("function_call", "custom_tool_call", "local_shell_call"):
                if not head:
                    call(
                        data.get("name") or "shell",
                        data.get("arguments", data.get("input", data.get("action"))),
                        data.get("call_id"),
                    )
                continue
            if action in ("function_call_output", "custom_tool_call_output"):
                if not head:
                    result(data.get("call_id"), data.get("output"))
                continue
            if action != "message":
                continue
        msg = data.get("message") if isinstance(data.get("message"), dict) else data
        role = msg.get("role") or ty
        if role in ("developer", "system") and ty == "response_item":
            # Internal instructions are not part of the conversation.
            continue
        if msg.get("model"):
            meta["model"] = clean(msg["model"])
        if msg.get("provider"):
            meta["provider"] = clean(msg["provider"])
        content = msg.get("content", msg.get("text", data.get("message")))
        if role in ("toolResult", "tool", "tool_result"):
            if not head:
                result(
                    msg.get("toolCallId")
                    or msg.get("tool_call_id")
                    or msg.get("tool_use_id"),
                    content,
                    msg.get("isError"),
                )
            continue
        if role in ("tool_call", "tool_use"):
            if not head:
                call(
                    msg.get("name"),
                    msg.get("arguments", msg.get("input")),
                    msg.get("id"),
                )
            continue
        if role not in ("assistant", "user", "context", "system", "developer"):
            continue
        if data.get("isMeta"):
            role = "context"
        if head and role != "user":
            continue
        if isinstance(content, list):
            # A multipart prompt is one turn. Preserve the ordering around tool calls.
            buffered = []

            def flush():
                if buffered:
                    message(role, "\n".join(buffered), msg.get("phase"))
                    buffered.clear()

            for item in content:
                if not isinstance(item, dict):
                    continue
                typ = item.get("type")
                if typ in ("tool_use", "toolCall", "tool_call") and not head:
                    flush()
                    call(
                        item.get("name"),
                        item.get("input", item.get("arguments")),
                        item.get("id"),
                    )
                elif typ in ("tool_result", "toolResult") and not head:
                    flush()
                    result(
                        item.get("tool_use_id") or item.get("toolCallId"),
                        item.get("content"),
                        item.get("is_error", item.get("isError")),
                    )
                elif typ in ("input_text", "output_text", "text", None) and isinstance(
                    item.get("text"), str
                ):
                    buffered.append(item["text"])
                elif typ in ("image", "input_image") and role == "user":
                    buffered.append("［图片附件］")
            flush()
        elif isinstance(content, str):
            message(role, content, msg.get("phase"))
        if not head and isinstance(msg.get("tool_calls"), list):
            for c in msg["tool_calls"]:
                if isinstance(c, dict):
                    f = c.get("function") or c
                    if isinstance(f, dict):
                        call(f.get("name"), f.get("arguments"), c.get("id"))
        if head and first:
            break
    if not first and not any(e["kind"] == "assistant" for e in entries) and fallback:
        for stamp, typ, txt in fallback:
            message("user" if typ == "user_message" else "assistant", txt)
    if meta["parent"] and not head:
        warnings.append(
            "分支会话，仅展示本文件内的记录。父会话 ID 为 " + meta["parent"]
        )
    meta["title"] = " ".join((meta["title"] or first).split())[:160]
    return dict(**meta, entries=entries, warnings=list(dict.fromkeys(warnings))[:10])
