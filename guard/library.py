"""Local directory discovery, lightweight session index and bounded in-memory cache."""

import hashlib
import json
import os
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
import re
from threading import RLock
import tomllib
import uuid
from .readers import parse, records, clean, safe_tree

DEFAULTS = (
    ("codex", "Codex", "CODEX_HOME", ".codex", "sessions"),
    ("claude", "Claude Code", "CLAUDE_CONFIG_DIR", ".claude", "projects"),
    ("pi", "Pi", "PI_CODING_AGENT_DIR", ".pi/agent", "sessions"),
)
FORMATS = {"codex", "claude", "pi", "generic"}
CONFIG_NAMES = {
    "settings",
    "config",
    "settings.local",
    "models",
    "providers",
    "mcp",
    ".mcp",
    "keybindings",
    "preferences",
    "hooks",
    "profiles",
    "permissions",
    "policy",
    "managed-settings",
    "managed-mcp",
    "context",
    "instructions",
    "agents",
    "agents.override",
    "claude",
    "system",
    "append_system",
    "commands",
    "theme",
    "themes",
    "oauth-providers",
    "rules",
    "plugins",
    "agent",
}
SUBDIRS = {
    "agents",
    "rules",
    "profiles",
    "config",
    "configs",
    "commands",
    "styles",
    "output-styles",
    "prompts",
    "themes",
    "skills",
    "hooks",
    "policies",
    "instructions",
    "settings",
}
EXTENSIONS = {
    ".json",
    ".toml",
    ".jsonc",
    ".yaml",
    ".yml",
    ".ini",
    ".md",
    ".rules",
    ".conf",
}
FORBIDDEN = re.compile(
    r"(?i)(?:^|[_.-])(?:auth|credentials?|secrets?|tokens?|passwords?|keys?|login|cookies?|env)(?:[_.-]|$)"
)


def local_path(value):
    if (
        not isinstance(value, str)
        or not value.strip()
        or "\0" in value
        or len(value) > 1200
    ):
        raise ValueError("请填写有效的本机绝对目录")
    raw = os.path.expandvars(value.strip())
    if raw.startswith(("//", "\\\\")):
        raise ValueError("仅支持本机目录")
    path = Path(raw).expanduser()
    if not path.is_absolute() or path.parent == path:
        raise ValueError("请填写具体目录的绝对路径，不能使用磁盘根目录")
    p = path.resolve()
    if p.parent == p or str(p).startswith(("//", "\\\\")):
        raise ValueError("请选择本机子目录")
    return p


def under(root, path):
    try:
        return (
            not path.is_symlink()
            and path.resolve().is_relative_to(root)
            and path.is_file()
        )
    except (OSError, RuntimeError):
        return False


def ident(text):
    return hashlib.sha256(str(text).encode()).hexdigest()[:24]


def read_config(file):
    if file.stat().st_size > 1024**2:
        return "该文件超过 1 MiB，已跳过预览。", {}
    text = file.read_text(encoding="utf-8-sig", errors="replace")
    obj = {}
    try:
        if file.suffix.lower() == ".toml":
            obj = tomllib.loads(text)
        if file.suffix.lower() == ".json":
            obj = json.loads(text)
            text = json.dumps(safe_tree(obj), ensure_ascii=False, indent=2)
    except (ValueError, RecursionError):
        pass
    return clean(text), obj if isinstance(obj, dict) else {}


def extra_paths(root, value):
    files = []
    for line in value.splitlines():
        rel = Path(line.strip())
        if not line.strip():
            continue
        if (
            rel.anchor
            or ".." in rel.parts
            or ":" in line
            or rel.suffix.lower() not in EXTENSIONS
            or any(FORBIDDEN.search(p) for p in rel.parts)
        ):
            raise ValueError(
                "额外配置仅允许应用目录内的非凭据配置文件，请检查相对路径和扩展名"
            )
        path = root / rel
        if not under(root, path):
            raise ValueError("额外配置文件不存在或位于应用目录之外")
        files.append(path)
    return files


def config_paths(root, extra=""):
    if not root.is_dir():
        return
    extra_set = set()
    for line in extra.splitlines():
        try:
            extra_set.update(extra_paths(root, line))
        except ValueError:
            continue
    yield from extra_set
    for base, folders, files in os.walk(root):
        rel = Path(base).relative_to(root)
        folders[:] = [
            f
            for f in folders
            if (rel.parts or f.lower() in SUBDIRS)
            and len(rel.parts) < 4
            and not f.startswith(".")
            and f != "node_modules"
            and not FORBIDDEN.search(f)
            and under_dir(root, Path(base) / f)
        ]
        for name in sorted(files):
            file = Path(base) / name
            if file.suffix.lower() not in EXTENSIONS or FORBIDDEN.search(name):
                continue
            if (
                not rel.parts
                and file.stem.lower() not in CONFIG_NAMES
                and not (
                    file.suffix.lower()
                    in {".toml", ".ini", ".conf", ".yaml", ".yml", ".jsonc"}
                    or re.search(
                        r"(?:^|[._-])(?:config|settings)(?:[._-]|$)", name, re.I
                    )
                )
            ):
                continue
            if rel.parts and rel.parts[0] == "skills" and name.lower() != "skill.md":
                continue
            if file not in extra_set and under(root, file):
                yield file


def under_dir(root, path):
    try:
        return (
            not path.is_symlink()
            and path.resolve().is_relative_to(root)
            and path.is_dir()
        )
    except (OSError, RuntimeError):
        return False


def inspect_app(app):
    root = local_path(app["root"])
    files = []
    info = {}
    for p in sorted(
        config_paths(root, app.get("extra", "")),
        key=lambda f: f.name == "settings.local.json",
    ):
        name = p.relative_to(root).as_posix()
        files.append(dict(id=ident(p), name=name, size=p.stat().st_size))
        if name.lower() in (
            "config.toml",
            "config.json",
            "settings.json",
            "settings.local.json",
            "models.json",
        ):
            _, obj = read_config(p)
            env = obj.get("env")
            if not isinstance(env, dict):
                env = {}
            for k, v in {
                "model": obj.get("model")
                or obj.get("defaultModel")
                or env.get("ANTHROPIC_MODEL"),
                "provider": obj.get("model_provider")
                or obj.get("defaultProvider")
                or obj.get("provider"),
                "effort": obj.get("model_reasoning_effort")
                or obj.get("defaultThinkingLevel")
                or obj.get("effortLevel"),
                "endpoint": env.get("ANTHROPIC_BASE_URL")
                or obj.get("base_url")
                or obj.get("baseUrl"),
                "approval": obj.get("approval_policy"),
                "sandbox": obj.get("sandbox_mode"),
            }.items():
                if isinstance(v, str) and v:
                    info[k] = clean(v)[:300]
            providers = obj.get("model_providers") or obj.get("providers")
            if isinstance(providers, dict):
                selected = providers.get(info.get("provider"))
                if isinstance(selected, dict) and (
                    url := selected.get("base_url") or selected.get("baseUrl")
                ):
                    info["endpoint"] = clean(url)[:300]
    order = [
        "config.toml",
        "settings.json",
        "config.json",
        "settings.local.json",
        "models.json",
    ]
    files.sort(
        key=lambda f: (order.index(f["name"]) if f["name"] in order else 9, f["name"])
    )
    return dict(files=files, info=info)


def config_text(app, file_id):
    for p in config_paths(local_path(app["root"]), app.get("extra", "")):
        if ident(p) == file_id:
            return {"text": read_config(p)[0]}
    raise LookupError("未找到该配置文件")


def signature(p):
    stat = p.stat()
    return (stat.st_mtime_ns, stat.st_size)


@lru_cache(maxsize=4096)
def summary(path, version):
    doc = parse(path, head=True)
    doc.pop("entries")
    doc.pop("warnings")
    return doc


@lru_cache(maxsize=5)
def detail(path, version):
    return parse(path)


@lru_cache(maxsize=256)
def searchable(path, version):
    doc = detail(path, version)
    text = "\n".join(
        " ".join(str(e.get(k, "")) for k in ("name", "body", "result"))
        for e in doc["entries"]
        if e["kind"] != "context"
    )
    return text.casefold()


def roots(app):
    base = local_path(app["sessions"])
    yield base
    if app["format"] == "codex" and base == local_path(app["root"]) / "sessions":
        alt = base.parent / "archived_sessions"
        if under_dir(base.parent, alt):
            yield alt


def find_sessions(app, issues):
    for root in roots(app):
        if not root.is_dir():
            continue

        def problem(_):
            if "部分目录无法访问" not in issues:
                issues.append("部分目录无法访问")

        for base, folders, files in os.walk(root, onerror=problem):
            folders[:] = [
                f
                for f in folders
                if f not in (".git", "node_modules", "__pycache__")
                and under_dir(root, Path(base) / f)
            ]
            for name in files:
                if not name.lower().endswith(".jsonl") or name in (
                    "history.jsonl",
                    "session_index.jsonl",
                ):
                    continue
                p = Path(base) / name
                if under(root, p):
                    yield p


class Library:
    def __init__(self, settings):
        self.path = settings
        self.lock = RLock()
        self.apps = {}
        for key, name, var, folder, sub in DEFAULTS:
            root = Path(os.environ.get(var) or Path.home() / folder).absolute()
            self.apps[key] = dict(
                id=key,
                name=name,
                format=key,
                root=str(root),
                sessions=str(root / sub),
                builtin=True,
            )
        if settings.exists():
            for app in json.loads(settings.read_text(encoding="utf-8")):
                self.apps[app["id"]] = app

    def get(self, key):
        with self.lock:
            if key not in self.apps:
                raise LookupError("应用不存在")
            return self.apps[key].copy()

    def list(self):
        with self.lock:
            apps = list(self.apps.values())
        return [
            dict(
                a,
                exists=Path(a["root"]).is_dir(),
                hasSessions=Path(a["sessions"]).is_dir(),
            )
            for a in apps
        ]

    def save(self, data, remove=False):
        with self.lock:
            apps = self.apps.copy()
            key = data.get("id")
            if key and key not in apps:
                raise LookupError("应用不存在")
            builtin = apps.get(key, {}).get("builtin", False)
            if remove:
                if not key or builtin:
                    raise ValueError("内置应用不可移除")
                del apps[key]
            else:
                fmt = data.get("format")
                name = data.get("name", "").strip()
                if not name or len(name) > 45 or fmt not in FORMATS:
                    raise ValueError("请输入应用名称并选择格式")
                if any(
                    a["name"].casefold() == name.casefold() and k != key
                    for k, a in apps.items()
                ):
                    raise ValueError("该名称已被使用")
                if builtin and fmt != apps[key]["format"]:
                    raise ValueError("内置应用格式不可修改")
                key = key or uuid.uuid4().hex
                root = local_path(data.get("root"))
                sessions = local_path(data.get("sessions"))
                if (root.exists() and not root.is_dir()) or (
                    sessions.exists() and not sessions.is_dir()
                ):
                    raise ValueError("路径必须指向文件夹")
                extra = data.get("extra", "").strip()
                extra_paths(root, extra)
                apps[key] = dict(
                    id=key,
                    name=name,
                    format=fmt,
                    root=str(root),
                    sessions=str(sessions),
                    builtin=builtin,
                    extra=extra,
                )
            self.path.parent.mkdir(exist_ok=True, parents=True)
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(
                json.dumps(list(apps.values()), ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
            tmp.replace(self.path)
            self.apps = apps
            searchable.cache_clear()
            detail.cache_clear()
            summary.cache_clear()
            return {"id": key}

    def sessions(self, app, q=""):
        issues = []
        titles = {}
        root = local_path(app["root"])
        idx = root / "session_index.jsonl"
        if app["format"] == "codex" and under(root, idx):
            for obj in records(idx, []):
                if isinstance(obj.get("id"), str) and obj.get("thread_name"):
                    titles[obj["id"]] = clean(obj["thread_name"])[:160]
        items = []
        q = q.strip().casefold()
        for p in find_sessions(app, issues):
            try:
                version = signature(p)
                data = summary(p, version).copy()
                if data.get("internal"):
                    continue
                sid = data["sessionId"] or clean(p.stem)
                title = titles.get(sid) or data["title"] or sid
                data.update(
                    title=title,
                    id=ident(p),
                    sessionId=sid,
                    size=version[1],
                    updated=datetime.fromtimestamp(
                        version[0] / 1e9, timezone.utc
                    ).isoformat(),
                )
                if (
                    q
                    and q
                    not in " ".join([title, sid, data["cwd"], data["model"]]).casefold()
                ):
                    if q not in searchable(p, version):
                        continue
                    data["bodyMatch"] = True
                items.append(data)
            except (OSError, ValueError, RecursionError):
                issues.append("部分会话无法读取")
        return {
            "items": sorted(items, key=lambda x: x["updated"], reverse=True),
            "warnings": list(set(issues)),
        }

    def session(self, app, session_id):
        for p in find_sessions(app, []):
            if ident(p) == session_id:
                doc = detail(p, signature(p))
                if not doc.get("internal"):
                    return doc
        raise LookupError("会话已移动或删除，请刷新")
