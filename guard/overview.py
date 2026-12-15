"""Local dashboard snapshots. Tool inputs, results and message bodies stay off the wire."""

from datetime import datetime, timedelta
from functools import lru_cache
from threading import Lock

from .library import find_sessions, local_path, signature, ident, under
from .readers import clean, parse, records

_building = Lock()


def event_time(value, fallback):
    try:
        if value.isdecimal():
            ts = int(value)
            return ts if ts > 10**11 else ts * 1000
        return round(datetime.fromisoformat(value).timestamp() * 1000)
    except (OSError, ValueError, OverflowError):
        return fallback


@lru_cache(maxsize=1024)
def _summarize(path, version):
    doc = parse(path, metadata_only=True)
    if doc.get("internal"):
        return None
    fallback = version[0] // 10**6
    tools, questions = [], []
    last = 0
    for entry in doc["entries"]:
        if entry["kind"] == "context":
            continue
        stamp = event_time(entry["time"], fallback)
        last = max(last, stamp)
        if entry["kind"] == "user":
            questions.append(stamp)
        elif entry["kind"] == "tool" and entry["name"] != "工具结果":
            tools.append(
                dict(
                    time=stamp,
                    id=entry["id"],
                    name=entry["name"],
                    status=entry["status"],
                    tags=entry["tags"],
                    change=entry["change"],
                )
            )
    return {
        "sessionId": doc["sessionId"],
        "title": doc["title"],
        "model": doc["model"][:100],
        "last": last,
        "questions": questions,
        "tools": tools,
        "warnings": bool(doc["warnings"]),
    }


def _titles(app):
    root = local_path(app["root"])
    index = root / "session_index.jsonl"
    if app["format"] != "codex" or not under(root, index):
        return {}
    return {
        row["id"]: clean(row["thread_name"])[:160]
        for row in records(index, [])
        if isinstance(row.get("id"), str) and row.get("thread_name")
    }


def overview(library):
    # Serialize cold scans when multiple tabs open, but leave the reader independent.
    with _building:
        since = datetime.now().replace(
            hour=0, minute=0, second=0, microsecond=0
        ) - timedelta(days=29)
        start = int(since.timestamp() * 1000)
        sessions = {}
        sources = []
        for app in library.list():
            issues = []
            source = dict(id=app["id"], available=app["hasSessions"], partial=False)
            sources.append(source)
            try:
                titles = _titles(app)
                for path in find_sessions(app, issues):
                    try:
                        sid = ident(path)
                        # Several registered applications may point at the same logs.
                        key = path.resolve()
                        if key in sessions:
                            sessions[key]["owners"].append(dict(app=app["id"], id=sid))
                            continue
                        record = _summarize(path, signature(path))
                        if not record:
                            continue
                        if record["warnings"]:
                            source["partial"] = True
                        if record["last"] < start:
                            continue
                        sessions[key] = dict(
                            owners=[dict(app=app["id"], id=sid)],
                            title=titles.get(record["sessionId"])
                            or record["title"]
                            or clean(path.stem),
                            last=record["last"],
                            model=record["model"],
                            tools=[t for t in record["tools"] if t["time"] >= start],
                            questions=[ts for ts in record["questions"] if ts >= start],
                        )
                    except (
                        OSError,
                        ValueError,
                        RuntimeError,
                        TypeError,
                        KeyError,
                        AttributeError,
                    ):
                        source["partial"] = True
                if issues:
                    source["partial"] = True
            except (OSError, ValueError, RuntimeError):
                source["partial"] = True
        return dict(
            asOf=int(datetime.now().timestamp() * 1000),
            sources=sources,
            sessions=list(sessions.values()),
        )
