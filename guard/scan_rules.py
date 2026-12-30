"""Server-owned rule groups. Only UTF-8 YARA source crosses the API boundary."""

from hashlib import sha256
import json
import os
import re
from tempfile import NamedTemporaryFile


MAX_GROUPS = 16
MAX_GROUP_SIZE = 128 * 1024
MAX_TOTAL_SIZE = 256 * 1024
MAX_RULE_REQUEST = 2 * 1024 * 1024


def normalize(groups):
    if not isinstance(groups, list) or len(groups) > MAX_GROUPS:
        raise ValueError("最多可配置 16 个规则组")
    result = []
    names = set()
    size = 0
    for group in groups:
        if (
            not isinstance(group, dict)
            or set(group) != {"name", "source", "enabled"}
            or not isinstance(group["name"], str)
            or not isinstance(group["source"], str)
            or not isinstance(group["enabled"], bool)
        ):
            raise ValueError("规则组格式错误")
        name = group["name"].strip()
        if not re.fullmatch(r"[^/\\:\x00-\x1f\x7f]{1,80}", name) or name in (".", ".."):
            raise ValueError("规则组名称需为 1 至 80 个字符，不能包含路径")
        if name.casefold() in names:
            raise ValueError(f"规则组名称重复「{name}」")
        names.add(name.casefold())
        source = group["source"].removeprefix("\ufeff").replace("\r\n", "\n")
        if not source.strip() or "\0" in source:
            raise ValueError(f"「{name}」请输入有效的 YARA 规则文本")
        try:
            name.encode("utf-8")
            length = len(source.encode("utf-8"))
        except UnicodeError:
            raise ValueError("请使用 UTF-8 规则文本") from None
        size += length
        if length > MAX_GROUP_SIZE or size > MAX_TOTAL_SIZE:
            raise ValueError("每组最多 128 KiB，所有规则组共计最多 256 KiB")
        result.append(dict(name=name, source=source, enabled=group["enabled"]))
    return result


def checksum(groups):
    if not groups:
        return ""
    return sha256(json.dumps(groups, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


class RuleStore:
    def __init__(self, state):
        self.path = state / "yara-rules.json"
        self.groups = []
        self.counts = []
        self.error = ""
        try:
            doc = json.loads(self.path.read_text(encoding="utf-8"))
            groups = normalize(doc["groups"])
            counts = doc["counts"]
            if not isinstance(counts, list) or len(counts) != len(groups) or not all(
                type(n) is int and n > 0 for n in counts
            ):
                raise ValueError()
            self.groups, self.counts = groups, counts
        except FileNotFoundError:
            pass
        except (OSError, KeyError, TypeError, ValueError):
            self.error = "无法读取 yara-rules.json，请检查配置文件后重启服务"

    def view(self):
        return dict(groups=self.groups, revision=checksum(self.groups), counts=self.counts)

    def active(self):
        return [g for g in self.groups if g["enabled"]]

    def summary(self):
        active = self.active()
        return dict(
            customCount=sum(n for g, n in zip(self.groups, self.counts) if g["enabled"]),
            customGroups=len(active),
            customChecksum=checksum(active),
            ruleError=self.error,
        )

    def commit(self, groups, counts):
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        temp = NamedTemporaryFile(
            dir=self.path.parent, mode="w", encoding="utf-8", delete=False
        )
        try:
            with temp:
                json.dump(dict(groups=groups, counts=counts), temp, ensure_ascii=False, indent=2)
            os.replace(temp.name, self.path)
        except Exception:
            os.unlink(temp.name)
            raise
        self.groups, self.counts = groups, counts
