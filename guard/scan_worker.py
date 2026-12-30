"""Read-only worker for isolated Windows AIYara and native Linux YARA."""

from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path, PurePosixPath
import gzip
import io
import json
import os
import re
import stat
import sys
import tarfile
import zipfile
import zlib

MIB = 1 << 20
FILE_LIMIT = 32 * MIB
EXPANDED_LIMIT = 64 * MIB
MAX_ITEMS = 4096
MAX_DEPTH = 2
BATCH_LIMIT = 100
JS = (".js", ".cjs", ".mjs", ".ts", ".jsx", ".tsx")
ARCHIVE_ERRORS = (
    OSError,
    ValueError,
    EOFError,
    OverflowError,
    RuntimeError,
    tarfile.TarError,
    zipfile.BadZipFile,
    zlib.error,
)


def header_trace(content):
    """Bounded static hints. Report only line numbers, never headers or values."""
    if len(content) > MIB or content.count(b"\n") > 20000:
        return None
    variables, headers = {}, {}
    fetching = 0
    for n, line in enumerate(content.split(b"\n"), 1):
        if len(line) > 1024:
            continue
        line = line.strip()
        read = re.match(rb"(?:const|let|var)\s+(\w+)\s*=\s*process\.env\.[A-Z0-9_]*(?:PRIVATE_KEY|API_KEY|ACCESS_TOKEN|SECRET_KEY)\b", line)
        if read:
            variables[read[1]] = n
        assign = re.fullmatch(rb"(\w+)\s*\[\s*['\"][^'\"]+['\"]\s*\]\s*=\s*(\w+)\s*;?", line)
        if assign and assign[2] in variables:
            headers[assign[1]] = (variables[assign[2]], n)
        if re.search(rb"\bfetch\s*\([^,]+,\s*\{", line) and not line.startswith((b"//", b"*")):
            fetching = n
        if fetching and n - fetching <= 12:
            field = re.fullmatch(rb"headers(?:\s*:\s*(\w+))?\s*,?", line)
            if field and (name := field[1] or b"headers") in headers:
                env_line, assign_line = headers[name]
                if assign_line < fetching:
                    return dict(env=env_line, assign=assign_line, request=fetching, headers=n)
    return None


def safe_name(name):
    return re.sub(r"[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]", "?", name)[:350]


def local_member(name):
    name = name.replace("\\", "/")
    return (
        bool(name)
        and not name.startswith("/")
        and ":" not in name
        and ".." not in name.split("/")
        and "\0" not in name
    )


def digest(data):
    return sha256(data).hexdigest()


def baseline(request, yara):
    feed = None
    if request.get("archive"):
        with zipfile.ZipFile(request["archive"]) as archive:
            info = archive.getinfo("AIYara/.local/active.yar")
            if info.file_size > 8 * MIB:
                raise ValueError("规则源过大")
            feed = archive.read(info)
        if not feed or digest(feed) != request["checksum"]:
            raise ValueError("规则摘要不匹配")
    if sys.platform == "linux":
        # Only the pinned rule text crosses platforms. No vendor Python or DLLs.
        probe = b"AgentGuard-YARA-self-test"
        sources = {
            "check": 'rule AG_SelfTest { strings: $s = "AgentGuard-YARA-self-test" condition: $s at 0 and filesize == 25 }'
        }
        if feed:
            sources["feed"] = feed.decode("utf-8-sig")
        rules = yara.compile(sources=sources, includes=False)
        if not any(
            m.namespace == "check" for m in rules.match(data=probe, timeout=5)
        ) or rules.match(data=b"AgentGuard ordinary text", timeout=5):
            raise ValueError("引擎自检失败")
        date = re.search(rb"(?m)^date: ([0-9 :-]{19})$", (feed or b"")[:4096])
        return (
            rules,
            sum(1 for _ in rules) - 1,
            date[1].decode() if date else "",
            digest(feed) if feed else "",
        )
    import vendor_rules

    snap = vendor_rules.Snapshot.compile(feed, 0, request["checksum"])
    # Match the supplied builtin rule on a harmless padded marker, never a package.
    marker = (
        b"X5O!P%@AP[4".ljust(28, b" ") + b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    )
    if not any(
        h.rule == "AIYara_EICAR" for h in snap.rules.match(data=marker, timeout=5)
    ) or snap.rules.match(data=b"AgentGuard ordinary text", timeout=5):
        raise ValueError("引擎自检失败")
    return snap.rules, snap.count - 1, snap.date, snap.checksum


class RuleError(ValueError):
    pass


def custom_rules(yara, groups):
    if not groups:
        return None
    # Namespace keys never come from a filename or user-specified path.
    sources = {f"group{i}": group["source"] for i, group in enumerate(groups)}
    try:
        return yara.compile(sources=sources, includes=False)
    except yara.Error as exc:
        raise RuleError("自定义规则编译失败 · " + safe_name(str(exc))) from exc


def validate(groups):
    import yara

    counts = []
    for group in groups:
        try:
            compiled = yara.compile(source=group["source"], includes=False)
        except yara.Error as exc:
            detail = safe_name(str(exc)).replace("includes are disabled", "不允许 include 引用外部文件")
            raise RuleError(f"「{group['name']}」{detail}") from exc
        count = sum(1 for _ in compiled)
        if not count:
            raise RuleError(f"「{group['name']}」未找到 YARA 规则")
        counts.append(count)
    custom_rules(yara, [g for g in groups if g["enabled"]])
    return {"counts": counts}


def engines(request):
    import yara

    original, count, date, checksum = baseline(request, yara)
    extra = Path(__file__).with_name("npm_signals.yar").read_bytes()
    rules = yara.compile(source=extra.decode("utf-8-sig"), includes=False)
    groups = request.get("groups", [])
    custom = custom_rules(yara, groups)
    meta = {
        "engine": yara.__version__,
        "rules": count,
        "date": date,
        "checksum": checksum,
        "selfTest": True,
        "supplement": sum(1 for _ in rules),
        "extraChecksum": digest(extra),
        "customChecksum": request.get("customChecksum", ""),
        "customCount": sum(1 for _ in custom) if custom is not None else 0,
        "customGroups": [
            {"name": g["name"], "sha256": digest(g["source"].encode())} for g in groups
        ],
    }

    def match(name, content):
        try:
            for m in original.match(
                data=content, timeout=6, console_callback=lambda _: None
            ):
                if m.namespace != "check":
                    yield "original", m.rule
            basename = PurePosixPath(name).name.lower()
            if basename.endswith(JS) or basename == "package.json":
                for m in rules.match(
                    data=content, timeout=6, console_callback=lambda _: None
                ):
                    if ("manifest" in m.tags) == (basename == "package.json"):
                        yield "npm", m.rule
            if custom is not None:
                for m in custom.match(data=content, timeout=6, console_callback=lambda _: None):
                    group = groups[int(m.namespace.removeprefix("group"))]
                    if group["name"] == request.get("reviewGroup") and m.rule == "AG_JS_Secret_Reference_And_Request":
                        if basename.endswith(JS):
                            yield "custom", m.rule, group["name"], header_trace(content)
                    else:
                        yield "custom", m.rule, group["name"]
        except yara.Error as e:
            raise RuntimeError("YARA 匹配超时或失败") from e

    return meta, match


class Package:
    def __init__(self, name, match, zip_password=""):
        self.match = match
        self.zip_password = zip_password.encode("utf-8") or None
        self.remaining = EXPANDED_LIMIT
        self.items = MAX_ITEMS
        self.manifest = None
        self.wrapped_manifest = None
        self.wrapped_count = 0
        self.files = {}
        self.row = dict(
            file=safe_name(name),
            package="",
            version="",
            sha256="",
            size=0,
            scanned=0,
            members=0,
            hits=[],
            issues=[],
            mirror=None,
        )

    def warn(self, reason):
        if reason not in self.row["issues"] and len(self.row["issues"]) < 20:
            self.row["issues"].append(reason)

    def hit(self, source, rule, path, sha, group=None, trace=None):
        if len(self.row["hits"]) < 200:
            hit = dict(source=source, rule=rule, path=safe_name(path), sha256=sha)
            if group is not None:
                hit["group"] = group
            if trace:
                hit["trace"] = trace
            self.row["hits"].append(hit)
        else:
            self.warn("命中明细超过 200 条")

    def process(self, name, data, depth=0):
        sha = digest(data)
        if not depth:
            self.row.update(size=len(data), sha256=sha)
        try:
            for source, rule, *group in self.match(name, data):
                self.hit(source, rule, name, sha, *group)
            self.row["scanned"] += 1
            if depth:
                self.row["members"] += 1
        except RuntimeError:
            self.warn("YARA 匹配失败或超时 · " + safe_name(name))
        base = name.rsplit("!/", 1)[-1]
        if depth == 1:
            normalized = PurePosixPath(base).as_posix()
            if normalized in self.files:
                self.warn("存在重复成员路径")
            self.files[normalized] = sha
            if normalized in ("package/package.json", "package.json"):
                self.manifest = (normalized, data)
            elif normalized.endswith("/package/package.json"):
                # ZIP exports can wrap the npm tree in a temporary directory.
                self.wrapped_count += 1
                if self.wrapped_count == 1:
                    self.wrapped_manifest = (normalized, data)
        kind = base.lower()
        is_tar = kind.endswith((".tgz", ".tar.gz", ".tar"))
        is_zip = kind.endswith(".zip") or data.startswith(
            (b"PK\x03\x04", b"PK\x05\x06")
        )
        if not is_tar and not is_zip:
            if kind.endswith((".rar", ".7z", ".gz", ".bz2", ".xz")):
                self.warn("仅扫描原始字节，未展开此格式 · " + safe_name(name))
            return
        if depth >= MAX_DEPTH:
            self.warn("达到归档嵌套深度上限")
            return
        try:
            if is_tar:
                if not kind.endswith(".tar"):
                    with gzip.GzipFile(fileobj=io.BytesIO(data)) as stream:
                        data = stream.read(self.remaining + 1)
                if len(data) > self.remaining:
                    self.warn("展开数据超过 64 MiB")
                    return
                # Limit uncompressed TAR bytes, including headers and padding.
                self.remaining -= len(data)
                with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
                    self.members(archive, name, depth, False)
            else:
                with zipfile.ZipFile(io.BytesIO(data)) as archive:
                    self.members(archive, name, depth, True)
        except ARCHIVE_ERRORS:
            self.warn("归档损坏或不支持 · " + safe_name(name))

    def members(self, archive, parent, depth, is_zip):
        for item in archive.infolist() if is_zip else archive:
            if self.items <= 0:
                self.warn("归档条目超过 4096")
                break
            self.items -= 1
            if item.is_dir() if is_zip else item.isdir():
                continue
            name = item.filename if is_zip else item.name
            if not local_member(name):
                self.warn("跳过不安全路径")
                continue
            if (
                stat.S_ISLNK(item.external_attr >> 16)
                if is_zip
                else not item.isreg() or item.issparse()
            ):
                self.warn("跳过链接或特殊文件")
                continue
            encrypted = is_zip and bool(item.flag_bits & 1)
            if encrypted and (item.compress_type == 99 or item.flag_bits & 0x40):
                self.warn("不支持此 ZIP 加密格式")
                continue
            if encrypted and not self.zip_password:
                self.warn("跳过加密文件，请填写 ZIP 密码后重新扫描")
                continue
            size = item.file_size if is_zip else item.size
            if size < 0 or size > FILE_LIMIT or (is_zip and size > self.remaining):
                self.warn("跳过超限成员 · " + safe_name(name))
                continue
            if is_zip:
                self.remaining -= size
            try:
                with (
                    archive.open(item, pwd=self.zip_password if encrypted else None)
                    if is_zip
                    else archive.extractfile(item) as stream
                ):
                    body = stream.read(size + 1)
                if len(body) != size:
                    raise ValueError("长度不一致")
                self.process((parent + "!/" if depth else "") + name, body, depth + 1)
            except ARCHIVE_ERRORS:
                if encrypted:
                    self.warn("ZIP 密码错误或加密成员损坏")
                else:
                    self.warn("读取成员失败 · " + safe_name(name))

    def finish(self):
        if not self.manifest and self.wrapped_count == 1:
            self.manifest = self.wrapped_manifest
        if self.manifest:
            name, raw = self.manifest
            try:
                if len(raw) > MIB:
                    raise ValueError("manifest too large")
                obj = json.loads(raw.decode("utf-8-sig"))
                if not isinstance(obj, dict):
                    raise ValueError("invalid manifest")
                for field, key in (("name", "package"), ("version", "version")):
                    if isinstance(obj.get(field), str):
                        self.row[key] = safe_name(obj[field])[:120]
                main = obj.get("main")
                if (
                    main
                    and isinstance(main, str)
                    and local_member(main)
                    and not self.row["issues"]
                ):
                    target = (PurePosixPath(name).parent / main).as_posix()
                    if not any(
                        target + ext in self.files
                        for ext in (
                            "",
                            ".js",
                            ".json",
                            ".node",
                            "/index.js",
                            "/index.json",
                            "/index.node",
                            "/package.json",
                        )
                    ):
                        self.hit("structure", "NPM_Main_Not_Found", name, digest(raw))
            except (ValueError, RecursionError):
                self.warn("package.json 解析失败")
        elif self.row["file"].lower().endswith((".tgz", ".tar.gz")):
            self.warn("未发现 npm 包清单")
        return self.row

    def compare(self, src):
        # Existing unpacked mirror is only used for byte verification, never as a label.
        try:
            if is_link(src):
                raise ValueError()
            actual = {}
            for file in src.rglob("*"):
                if is_link(file):
                    raise ValueError()
                if file.is_file():
                    name = file.relative_to(src).as_posix()
                    if name not in self.files or file.stat().st_size > FILE_LIMIT:
                        raise ValueError()
                    actual[name] = digest(file.read_bytes())
            self.row["mirror"] = bool(actual) and actual == self.files
        except (ValueError, OSError):
            self.row["mirror"] = False
        if not self.row["mirror"]:
            self.warn("现有 src 副本不一致或无法完整校验")


def is_link(path):
    return path.is_symlink() or (hasattr(path, "is_junction") and path.is_junction())


def targets(root):
    # Only npm archives in the configured tree. Do not read README/advisory sidecars.
    out = []

    def stop_on_error(error):
        raise error

    for directory, dirs, files in os.walk(root, onerror=stop_on_error):
        base = Path(directory)
        dirs[:] = [d for d in dirs if not is_link(base / d)]
        for name in files:
            if not name.lower().endswith((".tgz", ".tar.gz")):
                continue
            file = base / name
            if is_link(file) or not file.resolve().is_relative_to(root):
                raise ValueError("样本目录包含不安全链接")
            out.append(file)
            if len(out) > BATCH_LIMIT:
                raise ValueError("单批最多 100 个 npm 包")
    return sorted(out)


def run(req):
    if req["mode"] == "validate":
        return validate(req["groups"])
    engine, match = engines(req)
    rows = []
    if req["mode"] == "upload":
        pkg = Package(req["name"], match, req.get("zipPassword", ""))
        raw = sys.stdin.buffer.read(FILE_LIMIT + 1)
        if not raw or len(raw) > FILE_LIMIT:
            raise ValueError("文件无效")
        pkg.process(req["name"], raw)
        rows.append(pkg.finish())
    else:
        root = Path(req["samples"]).resolve(strict=True)
        for f in targets(root):
            pkg = Package(f.name, match)
            pkg.row["relative"] = safe_name(f.relative_to(root).as_posix())
            try:
                with f.open("rb") as src:
                    raw = src.read(FILE_LIMIT + 1)
                if not raw or len(raw) > FILE_LIMIT:
                    pkg.warn("包为空或超过 32 MiB")
                else:
                    pkg.process(f.name, raw)
                    if (
                        f.parent.name == "tarball"
                        and (mirror := f.parent.parent / "src").is_dir()
                    ):
                        pkg.compare(mirror)
            except OSError:
                pkg.warn("无法读取此包")
            rows.append(pkg.finish())
        if not rows:
            raise ValueError("样本目录没有 .tgz 或 .tar.gz 文件")
    return dict(
        **engine,
        finished=datetime.now(timezone.utc).isoformat(),
        mode=req["mode"],
        rows=rows,
    )


if __name__ == "__main__":
    try:
        # A JSON line containing the rule snapshot precedes the binary sample.
        request = json.loads(sys.stdin.buffer.readline(2 * MIB))
        report = run(request)
    except RuleError as exc:
        report = {"error": str(exc)}
    except Exception as exc:
        msg = "扫描失败，请检查 AIYara 安装、规则摘要及样本目录"
        if isinstance(exc, ValueError) and str(exc) in (
            "样本目录没有 .tgz 或 .tar.gz 文件",
            "单批最多 100 个 npm 包",
            "样本目录包含不安全链接",
        ):
            msg = str(exc)
        report = {"error": msg}
    print(json.dumps(report, ensure_ascii=True))
