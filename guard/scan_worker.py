"""Read-only file worker. Standalone under the isolated AIYara Windows interpreter."""

from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path, PurePosixPath
import gzip
import io
import json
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


def engines(request):
    import yara
    import vendor_rules

    with zipfile.ZipFile(request["archive"]) as archive:
        info = archive.getinfo("AIYara/.local/active.yar")
        if info.file_size > 8 * MIB:
            raise ValueError("规则源过大")
        feed = archive.read(info)
    snap = vendor_rules.Snapshot.compile(feed, 0, request["checksum"])
    # Match the supplied builtin rule on a harmless padded marker, never a package.
    marker = (
        b"X5O!P%@AP[4".ljust(28, b" ") + b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    )
    if not any(
        h.rule == "AIYara_EICAR" for h in snap.rules.match(data=marker, timeout=5)
    ) or snap.rules.match(data=b"AgentGuard ordinary text", timeout=5):
        raise ValueError("引擎自检失败")
    extra = Path(__file__).with_name("npm_signals.yar").read_bytes()
    rules = yara.compile(source=extra.decode("utf-8-sig"), includes=False)
    meta = {
        "engine": yara.__version__,
        "rules": snap.count - 1,
        "date": snap.date,
        "checksum": snap.checksum,
        "selfTest": True,
        "supplement": sum(1 for _ in rules),
        "extraChecksum": digest(extra),
    }

    def match(name, content):
        hits = []
        try:
            for m in snap.rules.match(
                data=content, timeout=6, console_callback=lambda _: None
            ):
                hits.append(("original", m.rule))
            basename = PurePosixPath(name).name.lower()
            if basename.endswith(JS) or basename == "package.json":
                for m in rules.match(
                    data=content, timeout=6, console_callback=lambda _: None
                ):
                    if (m.rule == "NPM_External_Dependency") == (
                        basename == "package.json"
                    ):
                        hits.append(("npm", m.rule))
        except yara.Error as e:
            raise RuntimeError("YARA 匹配超时或失败") from e
        return hits

    return meta, match


class Package:
    def __init__(self, name, match):
        self.match = match
        self.remaining = EXPANDED_LIMIT
        self.items = MAX_ITEMS
        self.manifest = None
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

    def hit(self, source, rule, path, sha):
        if len(self.row["hits"]) < 200:
            self.row["hits"].append(
                dict(source=source, rule=rule, path=safe_name(path), sha256=sha)
            )
        else:
            self.warn("命中明细超过 200 条")

    def process(self, name, data, depth=0):
        sha = digest(data)
        if not depth:
            self.row.update(size=len(data), sha256=sha)
        try:
            for source, rule in self.match(name, data):
                self.hit(source, rule, name, sha)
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
            if is_zip and (item.flag_bits & 1):
                self.warn("跳过加密文件")
                continue
            size = item.file_size if is_zip else item.size
            if size < 0 or size > FILE_LIMIT or (is_zip and size > self.remaining):
                self.warn("跳过超限成员 · " + safe_name(name))
                continue
            if is_zip:
                self.remaining -= size
            try:
                with (
                    archive.open(item)
                    if is_zip
                    else archive.extractfile(item) as stream
                ):
                    body = stream.read(size + 1)
                if len(body) != size:
                    raise ValueError("长度不一致")
                self.process((parent + "!/" if depth else "") + name, body, depth + 1)
            except ARCHIVE_ERRORS:
                self.warn("读取成员失败 · " + safe_name(name))

    def finish(self):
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
            if src.is_symlink() or src.is_junction():
                raise ValueError()
            actual = {}
            for file in src.rglob("*"):
                if file.is_symlink() or file.is_junction():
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


def targets(root):
    # Only npm archives in the configured tree. Do not read README/advisory sidecars.
    out = []

    def stop_on_error(error):
        raise error

    for base, dirs, files in root.walk(on_error=stop_on_error):
        dirs[:] = [
            d
            for d in dirs
            if not (base / d).is_junction() and not (base / d).is_symlink()
        ]
        for name in files:
            if not name.lower().endswith((".tgz", ".tar.gz")):
                continue
            file = base / name
            if file.is_symlink() or not file.resolve().is_relative_to(root):
                raise ValueError("样本目录包含不安全链接")
            out.append(file)
            if len(out) > BATCH_LIMIT:
                raise ValueError("单批最多 100 个 npm 包")
    return sorted(out)


def run(req):
    engine, match = engines(req)
    rows = []
    if req["mode"] == "upload":
        pkg = Package(req["name"], match)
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
        request = json.loads(sys.stdin.buffer.readline(16384))
        report = run(request)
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
