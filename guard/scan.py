"""Single-flight scanner with versioned, locally stored YARA rule groups."""

from pathlib import Path
from hashlib import sha256
from threading import Lock, Thread
import json
import subprocess
import sys
from importlib.util import find_spec

from .setup_aiyara import ROOT, HOME, FEED_HASH, LINUX, STATE, LOCAL_FEED
from .scan_rules import RuleStore, checksum, normalize

MAX_UPLOAD = 32 << 20


def execute(config, mode, name="", content=b""):
    payload = {**config, "mode": mode, "name": name, "checksum": FEED_HASH}
    interpreter = sys.executable if LINUX else str(HOME / "python.exe")
    command = [interpreter, "-I", "-B", str(ROOT / "guard/scan_worker.py")]
    result = subprocess.run(
        command,
        input=json.dumps(payload, ensure_ascii=False).encode() + b"\n" + content,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        cwd=ROOT if LINUX else HOME,
        timeout=12 if mode == "validate" else 120,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    if result.returncode:
        raise RuntimeError("扫描进程异常退出")
    report = json.loads(result.stdout)
    if "error" in report:
        raise RuntimeError(report["error"])
    return report


class ScanService:
    def __init__(self, state_dir=None):
        self.state = Path(state_dir or STATE)
        self.lock = Lock()
        self.rules = RuleStore(self.state)
        self.validating = Lock()
        self.running = ""
        self.error = ""
        self.last = {}
        for key in ("samples", "upload"):
            try:
                item = json.loads(
                    (self.state / f"scan-{key}.json").read_text(encoding="utf8")
                )
                if isinstance(item, dict) and isinstance(item.get("rows"), list):
                    self.last[key] = item
            except (OSError, ValueError):
                continue

    def config(self):
        try:
            settings = self.state / "scan-settings.json"
            if LINUX and self.state == STATE and not settings.exists():
                values = {
                    "archive": str(LOCAL_FEED) if LOCAL_FEED.is_file() else "",
                    "samples": str(ROOT / "samples/npm")
                    if (ROOT / "samples/npm").is_dir()
                    else "",
                }
            else:
                values = json.loads(settings.read_text(encoding="utf8"))
            if LINUX:
                if find_spec("yara") is None:
                    return {}
                if values["archive"] == "":
                    return values
            elif not all(
                (HOME / p).is_file()
                for p in ("python.exe", "vendor_rules.py", "yara.pyd")
            ):
                return {}
            if Path(values["archive"]).is_file():
                return values
        except (OSError, ValueError, KeyError, TypeError):
            pass
        return {}

    def status(self):
        config = self.config()
        rules = ROOT / "guard/npm_signals.yar"
        with self.lock:
            return dict(
                ready=bool(config),
                **self.rules.summary(),
                currentExtraChecksum=sha256(rules.read_bytes()).hexdigest(),
                native=LINUX,
                baseline=bool(config.get("archive")),
                directory=config.get("samples", ""),
                running=self.running,
                error=self.error,
                **self.last,
            )

    def rule_config(self):
        with self.lock:
            if self.rules.error:
                raise ValueError(self.rules.error)
            return self.rules.view()

    def update_rules(self, groups, revision, *, persist):
        groups = normalize(groups)
        if not isinstance(revision, str) or revision != self.rule_config()["revision"]:
            raise ValueError("规则已在其他页面更新，请重新加载后再操作")
        if not self.config():
            raise ValueError("请先配置本机 YARA 扫描引擎")
        if not self.validating.acquire(blocking=False):
            raise ValueError("已有规则正在校验，请稍后再试")
        try:
            counts = execute({"groups": groups}, "validate")["counts"] if groups else []
            with self.lock:
                if revision != checksum(self.rules.groups):
                    raise ValueError("规则已在其他页面更新，请重新加载后再操作")
                if persist:
                    self.rules.commit(groups, counts)
                    return {**self.rules.view(), **self.rules.summary()}
                return dict(groups=groups, counts=counts, revision=checksum(groups))
        except subprocess.TimeoutExpired:
            raise ValueError("规则编译超过 12 秒，已终止校验") from None
        finally:
            self.validating.release()

    def scan_config(self, config):
        # The new list and its immutable group records survive subsequent edits.
        if self.rules.error:
            raise ValueError(self.rules.error)
        groups = self.rules.active()
        return {**config, "groups": groups, "customChecksum": checksum(groups)}

    def review_directory(self, source):
        """Independent snapshot. Do not overwrite the user's last scan report."""
        with self.lock:
            if self.running:
                raise ValueError("已有任务正在扫描")
            config = self.scan_config(self.config())
            if not config.get("samples") or not Path(config["samples"]).is_dir():
                raise ValueError("未配置扫描目录")
            name = "AgentGuard Pi"
            while any(g["name"] == name for g in config["groups"]):
                name += "+"
            config["groups"].append(dict(name=name, enabled=True, source=source))
            config["reviewGroup"] = name
            config["customChecksum"] = checksum(config["groups"])
            self.running = "review"
        try:
            return {**execute(config, "samples"), "reviewGroup": name}
        finally:
            with self.lock:
                self.running = ""

    def start(self, mode, name="", content=b"", *, zip_password="", expected=None):
        config = self.config()
        if not config:
            raise ValueError("请先配置本机 YARA 扫描引擎")
        if mode == "samples":
            if not config.get("samples") or not Path(config["samples"]).is_dir():
                raise ValueError("尚未配置有效的样本目录")
        elif mode == "upload":
            if (
                not name
                or len(name) > 255
                or name in (".", "..")
                or any(c in name for c in "/\\:\0")
                or not content
                or len(content) > MAX_UPLOAD
            ):
                raise ValueError("请选择有效文件，大小上限为 32 MiB")
            if zip_password:
                if len(zip_password) > 256 or not name.lower().endswith(".zip"):
                    raise ValueError("密码仅用于 ZIP 文件，最多 256 个字符")
                # One request only. The worker reads this through stdin, never argv.
                config = {**config, "zipPassword": zip_password}
        else:
            raise ValueError("扫描类型无效")
        with self.lock:
            if self.running:
                raise ValueError("已有任务正在扫描")
            config = self.scan_config(config)
            if expected is not None and expected != config["customChecksum"]:
                raise ValueError("生效规则已变化，请刷新页面后重新扫描")
            self.running = mode
            self.error = ""
        thread = Thread(
            target=self._run, args=(config, mode, name, content), daemon=True
        )
        thread.start()
        return self.status()

    def _run(self, config, mode, name, content):
        error = ""
        try:
            report = execute(config, mode, name, content)
            if mode == "samples":
                report["directory"] = config["samples"]
            save(self.state, report)
            with self.lock:
                self.last[mode] = report
        except subprocess.TimeoutExpired:
            error = "扫描超过 120 秒，任务已终止。本次未生成完整报告。"
        except RuntimeError as exc:
            error = str(exc)
        except Exception:
            error = "扫描或保存报告失败，请检查本机运行环境。"
        finally:
            with self.lock:
                self.running = ""
                self.error = error


def save(directory, report):
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    dest = directory / ("scan-" + report["mode"] + ".json")
    temp = dest.with_suffix(".tmp")
    temp.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    temp.replace(dest)


if __name__ == "__main__":
    service = ScanService()
    settings = service.config()
    if not settings.get("samples"):
        raise SystemExit("请先运行 python -m guard.setup_aiyara 并提供 --samples")
    report = execute(service.scan_config(settings), "samples")
    report["directory"] = settings["samples"]
    save(service.state, report)
    print("YARA", report["engine"], "VALHALLA", report["rules"])
    for r in report["rows"]:
        print(r["file"], r["scanned"], [h["rule"] for h in r["hits"]], len(r["issues"]))
