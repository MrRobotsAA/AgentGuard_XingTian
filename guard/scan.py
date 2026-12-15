"""Single-flight scanner. Requests can never choose a server path or supply rules."""

from pathlib import Path
from threading import Lock, Thread
import json
import subprocess

from .setup_aiyara import ROOT, HOME, FEED_HASH

MAX_UPLOAD = 32 << 20


def execute(config, mode, name="", content=b""):
    payload = {**config, "mode": mode, "name": name, "checksum": FEED_HASH}
    command = [str(HOME / "python.exe"), "-I", "-B", str(ROOT / "guard/scan_worker.py")]
    result = subprocess.run(
        command,
        input=json.dumps(payload).encode() + b"\n" + content,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        cwd=HOME,
        timeout=120,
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
        self.state = Path(state_dir or HOME.parent)
        self.lock = Lock()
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
            values = json.loads(
                (self.state / "scan-settings.json").read_text(encoding="utf8")
            )
            if not all(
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
        with self.lock:
            return dict(
                ready=bool(config),
                directory=config.get("samples", ""),
                running=self.running,
                error=self.error,
                **self.last,
            )

    def start(self, mode, name="", content=b""):
        config = self.config()
        if not config:
            raise ValueError("请先配置本机 AIYara 扫描引擎")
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
        else:
            raise ValueError("扫描类型无效")
        with self.lock:
            if self.running:
                raise ValueError("已有任务正在扫描")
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
    dest = directory / ("scan-" + report["mode"] + ".json")
    temp = dest.with_suffix(".tmp")
    temp.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    temp.replace(dest)


if __name__ == "__main__":
    service = ScanService()
    settings = service.config()
    if not settings.get("samples"):
        raise SystemExit("请先运行 python -m guard.setup_aiyara 并提供 --samples")
    report = execute(settings, "samples")
    report["directory"] = settings["samples"]
    save(service.state, report)
    print("YARA", report["engine"], "VALHALLA", report["rules"])
    for r in report["rows"]:
        print(r["file"], r["scanned"], [h["rule"] for h in r["hits"]], len(r["issues"]))
