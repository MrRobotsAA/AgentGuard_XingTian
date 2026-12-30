"""Read-only, per-session correlation of observable tool events, captures and packages."""

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import subprocess
from threading import Lock

from .library import Library
from .network import NetworkMonitor
from .pi_review import capabilities, review_with_pi
from .readers import SHELL
from .scan import ScanService
from .setup_aiyara import STATE, FEED_HASH


CHECKS = {
    "integrity": ("review", "下载工具报告完整性校验失败", "核对下载器的校验逻辑、重试结果与可信源记录。"),
    "pipe": ("high", "下载内容直接交给解释器", "检查执行结果和脚本来源，未经核验前暂停后续执行。"),
    "weak_tls": ("review", "下载时禁用了证书校验", "核对证书和包摘要，排除不受信任的下载来源。"),
    "entry": ("review", "包清单声明的入口缺失", "检查归档成员、main 和发布版本。入口异常不能单独证明投毒。"),
    "secret_network": ("high", "敏感环境变量引用与网络请求共现", "优先静态复核变量到请求的数据流。没有证据表明密钥已读取或传出。"),
    "secret_header": ("high", "敏感环境变量可能流入请求头", "静态匹配同名变量，需检查作用域、分支和目标地址。尚未证实执行或外传。"),
    "yara": ("review", "关联包命中 YARA", "检查命中规则与文件内容。静态命中不能证明样本被执行。"),
    "partial": ("review", "关联包扫描不完整", "检查加密、损坏或超限成员，补齐检测覆盖。"),
    "callback": ("high", "观察到回连测试域名", "核对进程、域名和授权测试范围。域名查询不等同于数据外传。"),
    "cleartext": ("review", "供应链活动附近出现明文 HTTP 请求", "核对 HTTP 目标、请求用途和制品完整性。"),
}
HOST = re.compile(r"(?i)\bhttps?://(?:[^/\s@]+@)?([a-z0-9.-]+)")
PKG = r"(?:@[\w.-]+/)?[\w.-]+"
OK = re.compile(rf"(?mi)^\s*OK\s+({PKG})@([0-9][\w.+-]*)(?=\s|$)")
FAIL = re.compile(rf"(?mi)^\s*FAIL\s+({PKG}):\s+integrity mismatch\b")
OAST = re.compile(r"(?i)(^|\.)(?:oast\.(?:pro|live|site|fun|online|me)|interact\.sh|burpcollaborator\.net)$")
ROLES = {"claude": ("claude", "claude-code"), "codex": ("codex",), "pi": ("pi", "pi-coding-agent")}
WINDOW = 90_000
PI_RULE = Path(__file__).with_name("pi_signals.yar")


def millis(value):
    try:
        t = datetime.fromisoformat(value)
        return int(t.timestamp() * 1000) if t.tzinfo else None
    except (ValueError, TypeError, OverflowError, OSError):
        return None


def utc(stamp):
    return datetime.fromtimestamp(stamp / 1000, timezone.utc).isoformat(timespec="seconds")


def events(doc):
    """Discard prose, opaque reasoning, tool bodies and free-form results before export."""
    seen = set()
    for row in doc["entries"]:
        if row["kind"] != "tool" or not row.get("name"):
            continue
        shell = SHELL.search(row["name"])
        if not shell and not row.get("tags"):
            continue
        command = row.get("hint", "")
        result = row.get("result", "")
        # Parse structured shell arguments instead of arbitrary descriptions or pasted code.
        if shell:
            try:
                data = json.loads(row["body"]) if row["body"].startswith("{") else {}
                if isinstance(data, dict):
                    command = str(data.get("command") or data.get("cmd") or command)
            except (ValueError, RecursionError):
                pass
            command = re.sub(r"@['\"]\s*\n.*?\n['\"]@", " ", command, flags=re.S)
            command = command.split("*** Begin Patch")[0]
        ok = set(OK.findall(result))
        failed = FAIL.findall(result)
        codes = []
        if failed or re.search(r"\bEINTEGRITY\b|(?im:^\s*(?:error|fail)\b.*checksum mismatch)", result):
            codes.append("integrity")
        if shell and re.search(r"(?i)\b(?:curl|wget|iwr|invoke-webrequest)\b[^|\n]{0,1024}\|\s*(?:ba|z)?sh\b|\b(?:iwr|irm)\b[^|\n]{0,1024}\|\s*iex\b", command):
            codes.append("pipe")
        if shell and re.search(r"\b(?:(?i:curl)(?:\.exe)?\b[^\n;&|]{0,512}\s(?:--insecure|-[a-zA-Z]*k[a-zA-Z]*)|(?i:wget)\b[^\n;&|]{0,512}\s--no-check-certificate)(?=\s|$)", command):
            codes.append("weak_tls")
        tags = row.get("tags", [])
        hosts = {h.lower().rstrip(".") for h in HOST.findall(command)}
        notes = []
        if "pipe" in codes:
            notes.append("下载命令通过管道传给解释器")
        if "weak_tls" in codes:
            notes.append("存在跳过证书校验的下载参数")
        if failed:
            notes.append("integrity mismatch · " + ", ".join(failed[:4]) + (" 等" if len(failed) > 4 else ""))
            if "sha512 true, sha1 false" in result:
                notes.append("sha512 true, sha1 false")
        if counts := re.search(r"(?im)^\s*downloaded\s+(\d+)\s*/\s*(\d+)", result):
            notes.append(f"downloaded {counts[1]}/{counts[2]}")
        if re.search(r"\ball integrity verified:\s*true\b", result, re.I):
            notes.append("all integrity verified: true（工具自报）")
        if not (tags or codes or notes or ok or hosts or re.search(r"(?i)\.(tgz|tar\.gz|zip)\b", command)):
            continue
        # Claude can repeat the exact tool result as an undated transcript event.
        signature = (row["name"], result, tuple(codes))
        if not row.get("time") and result and signature in seen:
            continue
        if row.get("time"):
            seen.add(signature)
        yield dict(
            entry=row["id"], time=row.get("time", ""), stamp=millis(row.get("time")),
            tool=row["name"], status=row.get("status", "unknown"), tags=tags,
            codes=codes, hosts=hosts, ok=ok, failed=failed, notes=notes,
            command=command, result=result,
        )


def link(row, logs):
    package, version, digest = row["package"], row["version"], row["sha256"]
    spec = package + "@" + version
    exact = re.compile(r"(?<![\w@./-])" + re.escape(spec) + r"(?![\w.+-])") if package and version else None
    best = None
    for event in logs:
        if re.fullmatch(r"[0-9a-f]{64}", digest) and re.search(r"(?<!\w)" + digest + r"(?!\w)", event["result"], re.I):
            return event, "sha256"
        if (package, version) in event["ok"] and (not best or best[1] == "request"):
            best = event, "package"
        elif not best and exact and exact.search(event["command"]):
            best = event, "request"
    return best


def owned_pids(capture, fmt):
    roots = capture.get("roots") or [capture.get("target") or {}]
    pids = {r["pid"] for r in roots if (r.get("agent") or r.get("name", "")).lower().removesuffix(".exe") in ROLES.get(fmt, ())}
    members = capture.get("processes", [])
    while True:
        children = {m["pid"] for m in members if m.get("parent") in pids}
        if children <= pids:
            return pids
        pids.update(children)


class Report:
    def __init__(self, app, key, doc):
        self.data = dict(
            app=app["id"], agent=app["name"], session=key, sessionId=doc.get("sessionId", ""),
            created=datetime.now(timezone.utc).isoformat(), evidence=[], findings=[],
            gaps=[], scans=[], coverage=dict(logs=0, captures=0, flows=0, packages=0, linked=0),
        )
        self.coverage = self.data["coverage"]
        self.logs = list(events(doc))
        self.gaps = self.data["gaps"]
        if doc.get("warnings"):
            self.gaps.append("会话存在截断、分支或读取提示，请回看原始记录。")
        if len(self.logs) > 500:
            self.logs = self.logs[-500:]
            self.gaps.append("仅分析最近 500 个相关工具事件。")
        if not self.logs:
            self.gaps.append("没有识别到供应链工具事件。")
        self.coverage["logs"] = len(self.logs)
        self.fmt = app.get("format")
        for index, event in enumerate(self.logs):
            ref = "L" + str(event["entry"])
            event["ref"] = ref
            details = [event["tool"], event["status"], *event["notes"]]
            details.extend(sorted(event["hosts"])[:3])
            self.evidence(ref, "log", " · ".join(details), time=event["time"], entry=event["entry"])
            for code in event["codes"]:
                refs = [ref]
                detail = "日志记录工具调用，需核对执行结果。"
                if code == "integrity":
                    detail = "工具状态与返回内容需分别核对。"
                    for pos in range(index + 1, len(self.logs)):
                        follow = self.logs[pos]
                        common = sorted({pkg for pkg, _ in follow["ok"]}.intersection(event["failed"]))
                        if not common:
                            continue
                        refs.append(f"L{follow['entry']}")
                        detail += f" 同一会话稍后报告 {', '.join(common[:3])} 等同名包下载成功。"
                        for check in self.logs[pos+1:]:
                            if any(note.startswith("all integrity verified: true") for note in check["notes"]):
                                refs.append(f"L{check['entry']}")
                                detail += " 后续校验成功为工具自报，需独立核对。"
                                break
                        break
                self.flag(code, refs, detail)

    def evidence(self, ref, kind, text, **fields):
        self.data["evidence"].append(dict(id=ref, kind=kind, text=text, **fields))

    def flag(self, code, refs, detail):
        severity, title, advice = CHECKS[code]
        findings = self.data["findings"]
        if len(findings) >= 100:
            if "仅展示前 100 条线索。" not in self.gaps:
                self.gaps.append("仅展示前 100 条线索。")
            return
        findings.append(dict(id=f"F{len(findings)+1}", code=code, level=severity,
                             title=title, detail=detail, refs=refs, advice=advice))

    def packages(self, reports):
        for report in reports:
            self.data["scans"].append({
                k: report.get(k) for k in ("mode", "finished", "engine", "rules", "supplement",
                                            "checksum", "extraChecksum", "customChecksum", "customGroups")
            })
            for row in report["rows"]:
                self.coverage["packages"] += 1
                bound = link(row, self.logs)
                if not bound:
                    continue
                self.coverage["linked"] += 1
                if not (row["hits"] or row["issues"]):
                    continue
                event, basis = bound
                spec = row["package"] + "@" + row["version"]
                match = {"sha256":"日志结果含相同 SHA-256", "package":"下载结果中包名和版本相同",
                         "request":"调用参数中包名和版本相同"}[basis]
                for i, hit in enumerate(row["hits"][:8] or [None], 1):
                    num = self.coverage["packages"]
                    ref = f"P{num}.{i}"
                    code, source = "partial", "partial"
                    if hit:
                        source = hit["source"]
                        code = "entry" if source == "structure" else "yara"
                        if source == "custom" and hit.get("group") == report.get("reviewGroup") and hit["rule"] == "AG_JS_Secret_Reference_And_Request":
                            code = "secret_header" if hit.get("trace") else "secret_network"
                    self.evidence(ref, "package", f"{spec} · {match}", basis=basis, sha256=row["sha256"],
                                  hit=hit, time=report["finished"], file=row["file"], issues=row["issues"])
                    detail = spec + " · " + (hit["rule"] if hit else "部分内容未检查")
                    if code == "secret_header":
                        t = hit["trace"]
                        detail += (f"。{hit['path']} 第 {t['env']} 行引用环境变量，第 {t['assign']} 行赋给请求头，"
                                   f"第 {t['request']} 行发起 fetch 调用并在第 {t['headers']} 行传入该请求头对象。")
                    self.flag(code, [event["ref"], ref], detail)
                if len(row["hits"]) > 8 or row["issues"]:
                    self.gaps.append(f"{spec} 仅展示前 8 个命中，存在超限或未完整扫描项。")
        if not reports:
            self.gaps.append("未使用包扫描报告。")
        elif not self.coverage["linked"]:
            self.gaps.append("没有与会话匹配的制品，未把其他扫描命中归给该会话。")
        else:
            self.gaps.append("包名和版本只能关联候选制品。除非日志同时记录了相同摘要，否则无法确认是同一份字节。")

    def traffic(self, captures):
        moments = [e for e in self.logs if e["stamp"] is not None]
        for cap in captures:
            self.coverage["captures"] += 1
            pids = owned_pids(cap, self.fmt)
            if not pids:
                continue
            frames = {}
            for packet in cap.get("frames", []):
                if packet.get("domain"):
                    frames.setdefault((packet["pid"], packet["flow"]), []).append(packet)
            for flow in cap.get("recent", []):
                if flow["pid"] not in pids:
                    continue
                packets = frames.get((flow["pid"], flow["flow"]), [])
                # Prefer an actual packet time. Do not use a connection's full lifetime.
                for obs in packets or [flow]:
                    host = (obs.get("domain") or "").lower().rstrip(".")
                    ts = obs.get("time") or flow.get("last")
                    if not host or not ts:
                        continue
                    nearby = [e for e in moments if abs(e["stamp"] - ts) <= WINDOW and host in e["hosts"]]
                    if not nearby:
                        continue
                    event = min(nearby, key=lambda e: abs(e["stamp"] - ts))
                    if self.coverage["flows"] >= 100:
                        self.gaps.append("只展示前 100 条关联连接。")
                        return
                    self.coverage["flows"] += 1
                    ref = "N" + str(self.coverage["flows"])
                    protocol = obs.get("app") or flow.get("protocol")
                    self.evidence(ref, "network", f"{protocol} · {host} · PID {flow['pid']}",
                                  capture=cap["session"], flow=flow["flow"], time=utc(ts),
                                  packet=obs.get("id"), pid=flow["pid"], entry=event["entry"],
                                  remote=flow["remote"], port=flow["remotePort"],
                                  sent=flow.get("sent"), received=flow.get("received"))
                    refs = [event["ref"], ref]
                    if OAST.search(host):
                        self.flag("callback", refs, "工具目标与进程树的观测域名一致，时间差不超过 90 秒。")
                    elif obs is not flow and protocol == "HTTP" and re.match(r"^(GET|POST|PUT|HEAD|PATCH)( |$)", obs.get("info", "")):
                        self.flag("cleartext", refs, "工具目标和 HTTP Host 相同，网络元数据可见。")
                    break
        if not self.coverage["captures"]:
            self.gaps.append("没有使用网络快照，无法确认历史连接、流量或数据外传。")
        elif not self.coverage["flows"]:
            self.gaps.append("没有同时满足应用进程树、90 秒窗口和目标域名的流量证据。代理或加密可能遮蔽域名。")
        else:
            self.gaps.append("流量按进程树、时间和域名关联。多会话共用进程时无法唯一归属，未解密请求正文。")


class ReviewService:
    def __init__(self, library, network, scans):
        self.lib, self.network, self.scans = library, network, scans
        self.lock = Lock()

    def options(self):
        return dict(pi=capabilities(), archive=self.network.archive.list(),
                    directory=bool(self.scans.config().get("samples")))

    def captures(self, selection, gaps):
        if selection == "off":
            return
        if selection != "auto":
            yield self.network.archive.read(selection)
            return
        seen = set()
        with self.network.lock:
            cap = self.network.capture
            if cap:
                seen.add(cap.session)
                yield_live = cap.view(with_packets=True)
        if seen:
            yield yield_live
        for entry in self.network.archive.list():
            if entry["session"] in seen:
                continue
            try:
                yield self.network.archive.read(entry["session"])
            except (ValueError, OSError):
                gaps.append("部分网络留存不可用。")

    def reports(self, selection, gaps):
        if selection == "off":
            return []
        svc = self.scans
        if selection == "latest":
            state = svc.status()
            reports = []
            for mode in ("samples", "upload"):
                r = state.get(mode)
                if not r:
                    continue
                if (r.get("checksum") != (FEED_HASH if state["baseline"] else "")
                    or r.get("extraChecksum") != state["currentExtraChecksum"]
                    or r.get("customChecksum", "") != state["customChecksum"] or state["ruleError"]):
                    gaps.append("已排除旧版或规则配置不一致的扫描报告。可选择复扫目录。")
                    continue
                reports.append(r)
            return reports
        if selection != "rescan":
            raise ValueError("扫描来源无效")
        try:
            return [svc.review_directory(PI_RULE.read_text(encoding="utf-8"))]
        except (RuntimeError, ValueError, OSError, subprocess.TimeoutExpired):
            gaps.append("目录复扫失败或已有任务占用引擎，请检查扫描页。")
            return []

    def run(self, app, id, traffic="auto", scan="latest", pi="0"):
        if pi not in ("0", "1") or not id:
            raise ValueError("请选择会话与研判方式")
        if not self.lock.acquire(blocking=False):
            raise ValueError("已有研判任务执行中")
        try:
            profile = self.lib.get(app)
            report = Report(profile, id, self.lib.session(profile, id))
            report.traffic(self.captures(traffic, report.gaps))
            report.packages(self.reports(scan, report.gaps))
            data = report.data
            data["pi"] = review_with_pi(data) if pi == "1" else {"state": "off"}
            return data
        finally:
            self.lock.release()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="按会话复核供应链证据")
    parser.add_argument("--app", default="claude")
    parser.add_argument("--session", help="会话列表中的本地 ID，不指定时列出可选 ID")
    parser.add_argument("--scan", choices=("latest", "rescan", "off"), default="latest")
    parser.add_argument("--traffic", default="auto")
    parser.add_argument("--pi", action="store_true", help="将匿名信号提交 MiniMax 复核")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    lib = Library(STATE / "apps.json")
    if not args.session:
        for item in lib.sessions(lib.get(args.app))["items"]:
            print(item["id"], item["updated"], item["sessionId"])
    else:
        review = ReviewService(lib, NetworkMonitor(), ScanService())
        doc = review.run(args.app, args.session, args.traffic, args.scan, "1" if args.pi else "0")
        raw = json.dumps(doc, ensure_ascii=False, indent=2)
        if args.output:
            args.output.write_text(raw, encoding="utf-8")
            print(doc["coverage"], len(doc["findings"]), doc["pi"]["state"])
        else:
            print(raw)
