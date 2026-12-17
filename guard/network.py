"""Local PID-scoped RustNet monitoring and opt-in, bounded packet summaries."""

from collections import defaultdict, deque
from datetime import datetime
from hashlib import sha256
from ipaddress import ip_address
import json
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
from threading import Event, Lock, Thread
from time import monotonic, time

from .packets import domain, read_frames

try:
    import psutil
except ImportError:
    psutil = None

ROOT = Path(__file__).resolve().parents[1]
EXE = ROOT / ".agentguard/rustnet/rustnet-v1.8.0-x86_64-pc-windows-msvc/rustnet.exe"
DIGEST = "932eb9fd46b7613a3a5d7b9660fa0ded5280cead808bc122693729735978d466"
HIDDEN = getattr(subprocess, "CREATE_NO_WINDOW", 0)
LOOP = r"\Device\NPF_Loopback"
MAX_ROOTS = 16
MAX_PROCESSES = 256
MAX_PACKETS = 2000
MAX_SESSIONS = 10


def prerequisite():
    if os.name != "nt":
        return "当前仅支持 Windows x64。"
    if not psutil:
        return "请先安装 requirements-network.txt 中的依赖，并重新启动服务。"
    if not EXE.is_file():
        return "缺少 RustNet 1.8.0，请按 README 安装 Windows 版及 Npcap。"
    return ""


def identify(pid):
    try:
        p = psutil.Process(pid)
        info = {"pid": pid, "created": int(p.create_time() * 1000), "name": p.name()}
        if not p.is_running():
            return None
        return info
    except (psutil.Error, OverflowError, ValueError):
        return None


def resolve(pids):
    if problem := prerequisite():
        raise ValueError(problem)
    values = re.split(r"[\s,，]+", pids.strip())
    if not 1 <= len(values) <= MAX_ROOTS or any(
        not re.fullmatch(r"[1-9][0-9]{0,9}", v) or int(v) > 4294967295 for v in values
    ):
        raise ValueError("请填写 1 至 16 个有效 PID，用空格或逗号分隔。")
    if len(set(values)) != len(values):
        raise ValueError("请移除重复的 PID。")
    result = []
    for v in values:
        item = identify(int(v))
        if not item:
            raise ValueError(f"PID {v} 已退出或无权读取。")
        result.append(item)
    return result


def targets():
    if not psutil or os.name != "nt":
        return []
    quick = {"claude.exe", "codex.exe", "pi.exe"}
    result = []
    for p in psutil.process_iter(["name"]):
        if (p.info["name"] or "").lower() in quick:
            if t := identify(p.pid):
                result.append(t)
    return sorted(result, key=lambda p: -p["created"])[:24]


def current(target):
    try:
        p = psutil.Process(target["pid"])
        if (
            p.name().lower() == target.get("name", "claude.exe").lower()
            and int(p.create_time() * 1000) == target["created"]
        ):
            return p
    except psutil.Error:
        pass
    return None


def process_tree(known, follow):
    """Keep exited parents for display. Never automatically adopt a recycled PID."""
    active = {pid for pid, t in known.items() if t["alive"] and current(t)}
    result = {pid: {**t, "alive": pid in active} for pid, t in known.items()}
    if follow and active:
        children = defaultdict(list)
        # On Windows each Process.ppid() call scans the OS process table.
        # Enumerate descendants once per live tree instead of once per system PID.
        for pid in active:
            if known[pid]["parent"] in active:
                continue
            try:
                descendants = psutil.Process(pid).children(recursive=True)
            except psutil.Error:
                continue
            for proc in descendants:
                if proc.pid in known:
                    continue
                try:
                    children[proc.ppid()].append(proc.pid)
                except psutil.Error:
                    continue
        todo = list(active)
        while todo:
            parent = todo.pop()
            for pid in children[parent]:
                if pid in result:
                    continue
                if len(result) >= MAX_PROCESSES:
                    raise ValueError("已达 256 个进程上限，请缩小监控范围。")
                t = identify(pid)
                if t and t["created"] >= result[parent]["created"]:
                    try:
                        if psutil.Process(pid).ppid() != parent:
                            continue
                    except psutil.Error:
                        continue
                    result[pid] = dict(t, parent=parent, alive=True)
                    todo.append(pid)
    return result


def tcp_table(pids):
    try:
        return [
            dict(
                pid=c.pid,
                local=c.laddr.ip,
                port=c.laddr.port,
                remote=c.raddr.ip,
                remotePort=c.raddr.port,
                state=c.status,
                protocol="TCP",
            )
            for c in psutil.net_connections(kind="tcp")
            if c.pid in pids and c.raddr
        ][:1024]
    except psutil.Error:
        return None


def default_ip():
    # UDP connect selects the default route without sending data.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.connect(("192.0.2.1", 9))
            return s.getsockname()[0]
        except OSError:
            return None


def adapters(devices, connections, route):
    ips = {c["local"].split("%")[0] for c in connections or []} | {route}
    selected = {}
    for d in devices:
        name = d["name"]
        if name == LOOP:
            selected[name] = "本机回环"
        elif ips.intersection(ip.split("%")[0] for ip in d["addresses"]):
            selected[name] = d.get("description") or name
    return selected


def millis(iso):
    if not iso:
        return 0
    return int(datetime.fromisoformat(iso).timestamp() * 1000)


def reverse(key):
    proto, a, ap, b, bp = key
    return proto, b, bp, a, ap


class PacketWindow:
    """Late join with RustNet. Unmatched summaries are ephemeral, never exported."""

    def __init__(self):
        self.pending = defaultdict(deque)
        self.rows = deque(maxlen=MAX_PACKETS)
        self.serial = 0
        self.by_pid = defaultdict(int)
        self.overflow = 0

    def add(self, adapter, row):
        pending = self.pending[adapter]
        if len(pending) >= 8192:
            pending.popleft()
            self.overflow += 1
        pending.append(row)

    def join(self, adapter, flows, now):
        lookup = defaultdict(list)
        for f in flows:
            key = (f["protocol"], f["local"], f["port"], f["remote"], f["remotePort"])
            lookup[key].append(f)
        later = deque()
        for row in self.pending[adapter]:
            t = row["time"]
            key = row["protocol"], row["src"], row["sp"], row["dst"], row["dp"]
            for direction, k in (("发", key), ("收", reverse(key))):
                candidates = [
                    f for f in lookup.get(k, ()) if f["first"] - 5 <= t <= f["last"] + 5
                ]
                if candidates:
                    if len(candidates) == 1:
                        flow = candidates[0]
                        self.serial += 1
                        self.by_pid[flow["pid"]] += 1
                        item = dict(
                            row,
                            id=self.serial,
                            pid=flow["pid"],
                            flow=flow["flow"],
                            direction=direction,
                        )
                        self.rows.append(item)
                        if item.get("domain"):
                            flow["domain"] = item["domain"]
                        if item.get("app"):
                            flow["app"] = item["app"]
                            if item.get("info"):
                                flow["info"] = item["info"]
                    break
            else:
                if t >= now - 6000:
                    later.append(row)
        self.pending[adapter] = later


class Traffic:
    def __init__(self, pid, packets=False):
        self.pid = pid
        self.marks = {}
        self.recent = {}
        self.sent = self.received = 0
        self.by_pid = defaultdict(lambda: dict(sent=0, received=0, count=0, packets=0))
        self.pid_trends = defaultdict(lambda: deque(maxlen=60))
        self.previous = {}
        self.trend = deque(maxlen=60)
        self.last_sample = (monotonic(), 0, 0)
        self.window = PacketWindow() if packets else None

    def ingest(self, adapter, doc, allowed=None):
        expected = f"pid:{self.pid}" if self.pid else None
        if (
            doc.get("schema_version") != 1
            or doc.get("type") != "snapshot"
            or doc.get("filter") != expected
        ):
            raise ValueError("RustNet 快照格式或筛选条件异常。")
        runtime = doc["runtime"]
        if (
            runtime["interface"] != adapter
            or runtime.get("capture_error")
            or runtime["capture_status"] != "healthy"
        ):
            raise ValueError("接口采集异常，请检查 Npcap 和网卡状态。")
        if runtime["status"] != "running":
            return False
        allowed = allowed if allowed is not None else {self.pid: 0}
        updated = []
        # stats is adapter-wide. Only account for explicitly authorized process identities.
        for row in doc["connections"]:
            pid = (row.get("process") or {}).get("pid")
            if not pid or pid not in allowed:
                continue
            first = millis(row.get("created_at"))
            if first < allowed[pid]:
                continue
            local, remote = row["local"], row["remote"]
            if ip_address(remote["ip"]).is_loopback != (adapter == LOOP):
                continue
            key = (adapter, row["id"])
            traffic = row["traffic"]
            new = (
                traffic["bytes_sent"],
                traffic["bytes_received"],
                traffic.get("packets_sent", 0) + traffic.get("packets_received", 0),
            )
            if any(type(v) is not int or v < 0 for v in new):
                raise ValueError("无效的流量计数。")
            stats = self.by_pid[pid]
            if key not in self.marks:
                if len(self.marks) >= 16384:
                    raise ValueError("本轮连接已达上限，请重新开始监控。")
                self.marks[key] = (len(self.marks) + 1, pid, (0, 0, 0))
                stats["count"] += 1
            uid, owner, old = self.marks[key]
            if owner != pid:
                continue
            high = tuple(max(a, b) for a, b in zip(old, new))
            self.marks[key] = (uid, pid, high)
            for name, a, b in zip(("sent", "received", "packets"), old, high):
                stats[name] += b - a
            self.sent += high[0] - old[0]
            self.received += high[1] - old[1]
            prev = self.recent.get(key, {})
            app = row.get("application")
            flow = dict(
                pid=pid,
                flow=uid,
                local=local["ip"],
                port=local["port"],
                remote=remote["ip"],
                remotePort=remote["port"],
                protocol=row["protocol"],
                state=row["state"],
                historic=row["historic"],
                at=row["last_activity"],
                first=first,
                last=millis(row["last_activity"]),
                sent=high[0],
                received=high[1],
                packets=high[2],
                domain=domain(row.get("hostname")) or prev.get("domain", ""),
                app=prev.get("app") or (app[:32] if isinstance(app, str) else ""),
                info=prev.get("info", ""),
            )
            self.recent[key] = flow
            updated.append(flow)
        if self.window:
            self.window.join(adapter, updated, int(time() * 1000))
        limit = min(600, max(1, len(self.by_pid)) * 100)
        if len(self.recent) > limit:
            self.recent = dict(
                sorted(self.recent.items(), key=lambda x: x[1]["last"], reverse=True)[
                    :limit
                ]
            )
        return True

    def sample(self, now):
        prev, up, down = self.last_sample
        if (dt := now - prev) > 0:
            self.trend.append(
                [
                    int(time() * 1000),
                    round((self.sent - up) / dt),
                    round((self.received - down) / dt),
                ]
            )
            self.last_sample = now, self.sent, self.received
            for pid, stats in self.by_pid.items():
                up, down = self.previous.get(pid, (0, 0))
                self.pid_trends[pid].append(
                    [
                        self.trend[-1][0],
                        round((stats["sent"] - up) / dt),
                        round((stats["received"] - down) / dt),
                    ]
                )
                self.previous[pid] = stats["sent"], stats["received"]

    def view(self):
        return dict(
            sent=self.sent,
            received=self.received,
            count=len(self.marks),
            recent=sorted(self.recent.values(), key=lambda r: r["last"], reverse=True),
            trend=list(self.trend),
        )


class Archive:
    """Bounded local snapshots. No member of this class is called to write unless opted in."""

    def __init__(self, root):
        self.root = Path(root) / "network"
        self.lock = Lock()

    def path(self, key):
        if not re.fullmatch("[0-9a-f]{24}", key):
            raise ValueError("无效的留存编号。")
        return self.root / (key + ".json")

    def files(self):
        return sorted(
            (
                p
                for p in self.root.glob("*.json")
                if re.fullmatch("[0-9a-f]{24}", p.stem)
            ),
            key=lambda p: p.stat().st_mtime_ns,
            reverse=True,
        )

    def save(self, state):
        path = self.path(state["session"])
        # A single atomic document keeps packet/connection identifiers in sync.
        doc = {**state, "phase": "saved", "tcp": [], "saved": int(time() * 1000)}
        with self.lock:
            self.root.mkdir(parents=True, exist_ok=True)
            tmp = path.with_suffix(".tmp")
            try:
                tmp.write_text(
                    json.dumps(doc, ensure_ascii=False, separators=(",", ":")),
                    encoding="utf8",
                )
                tmp.replace(path)
                for old in self.files()[MAX_SESSIONS:]:
                    old.unlink()
            finally:
                tmp.unlink(missing_ok=True)

    def read(self, key):
        with self.lock:
            return json.loads(self.path(key).read_text(encoding="utf8"))

    def list(self):
        with self.lock:
            items = []
            for file in self.files()[:MAX_SESSIONS]:
                try:
                    d = json.loads(file.read_text(encoding="utf8"))
                    items.append(
                        {
                            k: d[k]
                            for k in (
                                "session",
                                "started",
                                "saved",
                                "target",
                                "sent",
                                "received",
                                "count",
                                "packetCount",
                                "roots",
                            )
                        }
                    )
                except (ValueError, KeyError, OSError):
                    continue
            return items

    def delete(self, key):
        with self.lock:
            self.path(key).unlink(missing_ok=True)


class Capture:
    def __init__(self, target, follow=False, packets=False, archive=None):
        self.roots = target if isinstance(target, list) else [target]
        self.target = self.roots[0]
        self.session = secrets.token_hex(12)
        self.archive = archive
        self.follow = follow
        self.members = {t["pid"]: dict(t, parent=None, alive=True) for t in self.roots}
        self.lock = Lock()
        self.stop = Event()
        self.thread = Thread(target=self.run, daemon=True)
        self.traffic = Traffic(
            self.target["pid"] if len(self.roots) == 1 and not follow else None, packets
        )
        self.phase = "starting"
        self.message = ""
        self.interfaces = {}
        self.updated = {}
        self.degraded = False
        self.tcp = []
        self.stamp = None
        self.started = int(time() * 1000)
        self.packetReady = set()
        self.packetError = ""
        self.saveError = ""

    def view(self, with_packets=False):
        with self.lock:
            w = self.traffic.window
            data = dict(
                session=self.session,
                target=self.target,
                roots=self.roots,
                phase=self.phase,
                message=self.message,
                follow=self.follow,
                retain=bool(self.archive),
                saveError=self.saveError,
                processes=[
                    {
                        **m,
                        **self.traffic.by_pid.get(pid, {}),
                        "trend": list(self.traffic.pid_trends.get(pid, ())),
                        "packetCount": w.by_pid[pid] if w else 0,
                    }
                    for pid, m in self.members.items()
                ],
                interfaces=list(self.interfaces.values()),
                degraded=self.degraded,
                started=self.started,
                stamp=self.stamp,
                tcp=self.tcp,
                packetMode=bool(w),
                packetReady=len(self.packetReady),
                packetError=self.packetError,
                packetCount=w.serial if w else 0,
                overflow=w.overflow if w else 0,
                **self.traffic.view(),
            )
            if with_packets:
                data["frames"] = list(w.rows) if w else []
            return data

    def save(self):
        if self.archive:
            try:
                self.archive.save(self.view(True))
                self.saveError = ""
            except OSError:
                self.saveError = "未能写入留存，请检查磁盘和目录权限。"

    def fail(self, message):
        with self.lock:
            if not self.stop.is_set():
                self.message = message
                self.phase = "error"
                self.stop.set()

    def read(self, adapter, child):
        try:
            with child.stdout as lines:
                for line in lines:
                    if self.stop.is_set():
                        break
                    doc = json.loads(line)
                    # Do not transfer a previous process's permission to a reused PID.
                    identities = {
                        pid: t for pid, t in self.members.items() if t["alive"]
                    }
                    live = {
                        pid: t["created"] for pid, t in identities.items() if current(t)
                    }
                    if not live and not self.follow:
                        self.exited()
                        break
                    with self.lock:
                        if self.stop.is_set():
                            break
                        if self.traffic.ingest(adapter, doc, live):
                            self.updated[adapter] = monotonic()
                            self.degraded |= bool(
                                (doc["runtime"].get("process_detection") or {}).get(
                                    "degraded"
                                )
                            )
                    del doc
            self.fail("RustNet 已退出，请检查 Npcap 服务与抓包权限。")
        except (
            OSError,
            KeyError,
            TypeError,
            ValueError,
            AttributeError,
            OverflowError,
        ):
            self.fail("采集或解析中断，请检查 RustNet 版本、接口和本轮连接上限。")

    def frames(self, adapter):
        def emit(row):
            with self.lock:
                self.traffic.window.add(adapter, row)

        def ready():
            with self.lock:
                self.packetReady.add(adapter)

        try:
            read_frames(adapter, self.stop, emit, ready)
        except (OSError, AttributeError, ValueError, KeyError):
            with self.lock:
                self.packetReady.discard(adapter)
                self.packetError = "部分网卡无法读取逐包数据，请检查 Npcap。连接统计仍由 RustNet 提供。"

    def exited(self):
        with self.lock:
            if not self.stop.is_set():
                self.phase = "exited"
                self.message = "目标进程均已退出或无法验证。"
                self.stop.set()

    def refresh_members(self):
        members = process_tree(self.members, self.follow)
        active = {pid for pid, t in members.items() if t["alive"]}
        tcp = tcp_table(active) if active else []
        with self.lock:
            self.members = members
            self.tcp = tcp
        if not active:
            self.exited()

    def run(self):
        children = []
        threads = []
        try:
            if sha256(EXE.read_bytes()).hexdigest() != DIGEST:
                return self.fail(
                    "RustNet 文件校验失败，请重新解压官方 Windows x64 1.8.0 版本。"
                )
            result = subprocess.run(
                [str(EXE), "--list-interfaces"],
                cwd=EXE.parent,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                timeout=6,
                check=True,
                creationflags=HIDDEN,
            )
            self.refresh_members()
            devices = adapters(json.loads(result.stdout), self.tcp, default_ip())
            if not devices:
                return self.fail("未找到可采集网卡，请检查 Npcap 和本地路由。")
            with self.lock:
                self.interfaces = devices
                if len(devices) == 1 and LOOP in devices:
                    self.message = "未匹配外部网卡，当前仅监听本机回环。"
                elif LOOP not in devices:
                    self.message = "未找到回环接口，本机代理连接可能缺失。"
            for adapter in devices:
                if self.stop.is_set():
                    return
                args = [
                    str(EXE),
                    "--headless",
                    "--output",
                    "jsonl",
                    "--refresh-interval",
                    "1000",
                    "--no-resolve-dns",
                    "--no-geoip",
                    "--include-historic",
                    "--show-localhost",
                    "--stop-on-stdin-close",
                    "-i",
                    adapter,
                ]
                if self.traffic.pid:
                    args += ["--filter", f"pid:{self.traffic.pid}"]
                child = subprocess.Popen(
                    args,
                    cwd=EXE.parent,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    creationflags=HIDDEN,
                )
                children.append(child)
                threads.append(
                    Thread(target=self.read, args=(adapter, child), daemon=True)
                )
                if self.traffic.window:
                    threads.append(
                        Thread(target=self.frames, args=(adapter,), daemon=True)
                    )
            for th in threads:
                th.start()
            start = last_sample = monotonic()
            last_save = 0
            while not self.stop.wait(0.5):
                self.refresh_members()
                now = monotonic()
                with self.lock:
                    if self.stop.is_set():
                        return
                    latest = min(self.updated.get(d, start) for d in devices)
                    if len(self.updated) == len(devices) and now - latest < 5:
                        self.phase = "running"
                        self.stamp = int((time() - (now - latest)) * 1000)
                        if now - last_sample >= 1:
                            self.traffic.sample(now)
                            last_sample = now
                if now - latest >= 5:
                    return self.fail(
                        "未收到连续的 RustNet 快照，请检查采集权限和网卡后重试。"
                    )
                if self.phase == "running" and now - last_save > 10:
                    self.save()
                    last_save = now
        except (OSError, subprocess.SubprocessError, KeyError, TypeError, ValueError):
            self.fail(
                "无法启动或更新采集，请检查 Npcap、程序版本、进程数量与抓包权限。"
            )
        finally:
            self.stop.set()
            for child in children:
                child.stdin.close()
            for child in children:
                try:
                    child.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()
            for th in threads:
                if th.is_alive():
                    th.join(timeout=1)
            with self.lock:
                if self.phase in ("starting", "running"):
                    self.phase = "stopped"
                    self.message = ""
                if self.phase == "exited":
                    for member in self.members.values():
                        member["alive"] = False
                self.tcp = []
                if self.traffic.window:
                    self.traffic.window.pending.clear()
            if self.stamp:
                self.save()


class NetworkMonitor:
    def __init__(self, root=ROOT / ".agentguard"):
        self.capture = None
        self.archive = Archive(root)
        self.lock = Lock()

    def status(self):
        with self.lock:
            state = self.capture.view() if self.capture else {"phase": "idle"}
        live = state["phase"] in ("starting", "running")
        return dict(
            targets=[] if live else targets(), requirement=prerequisite(), **state
        )

    def start(self, pid, created=None, follow="0", packets="0", retain="0"):
        with self.lock:
            if self.capture and self.capture.thread.is_alive():
                raise ValueError("请先停止当前监控，再切换进程。")
            if any(v not in ("0", "1") for v in (follow, packets, retain)):
                raise ValueError("监控选项无效。")
            roots = resolve(pid)
            if created is None:
                if len(roots) != 1 or roots[0]["name"].lower() != "claude.exe":
                    raise ValueError("请选择正在运行的 claude.exe 进程。")
            elif created != ",".join(str(t["created"]) for t in roots):
                raise ValueError("目标进程已变化，请重新确认 PID。")
            self.capture = Capture(
                roots,
                follow == "1",
                packets == "1",
                self.archive if retain == "1" else None,
            )
            self.capture.thread.start()
        return {"ok": True}

    def packets(self, session, pid="", flow="", protocol="", saved="0"):
        if saved == "1":
            rows = self.archive.read(session)["frames"]
        else:
            with self.lock:
                c = self.capture
                if not c or c.session != session:
                    return []
                with c.lock:
                    rows = list(c.traffic.window.rows) if c.traffic.window else []
        return sorted(
            (
                r
                for r in rows
                if (not pid or str(r["pid"]) == pid)
                and (not flow or str(r["flow"]) == flow)
                and (not protocol or protocol in (r["protocol"], r.get("app")))
            ),
            key=lambda r: (r["time"], r["id"]),
            reverse=True,
        )[:300]

    def delete(self, session):
        with self.lock:
            if (
                self.capture
                and self.capture.session == session
                and self.capture.thread.is_alive()
            ):
                raise ValueError("请先停止本轮采集。")
            self.archive.delete(session)
        return {"ok": True}

    def stop(self):
        with self.lock:
            if self.capture:
                self.capture.stop.set()
                self.capture.thread.join()
        return {"ok": True}
