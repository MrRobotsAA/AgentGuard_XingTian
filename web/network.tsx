import { useState, useEffect, useRef } from "react";
import {
  Activity,
  ArrowDownLeft,
  ArrowUpRight,
  Cable,
  Layers,
  Play,
  Square,
  Info,
  Radio,
  Archive,
  History,
  Trash2,
  ChevronRight,
  ChevronDown,
  GitFork,
  Monitor,
  Search,
  X,
  Pause,
  ListTree,
  Network,
  FileStack,
  Check,
  ArrowUp,
  ArrowDown,
} from "lucide-react";
import { api, errorText, Notice, useResource } from "./common";
import "./network.css";

type Target = { pid: number; name: string; created: number };
type Member = Target & {
  trend?: Point[];
  packetCount?: number;
  parent: number | null;
  alive: boolean;
  sent?: number;
  received?: number;
  count?: number;
  packets?: number;
};
type Row = {
  flow?: number;
  pid: number;
  local: string;
  port: number;
  remote: string;
  remotePort: number;
  protocol: string;
  state: string;
  sent?: number;
  received?: number;
  historic?: boolean;
  at?: string;
  domain?: string;
  app?: string;
  info?: string;
  packets?: number;
};
type Packet = {
  id: number;
  flow: number;
  pid: number;
  time: number;
  src: string;
  sp: number;
  dst: string;
  dp: number;
  size: number;
  flags: string;
  protocol: string;
  app?: string;
  domain?: string;
  info?: string;
  direction: string;
};
type Point = [number, number, number];
const phases = {
  idle: "未启动",
  starting: "正在连接",
  running: "监控中",
  error: "采集异常",
  stopped: "已停止",
  exited: "进程已退出",
  saved: "留存回看",
};
type Session = {
  tcpOnly?: boolean;
  session: string;
  target: Target;
  roots: Target[];
  started: number;
  saved?: number;
  count: number;
  packetCount: number;
  sent: number;
  received: number;
};
type State = Partial<Session> & {
  platform?: string;
  tcpOnly?: boolean;
  tcpFallback?: boolean;
  packetAvailable?: boolean;
  phase: keyof typeof phases;
  targets?: Target[];
  processes?: Member[];
  requirement?: string;
  message?: string;
  interfaces?: string[];
  degraded?: boolean;
  stamp?: number;
  tcp?: Row[] | null;
  trend?: Point[];
  recent?: Row[];
  follow?: boolean;
  retain?: boolean;
  saveError?: string;
  packetMode?: boolean;
  packetReady?: number;
  packetError?: string;
  overflow?: number;
};
const clock = (t?: string | number) => (t ? new Date(t).toTimeString().slice(0, 8) : "—");
const when = (t: number) => new Date(t).toLocaleString("zh-CN", { hour12: false });
const addr = (ip: string, port: number) => (ip.includes(":") ? "[" + ip + "]" : ip) + ":" + port;
function size(n: number) {
  const i = n > 0 ? Math.min(Math.floor(Math.log2(n) / 10), 4) : 0;
  return +(n / 1024 ** i).toFixed(i ? 1 : 0) + " " + ["B", "KiB", "MiB", "GiB", "TiB"][i];
}
function TrafficChart({ points, live, empty }: { points: Point[]; live: boolean; empty: string }) {
  const last = points.at(-1)?.[0] || 0;
  const max = Math.max(1, ...points.map(([, s, r]) => Math.max(s, r)));
  const series = (key: 1 | 2) =>
    points
      .map((p) => 1000 - Math.min(1000, (last - p[0]) / 60) + "," + (150 - (p[key] / max) * 144))
      .join(" ");
  return (
    <section className="dashPanel netChart">
      <header>
        <h2>
          <Activity size={18} />
          传输速率
        </h2>
        <small>
          <i />
          接收
          <i />
          发送
        </small>
      </header>
      <div className="netPlot">
        <div className="netAxis">
          <span>{max > 1 ? size(max) + "/s" : "B/s"}</span>
          <span>0</span>
        </div>
        <div className="netGraph">
          <svg
            viewBox="0 0 1000 150"
            preserveAspectRatio="none"
            role="img"
            aria-label="近 60 秒接收和发送速率"
          >
            {[1, 2].map((k) => (
              <g key={k}>
                <defs>
                  <linearGradient id={"flow" + k} x1="0" x2="0" y1="0" y2="1">
                    <stop offset="0%" stopColor="currentColor" stopOpacity=".18" />
                    <stop offset="100%" stopColor="currentColor" stopOpacity=".015" />
                  </linearGradient>
                </defs>
                {points.length > 1 && (
                  <>
                    <polygon
                      points={
                        1000 -
                        Math.min(1000, (last - points[0][0]) / 60) +
                        ",150 " +
                        series(k as 1 | 2) +
                        " 1000,150"
                      }
                      fill={"url(#flow" + k + ")"}
                    />
                    <polyline
                      points={series(k as 1 | 2)}
                      stroke="currentColor"
                      fill="none"
                      strokeWidth="2"
                      strokeLinejoin="round"
                      vectorEffect="non-scaling-stroke"
                    />
                  </>
                )}
              </g>
            ))}
          </svg>
          {empty && <span className="netEmpty">{empty}</span>}
          <div className="netTicks">
            <span>60 秒前</span>
            <span>45 秒前</span>
            <span>30 秒前</span>
            <span>15 秒前</span>
            <span>{live ? "现在" : "末次采样"}</span>
          </div>
        </div>
      </div>
    </section>
  );
}

function Setup({ data, reload }: { data: State; reload: () => void }) {
  const [input, setInput] = useState("");
  const [pid, setPid] = useState("");
  const [follow, followSet] = useState(true);
  const [packets, packetSet] = useState(false);
  const [retain, retainSet] = useState(false);
  const [busy, wait] = useState(false);
  const [problem, warn] = useState("");
  useEffect(() => {
    const timer = setTimeout(() => setPid(input.trim()), 260);
    return () => clearTimeout(timer);
  }, [input]);
  const lookup = useResource<Target[]>(pid ? "network/resolve" : "", { pid }, 0, {
    interval: pid ? 5000 : 0,
  });
  const matched = pid === input.trim() ? lookup.data : undefined;
  function change(v: string) {
    setInput(v);
    warn("");
  }
  async function start() {
    if (!matched?.length) return;
    wait(true);
    warn("");
    try {
      await api("network/start", {
        pid: matched.map((t) => t.pid).join(","),
        created: matched.map((t) => t.created).join(","),
        follow: follow ? "1" : "0",
        packets: packets && data.packetAvailable !== false ? "1" : "0",
        retain: retain ? "1" : "0",
      });
      reload();
    } catch (e) {
      warn(errorText(e));
    } finally {
      wait(false);
    }
  }
  const options = [
    {
      label: "跟踪子进程",
      detail: "自动纳入新发现的后代进程",
      on: follow,
      set: followSet,
      icon: GitFork,
    },
    {
      label: "采集数据包摘要",
      detail:
        data.packetAvailable === false ? "需配置 RustNet 与 dumpcap 权限" : "显示四元组、包长及协议字段",
      disabled: data.packetAvailable === false,
      on: packets && data.packetAvailable !== false,
      set: packetSet,
      icon: Layers,
    },
    {
      label: "本地留存",
      detail: "最近 10 轮，每轮最多 2,000 条包摘要",
      on: retain,
      set: retainSet,
      icon: Archive,
    },
  ];
  const pids = input
    .trim()
    .split(/[,\s，]+/)
    .filter(Boolean);
  const error = data.requirement || problem || (input.trim() === pid ? lookup.error : "");
  return (
    <section className="dashPanel netSetup">
      <header>
        <h2>
          <Monitor size={18} />
          监控目标
        </h2>
        <small>{data.platform || "Windows"} · 最多 16 个 PID</small>
      </header>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          void start();
        }}
      >
        <div className="pidField">
          <span>PID</span>
          <input
            aria-label="手动 PID"
            value={input}
            autoComplete="off"
            maxLength={190}
            placeholder="输入进程号，多个用逗号或空格分隔"
            onChange={(e) => change(e.target.value)}
          />
          {input && (
            <button aria-label="清空 PID" type="button" onClick={() => change("")}>
              <X size={15} />
            </button>
          )}
        </div>
        <button
          className="netStart"
          type="submit"
          disabled={busy || !!data.requirement || !!lookup.error || !matched?.length}
        >
          <Play size={15} />
          {busy ? "正在启动…" : "开始监控"}
        </button>
      </form>
      <div className="netQuick">
        {input.trim()
          ? matched?.map((t) => (
              <span key={t.pid}>
                <Check size={13} />
                {t.name} · {t.pid} · {clock(t.created)} 启动
              </span>
            )) ||
            (!error && "正在核对进程…")
          : data.platform === "Linux"
            ? "可用 ps -u $USER -o pid,comm 查看当前用户的进程号。"
            : "任务管理器 → 详细信息，可查看进程 PID。"}
      </div>
      {!!data.targets?.length && (
        <div className="netQuick">
          快速选择
          {data.targets.map((t) => (
            <button
              key={t.pid}
              aria-pressed={pids.includes(String(t.pid))}
              onClick={() =>
                change(
                  (pids.includes(String(t.pid))
                    ? pids.filter((v) => v !== String(t.pid))
                    : [...pids, String(t.pid)]
                  ).join(", "),
                )
              }
            >
              {t.name} · {t.pid}
            </button>
          ))}
        </div>
      )}
      {error && (
        <p role="alert" className="netWarning">
          {error}
        </p>
      )}
      {data.tcpFallback && !error && (
        <p className="netHelp">
          <Info size={15} />
          当前仅监控 TCP 连接和进程树。启用 RustNet 采集权限后可查看收发量和协议明细。
        </p>
      )}
      <div className="netOptions">
        {options.map(({ label, detail, on, set, icon: Icon, disabled }) => (
          <button
            key={label}
            role="switch"
            disabled={disabled}
            aria-label={label}
            aria-checked={on}
            onClick={() => set(!on)}
          >
            <Icon size={19} />
            <span>
              <b>{label}</b>
              <small>{detail}</small>
            </span>
            <i />
          </button>
        ))}
      </div>
      <p className="netHelp">
        <Info size={15} />
        {retain
          ? "将进程、连接和已启用的包摘要写入本机，可在「留存记录」中回看或删除。"
          : "仅在内存中保留本轮摘要，下一次开始或关闭服务后清空。"}
        不保存原始包或解密 HTTPS。
      </p>
    </section>
  );
}

function RecordList({
  choose,
  close,
  active,
}: {
  choose: (id: string) => void;
  close: () => void;
  active?: string;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [revision, bump] = useState(0);
  const list = useResource<Session[]>("network/history", {}, revision);
  const [confirm, mark] = useState("");
  const [error, warn] = useState("");
  useEffect(() => {
    dialog.current?.showModal();
  }, []);
  async function remove(id: string) {
    try {
      await api("network/delete", { session: id });
      mark("");
      bump((n) => n + 1);
    } catch (e) {
      warn(errorText(e));
    }
  }
  return (
    <dialog ref={dialog} className="netHistory" onCancel={close} aria-label="留存记录">
      <header>
        <h2>留存记录</h2>
        <button onClick={close} aria-label="关闭">
          <X size={18} />
        </button>
      </header>
      <p>仅在本机保存最近 10 轮的摘要。每轮保留最近 2,000 条已归属的数据包记录。</p>
      {(error || list.error) && <p className="netWarning">{error || list.error}</p>}
      {list.busy ? (
        "读取中…"
      ) : !list.data?.length ? (
        <div className="netNoRows">暂无留存。开始前打开「本地留存」即可在此回看。</div>
      ) : (
        list.data.map((t) => (
          <div key={t.session} className="netSaved">
            <button disabled={t.session === active} onClick={() => choose(t.session)}>
              <b>
                {when(t.started)} · {t.target.name}{" "}
                {t.roots.length > 1 ? "等 " + t.roots.length + " 个目标" : ""}
              </b>
              <small>
                {t.session === active ? "采集中 · " : ""}
                {t.count} 条连接 ·{" "}
                {t.tcpOnly ? "系统 TCP" : size(t.sent + t.received) + " · " + t.packetCount + " 个包"}
              </small>
            </button>
            {confirm === t.session ? (
              <>
                <button className="netDelete" onClick={() => remove(t.session)}>
                  确认删除
                </button>
                <button onClick={() => mark("")}>取消</button>
              </>
            ) : (
              <button aria-label="删除记录" disabled={t.session === active} onClick={() => mark(t.session)}>
                <Trash2 size={17} />
              </button>
            )}
          </div>
        ))
      )}
    </dialog>
  );
}

function ProcessList({
  items,
  tcpOnly,
  selected,
  pick,
  live,
}: {
  items: Member[];
  tcpOnly?: boolean;
  selected: number;
  pick: (id: number) => void;
  live: boolean;
}) {
  const [fold, setFold] = useState<number[]>([]);
  const branch = (parent: number | null, depth: number): React.ReactNode =>
    items
      .filter((m) => m.parent === parent)
      .map((m) => {
        const children = items.some((t) => t.parent === m.pid);
        const closed = fold.includes(m.pid);
        return (
          <div key={m.pid}>
            <div
              className={"netBranch " + (selected === m.pid ? "chosen" : "")}
              style={{ paddingLeft: Math.min(depth, 4) * 12 + 5 }}
            >
              {children ? (
                <button
                  className="netFold"
                  aria-label={closed ? "展开子进程" : "折叠子进程"}
                  aria-expanded={!closed}
                  onClick={() => setFold(closed ? fold.filter((i) => i !== m.pid) : [...fold, m.pid])}
                >
                  {closed ? <ChevronRight size={14} /> : <ChevronDown size={14} />}
                </button>
              ) : (
                <span className="netFold">{depth ? <GitFork size={13} /> : <Monitor size={13} />}</span>
              )}
              <button
                className="netProc"
                title={m.name + " · " + when(m.created) + (m.parent ? " · 父进程 " + m.parent : "")}
                aria-pressed={selected === m.pid}
                onClick={() => pick(m.pid)}
              >
                <span>
                  <b>{m.name}</b>
                  <em>{m.pid}</em>
                </span>
                <small>
                  {!m.alive ? "已退出 · " : live ? "" : ""}
                  {m.count || 0} 连接{" "}
                  {!tcpOnly && (
                    <>
                      · <ArrowDown size={11} />
                      {size(m.received || 0)} <ArrowUp size={11} />
                      {size(m.sent || 0)}
                    </>
                  )}
                </small>
              </button>
            </div>
            {children && !closed && branch(m.pid, depth + 1)}
          </div>
        );
      });
  return (
    <section className="dashPanel netTree">
      <header>
        <h2>
          <ListTree size={17} />
          进程树 <span>{items.length}</span>
        </h2>
      </header>
      <button className="netAll" aria-pressed={!selected} onClick={() => pick(0)}>
        全部进程 <span>{live ? items.filter((m) => m.alive).length + " 运行中" : "本轮"}</span>
      </button>
      <div className="netBranches">{branch(null, 0)}</div>
    </section>
  );
}

function PacketPanel({
  data,
  pid,
  flow,
  clear,
  live,
}: {
  data: State;
  pid: number;
  flow?: Row;
  clear: () => void;
  live: boolean;
}) {
  const [protocol, filter] = useState("");
  const [frozen, freeze] = useState<Packet[]>();
  const [expanded, expand] = useState(true);
  const [query, search] = useState("");
  const viewport = useRef<HTMLDivElement>(null);
  const params = {
    session: data.session!,
    pid: pid ? String(pid) : "",
    flow: flow ? String(flow.flow) : "",
    protocol,
    saved: data.phase === "saved" ? "1" : "0",
  };
  const res = useResource<Packet[]>(expanded ? "network/packets" : "", params, 0, {
    interval: live && !frozen ? 1000 : 0,
  });
  const shown = (frozen || res.data || []).filter((p) =>
    [p.domain, p.info, p.src, p.dst, p.flags, p.pid]
      .join(" ")
      .toLowerCase()
      .includes(query.trim().toLowerCase()),
  );
  useEffect(() => {
    if (!frozen && viewport.current) viewport.current.scrollTop = 0;
  }, [res.data, frozen]);
  return (
    <section className="dashPanel netFeed">
      <header>
        <h2>
          <button aria-label={expanded ? "折叠数据包" : "展开数据包"} onClick={() => expand(!expanded)}>
            {expanded ? <ChevronDown size={17} /> : <ChevronRight size={17} />}
            滚动数据包
          </button>{" "}
          <span>{expanded ? shown.length : "已折叠"}</span>
        </h2>
        {expanded && (
          <div className="netFilters">
            <label>
              <Search size={13} />
              <input
                aria-label="筛选数据包"
                placeholder="域名、地址或请求"
                value={query}
                onChange={(e) => search(e.target.value)}
              />
            </label>
            <select
              aria-label="协议筛选"
              value={protocol}
              onChange={(e) => {
                freeze(undefined);
                filter(e.target.value);
              }}
            >
              <option value="">全部协议</option>
              {["DNS", "TLS", "HTTP", "TCP", "UDP"].map((p) => (
                <option value={p} key={p}>
                  {p === "TLS" ? "TLS / HTTPS" : p}
                </option>
              ))}
            </select>
            {live && (
              <button className="netPause" onClick={() => freeze(frozen ? undefined : res.data || [])}>
                {frozen ? <Play size={13} /> : <Pause size={13} />}
                {frozen ? "恢复滚动" : "暂停滚动"}
              </button>
            )}
          </div>
        )}
      </header>
      {expanded && (
        <>
          <div className="netScope">
            {flow ? (
              <button onClick={clear}>
                连接 #{flow.flow} · {addr(flow.remote, flow.remotePort)} <X size={13} />
              </button>
            ) : (
              <span>{pid ? "PID " + pid : "全部进程"}</span>
            )}
            <small>
              {frozen ? "已暂停显示，后台继续采集" : "最新在上"} · 最多 300 条 · TLS 仅展示可见 SNI
            </small>
          </div>
          <div
            className="netScroll"
            ref={viewport}
            onScroll={(e) => {
              if (live && !frozen && e.currentTarget.scrollTop > 32 && res.data) freeze(res.data);
            }}
          >
            <table>
              <thead>
                <tr>
                  {["时间", "PID / 连接", "源地址", "目的地址", "协议", "包长", "协议摘要"].map((label) => (
                    <th key={label}>{label}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {shown.map((p) => (
                  <tr key={p.id}>
                    <td>
                      <time>
                        {clock(p.time)}.{String(p.time % 1000).padStart(3, "0")}
                      </time>
                    </td>
                    <td data-label="PID / 连接">
                      {p.pid} · #{p.flow} {p.direction}
                    </td>
                    <td data-label="源地址">
                      <code>{addr(p.src, p.sp)}</code>
                    </td>
                    <td data-label="目的地址">
                      <code>{addr(p.dst, p.dp)}</code>
                    </td>
                    <td data-label="协议">
                      <b className="netProto" data-kind={p.app}>
                        {p.app || p.protocol}
                      </b>
                    </td>
                    <td data-label="包长">{p.size} B</td>
                    <td data-label="协议摘要">
                      <b>{p.domain}</b> {p.info} <small>{p.flags}</small>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            {!shown.length && (
              <div className="netNoRows">
                {res.error ||
                  (res.busy
                    ? "正在读取数据包…"
                    : query || protocol
                      ? "没有匹配的包摘要"
                      : data.packetError ||
                        (live ? "等待匹配所选进程的 TCP / UDP 数据包…" : "没有符合条件的数据包摘要"))}
              </div>
            )}
          </div>
          {res.error && shown.length > 0 && <div className="netWarning">{res.error}</div>}
        </>
      )}
    </section>
  );
}
function Explorer({
  data,
  live,
  selected,
  pick,
}: {
  data: State;
  live: boolean;
  selected: number;
  pick: (pid: number) => void;
}) {
  const [flow, selectFlow] = useState<Row>();
  const [win, windows] = useState(false);
  const [query, search] = useState("");
  const items = data.processes || [];
  const showWin = win && live;
  const rows = (showWin ? data.tcp || [] : data.recent || []).filter(
    (r) =>
      (!selected || r.pid === selected) &&
      [r.pid, r.local, r.port, r.remote, r.remotePort, r.domain, r.protocol, r.app, r.info]
        .join(" ")
        .toLowerCase()
        .includes(query.trim().toLowerCase()),
  );
  const member = items.find((p) => p.pid === selected);
  function change(id: number) {
    pick(id);
    selectFlow(undefined);
    search("");
  }
  return (
    <>
      <div className="netExplorer">
        <ProcessList items={items} selected={selected} pick={change} live={live} tcpOnly={data.tcpOnly} />
        <section className="dashPanel netTable">
          <header>
            <h2>
              连接明细 <span>{rows.length}</span>
            </h2>
            {live && (
              <div className="segment">
                {[data.tcpOnly ? "TCP 记录" : "RustNet 记录", (data.platform || "Windows") + " TCP"].map(
                  (label, i) => (
                    <button
                      key={label}
                      aria-pressed={showWin === !!i}
                      onClick={() => {
                        windows(!!i);
                        selectFlow(undefined);
                        search("");
                      }}
                    >
                      {label}
                    </button>
                  ),
                )}
              </div>
            )}
          </header>
          <div className="netFlowBar">
            <small>
              {member
                ? member.name +
                  " · PID " +
                  member.pid +
                  (data.tcpOnly ? "" : " · " + (member.packets || 0) + " 个包")
                : "全部进程"}
              {!showWin && data.packetMode ? " · 点击连接查看数据包" : ""}
            </small>
            <div className="netFilters">
              <label>
                <Search size={13} />
                <input
                  aria-label="搜索连接"
                  placeholder="域名、IP 或端口"
                  value={query}
                  onChange={(e) => search(e.target.value)}
                />
              </label>
            </div>
          </div>
          <div className="netScroll">
            <table>
              <thead>
                <tr>
                  <th>远端 / 域名</th>
                  <th>PID</th>
                  <th>本地地址</th>
                  <th>协议 / 状态</th>
                  {!showWin && !data.tcpOnly && (
                    <>
                      <th>接收 / 发送</th>
                      <th>包数 / 活动</th>
                    </>
                  )}
                </tr>
              </thead>
              <tbody>
                {rows.map((r, i) => {
                  const enable = data.packetMode && !showWin;
                  const chosen = enable && flow?.flow === r.flow;
                  function focus() {
                    if (enable) {
                      selectFlow(chosen ? undefined : r);
                      if (!chosen)
                        requestAnimationFrame(() =>
                          document.querySelector(".netFeed")?.scrollIntoView({ block: "nearest" }),
                        );
                    }
                  }
                  return (
                    <tr
                      key={r.flow || i}
                      className={enable ? (chosen ? "chosen" : "canPick") : ""}
                      onClick={focus}
                    >
                      <td>
                        {enable ? (
                          <button
                            onClick={(e) => {
                              e.stopPropagation();
                              focus();
                            }}
                            aria-pressed={!!chosen}
                            title="按连接查看数据包"
                          >
                            <code>{addr(r.remote, r.remotePort)}</code> <ChevronRight size={13} />
                          </button>
                        ) : (
                          <code>{addr(r.remote, r.remotePort)}</code>
                        )}
                        {r.domain && <div className="netHost">{r.domain}</div>}
                        {r.info && <small>{r.info}</small>}
                      </td>
                      <td data-label="PID">
                        {r.pid}
                        <small>{r.flow ? "#" + r.flow : ""}</small>
                      </td>
                      <td data-label="本地地址">
                        <code>{addr(r.local, r.port)}</code>
                      </td>
                      <td data-label="协议 / 状态">
                        {r.protocol}
                        {r.app && r.app !== r.protocol ? " · " + r.app : ""}
                        <small>{r.historic ? "历史" : r.state}</small>
                      </td>
                      {!showWin && !data.tcpOnly && (
                        <>
                          <td data-label="接收 / 发送">
                            {size(r.received || 0)}
                            <small>{size(r.sent || 0)}</small>
                          </td>
                          <td data-label="包数 / 活动">
                            {r.packets}
                            <small>{clock(r.at)}</small>
                          </td>
                        </>
                      )}
                    </tr>
                  );
                })}
              </tbody>
            </table>
            {!rows.length && (
              <div className="netNoRows">
                {query
                  ? "没有匹配的连接"
                  : showWin
                    ? data.tcp === null
                      ? "无法读取系统连接"
                      : "当前没有带远端地址的 TCP 连接"
                    : live
                      ? "等待此范围内的网络连接…"
                      : "此范围内暂无连接"}
              </div>
            )}
          </div>
          <small>
            {showWin
              ? (data.platform || "Windows") + " 当前连接，包括空闲连接，不参与流量统计。"
              : data.tcpOnly
                ? "按进程和地址端口去重，最多显示最近 1,024 条。已消失的连接标记为历史。"
                : "按最近活动排序，显示末次状态。收发量由 RustNet 统计。"}
          </small>
        </section>
      </div>
      {data.packetMode && (
        <PacketPanel
          key={selected + "-" + flow?.flow + "-" + live}
          pid={selected}
          flow={flow}
          data={data}
          live={live}
          clear={() => selectFlow(undefined)}
        />
      )}
    </>
  );
}

function Results({ data: all, live }: { data: State; live: boolean }) {
  const [selected, pick] = useState(0);
  const member = all.processes?.find((p) => p.pid === selected);
  const data: State = member
    ? {
        ...all,
        trend: member.trend || [],
        sent: member.sent || 0,
        received: member.received || 0,
        count: member.count || 0,
        packetCount: member.packetCount || 0,
        tcp: all.tcp?.filter((c) => c.pid === selected) ?? null,
      }
    : all;
  const points = data.trend || [];
  const rate = live ? points.at(-1) : null;
  const stats = [
    {
      label: "接收速率",
      icon: ArrowDownLeft,
      value: rate ? size(rate[2]) + "/s" : "—",
      note: data.tcpOnly ? "未采集流量" : "累计 " + size(data.received || 0),
      total: data.received,
    },
    {
      label: "发送速率",
      icon: ArrowUpRight,
      value: rate ? size(rate[1]) + "/s" : "—",
      note: data.tcpOnly ? "未采集流量" : "累计 " + size(data.sent || 0),
      total: data.sent,
    },
    {
      label: "连接数",
      icon: Cable,
      value: data.count || 0,
      note:
        live && data.tcp
          ? data.tcp.filter((t) => t.state === "ESTABLISHED").length + " 已建立 TCP"
          : "本轮累计",
    },
    {
      label: "数据包摘要",
      icon: Layers,
      value: data.packetMode ? data.packetCount?.toLocaleString() : "未开启",
      note: data.packetMode
        ? data.platform === "Linux"
          ? "已关联 · dumpcap"
          : "已关联 · Npcap"
        : "仅连接统计",
    },
  ];
  return (
    <>
      <section className="dashPanel netSummary">
        <header>
          <div>
            <Radio size={17} />
            <b>{data.tcpOnly ? "系统 TCP" : "RustNet"}</b>
            <span>
              {member
                ? member.name + " · PID " + member.pid + " 本进程"
                : data.roots?.length + " 个目标 · " + (data.follow ? "包含子进程" : "仅指定 PID")}{" "}
              · {data.retain ? "本地留存" : "仅内存"}
            </span>
          </div>
          <small>
            {data.phase === "saved" ? when(data.started!) : clock(data.started) + " 开始"} · 快照{" "}
            {clock(data.stamp)}
          </small>
        </header>
        <div className="netStats">
          {stats.map(({ icon: Icon, label, value, note, total }) => (
            <div key={label}>
              <span>
                <Icon size={16} />
                {label}
              </span>
              <strong>{value}</strong>
              <small title={total != null ? total + " B" : undefined}>{note}</small>
            </div>
          ))}
        </div>
        {!data.tcpOnly && (
          <TrafficChart
            points={points}
            live={live}
            empty={
              !data.count
                ? live
                  ? "已监听，等待目标进程产生流量"
                  : data.phase === "starting"
                    ? "正在启动 RustNet…"
                    : "本轮暂无流量"
                : ""
            }
          />
        )}
      </section>
      <Explorer data={all} live={live} selected={selected} pick={pick} />
      <div className="netNotes">
        <Info size={15} />
        <div>
          {data.interfaces?.length ? (
            <p>
              采集接口　{data.interfaces.join(" · ")}
              {data.degraded ? "　进程归属能力受限，可能漏记短连接。" : ""}
            </p>
          ) : null}
          <p>
            仅统计匹配进程的连接。
            {data.tcpOnly
              ? "系统连接表可能遗漏短连接。"
              : data.packetMode
                ? "包摘要按连接匹配，可能延迟或缺失。"
                : "开始前可选择采集单个包的摘要。"}
            未解密 HTTPS。{live ? "关闭网页后仍在采集。" : ""}
          </p>
        </div>
      </div>
    </>
  );
}

export function NetworkPage({ tick }: { tick: number }) {
  const [refresh, bump] = useState(0);
  const [pending, setPending] = useState(false);
  const [problem, warn] = useState("");
  const [history, openHistory] = useState(false);
  const [saved, replay] = useState("");
  const now = useResource<State>("network/status", {}, tick + refresh, {
    interval: 1000,
  });
  const old = useResource<State>(saved ? "network/replay" : "", { session: saved }, tick);
  const { data, error, busy } = saved ? old : now;
  const active = now.data?.phase === "running" || now.data?.phase === "starting";
  const live = !saved && !error && data?.phase === "running";
  function select(id: string) {
    replay(id);
    openHistory(false);
    warn("");
  }
  async function stop() {
    setPending(true);
    warn("");
    try {
      await api("network/stop");
      bump((x) => x + 1);
    } catch (e) {
      warn(errorText(e));
    } finally {
      setPending(false);
    }
  }
  const warnings = [
    error,
    problem,
    data?.message,
    data?.packetError,
    data?.saveError,
    data?.overflow ? "待关联缓冲已满，部分包摘要可能遗漏。" : "",
  ].filter(Boolean);
  return (
    <main className="overview net">
      <div className="dash">
        <div className="dashToolbar">
          <div className="dashTitle">
            <h1>网络监控</h1>
            <span className={"netState " + (error ? "error" : data?.phase)} role="status">
              <i />
              {error ? "读取失败" : data ? phases[data.phase] : "加载中"}
            </span>
          </div>
          <div className="netControls">
            {saved ? (
              <button onClick={() => select("")}>
                <Radio size={16} />
                {active ? "返回实时监控" : "返回监控"}
              </button>
            ) : (
              <button onClick={() => openHistory(true)}>
                <History size={16} />
                留存记录
              </button>
            )}
            {active && !saved && (
              <button className="netStop" onClick={stop} disabled={pending}>
                <Square size={14} />
                {pending ? "停止中…" : "停止监控"}
              </button>
            )}
          </div>
        </div>
        {warnings.map((w, i) => (
          <div className="netWarning" role="alert" key={i}>
            <Info size={16} />
            {w}
          </div>
        ))}
        {!data ? (
          <Notice busy={busy} error={error} />
        ) : (
          <>
            {!active && !saved && <Setup data={data} reload={() => bump((x) => x + 1)} />}
            {data.session ? (
              <Results key={data.session + saved} data={data} live={live} />
            ) : (
              <section className="netGuide">
                <div>
                  <ListTree size={21} />
                  <h3>进程树</h3>
                  <p>按目标和子进程查看收发量</p>
                </div>
                <ChevronRight />
                <div>
                  <Network size={21} />
                  <h3>连接明细</h3>
                  <p>查看本地与远端地址、协议和状态</p>
                </div>
                <ChevronRight />
                <div>
                  <FileStack size={21} />
                  <h3>滚动数据包</h3>
                  <p>按连接查看 DNS、TLS 和 HTTP 摘要</p>
                </div>
              </section>
            )}
          </>
        )}
        {history && (
          <RecordList
            choose={select}
            close={() => openHistory(false)}
            active={active ? now.data?.session : undefined}
          />
        )}
      </div>
    </main>
  );
}
