import { useState } from "react";
import {
  ArrowLeft,
  ArrowUpRight,
  BrainCircuit,
  FileDown,
  FileSearch,
  Files,
  Fingerprint,
  LoaderCircle,
  Network,
  ScanLine,
  TriangleAlert,
} from "lucide-react";
import { api, date, time, errorText, useResource, type App, type Meta } from "./common";
import "./review.css";

type Options = {
  pi: { installed: boolean; configured: boolean; model: string };
  archive: { started: number; session: string; target: { name: string; pid: number } }[];
  directory: boolean;
};
type Evidence = {
  kind: "log" | "package" | "network";
  id: string;
  text: string;
  time: string;
  entry?: number;
  file?: string;
  sha256?: string;
  issues?: string[];
  hit?: { path: string; sha256?: string; rule: string; group?: string; source: string };
  capture?: string;
  flow?: string;
  packet?: number;
  remote?: string;
  port?: number;
  sent?: number;
  received?: number;
};
type Result = {
  agent: string;
  app: string;
  session: string;
  sessionId: string;
  created: string;
  evidence: Evidence[];
  findings: { id: string; level: string; title: string; refs: string[]; detail: string; advice: string }[];
  coverage: { logs: number; captures: number; flows: number; packages: number; linked: number };
  pi: {
    state: string;
    model?: string;
    error?: string;
    tools?: string[];
    priorities?: { id: string; action: string }[];
  };
  gaps: string[];
};
type Open = (app: string, id: string, entry: number) => void;
function save(report: Result) {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([JSON.stringify(report, null, 2)], { type: "application/json" }));
  a.download = "AgentGuard-" + report.session + ".json";
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}
function RecordView({ item, jump }: { item: Evidence; jump: (entry: number) => void }) {
  const { hit } = item;
  return (
    <div className="rvRecord">
      <code>{item.id}</code>
      <div>
        <strong>{item.text}</strong>
        {item.time && <small>{new Date(item.time).toLocaleString("zh-CN", { hour12: false })}</small>}
        {item.file && (
          <p>
            {item.file} · 制品 SHA-256 <code>{item.sha256}</code>
          </p>
        )}
        {hit && (
          <p>
            {hit.source === "structure" ? "结构检查" : "YARA"} · {hit.group} {hit.rule} · {hit.path}
            {hit.sha256 && (
              <>
                <br />
                成员 SHA-256 <code>{hit.sha256}</code>
              </>
            )}
          </p>
        )}
        {item.issues?.length ? <p>{item.issues.join(" · ")}</p> : null}
        {item.capture && (
          <p>
            远端 {item.remote} · 端口 {item.port} · 发送 {item.sent ?? "未知"} B · 接收{" "}
            {item.received ?? "未知"} B<br />
            采集 {item.capture} · 连接 {item.flow} {item.packet ? "· 包 #" + item.packet : "· 连接快照"}
          </p>
        )}
        {item.entry !== undefined && (
          <button type="button" onClick={() => jump(item.entry!)}>
            定位会话记录 <ArrowUpRight size={13} />
          </button>
        )}
      </div>
    </div>
  );
}

function Results({ result: r, open }: { result: Result; open: Open }) {
  const { coverage: c, pi } = r;
  const ranked = pi.priorities || [];
  const rank = (id: string) => ranked.findIndex((x) => x.id === id);
  const priority = (f: Result["findings"][number]) =>
    rank(f.id) >= 0 ? rank(f.id) : f.level === "high" ? 4 : 5;
  const rows = [...r.findings].sort((a, b) => priority(a) - priority(b));
  const record = (item: Evidence) => (
    <RecordView key={item.id} item={item} jump={(entry) => open(r.app, r.session, entry)} />
  );
  const index = new Map(r.evidence.map((e) => [e.id, e]));
  return (
    <>
      <div className="rvBar">
        <h2>{rows.length} 条待核查线索</h2>
        <button className="rvExport" onClick={() => save(r)}>
          <FileDown size={16} />
          导出证据 JSON
        </button>
      </div>
      <div className="rvStats">
        <span>
          <Files />
          工具事件 <b>{c.logs}</b>
        </span>
        <span>
          <Network />
          关联连接 <b>{c.flows}</b>
          <small>{c.captures} 次采集</small>
        </span>
        <span>
          <ScanLine />
          关联制品 <b>{c.linked}</b>
          <small>共 {c.packages} 个</small>
        </span>
      </div>
      <section className="rvPanel rvSummary">
        <h3>
          <BrainCircuit size={18} />
          {pi.state === "verified" ? "Pi 已复核 · " + pi.model + " · 引用校验通过" : "本地检测结果"}
        </h3>
        {pi.tools && <p>{pi.tools.join(" → ")}</p>}
        {pi.error && <p role="alert">{pi.error}</p>}
        {r.gaps.length > 0 && (
          <ul>
            {r.gaps.map((g, i) => (
              <li key={i}>{g}</li>
            ))}
          </ul>
        )}
        {!rows.length && <p>在当前证据范围内未匹配异常规则，无法据此排除其他风险。</p>}
      </section>
      {rows.map((f, i) => {
        const pos = rank(f.id);
        return (
          <article key={f.id} className="rvPanel rvFinding">
            <h3>
              <span className={f.level === "high" ? "rvHigh" : "rvCheck"}>
                {f.level === "high" ? "优先核查" : "待核查"}
              </span>
              {f.title}
              {pos >= 0 && <em>Pi 推荐 #{pos + 1}</em>}
            </h3>
            <p>{f.detail}</p>
            <p>{f.advice}</p>
            {pos >= 0 && <p className="rvNext">Pi 建议 · {ranked[pos].action}</p>}
            <details open={i === 0}>
              <summary>查看证据 · {f.refs.join(" / ")}</summary>
              {f.refs.map((id) => record(index.get(id)!))}
            </details>
          </article>
        );
      })}
      <details className="rvPanel">
        <summary>全部证据索引 · {r.evidence.length} 条</summary>
        {r.evidence.map(record)}
      </details>
    </>
  );
}

export function Review({
  apps,
  initial,
  tick,
  open,
  back,
}: {
  apps: App[];
  initial: string;
  tick: number;
  open: Open;
  back: () => void;
}) {
  const options = useResource<Options>("review/options", {}, tick);
  const [app, choose] = useState(
    initial ||
      apps.find((a) => a.id === "claude" && a.hasSessions)?.id ||
      apps.find((a) => a.hasSessions)?.id ||
      apps[0].id,
  );
  const list = useResource<{ items: Meta[]; warnings: string[] }>("list", { app, q: "" }, tick);
  const [selected, pick] = useState(""),
    [scan, setScan] = useState("latest"),
    [traffic, setTraffic] = useState("auto"),
    [pi, usePi] = useState(false);
  const [busy, setBusy] = useState(false),
    [error, setError] = useState(""),
    [result, setResult] = useState<Result>();
  const id = selected || list.data?.items[0]?.id || "";
  const session = list.data?.items.find((s) => s.id === id);
  const opt = options.data,
    ready = opt?.pi.installed && opt.pi.configured;
  const problem = error || list.error || options.error;
  async function run() {
    setBusy(true);
    setError("");
    setResult(undefined);
    pick(id);
    try {
      setResult(await api<Result>("review/run", { app, id, scan, traffic, pi: pi && ready ? "1" : "0" }));
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <main className="rvPage">
      <div className="rvWrap">
        <div className="rvHeading">
          <button onClick={back}>
            <ArrowLeft size={15} />
            安全总览
          </button>
          <h1>Pi 风险研判</h1>
        </div>
        <div className="rvGrid">
          <aside className="rvPanel">
            <h2>
              <FileSearch size={18} />
              检测范围
            </h2>
            <fieldset
              disabled={busy}
              onChange={() => {
                setResult(undefined);
                setError("");
              }}
            >
              <label>
                智能体
                <select
                  value={app}
                  onChange={(e) => {
                    choose(e.target.value);
                    pick("");
                  }}
                >
                  {apps.map((a) => (
                    <option key={a.id} value={a.id}>
                      {a.name}
                    </option>
                  ))}
                </select>
              </label>
              <label>
                会话
                <select value={id} onChange={(e) => pick(e.target.value)}>
                  {!session && <option value={id}>{list.busy ? "正在读取会话…" : "没有可用会话"}</option>}
                  {list.data?.items.map((m) => (
                    <option key={m.id} value={m.id}>
                      {date(m.updated).slice(5)} {time(m.updated)} · {m.title.slice(0, 75)}
                    </option>
                  ))}
                </select>
              </label>
              {session && (
                <small>
                  {session.title.slice(0, 120)}
                  <br />
                  {session.model} · {date(session.updated)} {time(session.updated)}
                </small>
              )}
              <label>
                网络证据
                <select value={traffic} onChange={(e) => setTraffic(e.target.value)}>
                  <option value="auto">当前采集与历史留存</option>
                  {opt?.archive.map((a) => (
                    <option key={a.session} value={a.session}>
                      {new Date(a.started).toLocaleString()} · {a.target.name} ({a.target.pid})
                    </option>
                  ))}
                  <option value="off">不关联流量</option>
                </select>
              </label>
              <label>
                包检测
                <select value={scan} onChange={(e) => setScan(e.target.value)}>
                  <option value="latest">已有扫描报告</option>
                  <option value="rescan" disabled={!opt?.directory}>
                    复扫目录并启用 Pi 专项规则
                  </option>
                  <option value="off">不关联制品</option>
                </select>
              </label>
              <small>
                {scan === "rescan"
                  ? "使用当前规则和专项 YARA，保留原有报告。"
                  : scan === "latest"
                    ? "仅采用规则匹配的近期报告。专项 YARA 需选择复扫目录。"
                    : "本次不检查包内容。"}
              </small>
              <div className="rvOpt">
                <label>
                  <input
                    type="checkbox"
                    disabled={!ready}
                    checked={!!ready && pi}
                    onChange={(e) => usePi(e.target.checked)}
                  />
                  启用 Pi 模型复核
                </label>
                <small>
                  {!opt
                    ? "正在检查 Pi…"
                    : !ready
                      ? "未安装 Pi 依赖或未配置 MiniMax 密钥，可先在本地检测。"
                      : "将匿名信号、编号与计数发送给 " +
                        opt.pi.model +
                        "，可能产生调用费用。原始内容留在服务端。"}
                </small>
              </div>
              <button className="rvRun" disabled={!session || !opt} onClick={run}>
                {busy ? <LoaderCircle size={17} className="spin" /> : <Fingerprint size={17} />}
                {busy ? "正在检测…" : pi && ready ? "开始检测与复核" : "开始本地检测"}
              </button>
            </fieldset>
            {problem && (
              <p role="alert">
                <TriangleAlert size={15} /> {problem}
              </p>
            )}
            {list.data?.warnings.map((w, i) => (
              <small key={i}>{w}</small>
            ))}
          </aside>
          <div className="rvOutput" aria-live="polite">
            {result ? (
              <Results result={result} open={open} />
            ) : (
              <div className="rvPanel rvEmpty">
                {busy ? <LoaderCircle size={31} className="spin" /> : <Fingerprint size={33} />}
                <h2>{busy ? "正在核对所选会话的证据" : "从一次会话开始核查"}</h2>
                <p>
                  {busy
                    ? "复扫与模型复核需要一些时间，请保持当前页面开启。"
                    : "按时间、进程与域名查找相关连接，按摘要或包名和版本比对扫描结果。每条线索都可以回看原始记录。"}
                </p>
                <div>
                  <span>
                    <Files />
                    工具日志
                  </span>
                  <span>
                    <Network />
                    进程流量
                  </span>
                  <span>
                    <ScanLine />
                    YARA 命中
                  </span>
                </div>
              </div>
            )}
          </div>
        </div>
      </div>
    </main>
  );
}
