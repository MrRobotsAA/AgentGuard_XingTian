import { useEffect, useMemo, useRef, useState } from "react";
import {
  AppWindow,
  ArrowDownRight,
  ArrowUpRight,
  ArrowRight,
  Box,
  Boxes,
  BrainCircuit,
  Check,
  ChevronDown,
  ChevronRight,
  ChevronLeft,
  Clock3,
  FileDiff,
  FileScan,
  FolderSearch,
  Globe2,
  LayoutGrid,
  MessagesSquare,
  Network,
  Plus,
  ScanSearch,
  Settings2,
  ShieldBan,
  SlidersHorizontal,
  TriangleAlert,
  Workflow,
  BellRing,
  X,
  Terminal,
  UploadCloud,
  ArrowDownToLine,
  PackagePlus,
  GitBranch,
  PackageOpen,
  Info,
  type LucideIcon,
} from "lucide-react";
import { AppIcon, Notice, Popup, statuses, tagNames, type App } from "./common";
import { Distribution, Trend, number, type Point } from "./charts";
import { ShieldArt } from "./ShieldArt";
import "./overview.css";

type Tool = { id: number; name: string; status: string; time: number; tags: string[]; change: boolean };
type Owner = { app: string; id: string };
type Session = {
  owners: Owner[];
  title: string;
  model: string;
  last: number;
  tools: Tool[];
  questions: number[];
};
type Source = { id: string; available: boolean; partial: boolean };
export type Snapshot = { asOf: number; sources: Source[]; sessions: Session[] };
type RecordItem = { owner: Owner; title: string; model: string; time: number; tool?: Tool };
type Props = {
  apps: App[];
  data?: Snapshot;
  error?: string;
  days: number;
  setDays: (days: number) => void;
  scope: string;
  setScope: (id: string) => void;
  add: () => void;
  scan: () => void;
  review: () => void;
  network: () => void;
  configure: (id?: string) => void;
  open: (app?: string, id?: string, entry?: number) => void;
};
const pad = (v: number) => String(v).padStart(2, "0");
const clock = (time: number) => new Date(time).toTimeString().slice(0, 8);
const monthDay = (d: Date) => pad(d.getMonth() + 1) + "/" + pad(d.getDate());
const categories: Record<string, LucideIcon> = {
  git: GitBranch,
  download: ArrowDownToLine,
  install: PackagePlus,
  extract: PackageOpen,
  publish: UploadCloud,
  change: FileDiff,
};
const reportKinds: Record<string, string> = {
  supply: "供应链活动",
  calls: "工具调用",
  sessions: "活跃会话",
  change: "文件改动",
  error: "失败调用",
  ...tagNames,
};
const timeline = (ts: number, days: number) => {
  const now = new Date(ts);
  const start = new Date(now.getFullYear(), now.getMonth(), now.getDate() - days + 1);
  const dates = Array.from({ length: days === 1 ? 12 : days }, (_, i) => {
    const date = new Date(start);
    if (days === 1) date.setHours(i * 2);
    else date.setDate(start.getDate() + i);
    return date;
  });
  const points: Point[] = dates.map((date, i) => {
    const title = days === 1 ? pad(date.getHours()) + ":00" : monthDay(date);
    return {
      label: days === 7 || i % (days === 30 ? 5 : 2) === 0 || i === dates.length - 1 ? title : "",
      detail: days === 1 ? title + " – " + pad(date.getHours() + 2) + ":00" : title,
      calls: 0,
      supply: 0,
    };
  });
  return { points, dates, start: +start };
};
function summarize(data: Snapshot, days: number, scope: string) {
  const { points, dates, start } = timeline(data.asOf, days);
  const sessions: RecordItem[] = [],
    calls: RecordItem[] = [];
  const counts: Record<string, number> = Object.fromEntries(Object.keys(tagNames).map((k) => [k, 0]));
  let questions = 0;
  const byApp = new Map<string, { count: number; model: string; last: number }>();
  for (const s of data.sessions) {
    if (s.last < start) continue;
    for (const ref of s.owners) {
      const a = byApp.get(ref.app) || { count: 0, model: "", last: 0 };
      a.count += 1;
      if (s.model && a.last < s.last) {
        a.last = s.last;
        a.model = s.model;
      }
      byApp.set(ref.app, a);
    }
    const owner = scope ? s.owners.find((o) => o.app === scope) : s.owners[0];
    if (!owner) continue;
    const base = { owner, title: s.title, model: s.model };
    sessions.push({ ...base, time: s.last });
    questions += s.questions.filter((time) => time >= start).length;
    for (const tool of s.tools) {
      if (tool.time < start) continue;
      const day = dates.findIndex((d) => +d > tool.time);
      const pt = points[day === -1 ? points.length - 1 : day - 1];
      pt.calls++;
      const tag = tool.tags[0];
      if (tag) {
        pt.supply++;
        counts[tag]++;
      }
      calls.push({ ...base, tool, time: tool.time });
    }
  }
  sessions.sort((a, b) => b.time - a.time);
  calls.sort((a, b) => b.time - a.time || b.tool!.id - a.tool!.id);
  const supply = calls.filter((r) => r.tool!.tags.length);
  const change = calls.filter((r) => r.tool!.change);
  const error = calls.filter((r) => r.tool!.status === "error");
  const lists: Record<string, RecordItem[]> = { sessions, calls, supply, change, error };
  for (const k of Object.keys(tagNames)) lists[k] = supply.filter((r) => r.tool!.tags[0] === k);
  return { byApp, questions, counts, points, lists };
}
type Summary = ReturnType<typeof summarize>;
function Metrics({ stats, show }: { stats: Summary; show: (kind: string) => void }) {
  const { questions, lists } = stats;
  const sessionsFor = (kind: string) => new Set(lists[kind].map((r) => r.owner.id)).size;
  const cards: [string, LucideIcon, string][] = [
    ["sessions", MessagesSquare, number(questions) + " 轮对话"],
    ["calls", Terminal, number(lists.error.length) + " 次调用失败"],
    ["supply", Box, "涉及 " + number(sessionsFor("supply")) + " 个会话"],
    ["change", FileDiff, "涉及 " + number(sessionsFor("change")) + " 个会话"],
  ];
  return (
    <div className="statsBanner">
      <ShieldArt />
      <div className="statsGrid">
        {cards.map(([key, Icon, description]) => (
          <button key={key} data-metric={key} onClick={() => show(key)} title={"查看" + reportKinds[key]}>
            <span className="metricLabel">
              <i>
                <Icon />
              </i>
              {reportKinds[key]}
            </span>
            <strong>{number(lists[key].length)}</strong>
            <small>
              {description}
              <ArrowDownRight size={13} />
            </small>
          </button>
        ))}
      </div>
    </div>
  );
}

function Recent({
  items,
  kind,
  choose,
  open,
  apps,
}: {
  items: RecordItem[];
  kind: string;
  choose: (k: string) => void;
  open: Props["open"];
  apps: App[];
}) {
  const [page, go] = useState(0);
  const length = 5;
  const pages = Math.ceil(items.length / length);
  const index = Math.max(0, Math.min(pages - 1, page));
  return (
    <section className="dashPanel recentPanel" id="recent">
      <header>
        <h2>
          {kind === "sessions" ? "最近会话" : "最近活动"}
          <span>{number(items.length)}</span>
        </h2>
        <Popup
          className="dashSelect kindSelect"
          button={
            <>
              {reportKinds[kind]}
              <ChevronDown size={14} />
            </>
          }
        >
          {(close) =>
            Object.entries(reportKinds).map(([key, label]) => (
              <button
                key={key}
                aria-pressed={key === kind}
                onClick={() => {
                  choose(key);
                  close();
                }}
              >
                {label}
                {kind === key && <Check size={15} />}
              </button>
            ))
          }
        </Popup>
      </header>
      {items.length ? (
        <div className="recentRows">
          <div className="recentLine recentHead">
            <span>时间</span>
            <span>应用</span>
            <span>{kind === "sessions" ? "模型" : "活动类型"}</span>
            <span>会话</span>
            <span>{kind === "sessions" ? "操作" : "调用结果"}</span>
          </div>
          {items.slice(index * length, index * length + length).map(({ time, owner, title, model, tool }) => {
            const app = apps.find((a) => a.id === owner.app);
            const tag = tool?.tags[0] || (tool?.change ? "change" : "");
            const Icon = categories[tag] || Terminal;
            return (
              <button
                key={owner.app + owner.id + "-" + tool?.id}
                className="recentLine"
                onClick={() => open(owner.app, owner.id, tool?.id)}
                title={title + (tool ? " · " + tool.name : "")}
              >
                <time>
                  {monthDay(new Date(time))} {clock(time).slice(0, 5)}
                </time>
                <span className="agentName">
                  <AppIcon format={app?.format || "generic"} />
                  <span>{app?.name}</span>
                </span>
                <span className="activityType">
                  {tool ? (
                    <>
                      <i className={"chipIcon " + tag}>
                        <Icon size={14} />
                      </i>
                      <span>{reportKinds[tag] || tool.name}</span>
                    </>
                  ) : (
                    <span>{model || "未记录"}</span>
                  )}
                </span>
                <span className="recordTitle">{title}</span>
                <span className={"resultText " + (tool?.status || "")}>
                  {tool ? (
                    <>
                      <i />
                      {statuses[tool.status]}
                    </>
                  ) : (
                    "打开会话"
                  )}
                </span>
                <ChevronRight size={15} />
              </button>
            );
          })}
          <footer>
            <span>{kind === "sessions" ? "按最近活动时间排序" : "来自会话日志 · 点击记录查看详情"}</span>
            {pages > 1 && (
              <>
                <button aria-label="上一页" disabled={!index} onClick={() => go(index - 1)}>
                  <ChevronLeft />
                </button>
                <span>
                  {index + 1} / {pages}
                </span>
                <button aria-label="下一页" disabled={index + 1 === pages} onClick={() => go(index + 1)}>
                  <ChevronRight />
                </button>
              </>
            )}
          </footer>
        </div>
      ) : (
        <div className="reportEmpty">
          <FolderSearch size={25} />
          所选范围内暂无{reportKinds[kind]}
          {kind !== "sessions" && (
            <button onClick={() => choose("sessions")}>
              查看活跃会话 <ArrowRight size={13} />
            </button>
          )}
        </div>
      )}
    </section>
  );
}

function Agents({
  apps,
  stats,
  data,
  add,
  configure,
  open,
}: {
  apps: App[];
  stats: Summary;
  data: Snapshot;
  add: Props["add"];
  configure: Props["configure"];
  open: Props["open"];
}) {
  return (
    <section className="dashPanel appSummary">
      <header>
        <h2>
          本机应用<span>{apps.length}</span>
        </h2>
        <button className="textLink" onClick={add}>
          <Plus size={15} />
          添加应用
        </button>
      </header>
      <div className="sourceList">
        {apps.map((app) => {
          const current = stats.byApp.get(app.id);
          const source = data.sources.find((s) => s.id === app.id);
          const available = source?.available ?? app.hasSessions;
          return (
            <div key={app.id} className="sourceLine">
              <button
                className="sourceDetails"
                onClick={() => (available ? open(app.id) : configure(app.id))}
                title={available ? "浏览 " + app.name + " 会话" : "设置会话目录"}
              >
                <AppIcon format={app.format} />
                <span>
                  <b>{app.name}</b>
                  <small>
                    {!available
                      ? "未找到会话目录"
                      : current?.model || (!current ? "所选时段暂无会话" : "模型未记录")}
                  </small>
                </span>
                {available ? (
                  <span className="sourceTotal">
                    {number(current?.count || 0)} <small>会话</small>
                  </span>
                ) : (
                  <span className="notSet">待配置</span>
                )}
              </button>
              <button
                className="iconBtn"
                aria-label={"配置 " + app.name}
                title={"配置 " + app.name}
                onClick={() => configure(app.id)}
              >
                <Settings2 />
              </button>
            </div>
          );
        })}
      </div>
      <footer>
        <button onClick={() => configure()}>
          <SlidersHorizontal size={15} />
          管理应用与配置
          <ChevronRight size={15} />
        </button>
      </footer>
    </section>
  );
}

type Feature = { title: string; icon: LucideIcon; summary: string; note?: string; action?: () => void };
function Features({
  open,
  configure,
  show,
  scan,
  review,
  network,
}: {
  open: () => void;
  configure: () => void;
  show: (k: string) => void;
  scan: () => void;
  review: () => void;
  network: () => void;
}) {
  const [detail, select] = useState<Feature>();
  const [filter, setFilter] = useState("全部");
  const dialog = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    if (detail) dialog.current?.showModal();
  }, [detail]);
  const cards: Feature[] = [
    { title: "会话浏览", icon: MessagesSquare, summary: "实时跟随、全文搜索、导出 Markdown", action: open },
    {
      title: "供应链活动",
      icon: Boxes,
      summary: "下载、代码拉取、安装、解压与发布",
      action: () => show("supply"),
    },
    {
      title: "文件改动",
      icon: FileDiff,
      summary: "查看写入、编辑调用和补丁内容",
      action: () => show("change"),
    },
    {
      title: "应用配置",
      icon: SlidersHorizontal,
      summary: "管理智能体、目录、模型和配置文件",
      action: configure,
    },
    {
      title: "下载物扫描",
      icon: FileScan,
      summary: "YARA 检测、npm 包检查与报告导出",
      action: scan,
    },
    {
      title: "网络监控",
      icon: Network,
      summary: "按进程、连接和数据包查看实时流量",
      action: network,
    },
    {
      title: "资产发现",
      icon: ScanSearch,
      summary: "识别本机智能体、插件与 MCP 服务",
      note: "自动识别安装位置、版本和进程，区分正在运行的应用、已安装应用和残留记录。当前可在应用配置中手动接入。",
    },
    {
      title: "更新行为识别",
      icon: Globe2,
      summary: "关联网络连接、软件包与更新任务",
      note: "结合进程归属、连接目标、下载记录和版本变化，还原软件从检查更新到安装的各个阶段。",
    },
    {
      title: "运行行为追踪",
      icon: Workflow,
      summary: "关联文件、进程树和后续外联",
      note: "将工具调用与本机文件和进程事件关联，区分申请执行、实际执行和证据缺失。",
    },
    {
      title: "模型与中转监测",
      icon: Network,
      summary: "识别模型端点和异常中转调用",
      note: "结合授权的请求日志与连接元数据，识别服务端点变更、未批准的中转及调用异常。",
    },
    {
      title: "Pi 风险研判",
      icon: BrainCircuit,
      summary: "关联会话、进程流量与 YARA 证据",
      action: review,
    },
    {
      title: "告警中心",
      icon: BellRing,
      summary: "汇总风险事件与人工复核结果",
      note: "按风险等级跟踪告警，回看关联证据与缺失信息，记录复核、误报标记和处置过程。",
    },
    {
      title: "策略与阻断",
      icon: ShieldBan,
      summary: "执行前检查、审批与处置审计",
      note: "在受控执行入口等待本地策略判断，支持限时例外和回执核验，明确区分模拟拒绝与实际阻断。",
    },
  ];
  return (
    <section className="features" id="features">
      <header>
        <h2>
          <LayoutGrid size={18} />
          功能中心
        </h2>
        <div className="segment">
          {["全部", "已开放", "规划中"].map((k) => (
            <button key={k} aria-pressed={filter === k} onClick={() => setFilter(k)}>
              {k}
            </button>
          ))}
        </div>
      </header>
      <div className="featureGrid">
        {cards
          .filter((f) => filter === "全部" || filter === (f.action ? "已开放" : "规划中"))
          .map((f) => (
            <button key={f.title} className={f.action ? "ready" : ""} onClick={f.action || (() => select(f))}>
              <i>
                <f.icon />
              </i>
              <span>
                <b>
                  {f.title}
                  {f.action ? <ArrowUpRight size={14} /> : <small>规划中</small>}
                </b>
                <span>{f.summary}</span>
              </span>
            </button>
          ))}
      </div>
      <dialog className="planDialog" ref={dialog} onClose={() => select(undefined)} aria-label="功能规划">
        {detail && (
          <>
            <header>
              <h2>
                <detail.icon size={20} />
                {detail.title}
              </h2>
              <button className="iconBtn" onClick={() => dialog.current?.close()} aria-label="关闭规划">
                <X />
              </button>
            </header>
            <p>{detail.note}</p>
            <div>
              <Clock3 size={14} />
              规划中 · 暂未启用
            </div>
          </>
        )}
      </dialog>
    </section>
  );
}

export function Overview({
  apps,
  data,
  error,
  days,
  setDays,
  scope,
  setScope,
  open,
  configure,
  add,
  scan,
  review,
  network,
}: Props) {
  const [kind, choose] = useState("supply");
  const current = apps.find((a) => a.id === scope);
  const stats = useMemo(
    () => (data ? summarize(data, days, current?.id || "") : null),
    [data, days, current],
  );
  function show(k: string) {
    if (!stats) {
      open(current?.id);
      return;
    }
    choose(k);
    document.getElementById("recent")?.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }
  const issues = data?.sources.filter((s) => s.partial && (!current || s.id === current.id));
  const unavailable = data?.sources.filter((s) => !current || s.id === current.id).every((s) => !s.available);
  return (
    <main className="overview">
      <div className="dash">
        <div className="dashToolbar">
          <div className="dashTitle">
            <h1>智能体安全总览</h1>
            <button className="reviewLink" onClick={review}>
              <BrainCircuit size={15} />
              Pi 研判
            </button>
            <button
              onClick={() => document.getElementById("features")?.scrollIntoView({ behavior: "smooth" })}
            >
              功能中心
              <ArrowDownRight size={13} />
            </button>
          </div>
          <div className="dashControls">
            <Popup
              className="dashSelect appFilter"
              align="left"
              button={
                <>
                  <AppWindow size={16} />
                  <span>{current?.name || "全部应用"}</span>
                  <ChevronDown size={14} />
                </>
              }
            >
              {(close) =>
                [{ id: "", name: "全部应用" }, ...apps].map((a) => (
                  <button
                    key={a.id}
                    aria-pressed={(current?.id || "") === a.id}
                    onClick={() => {
                      setScope(a.id);
                      close();
                    }}
                  >
                    {a.name}
                    {(current?.id || "") === a.id && <Check size={14} />}
                  </button>
                ))
              }
            </Popup>
            <div className="segment">
              {[1, 7, 30].map((n) => (
                <button key={n} aria-pressed={days === n} onClick={() => setDays(n)}>
                  {n === 1 ? "今天" : "近 " + n + " 天"}
                </button>
              ))}
            </div>
          </div>
        </div>
        {error && (
          <div className="warning" role="alert">
            {error}
            {data ? "，显示上次读取的统计。" : ""}
          </div>
        )}
        {!stats || !data ? (
          <div className="dashLoading">
            <Notice busy={!error} error={error ? "统计暂不可用，请刷新重试。" : ""} />
          </div>
        ) : (
          <>
            {unavailable && (
              <div className="missingLogs">
                <TriangleAlert size={16} />
                未找到会话目录，暂无可统计的日志。
                <button onClick={() => configure(current?.id)}>
                  配置目录 <ArrowRight size={14} />
                </button>
              </div>
            )}
            <Metrics stats={stats} show={show} />
            <div className="dashGrid">
              <Trend points={stats.points} />
              <Distribution counts={stats.counts} onFilter={show} />
              <Recent
                key={kind + days + scope}
                items={stats.lists[kind]}
                kind={kind}
                choose={choose}
                apps={apps}
                open={open}
              />
              <Agents apps={apps} stats={stats} data={data} add={add} configure={configure} open={open} />
            </div>
            <div className="dataNote">
              <span>
                <Clock3 size={14} />
                更新于 {clock(data.asOf)}
              </span>
              <span title="按本机日期统计，缺少时间时使用文件修改时间。相同文件在全部应用中仅统计一次。">
                <Info size={14} />
                基于本机会话日志，调用记录不代表实际传输或风险结论
              </span>
              {!!issues?.length && (
                <span className="partial" title="分支会话未合并父会话，无法解析或读取的记录可能未计入统计。">
                  <TriangleAlert size={14} />
                  {issues.map((s) => apps.find((a) => a.id === s.id)?.name).join("、")} 部分日志不完整
                </span>
              )}
            </div>
          </>
        )}
        <Features
          open={() => open(current?.id)}
          configure={() => configure(current?.id)}
          show={show}
          scan={scan}
          review={review}
          network={network}
        />
      </div>
    </main>
  );
}
