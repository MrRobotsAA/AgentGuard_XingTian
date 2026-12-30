import { useEffect, useRef, useState } from "react";
import {
  ArrowDownToLine,
  ChevronRight,
  ChevronDown,
  CircleCheck,
  FileScan,
  FolderOpen,
  Upload,
  LoaderCircle,
  Search,
  Info,
  Box,
  TriangleAlert,
  ShieldQuestion,
  Layers3,
  FileCode2,
  X,
  Fingerprint,
} from "lucide-react";
import { api, errorText, Notice, CopyText } from "./common";
import { ScanRules, type RuleSummary } from "./scanRules";
import "./scanner.css";

type Source = "original" | "npm" | "structure" | "custom";
type Hit = { source: Source; rule: string; path: string; sha256: string; group?: string };
type Item = {
  file: string;
  package: string;
  version: string;
  size: number;
  scanned: number;
  members: number;
  sha256: string;
  hits: Hit[];
  issues: string[];
  mirror: boolean | null;
  relative?: string;
};
type Mode = "samples" | "upload";
type Report = {
  engine: string;
  rules: number;
  date: string;
  checksum: string;
  extraChecksum: string;
  customChecksum?: string;
  customCount?: number;
  customGroups?: { name: string; sha256: string }[];
  selfTest: boolean;
  supplement: number;
  finished: string;
  rows: Item[];
  directory?: string;
  mode: Mode;
};
type State = RuleSummary & {
  ruleError?: string;
  ready: boolean;
  native?: boolean;
  baseline?: boolean;
  currentExtraChecksum?: string;
  directory: string;
  running: Mode | "review" | "";
  error: string;
  samples?: Report;
  upload?: Report;
};
const labels: Record<Source, string> = {
  original: "原版 YARA",
  npm: "npm 专项 YARA",
  structure: "包结构检查",
  custom: "自定义 YARA",
};
const reasons: Record<string, string> = {
  NPM_Athena_Hooks_Install:
    "@athena-ui-components/hooks 0.2.14 在安装前后均声明运行 index.js。请隔离并检查入口脚本。",
  NPM_Athena_OAST_Profile:
    "脚本同时包含主机与用户信息采集、OAST 域名及 HTTP 或 DNS 回连特征。请核对外联记录。",
  NPM_Athena_Discord_Profile:
    "脚本同时包含主机与用户信息采集、Discord Webhook 和 HTTPS POST 特征。请核对发送内容。",
  NPM_Main_Not_Found: "清单声明的 main 入口在包内未找到，需核对发布内容是否完整。",
};
const count = (n: number) => n.toLocaleString("zh-CN");
const has = (row: Item, source: Source) => row.hits.some((h) => h.source === source);
function exportReport(report: Report) {
  const url = URL.createObjectURL(new Blob([JSON.stringify(report, null, 2)], { type: "application/json" }));
  const a = document.createElement("a");
  a.href = url;
  a.download = "AgentGuard-YARA-" + report.finished.slice(0, 19).replaceAll(":", "-") + ".json";
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
}
function PackageRow({ row, baseline }: { row: Item; baseline: boolean }) {
  const [open, toggle] = useState(false);
  return (
    <div className={"packageRow" + (open ? " opened" : "")}>
      <button className="pkgLine" aria-expanded={open} onClick={() => toggle(!open)}>
        <span className="pkgName">
          <i>
            <Box size={17} />
          </i>
          <span>
            <b>{row.package || row.file}</b>
            {row.package && <small>{row.version}</small>}
          </span>
        </span>
        <span className="pkgCount">{count(row.members)}</span>
        <span className={"originResult " + (has(row, "original") ? "signal" : "")}>
          {!baseline ? "未启用" : has(row, "original") ? "命中" : row.issues.length ? "未完整" : "未命中"}
        </span>
        <span className="npmResult">
          {has(row, "npm") && <small>专项命中</small>}
          {has(row, "structure") && <small>结构异常</small>}
          {has(row, "custom") && <small className="customMatch">自定义命中</small>}
          {!has(row, "structure") &&
            !has(row, "npm") &&
            !has(row, "custom") &&
            (row.issues.length ? "未完整" : "无提示")}
        </span>
        <span
          className={"pkgOutcome " + (row.issues.length ? "incomplete" : row.hits.length ? "review" : "")}
        >
          <i />
          {row.issues.length ? "扫描不完整" : row.hits.length ? "需复核" : "未命中"}
        </span>
        {open ? <ChevronDown size={16} /> : <ChevronRight size={16} />}
      </button>
      {open && (
        <section className="pkgDetail">
          {row.issues.map((issue, i) => (
            <div className="scanNotice" key={i}>
              <TriangleAlert size={14} />
              {issue}
            </div>
          ))}
          {row.hits.map((hit, i) => (
            <div className="evidence" key={i}>
              <b>
                {labels[hit.source]}
                {hit.group && " · " + hit.group}
              </b>
              <code>{hit.rule}</code>
              <p>
                {hit.source === "custom"
                  ? "命中用户配置的规则，请结合规则条件和文件用途复核。"
                  : reasons[hit.rule] || "内容匹配该规则，需结合包来源和用途进一步确认。"}
              </p>
              <div>
                <FileCode2 size={15} /> {hit.path}
              </div>
              <div className="hash">
                SHA-256 <code>{hit.sha256}</code>
                <CopyText text={hit.sha256} />
              </div>
            </div>
          ))}
          <div className="pkgFacts">
            <div>
              原始文件 <code>{row.relative || row.file}</code>
            </div>
            {row.sha256 && (
              <div className="hash">
                <Fingerprint size={15} /> SHA-256 <code>{row.sha256}</code>
                <CopyText text={row.sha256} />
              </div>
            )}
            <div>
              {count(row.size)} 字节 · 已扫描 {count(row.scanned)} 个对象
              {row.mirror === true ? " · src 副本按 SHA-256 校验一致" : ""}
            </div>
          </div>
        </section>
      )}
    </div>
  );
}
function Results({ report }: { report: Report }) {
  const [query, search] = useState(""),
    [filter, select] = useState("all");
  const rows = report.rows;
  const groups: Record<string, Item[]> = {
    all: rows,
    original: rows.filter((r) => has(r, "original")),
    npm: rows.filter((r) => has(r, "npm")),
    custom: rows.filter((r) => has(r, "custom")),
    structure: rows.filter((r) => has(r, "structure")),
    review: rows.filter((r) => r.hits.length),
    partial: rows.filter((r) => r.issues.length),
  };
  const list = groups[filter].filter((r) =>
    [r.file, r.package, r.version, r.sha256, ...r.hits.flatMap((h) => [h.rule, h.path, h.group])]
      .join(" ")
      .toLowerCase()
      .includes(query.toLowerCase().trim()),
  );
  const metrics = [
    ["all", "扫描对象"],
    ["original", "原版规则命中"],
    ["npm", "专项规则命中"],
    ...(report.customCount ? [["custom", "自定义命中"]] : []),
    ["structure", "包结构异常"],
    ["review", "需复核"],
    ["partial", "扫描不完整"],
  ];
  const total = rows.reduce((n, r) => n + r.members, 0);
  return (
    <>
      <section className={"scanMetrics" + (report.customCount ? " withCustom" : "")}>
        {metrics.map(([key, label]) => (
          <button key={key} aria-pressed={filter === key} onClick={() => select(key)}>
            {label}
            <strong>{key === "original" && !report.rules ? "—" : groups[key].length}</strong>
          </button>
        ))}
      </section>
      <div className="scanSource">
        <Info size={15} />
        <span>
          按文件或包去重，分类可能重叠。已扫描 {count(total)}{" "}
          个归档成员。未命中不代表安全，专项线索需人工确认。
        </span>
      </div>
      <section className="scanTable">
        <header>
          <h2>
            扫描明细 <small>{list.length}</small>
          </h2>
          <div className="search">
            <Search size={15} />
            <input
              aria-label="搜索扫描结果"
              value={query}
              onChange={(e) => search(e.target.value)}
              placeholder="包名、文件、规则或摘要"
            />
            {query && (
              <button onClick={() => search("")}>
                <X size={14} />
              </button>
            )}
          </div>
        </header>
        <div className="pkgLine pkgHead">
          <span>包名 / 文件名</span>
          <span>成员数</span>
          <span>原版 YARA</span>
          <span>补充检查</span>
          <span>结论</span>
          <span />
        </div>
        {list.map((r) => (
          <PackageRow row={r} baseline={report.rules > 0} key={r.relative || r.file} />
        ))}
        {!list.length && (
          <Notice>
            <ShieldQuestion size={23} />
            当前条件下没有匹配的记录
            <button
              className="textLink"
              onClick={() => {
                search("");
                select("all");
              }}
            >
              查看全部
            </button>
          </Notice>
        )}
      </section>
      <details className="engineMeta">
        <summary>
          <Layers3 size={16} /> YARA {report.engine}　/　VALHALLA{" "}
          {report.rules ? count(report.rules) + " 条" : "未启用"}　/　npm 专项 {report.supplement} 条{" "}
          {report.customCount ? " / 自定义 " + report.customCount + " 条" : ""}
          <ChevronDown size={15} />
        </summary>
        <p>
          {report.date && "原版规则日期 " + report.date + " · "}
          内置阳性与阴性对照{report.selfTest ? "通过" : "未通过"}
        </p>
        {report.checksum && (
          <p>
            VALHALLA SHA-256 <code>{report.checksum}</code>
          </p>
        )}
        <p>
          npm 专项 SHA-256 <code>{report.extraChecksum}</code>
        </p>
        {report.directory && <p>本次目录 {report.directory}</p>}
        {report.customGroups?.map((g) => (
          <p key={g.name}>
            自定义 · {g.name}　SHA-256 <code>{g.sha256}</code>
          </p>
        ))}
        <p>
          原版栏只计 AIYara 自带规则和 VALHALLA 命中。npm
          专项规则只做静态特征匹配，包入口检查独立统计。未执行样本、解析远端依赖或查询漏洞库。
        </p>
      </details>
    </>
  );
}
export function Scanner({ tick }: { tick: number }) {
  const [status, set] = useState<State>(),
    [error, fail] = useState(""),
    [mode, switchTo] = useState<Mode>("samples");
  const [connection, setConnection] = useState("");
  const [pending, send] = useState(false);
  const [editing, setEditing] = useState(false);
  const [zip, setZip] = useState<File>();
  const file = useRef<HTMLInputElement>(null);
  const request = useRef(0);
  const busy = !!status?.running || pending;
  const locked = busy || editing || !!status?.ruleError;
  useEffect(() => {
    let timer = 0,
      closed = false;
    async function read() {
      const key = ++request.current;
      try {
        const data = await api<State>("scan/status");
        if (!closed && key === request.current) {
          set(data);
          setConnection("");
        }
      } catch (e) {
        if (!closed && key === request.current) setConnection(errorText(e));
      }
      if (!closed && !pending) timer = window.setTimeout(read, status?.running ? 850 : 12000);
    }
    if (!pending) void read();
    return () => {
      closed = true;
      window.clearTimeout(timer);
    };
  }, [tick, status?.running, pending]);
  async function run(f?: File, password = "") {
    if (locked || !status) return;
    if (f && (!f.size || f.size > 32 * 1024 * 1024)) {
      fail("请选择非空且不超过 32 MiB 的文件");
      return;
    }
    setZip(undefined);
    ++request.current;
    send(true);
    fail("");
    try {
      let data: State;
      if (f) {
        const response = await fetch("/api/scan/file", {
          method: "POST",
          headers: {
            "Content-Type": "application/octet-stream",
            "X-File-Name": encodeURIComponent(f.name),
            "X-Rule-Checksum": status.customChecksum,
            ...(password ? { "X-Zip-Password": encodeURIComponent(password) } : {}),
            "X-Local-Token": document.querySelector<HTMLMetaElement>("meta[name=local-token]")!.content,
          },
          body: f,
        });
        data = await response.json();
        if (!response.ok) throw new Error(data.error);
      } else data = await api<State>("scan/run", { checksum: status.customChecksum });
      set(data);
      switchTo(f ? "upload" : "samples");
    } catch (e) {
      fail(errorText(e));
    } finally {
      send(false);
    }
  }
  const showing = status?.[mode];
  return (
    <main className="overview scanPage">
      <div className="dash">
        <div className="dashToolbar">
          <div className="dashTitle">
            <h1>下载物扫描</h1>
          </div>
          <span className="scanBadge">
            {status?.ready ? <CircleCheck size={15} /> : <Info size={15} />}
            {status?.ready
              ? status.native
                ? "Linux YARA 已配置"
                : "本机 AIYara 已配置"
              : status
                ? "未配置引擎"
                : "正在连接"}
          </span>
        </div>
        <section className="scanStart">
          <span className="scannerLogo">
            <FileScan size={31} />
          </span>
          <div>
            <h2>npm 包与文件静态检测</h2>
            <p title={status?.directory}>
              <FolderOpen size={15} />
              <span>{status?.directory || "尚未指定批量扫描目录"}</span>
            </p>
          </div>
          <div className="scanActions">
            <input
              ref={file}
              type="file"
              hidden
              onChange={(e) => {
                const f = e.currentTarget.files?.[0];
                e.currentTarget.value = "";
                if (f?.name.toLowerCase().endsWith(".zip") && f.size && f.size <= 32 * 1024 * 1024) {
                  fail("");
                  setZip(f);
                } else if (f) void run(f);
              }}
            />
            <button
              className="secondary"
              disabled={locked || !status?.ready}
              onClick={() => file.current?.click()}
            >
              <Upload />
              {location.protocol === "https:" ? "上传文件扫描" : "选择文件扫描"}
            </button>
            <button className="primary" disabled={locked || !status?.directory} onClick={() => run()}>
              <FileScan />
              扫描样本目录
            </button>
          </div>
        </section>
        {zip && (
          <form
            key={zip.name}
            className="scanZip"
            autoComplete="off"
            onSubmit={(event) => {
              event.preventDefault();
              const input = event.currentTarget.querySelector("input")!;
              void run(zip, input.value);
              input.value = "";
            }}
          >
            <span>{zip.name}</span>
            <input
              type="password"
              autoFocus
              aria-label="ZIP 密码"
              autoComplete="off"
              maxLength={256}
              placeholder="ZIP 密码（未加密可留空）"
            />
            <button type="submit" className="primary" disabled={locked}>
              开始扫描
            </button>
            <button type="button" className="secondary" onClick={() => setZip(undefined)}>
              取消
            </button>
          </form>
        )}
        <p className="scanLimits">
          {location.protocol === "https:"
            ? `选中的文件及填写的 ZIP 密码将通过 HTTPS 发送给 ${location.host}。目录扫描在服务器上执行。`
            : "仅读取本地文件。"}
          单文件上限 32 MiB。目录扫描处理 .tgz 和 .tar.gz，单文件可展开
          ZIP、TAR、TGZ，其他文件按原始字节检查。
        </p>
        {status && (
          <ScanRules
            summary={status}
            ready={status.ready}
            baseline={!!status.baseline}
            blocked={busy}
            onEdit={setEditing}
            onSaved={(summary) => {
              ++request.current;
              set((prev) => prev && { ...prev, ...summary });
              fail("");
            }}
          />
        )}
        {status?.ruleError && (
          <div role="alert" className="scanNotice">
            {status.ruleError}
          </div>
        )}
        {status && !status.ready && (
          <div className="scanNotice">
            {status.native
              ? "请运行 bash setup-ubuntu.sh 安装 Linux 依赖，并检查本机规则源。"
              : "请按 README 的离线配置步骤接入 AIYara.zip。"}
          </div>
        )}
        {status?.native && status.ready && !status.baseline && (
          <div className="scanNotice">未启用 VALHALLA 基线规则。可按 Ubuntu 说明接入规则源。</div>
        )}
        {busy && (
          <div className="scanNotice working" role="status">
            <LoaderCircle className="spin" size={16} />
            正在扫描，完成后自动更新。{showing ? "下方为上次完成的报告。" : ""}
          </div>
        )}
        {(connection || error || status?.error) && (
          <div role="alert" className="scanNotice">
            <TriangleAlert size={15} />
            {connection || error || status?.error}
            {showing ? " · 下方为上次完成的报告" : ""}
          </div>
        )}
        <div className="reportTabs">
          <div className="segment">
            {(["samples", "upload"] as Mode[]).map((key) => (
              <button key={key} aria-pressed={key === mode} onClick={() => switchTo(key)}>
                {key === "samples" ? "目录报告" : "单文件报告"}
              </button>
            ))}
          </div>
          {showing && (
            <>
              <time>
                {new Date(showing.finished).toLocaleString("zh-CN", {
                  hour12: false,
                })}
              </time>
              <button className="secondary" onClick={() => exportReport(showing)}>
                <ArrowDownToLine />
                导出 JSON
              </button>
            </>
          )}
        </div>
        {showing && status?.currentExtraChecksum && showing.extraChecksum !== status.currentExtraChecksum && (
          <div className="scanNotice">此报告使用旧版 npm 专项规则。请重新扫描以查看当前规则的结果。</div>
        )}
        {showing && (showing.customChecksum || "") !== status?.customChecksum && (
          <div className="scanNotice">此报告使用的自定义规则与当前配置不同。请重新扫描以更新结果。</div>
        )}
        {showing ? (
          <Results key={showing.finished} report={showing} />
        ) : (
          <section className="scanTable">
            <Notice busy={!status && !connection}>
              <FileScan size={32} />
              {mode === "samples" ? "暂无目录扫描报告" : "请选择本机文件开始扫描"}
            </Notice>
          </section>
        )}
      </div>
    </main>
  );
}
