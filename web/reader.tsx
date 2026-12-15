import { useEffect, useLayoutEffect, useMemo, useRef, useState, memo, type ReactNode } from "react";
import Markdown from "react-markdown";
import gfm from "remark-gfm";
import {
  ArrowDownToLine,
  ArrowDown,
  ArrowUp,
  Box,
  ChevronDown,
  ChevronRight,
  ChevronUp,
  Clock3,
  Cpu,
  FileDiff,
  FolderClosed,
  GitBranch,
  List,
  ListTree,
  MessagesSquare,
  Search,
  Terminal,
  UserRound,
  X,
  Check,
  PanelRight,
  Filter,
  PackagePlus,
  PackageOpen,
  UploadCloud,
  TextSearch,
  Layers,
  FileText,
  FileDown,
  Info,
  CornerDownRight,
} from "lucide-react";
import {
  type App,
  type Entry,
  type Meta,
  type Detail,
  AppIcon,
  CopyText,
  Notice,
  Popup,
  download,
  useResource,
  date,
  time,
  tail,
  tagNames,
  statuses,
  kinds,
} from "./common";

const filters = [
  ["chat", "对话", MessagesSquare],
  ["change", "改动", FileDiff],
  ["all", "全部", ListTree],
] as const;
const activityLabels: Record<string, string> = { "": "不限活动", any: "全部供应链", ...tagNames };
const icons: Record<string, typeof Box> = {
  download: ArrowDownToLine,
  git: GitBranch,
  install: PackagePlus,
  extract: PackageOpen,
  publish: UploadCloud,
};
function TagIcon({ tag }: { tag: string }) {
  const Icon = icons[tag] || Box;
  return <Icon size={16} />;
}
function Switch({ on, set, children }: { on: boolean; set: (value: boolean) => void; children: ReactNode }) {
  return (
    <button role="switch" aria-checked={on} className="switch" onClick={() => set(!on)}>
      <span />
      {children}
    </button>
  );
}
function highlight(s: string, q: string) {
  if (!q) return s;
  const parts: ReactNode[] = [],
    lower = s.toLowerCase();
  let start = 0,
    at = 0;
  while ((at = lower.indexOf(q, start)) >= 0 && parts.length < 600) {
    parts.push(s.slice(start, at), <mark key={at}>{s.slice(at, at + q.length)}</mark>);
    start = at + q.length;
  }
  parts.push(s.slice(start));
  return parts;
}
const Text = memo(function Text({ body, q, plain = false }: { body: string; q: string; plain?: boolean }) {
  if (plain || q || body.length > 45000) return <div className="plain">{highlight(body, q)}</div>;
  return (
    <div className="md">
      <Markdown
        skipHtml
        remarkPlugins={[gfm]}
        components={{
          a: ({ children, href }) =>
            href && /^https?:\/\//.test(href) ? (
              <a href={href} target="_blank" rel="noopener noreferrer">
                {children}
              </a>
            ) : (
              <span>{children}</span>
            ),
          img: ({ alt }) => <span>［{alt || "图片"}］</span>,
          table: ({ children }) => (
            <div className="tableWrap">
              <table>{children}</table>
            </div>
          ),
        }}
      >
        {body}
      </Markdown>
    </div>
  );
});
function Code({ e, q }: { e: Entry; q: string }) {
  if (!e.change || q) return <pre>{highlight(e.body, q)}</pre>;
  let patch = e.body;
  if (patch.startsWith("{")) {
    try {
      const data = JSON.parse(e.body);
      const before = data.old_string ?? data.oldText,
        after = data.new_string ?? data.newText;
      if (typeof before === "string" && typeof after === "string") {
        patch = "- " + before.split("\n").join("\n- ") + "\n+ " + after.split("\n").join("\n+ ");
      }
    } catch {
      /* A truncated tool argument remains readable as plain text. */
    }
  }
  if (!/^([+-]|@@|\*\*\*)/m.test(patch) || patch.length > 80000) return <pre>{patch}</pre>;
  return (
    <pre className="patch">
      {patch.split("\n").map((line, i) => (
        <span
          key={i}
          className={
            line.startsWith("+")
              ? "added"
              : line.startsWith("-")
                ? "removed"
                : /^(@@|\*\*\*)/.test(line)
                  ? "patchTitle"
                  : ""
          }
        >
          {line + "\n"}
        </span>
      ))}
    </pre>
  );
}
function Question({ body, q }: { body: string; q: string }) {
  const [full, set] = useState(false);
  const long = !q && (body.length > 560 || body.split("\n").length > 10);
  return (
    <>
      <div className={long && !full ? "clipped" : ""}>
        <Text body={body} q={q} plain />
      </div>
      {long && (
        <button className="readMore" aria-expanded={full} onClick={() => set(!full)}>
          {full ? "收起全文" : "展开全文"}
          {full ? <ChevronUp size={14} /> : <ChevronDown size={14} />}
        </button>
      )}
    </>
  );
}
function RecordLine({ e, q, app, expand }: { e: Entry; q: string; app: App; expand: boolean }) {
  const [manual, set] = useState<boolean>();
  useEffect(() => set(undefined), [expand, q]);
  if (e.kind === "tool" || e.kind === "context") {
    const tool = e.kind === "tool";
    const show = manual ?? (expand || !!q || !tool);
    return (
      <section className={"record " + e.kind + " " + (show ? "show" : "")} id={"r" + e.id}>
        <button className="line" onClick={() => set(!show)} aria-expanded={show}>
          {show ? <ChevronDown /> : <ChevronRight />}
          {tool ? e.change ? <FileDiff /> : <Terminal /> : <Layers />}
          <strong>{highlight(e.name || "注入上下文", q)}</strong>
          <span className="hint">{highlight(e.hint || e.body.slice(0, 90), q)}</span>
          {e.tags?.map((t) => (
            <small className={"tag " + t} key={t}>
              {tagNames[t]}
            </small>
          ))}
          {tool && <small className={"status " + e.status}>{statuses[e.status!]}</small>}
          <time>{time(e.time)}</time>
        </button>
        {show && (
          <div className="codeBody">
            {e.body && (
              <>
                <div>
                  {tool ? "调用内容" : "上下文内容"}
                  <CopyText text={e.body} />
                </div>
                <Code e={e} q={q} />
              </>
            )}
            {e.result && (
              <>
                <div>
                  返回内容
                  <CopyText text={e.result} />
                </div>
                <pre>{highlight(e.result, q)}</pre>
              </>
            )}
          </div>
        )}
      </section>
    );
  }
  if (e.kind === "step")
    return (
      <div className="step" id={"r" + e.id}>
        <CornerDownRight size={14} />
        <Text body={e.body} q={q} />
      </div>
    );
  const user = e.kind === "user";
  return (
    <article id={"r" + e.id} className={user ? "question" : "answer"}>
      <div className="byline">
        {user ? (
          <span className="avatar">
            <UserRound size={15} />
          </span>
        ) : (
          <AppIcon format={app.format} />
        )}
        <strong>{user ? "你" : app.name}</strong>
        <time>{time(e.time)}</time>
        <CopyText text={e.body} />
      </div>
      {user ? <Question body={e.body} q={q} /> : <Text q={q} body={e.body} />}
    </article>
  );
}
function Process({ rows, app, expanded }: { rows: Entry[]; app: App; expanded: boolean }) {
  const [manual, set] = useState<boolean>();
  useEffect(() => set(undefined), [expanded]);
  const open = manual ?? expanded;
  const tools = rows.filter((e) => e.kind === "tool"),
    changes = tools.filter((e) => e.change).length;
  const supply = tools.filter((e) => e.tags?.length).length,
    fails = tools.filter((e) => e.status === "error").length;
  return (
    <section className={"process " + (open ? "reveal" : "")}>
      <button onClick={() => set(!open)} aria-expanded={open}>
        <span className="processIcon">
          <Terminal size={15} />
        </span>
        <strong>执行过程</strong>
        <span>{rows.length} 步</span>
        {!!tools.length && <span>{tools.length} 次调用</span>}
        {!!changes && <span>{changes} 次改动</span>}
        {!!supply && (
          <small className="tag">
            <Box size={13} />
            供应链 {supply}
          </small>
        )}
        {!!fails && <small className="error">{fails} 次失败</small>}
        {open ? <ChevronDown /> : <ChevronRight />}
      </button>
      {open && (
        <div className="steps">
          {rows.map((e) => (
            <RecordLine e={e} app={app} q="" expand={expanded} key={e.id} />
          ))}
        </div>
      )}
    </section>
  );
}
const isChat = (e: Entry) => e.kind === "user" || e.kind === "assistant";
const isProcess = (e: Entry) => e.kind === "step" || e.kind === "tool";
const hasTag = (e: Entry, tag: string) => (tag === "any" ? !!e.tags?.length : e.tags?.includes(tag));
const grouped = (rows: Entry[], group: boolean) => {
  const groups: (Entry | Entry[])[] = [];
  for (const e of rows) {
    const last = groups.at(-1);
    if (group && isProcess(e)) {
      if (Array.isArray(last)) last.push(e);
      else groups.push([e]);
    } else groups.push(e);
  }
  return groups;
};
export function Reader({
  app,
  meta,
  tick,
  live,
  initial,
  target,
}: {
  app: App;
  meta: Meta;
  tick: number;
  live: boolean;
  initial: string;
  target?: number;
}) {
  const {
    data: doc,
    busy,
    error,
  } = useResource<Detail>("session", { app: app.id, id: meta.id }, tick, {
    revision: meta.updated + ":" + meta.size,
    retry: live,
  });
  const [view, mode] = useState(target === undefined ? "chat" : "all"),
    [tag, filter] = useState("");
  const [expanded, expand] = useState(false),
    [injected, inject] = useState(false);
  const [outline, toggle] = useState(() => window.innerWidth > 1100);
  const [finding, find] = useState(!!initial),
    [text, search] = useState(initial);
  const [active, setActive] = useState(0),
    [top, showTop] = useState(false);
  const scroll = useRef<HTMLDivElement>(null),
    input = useRef<HTMLInputElement>(null);
  const q = text.trim().toLowerCase();
  const all = useMemo(
    () => doc?.entries.filter((e) => injected || e.kind !== "context") || [],
    [doc, injected],
  );
  const questions = useMemo(() => all.filter((e) => e.kind === "user"), [all]);
  const nChange = all.filter((e) => e.change).length;
  const tags = Object.keys(tagNames);
  const counts = Object.fromEntries([...tags, "any"].map((t) => [t, all.filter((e) => hasTag(e, t)).length]));
  const visible = useMemo(
    () =>
      all.filter(
        (e) =>
          (view !== "change" || e.change || (injected && e.kind === "context")) &&
          (!tag || hasTag(e, tag)) &&
          (!q || [e.name, e.hint, e.body, e.result].some((v) => v?.toLowerCase().includes(q))),
      ),
    [all, view, tag, q, injected],
  );
  const groups = useMemo(() => grouped(visible, view === "chat" && !q && !tag), [visible, view, q, tag]);
  const directory = tag || view === "change" || q ? visible : questions;
  const follow = useRef(false);
  const [away, setAway] = useState(false);
  const [unread, setUnread] = useState(false);
  const previous = useRef<{ doc?: Detail; rows: Entry[] }>({ rows: [] });

  function measure() {
    const panel = scroll.current;
    if (!panel) return;
    follow.current = panel.scrollHeight - panel.clientHeight - panel.scrollTop < 48;
    setAway(!follow.current);
    if (follow.current) setUnread(false);
  }
  function latest() {
    const panel = scroll.current;
    if (panel) panel.scrollTop = panel.scrollHeight;
    measure();
  }
  useLayoutEffect(() => {
    const last = previous.current;
    previous.current = { doc, rows: visible };
    if (doc && last.doc && last.doc !== doc && live && visible.length) {
      const changed =
        visible.length !== last.rows.length ||
        visible.some((row, i) => {
          const old = last.rows[i];
          return row.body !== old.body || row.result !== old.result || row.status !== old.status;
        });
      if (changed) {
        if (follow.current && !q) latest();
        else setUnread(true);
      }
    }
    measure();
  }, [visible, doc, live, q]);
  useLayoutEffect(() => {
    const panel = scroll.current!;
    const observer = new ResizeObserver(measure);
    observer.observe(panel);
    observer.observe(panel.querySelector(".transcript")!);
    return () => observer.disconnect();
  }, []);
  function locate(i: number) {
    const id = directory[i]?.id;
    if (id === undefined) return;
    setActive(i);
    const el = document.getElementById("r" + id);
    if (el && scroll.current) {
      scroll.current.scrollTo({
        top:
          el.getBoundingClientRect().top -
          scroll.current.getBoundingClientRect().top +
          scroll.current.scrollTop -
          18,
        behavior: "instant",
      });
      if (q) el.querySelector("mark")?.scrollIntoView({ block: "center" });
      el.animate([{ boxShadow: "0 0 0 2px #33aa9180" }, { boxShadow: "0 0 0 2px transparent" }], {
        duration: 800,
      });
    }
    if (window.innerWidth <= 1100) toggle(false);
  }
  useEffect(() => {
    setActive(0);
    setUnread(false);
    scroll.current?.scrollTo(0, 0);
  }, [q, view, tag]);
  const linked = useRef(false);
  useEffect(() => {
    if (target === undefined || !doc || linked.current) return;
    linked.current = true;
    const el = document.getElementById("r" + target);
    if (el) {
      el.scrollIntoView({ block: "start" });
      el.animate([{ boxShadow: "0 0 0 2px #00987a" }, { boxShadow: "0 0 0 2px transparent" }], {
        duration: 2400,
      });
    }
  }, [doc, target]);
  useEffect(() => {
    find(!!initial);
    search(initial);
  }, [initial]);
  useEffect(() => {
    const handle = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "f") {
        e.preventDefault();
        find(true);
        requestAnimationFrame(() => input.current?.select());
      }
      if (e.key === "Escape") {
        find(false);
        search("");
        if (window.innerWidth <= 1100) toggle(false);
      }
    };
    const resize = () => toggle(window.innerWidth > 1100);
    window.addEventListener("keydown", handle);
    window.addEventListener("resize", resize);
    return () => {
      window.removeEventListener("keydown", handle);
      window.removeEventListener("resize", resize);
    };
  }, []);
  const scrolling = useRef(false);
  function track() {
    measure();
    if (scrolling.current) return;
    scrolling.current = true;
    requestAnimationFrame(() => {
      scrolling.current = false;
      const panel = scroll.current;
      if (!panel) return;
      showTop(panel.scrollTop > 300);
      if (q) return;
      const y = panel.getBoundingClientRect().top + 54;
      let lo = 0,
        hi = directory.length;
      while (lo < hi) {
        const mid = (lo + hi) >> 1;
        const r = document.getElementById("r" + directory[mid].id);
        if (r && r.getBoundingClientRect().top <= y) lo = mid + 1;
        else hi = mid;
      }
      setActive(Math.max(0, lo - 1));
    });
  }
  function filterTag(t: string) {
    filter(t);
    if (t && view === "change") mode("all");
  }
  function clear() {
    mode("chat");
    filter("");
    search("");
    find(false);
  }
  function next(n: number) {
    if (visible.length) locate((active + n + visible.length) % visible.length);
  }
  const title = meta.title || "未命名会话";
  const when = doc?.started || meta.updated;
  const model = doc?.model || meta.model;
  const cwd = doc?.cwd || meta.cwd;
  return (
    <div className="reader">
      <div className="readerTop">
        <div className="titleLine">
          <h1 title={title}>{title}</h1>
          <div className="actions">
            <button
              title="会话内查找 (Ctrl F)"
              aria-label="会话内查找"
              className={"iconBtn " + (finding ? "on" : "")}
              onClick={() => {
                if (finding) search("");
                find(!finding);
              }}
            >
              <Search />
            </button>
            {doc && (
              <Popup
                className="export"
                button={
                  <>
                    <ArrowDownToLine size={16} />
                    <span>导出 MD</span>
                    <ChevronDown size={14} />
                  </>
                }
              >
                {(close) => (
                  <>
                    {(
                      [
                        ["完整会话", all],
                        ["当前视图", visible],
                        ["仅对话", all.filter(isChat)],
                      ] as [string, Entry[]][]
                    ).map(([label, data]) => (
                      <button
                        key={label}
                        disabled={!data.length}
                        onClick={() => {
                          download(doc, title, app, data, label);
                          close();
                        }}
                      >
                        <FileDown size={16} />
                        {label}
                        <small>{data.length} 条</small>
                      </button>
                    ))}
                    <hr />
                    <p>{injected ? "包含已显示的上下文" : "不含注入上下文"} · 已脱敏</p>
                  </>
                )}
              </Popup>
            )}
            <button
              title="会话目录"
              aria-label="会话目录"
              className={"iconBtn " + (outline ? "on" : "")}
              onClick={() => toggle(!outline)}
            >
              <PanelRight />
            </button>
          </div>
        </div>
        <div className="meta">
          <span title={cwd}>
            <FolderClosed />
            {tail(cwd)}
          </span>
          <span>
            <Clock3 />
            {date(when)} {time(when)}
          </span>
          <span title={doc?.provider || "日志中记录的模型"}>
            <Cpu />
            {model || "模型未记录"}
          </span>
          <span>
            <MessagesSquare />
            {questions.length} 轮对话
          </span>
          <Popup align="left" className="more" button={<Info size={14} />}>
            {() => (
              <div className="details">
                {Object.entries({
                  "会话 ID": meta.sessionId,
                  工作目录: cwd,
                  提供商: doc?.provider,
                  应用版本: doc?.version,
                  最后更新: date(meta.updated) + " " + time(meta.updated),
                }).map(([k, v]) => (
                  <div key={k}>
                    <b>{k}</b>
                    {v || "未记录"}
                  </div>
                ))}
              </div>
            )}
          </Popup>
        </div>
      </div>
      <div className="toolbar">
        <div className="tabs">
          {filters.map(([v, label, Icon]) => (
            <button
              key={v}
              className={v === view ? "current" : ""}
              onClick={() => {
                mode(v);
                filter("");
              }}
            >
              <Icon />
              {label}
              {v === "change" && !!nChange && <small>{nChange}</small>}
            </button>
          ))}
        </div>
        <Popup
          className={"filter " + (tag ? "on" : "")}
          align="left"
          button={
            <>
              <Filter size={14} />
              {activityLabels[tag]}
              <ChevronDown size={13} />
            </>
          }
        >
          {(close) =>
            Object.entries(activityLabels).map(([t, label]) => (
              <button
                key={t}
                aria-pressed={tag === t}
                onClick={() => {
                  filterTag(t);
                  close();
                }}
              >
                <TagIcon tag={t} />
                {label}
                {t && <small>{counts[t]}</small>}
                {tag === t && <Check size={14} />}
              </button>
            ))
          }
        </Popup>
        <div className="options">
          <Switch on={expanded} set={expand}>
            展开全部过程
          </Switch>
          <Switch on={injected} set={inject}>
            显示注入上下文
          </Switch>
        </div>
      </div>
      {finding && (
        <div className="findBar">
          <TextSearch size={17} />
          <input
            ref={input}
            autoFocus
            placeholder="在当前会话中查找，包含工具输出"
            aria-label="会话内关键词"
            value={text}
            onChange={(e) => search(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter") next(e.shiftKey ? -1 : 1);
            }}
          />
          {!!q && (
            <>
              <small>
                {visible.length ? active + 1 : 0} / {visible.length} 条
              </small>
              <button className="iconBtn" title="上一条" onClick={() => next(-1)}>
                <ChevronUp />
              </button>
              <button className="iconBtn" title="下一条" onClick={() => next(1)}>
                <ChevronDown />
              </button>
            </>
          )}
          <button
            className="iconBtn"
            title="关闭查找"
            onClick={() => {
              find(false);
              search("");
            }}
          >
            <X />
          </button>
        </div>
      )}
      <div className="workspace">
        <div className="feed">
          <div className="scroll" ref={scroll} onScroll={track}>
            <div className="transcript">
              {!doc ? (
                <Notice busy={busy} error={error} />
              ) : (
                <>
                  {error && (
                    <div className="warning" role="status">
                      {error}，当前显示上次读取的内容。{live && "正在重试。"}
                    </div>
                  )}
                  {doc.warnings.map((w) => (
                    <div key={w} className="warning">
                      {w}
                    </div>
                  ))}
                  {tag && (
                    <div className="inlineInfo">
                      <Box size={15} />
                      工具记录 · {visible.length} 条活动，实际传输结果以返回内容为准
                      <button onClick={() => filter("")}>清除筛选</button>
                    </div>
                  )}
                  {!visible.length ? (
                    <Notice>
                      <FileText size={30} />
                      {all.length ? "此视图没有匹配的内容" : "未发现可显示的消息"}
                      <button className="secondary" onClick={clear}>
                        返回对话
                      </button>
                    </Notice>
                  ) : (
                    groups.map((r) =>
                      Array.isArray(r) ? (
                        <Process rows={r} app={app} expanded={expanded} key={"p" + r[0].id} />
                      ) : (
                        <RecordLine
                          key={r.id}
                          e={r}
                          app={app}
                          q={q}
                          expand={
                            expanded || !!tag || view === "change" || (view === "all" && target === r.id)
                          }
                        />
                      ),
                    )
                  )}
                </>
              )}
            </div>
          </div>
          {top && (
            <button className="backTop" aria-label="回到顶部" onClick={() => scroll.current?.scrollTo(0, 0)}>
              <ArrowUp size={17} />
            </button>
          )}
          {away && (
            <button className={"jumpLatest" + (unread ? " unread" : "")} onClick={latest}>
              <ArrowDown size={15} />
              {unread ? "有新内容" : "跳至最新"}
            </button>
          )}
        </div>
        {outline && (
          <>
            <div className="outlineScrim scrim" onClick={() => toggle(false)} />
            <aside className="outline">
              <h3>
                <List />
                {q ? "搜索结果" : tag || view === "change" ? "活动目录" : "会话目录"}
                <span className="count">{directory.length}</span>
                <button className="iconBtn" onClick={() => toggle(false)}>
                  <X />
                </button>
              </h3>
              <div className="toc">
                {directory.map((r, i) => {
                  const t = (r.kind === "tool" ? [r.name, r.hint].join(" · ") : r.body)
                    .replace(/^[#>*\\\s]+/, "")
                    .replace(/\s+/g, " ")
                    .slice(0, 130);
                  return (
                    <button
                      title={t}
                      key={r.id}
                      className={i === active ? "selected" : ""}
                      onClick={() => locate(i)}
                    >
                      <span>{String(i + 1).padStart(2, "0")}</span>
                      <div>{t || kinds[r.kind]}</div>
                    </button>
                  );
                })}
                {!directory.length && <p>暂无条目</p>}
              </div>
              <div className="supply">
                <h3>
                  <Box />
                  供应链活动<span className="count">{counts.any}</span>
                </h3>
                {tags.map((t) => (
                  <button
                    key={t}
                    title={tagNames[t] + " · " + counts[t] + " 条"}
                    disabled={!counts[t]}
                    className={tag === t ? "selected" : ""}
                    onClick={() => {
                      search("");
                      find(false);
                      filterTag(tag === t ? "" : t);
                      if (window.innerWidth <= 1100) toggle(false);
                    }}
                  >
                    <span className={"tagIcon " + t}>
                      <TagIcon tag={t} />
                    </span>
                    {tagNames[t]}
                    <b>{counts[t]}</b>
                  </button>
                ))}
              </div>
            </aside>
          </>
        )}
      </div>
    </div>
  );
}
