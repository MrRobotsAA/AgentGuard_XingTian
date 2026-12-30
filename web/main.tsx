import { useEffect, useState, useRef, useMemo } from "react";
import { createRoot } from "react-dom/client";
import {
  MessagesSquare,
  SlidersHorizontal,
  RefreshCw,
  ChevronDown,
  Check,
  Plus,
  ArrowDownWideNarrow,
  ArrowUpWideNarrow,
  FolderClosed,
  Search,
  X,
  PanelLeft,
  Settings2,
  HardDrive,
  FileSearch,
  MessageSquareText,
  LibraryBig,
  Radio,
  PauseCircle,
  WifiOff,
  LayoutDashboard,
  FileScan,
  Network,
} from "lucide-react";
import { AppIcon, Notice, Popup, tail, time, date, useResource, type App, type Meta } from "./common";
import { Reader } from "./reader";
import { Settings, Editor } from "./settings";
import "./style.css";
import { Overview, type Snapshot } from "./overview";
import { Scanner } from "./scanner";
import { NetworkPage } from "./network";
import { Review } from "./review";

function pageFromHash() {
  if (location.hash === "#review") return "review";
  return location.hash === "#network" ? "network" : location.hash === "#scan" ? "scan" : "overview";
}

function groupDay(s: string) {
  const today = new Date(),
    yesterday = new Date();
  yesterday.setDate(today.getDate() - 1);
  return date(s) === date(today.toISOString())
    ? "今天"
    : date(s) === date(yesterday.toISOString())
      ? "昨天"
      : date(s);
}

function Shell() {
  const remote = location.protocol === "https:";
  const [tick, bump] = useState(0);
  const [page, setPage] = useState<"overview" | "sessions" | "settings" | "scan" | "network" | "review">(
    pageFromHash,
  );
  useEffect(() => {
    const change = () => setPage(pageFromHash());
    window.addEventListener("hashchange", change);
    return () => window.removeEventListener("hashchange", change);
  }, []);
  useEffect(() => {
    const hash = page === "scan" || page === "network" || page === "review" ? "#" + page : "";
    if (hash || pageFromHash() !== "overview")
      history.replaceState(null, "", location.pathname + location.search + hash);
  }, [page]);
  const home = page === "overview",
    settings = page === "settings";
  const [target, setTarget] = useState<{ id: string; entry: number }>();
  const [scope, setScope] = useState("");
  const [days, setDays] = useState(7);
  const [active, choose] = useState(() => localStorage.getItem("agentguard.app") || "codex");
  const [selected, select] = useState("");
  const [query, input] = useState(""),
    [q, setQ] = useState(""),
    [reverse, sort] = useState(false);
  const [editing, edit] = useState<App | null | undefined>(undefined);
  const [navOpen, toggleNav] = useState(() => window.innerWidth > 850);
  const [refreshed, notify] = useState(false);
  const [live, setLive] = useState(() => localStorage.getItem("agentguard.live") !== "off");
  const [newId, announce] = useState("");
  const lastList = useRef<{ app: string; ids: Set<string> } | null>(null);
  const apps = useResource<App[]>("apps", {}, tick);
  const app = apps.data?.find((a) => a.id === active) || apps.data?.[0];
  const report = useResource<Snapshot>(home ? "overview" : "", {}, tick, { interval: live ? 10000 : 0 });
  const list = useResource<{ items: Meta[]; warnings: string[] }>(
    app && page === "sessions" ? "list" : "",
    { app: app?.id || "", q },
    tick,
    { interval: live ? (q ? 4000 : 1500) : 0 },
  );
  const rows = useMemo(
    () => (reverse ? [...(list.data?.items || [])].reverse() : list.data?.items || []),
    [list.data, reverse],
  );
  const meta = rows.find((s) => s.id === selected) || rows[0];
  const incoming = newId && rows.find((s) => s.id === newId && s.id !== meta?.id);
  useEffect(() => {
    if (!app || page !== "sessions" || q) {
      lastList.current = null;
      announce("");
      return;
    }
    if (!list.data) return;
    // Keep the first opened conversation pinned even when the list reorders.
    if (meta && selected !== meta.id) select(meta.id);
    const previous = lastList.current;
    const added = previous?.app === app.id && list.data.items.find((s) => !previous.ids.has(s.id));
    if (added) announce(added.id);
    lastList.current = { app: app.id, ids: new Set(list.data.items.map((s) => s.id)) };
  }, [app, list.data, page, q, meta, selected]);
  useEffect(() => {
    if (newId === meta?.id) announce("");
  }, [newId, meta?.id]);
  const searchRef = useRef<HTMLInputElement>(null);
  const scrollRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const id = setTimeout(() => setQ(query.trim()), 320);
    return () => clearTimeout(id);
  }, [query]);
  useEffect(() => {
    scrollRef.current?.scrollTo(0, 0);
  }, [q, app?.id, reverse]);
  useEffect(() => {
    const handle = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        toggleNav(true);
        setPage("sessions");
        requestAnimationFrame(() => searchRef.current?.focus());
      }
    };
    const resize = () => toggleNav(window.innerWidth > 850);
    window.addEventListener("keydown", handle);
    window.addEventListener("resize", resize);
    return () => {
      window.removeEventListener("keydown", handle);
      window.removeEventListener("resize", resize);
    };
  }, []);
  function pick(id: string) {
    setTarget(undefined);
    choose(id);
    localStorage.setItem("agentguard.app", id);
    select("");
    input("");
    setQ("");
    if (window.innerWidth <= 850 && settings) toggleNav(false);
  }
  function go(config: boolean) {
    setPage(config ? "settings" : "sessions");
    if (window.innerWidth <= 850) toggleNav(false);
  }
  function refresh() {
    bump((x) => x + 1);
    notify(true);
    setTimeout(() => notify(false), 1300);
  }
  const busy = apps.busy || list.busy || report.busy;
  const loadError = apps.error || (home ? report.error : list.error);
  return (
    <div className="shell">
      <header className="top">
        <div className="brand">
          <img src="/icon.svg" alt="" />
          AgentGuard<span>刑天</span>
        </div>
        <nav>
          <button
            className={home ? "current" : ""}
            onClick={() => {
              setPage("overview");
              document.querySelector(".overview")?.scrollTo({ top: 0, behavior: "smooth" });
            }}
          >
            <LayoutDashboard />
            安全总览
          </button>
          <button className={page === "sessions" ? "current" : ""} onClick={() => go(false)}>
            <MessagesSquare />
            会话浏览
          </button>
          <button className={page === "scan" ? "current" : ""} onClick={() => setPage("scan")}>
            <FileScan />
            下载物扫描
          </button>
          <button className={page === "network" ? "current" : ""} onClick={() => setPage("network")}>
            <Network />
            网络监控
          </button>
          <button className={settings ? "current" : ""} onClick={() => go(true)}>
            <SlidersHorizontal />
            应用配置
          </button>
        </nav>
        <div className="topRight">
          {settings || page === "scan" || page === "network" || page === "review" ? (
            <span className="local" title={location.host}>
              <i />
              {remote ? "远程服务" : "本地服务"}
            </span>
          ) : (
            <button
              className={"liveSwitch " + (!live ? "paused" : loadError ? "offline" : "")}
              aria-label="实时更新"
              aria-pressed={live}
              title={loadError || (live ? "按服务端日志自动更新，点击暂停" : "点击恢复实时更新")}
              onClick={() => {
                localStorage.setItem("agentguard.live", live ? "off" : "on");
                setLive(!live);
              }}
            >
              {!live ? <PauseCircle /> : loadError ? <WifiOff /> : <Radio />}
              <span>{!live ? "已暂停" : apps.error ? "连接异常" : loadError ? "重试中" : "实时更新"}</span>
            </button>
          )}
          <b />
          <button
            title={remote ? "重新读取服务端数据" : "重新读取本机数据"}
            className="refresh"
            onClick={refresh}
          >
            <RefreshCw size={16} className={busy ? "spin" : ""} />
            <span>{busy ? "读取中" : refreshed ? "已刷新" : "刷新"}</span>
          </button>
        </div>
      </header>
      {apps.error || !app ? (
        <Notice error={apps.error} busy={apps.busy} />
      ) : page === "scan" ? (
        <Scanner tick={tick} />
      ) : page === "network" ? (
        <NetworkPage tick={tick} />
      ) : page === "review" ? (
        <Review
          apps={apps.data!}
          initial={scope}
          tick={tick}
          back={() => setPage("overview")}
          open={(appId, sessionId, entry) => {
            pick(appId);
            select(sessionId);
            setTarget({ id: sessionId, entry });
            go(false);
          }}
        />
      ) : home ? (
        <Overview
          apps={apps.data!}
          data={report.data}
          error={report.error}
          days={days}
          setDays={setDays}
          scope={scope}
          setScope={setScope}
          add={() => edit(null)}
          scan={() => setPage("scan")}
          review={() => setPage("review")}
          network={() => setPage("network")}
          configure={(id) => {
            if (id) pick(id);
            go(true);
          }}
          open={(appId, sessionId, entry) => {
            if (appId) pick(appId);
            if (sessionId) {
              select(sessionId);
              if (entry !== undefined) setTarget({ id: sessionId, entry });
            }
            go(false);
            if (!sessionId && window.innerWidth <= 850) toggleNav(true);
          }}
        />
      ) : (
        <div className="layout">
          {navOpen && <div className="scrim mobile" onClick={() => toggleNav(false)} />}
          {navOpen && (
            <aside className="library">
              {settings ? (
                <>
                  <div className="sideHead">
                    智能体应用
                    <button className="iconBtn" title="添加应用" onClick={() => edit(null)}>
                      <Plus />
                    </button>
                  </div>
                  {apps.data?.map((a) => (
                    <button
                      className={"appOption " + (a.id === app.id ? "selected" : "")}
                      key={a.id}
                      onClick={() => pick(a.id)}
                    >
                      <AppIcon format={a.format} />
                      <strong>{a.name}</strong>
                      {a.id === app.id && <Check size={15} />}
                    </button>
                  ))}
                  <button className="addApp" onClick={() => edit(null)}>
                    <Plus size={16} />
                    添加应用
                  </button>
                </>
              ) : (
                <>
                  <Popup
                    className="chooser"
                    align="left"
                    button={
                      <>
                        <AppIcon format={app.format} />
                        <strong>{app.name}</strong>
                        <ChevronDown size={16} />
                      </>
                    }
                  >
                    {(close) => (
                      <>
                        {apps.data?.map((a) => (
                          <button
                            className="appOption"
                            key={a.id}
                            onClick={() => {
                              pick(a.id);
                              close();
                            }}
                          >
                            <AppIcon format={a.format} />
                            <strong>{a.name}</strong>
                            {app.id === a.id && <Check size={16} />}
                          </button>
                        ))}
                        <hr />
                        <button
                          onClick={() => {
                            edit(null);
                            close();
                          }}
                        >
                          <Plus size={16} />
                          添加应用
                        </button>
                        <button
                          onClick={() => {
                            go(true);
                            close();
                          }}
                        >
                          <Settings2 size={16} />
                          管理应用
                        </button>
                      </>
                    )}
                  </Popup>
                  <div className="search">
                    <Search size={16} />
                    <input
                      ref={searchRef}
                      aria-label="搜索会话"
                      placeholder="搜索会话或内容"
                      value={query}
                      onChange={(e) => input(e.target.value)}
                    />
                    {query ? (
                      <button onClick={() => input("")}>
                        <X size={15} />
                      </button>
                    ) : (
                      <kbd>Ctrl K</kbd>
                    )}
                  </div>
                  <div className="sideHead">
                    会话列表 <span className="count">{rows.length}</span>
                    <button
                      className="iconBtn"
                      title={reverse ? "切换为最近优先" : "切换为最早优先"}
                      onClick={() => {
                        if (meta) select(meta.id);
                        sort(!reverse);
                      }}
                    >
                      {reverse ? <ArrowUpWideNarrow /> : <ArrowDownWideNarrow />}
                    </button>
                  </div>
                  {list.data?.warnings.map((s) => (
                    <div className="warning" key={s}>
                      {s}
                    </div>
                  ))}
                  <div className="sessions" ref={scrollRef}>
                    {!rows.length ? (
                      <Notice busy={list.busy} error={list.error}>
                        {q ? "没有匹配的会话" : "暂无会话"}
                      </Notice>
                    ) : (
                      rows.map((s, i) => (
                        <div key={s.id}>
                          {(!i || date(rows[i - 1].updated) !== date(s.updated)) && (
                            <div className="dateGroup">{groupDay(s.updated)}</div>
                          )}
                          <button
                            className={"session " + (s.id === meta?.id ? "selected" : "")}
                            title={s.title + "\n" + s.cwd}
                            onClick={() => {
                              setTarget(undefined);
                              select(s.id);
                              if (window.innerWidth <= 850) toggleNav(false);
                            }}
                          >
                            <div>
                              {s.bodyMatch && <FileSearch size={13} />}
                              {s.title}
                            </div>
                            <div>
                              <FolderClosed size={13} />
                              <span>{tail(s.cwd)}</span>
                              <time>{time(s.updated)}</time>
                            </div>
                          </button>
                        </div>
                      ))
                    )}
                  </div>
                  <button title={app.sessions} className="storage" onClick={() => go(true)}>
                    <HardDrive size={15} />
                    <span>{app.sessions}</span>
                    <Settings2 size={15} />
                  </button>
                </>
              )}
            </aside>
          )}
          <main>
            {incoming && !settings && (
              <div className="newSession" role="status">
                <button
                  onClick={() => {
                    select(incoming.id);
                    announce("");
                  }}
                >
                  <MessagesSquare size={15} />
                  新会话<span>{incoming.title}</span>查看
                </button>
                <button aria-label="忽略新会话提示" onClick={() => announce("")}>
                  <X size={15} />
                </button>
              </div>
            )}
            <button
              className="navToggle iconBtn"
              aria-label="切换侧栏"
              title="切换侧栏"
              onClick={() => toggleNav(!navOpen)}
            >
              <PanelLeft />
            </button>
            {settings ? (
              <Settings
                key={app.id}
                app={app}
                tick={tick}
                edit={edit}
                onSaved={(id) => {
                  pick(id);
                  refresh();
                }}
              />
            ) : meta ? (
              <Reader
                key={app.id + meta.id}
                app={app}
                meta={meta}
                tick={tick}
                live={live}
                initial={meta.bodyMatch ? q : ""}
                target={meta.id === target?.id ? target.entry : undefined}
              />
            ) : (
              <div className="empty">
                {list.error || list.busy ? (
                  <Notice busy={list.busy} error={list.error} />
                ) : (
                  <>
                    {q ? <FileSearch /> : <LibraryBig />}
                    <h2>{q ? "未找到匹配的会话" : app.name + " 暂无会话"}</h2>
                    <p>
                      {q
                        ? "尝试其他关键词，或清除搜索条件。"
                        : app.hasSessions
                          ? "当前目录中还没有可读取的 JSONL 会话。"
                          : "未找到会话目录，请检查应用路径。"}
                    </p>
                    {!q && <code>{app.sessions}</code>}
                    <button className="primary" onClick={() => (q ? input("") : go(true))}>
                      {q ? <MessageSquareText /> : <Settings2 />}
                      {q ? "查看全部会话" : "应用配置"}
                    </button>
                  </>
                )}
              </div>
            )}
          </main>
        </div>
      )}
      {editing !== undefined && (
        <Editor
          app={editing}
          cancel={() => edit(undefined)}
          onSaved={(id) => {
            edit(undefined);
            pick(id);
            refresh();
            go(true);
          }}
        />
      )}
    </div>
  );
}
createRoot(document.getElementById("root")!).render(<Shell />);
