import { useEffect, useRef, useState, type ReactNode } from "react";
import { AlertCircle, Check, Copy, LoaderCircle, X, Bot, Asterisk } from "lucide-react";

export type App = {
  id: string;
  name: string;
  root: string;
  sessions: string;
  extra?: string;
  format: string;
  builtin: boolean;
  exists: boolean;
  hasSessions: boolean;
};
export type Meta = {
  id: string;
  title: string;
  sessionId: string;
  cwd: string;
  updated: string;
  size: number;
  started: string;
  model: string;
  provider: string;
  bodyMatch?: boolean;
};
export type Entry = {
  id: number;
  kind: "user" | "assistant" | "step" | "tool" | "context";
  body: string;
  time: string;
  name?: string;
  hint?: string;
  status?: string;
  result?: string;
  tags?: string[];
  change?: boolean;
};
export type Detail = Meta & { entries: Entry[]; warnings: string[]; version: string };
export const tagNames: Record<string, string> = {
  download: "内容下载",
  git: "代码拉取",
  install: "依赖安装与更新",
  extract: "解压文件",
  publish: "发布与上传",
};
export const statuses: Record<string, string> = {
  success: "成功",
  error: "失败",
  returned: "已返回",
  unknown: "结果未知",
};
export const kinds = {
  user: "用户",
  assistant: "助手",
  context: "注入上下文",
  step: "过程说明",
  tool: "工具调用",
};
export const tail = (path: string) => path?.split(/[\\/]/).filter(Boolean).at(-1) || "未记录目录";
export const date = (value: string) => {
  const d = new Date(value);
  return isNaN(+d) ? "" : d.toLocaleDateString("sv-SE");
};
export const time = (value: string) => {
  const d = new Date(value);
  return isNaN(+d) ? "" : d.toTimeString().slice(0, 5);
};
export const errorText = (e: unknown) => (e instanceof Error ? e.message : String(e));

export async function api<T>(
  endpoint: string,
  params: Record<string, unknown> = {},
  signal?: AbortSignal,
): Promise<T> {
  const response = await fetch("/api/" + endpoint, {
    method: "POST",
    signal,
    headers: {
      "Content-Type": "application/json",
      "X-Local-Token": document.querySelector<HTMLMetaElement>("meta[name=local-token]")!.content,
    },
    body: JSON.stringify(params),
  });
  const data = await response.json();
  if (!response.ok) throw new Error(data.error || "读取失败");
  return data;
}
export function useResource<T>(
  endpoint: string,
  params: Record<string, string>,
  tick = 0,
  { interval = 0, revision = "", retry = false } = {},
) {
  const serialized = JSON.stringify(params),
    key = endpoint + serialized;
  const [state, set] = useState<{ data?: T; error?: string; key: string; busy: boolean }>({
    key: "",
    busy: true,
  });
  const refresh = useRef<(() => void) | null>(null);
  const lastRequest = useRef("");
  useEffect(() => {
    if (!endpoint) return;
    const c = new AbortController();
    let timer = 0,
      running = false,
      pending = false;
    // Coalesce revisions during a slow read. Repeatedly aborting it would starve active logs.
    async function load() {
      if (running) {
        pending = true;
        return;
      }
      window.clearTimeout(timer);
      running = true;
      let delay = interval;
      try {
        const data = await api<T>(endpoint, JSON.parse(serialized), c.signal);
        if (c.signal.aborted) return;
        set((old) => {
          if (
            interval &&
            old.key === key &&
            !old.error &&
            !old.busy &&
            JSON.stringify(old.data) === JSON.stringify(data)
          )
            return old;
          return { key, data, busy: false };
        });
      } catch (e) {
        if (c.signal.aborted) return;
        if (retry || interval) delay = 4000;
        set((old) => ({
          key,
          data: old.key === key ? old.data : undefined,
          error: errorText(e),
          busy: false,
        }));
      } finally {
        running = false;
        if (!c.signal.aborted && (pending || delay)) {
          timer = window.setTimeout(load, pending ? 0 : delay);
          pending = false;
        }
      }
    }
    refresh.current = load;
    const resume = () => {
      if (!document.hidden && !running) void load();
    };
    if (interval) document.addEventListener("visibilitychange", resume);
    return () => {
      c.abort();
      refresh.current = null;
      window.clearTimeout(timer);
      document.removeEventListener("visibilitychange", resume);
    };
  }, [key, interval, retry]);
  useEffect(() => {
    const request = JSON.stringify([key, tick, revision]);
    const pausing = !interval && !retry && lastRequest.current === request;
    lastRequest.current = request;
    if (endpoint && !(pausing && state.key === key && state.data)) refresh.current?.();
  }, [key, tick, revision, interval, retry]);
  return state.key === key ? state : { data: undefined, error: undefined, busy: !!endpoint };
}

export function AppIcon({ format }: { format: string }) {
  return (
    <span className={"appIcon " + format}>
      {format === "codex" ? (
        <svg
          width="23"
          height="23"
          viewBox="0 0 28 28"
          fill="none"
          stroke="currentColor"
          strokeWidth="1.95"
          strokeLinecap="round"
          strokeLinejoin="round"
        >
          {Array.from({ length: 6 }, (_, i) => (
            <path
              key={i}
              transform={"rotate(" + i * 60 + " 14 14)"}
              d="M14 9.7 7.4 13.5v5.8A6.1 6.1 0 0 0 18.8 22"
            />
          ))}
        </svg>
      ) : format === "claude" ? (
        <Asterisk size={23} strokeWidth={3} />
      ) : format === "pi" ? (
        "π"
      ) : (
        <Bot size={19} />
      )}
    </span>
  );
}
export function Notice({ error, busy, children }: { error?: string; busy?: boolean; children?: ReactNode }) {
  return (
    <div className={"notice " + (error ? "error" : "")}>
      {busy ? <LoaderCircle size={23} className="spin" /> : error ? <AlertCircle size={22} /> : null}
      {busy ? "正在读取…" : error || children}
    </div>
  );
}
export function Popup({
  button,
  children,
  align = "right",
  className = "",
}: {
  button: ReactNode;
  children: (close: () => void) => ReactNode;
  align?: string;
  className?: string;
}) {
  const [open, set] = useState(false);
  const el = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const close = (e: PointerEvent) => {
      if (!el.current?.contains(e.target as Node)) set(false);
    };
    const key = (e: KeyboardEvent) => {
      if (e.key === "Escape") set(false);
    };
    document.addEventListener("pointerdown", close);
    document.addEventListener("keydown", key);
    return () => {
      document.removeEventListener("pointerdown", close);
      document.removeEventListener("keydown", key);
    };
  }, [open]);
  return (
    <div ref={el} className={"popup " + className}>
      <button className="trigger" aria-expanded={open} onClick={() => set(!open)}>
        {button}
      </button>
      {open && <div className={"menu " + align}>{children(() => set(false))}</div>}
    </div>
  );
}
export function CopyText({ text }: { text: string }) {
  const [msg, set] = useState("");
  return (
    <button
      className="iconBtn copy"
      title={msg || "复制内容"}
      aria-label="复制内容"
      onClick={async () => {
        try {
          await navigator.clipboard.writeText(text);
          set("已复制");
        } catch {
          set("无法复制");
        }
        setTimeout(() => set(""), 1500);
      }}
    >
      {msg === "已复制" ? <Check /> : msg ? <X /> : <Copy />}
    </button>
  );
}
export function download(doc: Detail, title: string, app: App, rows: Entry[], scope: string) {
  const block = (s: string) => {
    const fence = "`".repeat(Math.max(2, ...(s.match(/`+/g) || []).map((v) => v.length)) + 1);
    return [fence, s, fence].join("\n");
  };
  const sections = rows.map((e) => {
    const label =
      e.kind === "assistant"
        ? app.name
        : e.kind === "tool"
          ? [e.name, statuses[e.status!], ...(e.tags || []).map((t) => tagNames[t])].join(" · ")
          : kinds[e.kind];
    return [
      "## " + label + " " + time(e.time),
      e.kind === "tool" || e.kind === "context" ? block(e.body) : e.body,
      e.result ? "**返回内容**\n\n" + block(e.result) : "",
    ]
      .filter(Boolean)
      .join("\n\n");
  });
  const contents = [
    "# " + title,
    "- 应用：" + app.name,
    "- 模型：" + (doc.model || "未记录"),
    "- 目录：" + (doc.cwd || "未记录"),
    "- 开始：" + doc.started,
    "- 导出范围：" + scope,
    "- 记录数：" + rows.length,
    "",
    ...doc.warnings.map((w) => "> " + w),
    "",
    sections.join("\n\n---\n\n"),
  ].join("\n");
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([contents], { type: "text/markdown;charset=utf-8" }));
  a.download =
    (title.replace(/[\\/:*?"<>|\r\n]/g, "_").slice(0, 60) || "会话") + "-" + scope.slice(0, 8) + ".md";
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 5000);
}
