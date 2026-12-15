import { useEffect, useState } from "react";
import {
  Check,
  FileCode2,
  FolderCog,
  Pencil,
  Plus,
  ShieldCheck,
  Trash2,
  X,
  ChevronRight,
  Settings2,
  ScanSearch,
  AlertCircle,
} from "lucide-react";
import { AppIcon, CopyText, Notice, api, errorText, useResource, type App } from "./common";
const formats: Record<string, string> = {
  codex: "Codex · rollout JSONL",
  claude: "Claude Code · JSONL",
  pi: "Pi · JSONL",
  generic: "通用 JSONL",
};
const fields: Record<string, string> = {
  model: "默认模型",
  provider: "模型提供商",
  effort: "推理强度",
  endpoint: "服务地址",
  approval: "审批模式",
  sandbox: "沙箱模式",
};
type Info = { info: Record<string, string>; files: { id: string; name: string; size: number }[] };
export function Settings({
  app,
  tick,
  edit,
  onSaved,
}: {
  app: App;
  tick: number;
  edit: (v: App | null) => void;
  onSaved: (id: string) => void;
}) {
  const config = useResource<Info>("config", { app: app.id }, tick);
  const [selected, show] = useState(""),
    [remove, ask] = useState(false),
    [err, fail] = useState("");
  const files = config.data?.files || [];
  const current = files.find((f) => f.id === selected) || files[0];
  const file = useResource<{ text: string }>(
    current ? "file" : "",
    { app: app.id, id: current?.id || "" },
    tick,
  );
  const data = config.data?.info || {};
  async function del() {
    try {
      await api("remove", { id: app.id });
      onSaved("codex");
    } catch (e) {
      fail(errorText(e));
    }
  }
  return (
    <div className="settings">
      <div className="settingsHead">
        <h1>应用配置</h1>
        <button className="primary" onClick={() => edit(null)}>
          <Plus />
          添加应用
        </button>
      </div>
      <div className="settingsContent">
        <section className="panel">
          <div className="panelHead">
            <AppIcon format={app.format} />
            <h2>{app.name}</h2>
            <span className={"status " + (app.exists ? "success" : "")}>
              {app.exists ? "目录可用" : "目录不存在"}
            </span>
            <button className="secondary" onClick={() => edit(app)}>
              <Pencil />
              编辑应用
            </button>
            {!app.builtin && (
              <button className="iconBtn danger" aria-label="移除应用" onClick={() => ask(true)}>
                <Trash2 />
              </button>
            )}
          </div>
          {remove && (
            <div className="confirm">
              仅移除应用记录，保留本机文件。<button onClick={() => ask(false)}>取消</button>
              <button onClick={del}>确认移除</button>
              {err}
            </div>
          )}
          <div className="locations">
            {Object.entries({
              应用目录: app.root,
              会话目录: app.sessions,
              会话格式: formats[app.format],
            }).map(([key, val]) => (
              <div key={key}>
                <span>{key}</span>
                <code>{val}</code>
                {key !== "会话格式" && <CopyText text={val} />}
              </div>
            ))}
          </div>
          <div className="facts">
            {Object.keys(fields)
              .filter((k) => k === "model" || k === "provider" || data[k])
              .map((k) => (
                <div key={k}>
                  <span>{fields[k]}</span>
                  <strong>{data[k] || "未配置"}</strong>
                </div>
              ))}
          </div>
        </section>
        <div className="configTitle">
          <h2>
            <FolderCog size={19} />
            配置文件<span className="count">{files.length}</span>
          </h2>
          <span>
            <ShieldCheck size={15} />
            只读预览 · 敏感字段已隐藏
          </span>
        </div>
        <section className="panel configFiles">
          {!current ? (
            <Notice error={config.error} busy={config.busy}>
              <ScanSearch size={28} />
              在应用目录中未找到可预览的配置文件
            </Notice>
          ) : (
            <>
              <div className="fileList">
                {files.map((f) => (
                  <button
                    key={f.id}
                    title={f.name}
                    className={current.id === f.id ? "selected" : ""}
                    onClick={() => show(f.id)}
                  >
                    <FileCode2 />
                    <span>{f.name}</span>
                    <ChevronRight />
                  </button>
                ))}
              </div>
              <div className="preview">
                <div>
                  <span>{current.name}</span>
                  <small>{(current.size / 1024).toFixed(1)} KB</small>
                  <CopyText text={file.data?.text || ""} />
                </div>
                {file.data ? (
                  <pre>{file.data.text || "空文件"}</pre>
                ) : (
                  <Notice busy={file.busy} error={file.error} />
                )}
              </div>
            </>
          )}
        </section>
        <p className="footnote">
          展示应用目录内已识别的配置、规则和指令文件。可在「编辑应用」中补充其他配置文件。认证与密钥文件不提供预览。会话实际使用的模型以会话详情为准。
        </p>
      </div>
    </div>
  );
}
export function Editor({
  app,
  cancel,
  onSaved,
}: {
  app: App | null;
  cancel: () => void;
  onSaved: (id: string) => void;
}) {
  const [name, setName] = useState(app?.name || ""),
    [format, setFormat] = useState(app?.format || "generic");
  const [root, setRoot] = useState(app?.root || ""),
    [dir, setDir] = useState(app?.sessions || "");
  const [extra, setExtra] = useState(app?.extra || "");
  function sub(path: string, fmt: string) {
    return path
      ? path.replace(/[\\/]+$/, "") +
          (path.includes("\\") ? "\\" : "/") +
          (fmt === "claude" ? "projects" : "sessions")
      : "";
  }
  const [linked, link] = useState(!app || dir === sub(root, format));
  const [err, fail] = useState(""),
    [busy, setBusy] = useState(false);
  useEffect(() => {
    function esc(e: KeyboardEvent) {
      if (e.key === "Escape" && !busy) cancel();
    }
    window.addEventListener("keydown", esc);
    return () => window.removeEventListener("keydown", esc);
  }, [busy]);
  return (
    <div className="modal" role="dialog" aria-label={app ? "编辑应用" : "添加应用"} aria-modal="true">
      <form
        onSubmit={async (e) => {
          e.preventDefault();
          setBusy(true);
          fail("");
          try {
            const result = await api<{ id: string }>("save", {
              id: app?.id || "",
              name,
              format,
              root,
              extra,
              sessions: linked ? sub(root, format) : dir,
            });
            onSaved(result.id);
          } catch (e) {
            fail(errorText(e));
            setBusy(false);
          }
        }}
      >
        <h2>
          <Settings2 size={20} />
          {app ? "编辑应用" : "添加应用"}
          <button type="button" aria-label="关闭" className="iconBtn" onClick={cancel}>
            <X />
          </button>
        </h2>
        <label>
          应用名称
          <input
            required
            maxLength={45}
            placeholder="例如 My Agent"
            autoFocus
            value={name}
            onChange={(e) => setName(e.target.value)}
          />
        </label>
        <label>
          会话格式
          <select disabled={app?.builtin} value={format} onChange={(e) => setFormat(e.target.value)}>
            {Object.entries(formats).map(([k, v]) => (
              <option key={k} value={k}>
                {v}
              </option>
            ))}
          </select>
        </label>
        <label>
          应用目录
          <input
            required
            placeholder="配置文件所在目录的绝对路径"
            value={root}
            onChange={(e) => setRoot(e.target.value)}
          />
        </label>
        <label>
          会话目录
          <input
            required
            placeholder="存放 JSONL 文件的目录"
            value={linked ? sub(root, format) : dir}
            onChange={(e) => {
              setDir(e.target.value);
              link(false);
            }}
          />
        </label>
        <label>
          额外配置文件（可选）
          <textarea
            rows={2}
            placeholder="每行一个相对应用目录的路径，如 plugins/local.json"
            value={extra}
            onChange={(e) => setExtra(e.target.value)}
          />
        </label>
        <p>支持自定义路径和 ~ 用户目录。仅读取日志与配置，不会修改原应用。</p>
        {err && (
          <div className="warning">
            <AlertCircle size={14} />
            {err}
          </div>
        )}
        <footer>
          <button type="button" className="secondary" onClick={cancel}>
            取消
          </button>
          <button className="primary" disabled={busy}>
            <Check />
            保存应用
          </button>
        </footer>
      </form>
    </div>
  );
}
