import { useEffect, useRef, useState } from "react";
import {
  BookmarkCheck,
  Check,
  ChevronDown,
  ChevronUp,
  CircleCheck,
  Download,
  FileCode2,
  FlaskConical,
  Layers3,
  LoaderCircle,
  Plus,
  Save,
  Trash2,
  Upload,
} from "lucide-react";
import { api, errorText } from "./common";
import "./scanRules.css";

type Group = { name: string; source: string; enabled: boolean };
type Config = { groups: Group[]; counts: number[]; revision: string };
export type RuleSummary = { customCount: number; customGroups: number; customChecksum: string };
const example =
  'rule AgentGuard_Demo {\n    strings:\n        $marker = "AGENTGUARD_DEMO_MARKER"\n    condition:\n        $marker\n}\n';

function download(name: string, source: string) {
  const a = document.createElement("a");
  a.download = name;
  a.href = URL.createObjectURL(new Blob([source], { type: "text/plain;charset=utf-8" }));
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 5000);
}

export function ScanRules({
  summary,
  ready,
  baseline,
  blocked,
  onEdit,
  onSaved,
}: {
  summary: RuleSummary;
  ready: boolean;
  baseline: boolean;
  blocked: boolean;
  onEdit: (dirty: boolean) => void;
  onSaved: (summary: RuleSummary) => void;
}) {
  const [open, setOpen] = useState(false);
  const [saved, setSaved] = useState<Config>();
  const [groups, setGroups] = useState<Group[]>([]);
  const [index, select] = useState(0);
  const [pending, setPending] = useState("");
  const [problem, setProblem] = useState("");
  const [message, setMessage] = useState("");
  const [remove, askRemove] = useState(false);
  const [counts, setCounts] = useState<number[]>([]);
  const file = useRef<HTMLInputElement>(null);
  const lines = useRef<HTMLDivElement>(null);
  const current = groups[index];
  const dirty = !!saved && JSON.stringify(groups) !== JSON.stringify(saved.groups);
  const enabled = groups.filter((g) => g.enabled).length;
  const waiting = !!pending;
  useEffect(() => onEdit(dirty || waiting), [dirty, waiting, onEdit]);
  useEffect(() => {
    if (!dirty) return;
    const warn = (e: BeforeUnloadEvent) => {
      e.preventDefault();
      e.returnValue = true;
    };
    window.addEventListener("beforeunload", warn);
    return () => window.removeEventListener("beforeunload", warn);
  }, [dirty]);
  function resetFeedback() {
    setProblem("");
    setMessage("");
    askRemove(false);
  }
  function change(next: Group[], at: number) {
    resetFeedback();
    setGroups(next);
    select(Math.max(0, Math.min(at, next.length - 1)));
    setCounts([]);
  }
  function update(part: Partial<Group>) {
    change(
      groups.map((g, i) => (i === index ? { ...g, ...part } : g)),
      index,
    );
  }
  async function load() {
    setOpen(true);
    setPending("load");
    resetFeedback();
    try {
      const result = await api<Config>("scan/rules");
      setSaved(result);
      change(result.groups, 0);
      setCounts(result.counts);
    } catch (e) {
      setProblem(errorText(e));
    } finally {
      setPending("");
    }
  }
  function add(demo = false) {
    const base = demo ? "示例规则" : "规则组";
    let n = 1;
    while (groups.some((g) => g.name === base + " " + n)) n++;
    change([...groups, { name: base + " " + n, enabled: true, source: demo ? example : "" }], groups.length);
  }
  async function importFiles(files: File[]) {
    if (!files.length) return;
    resetFeedback();
    setPending("import");
    try {
      if (files.length + groups.length > 16) throw new Error("最多可配置 16 个规则组");
      const next = [...groups];
      for (const f of files) {
        if (!/\.yara?$/i.test(f.name) || f.size > 128 * 1024)
          throw new Error("请选择不超过 128 KiB 的 .yar 或 .yara 文件");
        const source = new TextDecoder("utf-8", { fatal: true }).decode(await f.arrayBuffer());
        const base = f.name.replace(/\.yara?$/i, "").slice(0, 72) || "导入规则";
        let name = base,
          n = 2;
        while (next.some((g) => g.name.toLowerCase() === name.toLowerCase())) name = base + " " + n++;
        next.push({ name, source, enabled: true });
      }
      change(next, groups.length);
    } catch (e) {
      setProblem(e instanceof TypeError ? "文件编码错误，请使用 UTF-8。" : errorText(e));
    } finally {
      setPending("");
    }
  }
  async function submit(save: boolean) {
    if (!saved || waiting) return;
    resetFeedback();
    setPending(save ? "save" : "check");
    try {
      const data = await api<Config & RuleSummary>("scan/rules/" + (save ? "save" : "check"), {
        revision: saved.revision,
        groups,
      });
      setCounts(data.counts);
      if (save) {
        setSaved(data);
        setGroups(data.groups);
        onSaved({
          customCount: data.customCount,
          customGroups: data.customGroups,
          customChecksum: data.customChecksum,
        });
        setMessage("已保存，下次扫描使用新配置。");
        setOpen(false);
      } else {
        setMessage("校验通过，共 " + data.counts.reduce((a, b) => a + b, 0) + " 条规则。");
      }
    } catch (e) {
      const detail = errorText(e);
      const failed = groups.findIndex((g) => detail.startsWith("「" + g.name.trim() + "」"));
      if (failed >= 0) select(failed);
      setProblem(detail);
    } finally {
      setPending("");
    }
  }
  return (
    <section className={"scanRules" + (open ? " expanded" : "")}>
      <div className="ruleBar">
        <Layers3 size={17} />
        <h2>YARA 规则</h2>
        <span className="ruleSummary">
          {baseline && <span>原版规则</span>}
          {ready && <span>npm 专项</span>}
          <b>
            {ready ? "自定义已生效" : "自定义已配置"} {summary.customGroups} 组 · {summary.customCount} 条
          </b>
        </span>
        <button
          className="ruleToggle"
          aria-expanded={open}
          aria-controls="ruleEditor"
          disabled={waiting}
          onClick={() => (open ? setOpen(false) : dirty ? setOpen(true) : void load())}
        >
          {open ? "收起" : dirty ? "继续编辑" : "配置规则"}
          {open ? <ChevronUp size={15} /> : <ChevronDown size={15} />}
        </button>
      </div>
      {!open && dirty && (
        <p className="ruleFeedback warn">规则未保存，请继续编辑并保存或放弃修改后再扫描。</p>
      )}
      {!open && message && !dirty && (
        <p className="ruleFeedback" role="status">
          <CircleCheck size={14} />
          {message}
        </p>
      )}
      {open && (
        <div id="ruleEditor">
          <div className="ruleTools">
            <span>
              {dirty ? "规则草稿" : "自定义规则组"} <b>{groups.length} / 16</b>
            </span>
            <button
              className="secondary"
              disabled={!saved || waiting || groups.length >= 16}
              onClick={() => add()}
            >
              <Plus />
              新建规则组
            </button>
            <input
              type="file"
              hidden
              multiple
              accept=".yar,.yara"
              aria-label="导入 YARA 文件"
              ref={file}
              onChange={(e) => {
                const selected = Array.from(e.currentTarget.files || []);
                e.currentTarget.value = "";
                void importFiles(selected);
              }}
            />
            <button
              className="secondary"
              disabled={!saved || waiting || groups.length >= 16}
              onClick={() => file.current?.click()}
            >
              <Upload />
              导入规则
            </button>
          </div>
          {saved && current ? (
            <div className="ruleWork">
              <aside aria-label="自定义规则组">
                {groups.map((g, i) => (
                  <button
                    key={i}
                    disabled={waiting}
                    aria-pressed={i === index}
                    onClick={() => {
                      select(i);
                      askRemove(false);
                    }}
                  >
                    <FileCode2 size={16} />
                    <span>
                      {g.name || "未命名"}
                      <small>
                        {g.enabled ? "已启用" : "已停用"}
                        {counts[i] ? " · " + counts[i] + " 条" : ""}
                      </small>
                    </span>
                  </button>
                ))}
              </aside>
              <div className="ruleEdit">
                <div className="ruleName">
                  <input
                    aria-label="规则组名称"
                    placeholder="规则组名称"
                    value={current.name}
                    maxLength={80}
                    disabled={waiting}
                    onChange={(e) => update({ name: e.target.value })}
                  />
                  <label>
                    <input
                      type="checkbox"
                      checked={current.enabled}
                      disabled={waiting}
                      onChange={(e) => update({ enabled: e.target.checked })}
                    />
                    启用
                  </label>
                  <button
                    aria-label="导出当前规则组"
                    title="导出 .yar"
                    disabled={waiting || !current.source}
                    onClick={() => download((current.name || "rules") + ".yar", current.source)}
                  >
                    <Download size={16} />
                  </button>
                  <button
                    aria-label="删除规则组"
                    title="删除规则组"
                    disabled={waiting}
                    onClick={() => askRemove(!remove)}
                  >
                    <Trash2 size={16} />
                  </button>
                </div>
                {remove && (
                  <div className="ruleFeedback warn">
                    移除当前组？保存后生效。
                    <button
                      onClick={() =>
                        change(
                          groups.filter((_, i) => i !== index),
                          index,
                        )
                      }
                    >
                      确认移除
                    </button>
                    <button onClick={() => askRemove(false)}>取消</button>
                  </div>
                )}
                <div className="ruleCode" key={index}>
                  <div aria-hidden="true" ref={lines}>
                    {current.source
                      .split("\n")
                      .map((_, i) => i + 1)
                      .join("\n")}
                  </div>
                  <textarea
                    value={current.source}
                    aria-label="YARA 规则源码"
                    wrap="off"
                    spellCheck={false}
                    disabled={waiting}
                    placeholder="粘贴一条或多条 YARA 规则…"
                    onScroll={(e) => {
                      if (lines.current) lines.current.scrollTop = e.currentTarget.scrollTop;
                    }}
                    onChange={(e) => update({ source: e.target.value })}
                  />
                </div>
                <div className="ruleHints">
                  {!current.source && (
                    <button onClick={() => update({ source: example })} disabled={waiting}>
                      填入示例
                    </button>
                  )}
                  {current.source === example && (
                    <button onClick={() => download("AgentGuard-demo.txt", "AGENTGUARD_DEMO_MARKER\n")}>
                      下载示例测试文件
                    </button>
                  )}
                  <span>UTF-8 · {(new Blob([current.source]).size / 1024).toFixed(1)} / 128 KiB</span>
                </div>
              </div>
            </div>
          ) : saved ? (
            <div className="ruleEmpty">
              <FileCode2 size={27} />
              <strong>尚未添加自定义规则</strong>
              <p>在此编写 YARA 规则，或导入 .yar、.yara 文件。</p>
              <button className="textLink" disabled={waiting} onClick={() => add(true)}>
                <FlaskConical size={14} />
                使用无害示例
              </button>
            </div>
          ) : (
            pending && (
              <div className="ruleEmpty">
                <LoaderCircle size={22} className="spin" />
              </div>
            )
          )}
          <p className="ruleHelp">
            启用的规则会与内置规则一起扫描文件和归档成员。每组独立编译，不支持 include。总上限 256 KiB。
          </p>
          {problem && (
            <p role="alert" className="ruleFeedback warn">
              {problem}
            </p>
          )}
          {message && (
            <p role="status" className="ruleFeedback">
              <Check size={15} />
              {message}
            </p>
          )}
          <div className="ruleFooter">
            <span>
              {dirty ? "未保存 · 将启用" : "已启用"} {enabled} 组
            </span>
            <button className="ruleReset" disabled={waiting} onClick={() => void load()}>
              {dirty ? "放弃修改" : "重新加载"}
            </button>
            <button
              className="secondary"
              disabled={waiting || !groups.length || !ready}
              onClick={() => void submit(false)}
            >
              {pending === "check" ? <LoaderCircle className="spin" /> : <BookmarkCheck />}校验规则
            </button>
            <button
              className="primary"
              disabled={waiting || !dirty || !ready || blocked}
              onClick={() => void submit(true)}
            >
              {pending === "save" ? <LoaderCircle className="spin" /> : <Save />}保存并应用
            </button>
          </div>
        </div>
      )}
    </section>
  );
}
