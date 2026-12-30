// Isolated Pi runtime. Receives only the projected case and a credential on stdin.
import { readFileSync } from "node:fs";
import { Agent } from "@earendil-works/pi-agent-core";
import { stream } from "@earendil-works/pi-ai/api/anthropic-messages";
import { obj, arr, str } from "@earendil-works/pi-schema";

const sources = ["inspect_log", "inspect_traffic", "inspect_yara"];
const descriptions = [
  "查阅工具活动及返回状态异常",
  "查阅已关联连接和观测缺口",
  "查阅包及 YARA 命中和关联级别",
];
const result = (data, terminate = false) => ({
  content: [{ type: "text", text: JSON.stringify(data) }],
  details: {},
  terminate,
});

export async function investigate(data, apiKey, streamFn) {
  const trace = [];
  let review = null;
  const tools = sources.map((name, i) => ({
    name,
    label: name,
    description: descriptions[i],
    parameters: obj({}),
    async execute() {
      trace.push(name);
      return result(data[name]);
    },
  }));
  tools.push({
    name: "submit_review",
    label: "提交复核",
    description: "按优先级提交证据索引与下一步，最多三条。",
    parameters: obj({
      priorities: arr(obj({ id: str(), refs: arr(str()), action: str() }), { maxLength: 3 }),
    }),
    async execute(_, { priorities }) {
      if (!sources.every((k) => trace.includes(k))) return result({ error: "请先查阅三个证据源" });
      const all = sources.flatMap((k) => data[k].candidates);
      const seen = new Set();
      if ((all.length && !priorities.length) || priorities.length > 3) return result({ error: "请核对条数" });
      for (const p of priorities) {
        const found = all.find((c) => c.id === p.id);
        if (
          !found ||
          seen.has(p.id) ||
          !found.actions.includes(p.action) ||
          JSON.stringify([...p.refs].sort()) !== JSON.stringify([...found.refs].sort())
        )
          return result({ error: "候选、refs 或 action 无效，请从工具结果逐项复制" });
        seen.add(p.id);
      }
      trace.push("submit_review");
      review = priorities;
      return result({ accepted: true }, true);
    },
  });
  const model = {
    id: "MiniMax-M4",
    name: "MiniMax-M4",
    provider: "minimax",
    api: "anthropic-messages",
    baseUrl: "https://api.minimax.cn/anthropic",
    reasoning: false,
    input: ["text"],
    contextWindow: 128000,
    maxTokens: 2048,
    cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
  };
  let turns = 0;
  const agent = new Agent({
    initialState: {
      model,
      systemPrompt: readFileSync(new URL("./prompt.md", import.meta.url), "utf8"),
      tools,
    },
    toolExecution: "sequential",
    streamFn: (m, ctx, opts) => {
      if (++turns > 6 || review !== null) throw Error("turn limit");
      return (streamFn || stream)(m, ctx, {
        ...opts,
        apiKey,
        maxTokens: 2048,
        cacheRetention: "none",
        maxRetries: 0,
        fetch: (url, init) => fetch(url, { ...init, redirect: "error" }),
      });
    },
  });
  await agent.prompt("按流程调用三个取证工具并提交复核结果。");
  if (!review) {
    const msg = agent.state.errorMessage || "";
    const status = msg.match(/\b(?:401|403|429|400|5\d\d)\b/)?.[0];
    throw Error(status || "incomplete");
  }
  return { priorities: review, trace };
}
