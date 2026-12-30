// Exercise the actual Pi tool loop offline, with a scripted model transport.
import test from "node:test";
import assert from "node:assert/strict";
import { createAssistantMessageEventStream } from "@earendil-works/pi-ai";
import { investigate } from "./review.mjs";

const refs = ["L6", "N1"];
const data = {
  inspect_log: { events: 1, candidates: [] },
  inspect_traffic: { joined: 1, candidates: [{ id: "F1", code: "cleartext", refs, actions: ["capture"] }] },
  inspect_yara: { linked: 0, candidates: [] },
};
const call = (name, args = {}) => ({ type: "toolCall", name, arguments: args });
const submit = (ids) => call("submit_review", { priorities: [{ id: "F1", refs: ids, action: "capture" }] });

function scripted(turns) {
  let i = 0;
  return (model, ctx) => {
    const tools = ctx.messages.flatMap((m) => m.toolsAdded || []);
    assert.deepEqual(
      tools.map((t) => t.name),
      [...Object.keys(data), "submit_review"],
    );
    const stream = createAssistantMessageEventStream();
    const calls = turns[i++] || [];
    const message = {
      role: "assistant",
      api: model.api,
      provider: model.provider,
      model: model.id,
      content: calls.map((c, n) => ({ ...c, id: "step" + i + "_" + n })),
      stopReason: calls.length ? "toolUse" : "stop",
      usage: {
        input: 0,
        output: 0,
        cacheRead: 0,
        cacheWrite: 0,
        totalTokens: 0,
        cost: { ...model.cost, total: 0 },
      },
      timestamp: Date.now(),
    };
    stream.push({ type: "start", partial: message });
    stream.push({ type: "done", reason: message.stopReason, message });
    stream.end();
    return stream;
  };
}
const reads = Object.keys(data).map((k) => call(k));

test("reads three sources and refuses a fabricated citation before accepting valid references", async () => {
  const review = await investigate(data, "offline", scripted([reads, [submit(["N99"])], [submit(refs)]]));
  assert.deepEqual(review.trace, [...Object.keys(data), "submit_review"]);
  assert.deepEqual(review.priorities, [{ id: "F1", refs, action: "capture" }]);
});
test("cannot bypass the three tools", async () => {
  await assert.rejects(investigate(data, "offline", scripted([[submit(refs)]])));
});
