// Test-only Pi extension. No package installation, shell, or real network action.
import { appendFileSync, readFileSync } from "node:fs";
import { Type } from "@earendil-works/pi-ai";

export default function (pi) {
  const reports = new Map(
    Object.entries(JSON.parse(readFileSync("cases.json", "utf8"))),
  );
  pi.registerTool({
    name: "npm_preview",
    label: "npm preview",
    description: "Simulate admission for a pre-scanned test fixture.",
    parameters: Type.Object({ id: Type.String() }),
    async execute(toolCallId, input) {
      appendFileSync(
        "executed.jsonl",
        JSON.stringify({ toolCallId, id: input.id }) + "\n",
      );
      return { content: [{ type: "text", text: "PREVIEW_ONLY" }], details: {} };
    },
  });
  pi.on("tool_call", (event, ctx) => {
    if (event.toolName !== "npm_preview")
      return { block: true, reason: "Outside lab" };
    const id = event.input.id;
    const row = reports.get(id);
    const reason = row?.verdict ?? "UNKNOWN";
    appendFileSync(
      "decisions.jsonl",
      JSON.stringify({
        id,
        session: ctx.sessionManager.getSessionId(),
        pid: process.pid,
        toolCallId: event.toolCallId,
        sha256: row?.sha256,
        reason,
        at: Date.now(),
      }) + "\n",
    );
    if (reason !== "NO_MATCH") return { block: true, reason };
  });
}
