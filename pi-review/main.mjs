import { readFileSync } from "node:fs";
import { investigate } from "./review.mjs";
try {
  const { data, key } = JSON.parse(readFileSync(0, "utf8"));
  const output = await investigate(data, key);
  process.stdout.write(JSON.stringify(output));
} catch (e) {
  // Never forward SDK errors, model messages, or request metadata to the UI.
  const error = /^(400|401|403|429|5\d\d)$/.test(e.message) ? e.message : "incomplete";
  process.stdout.write(JSON.stringify({ error }));
}
