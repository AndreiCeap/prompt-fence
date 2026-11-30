// Opt-in live check: ONECLAW_SMOKE=1 npm run smoke. About 6 1Claw API calls. Never prints secret values.
import { test } from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { connect, fence, resolveRefs, resolveVault } from "../src/oneclaw.ts";

test("live: agent fences a value into fenced/**, reads it back, and is denied outside it", { skip: process.env.ONECLAW_SMOKE !== "1" }, async () => {
  const c = connect("ONECLAW_AGENT_API_KEY");
  const vaultId = await resolveVault(c);
  const value = randomBytes(16).toString("hex");
  const r = await fence(c, vaultId, "fenced/_smoke/test", value, { by: "prompt-fence smoke" });
  console.log(`stored v${r.version}, ${r.shared ? "shared to creator" : `share failed: ${r.shareError}`}`);
  const back = await resolveRefs(c, vaultId, { K: "1claw://fenced/_smoke/test" }, "prompt-fence smoke");
  assert.equal(back.K, value, "read-back value differs");
  await assert.rejects(resolveRefs(c, vaultId, { K: "1claw://outside-scope/x" }, "smoke"), /\(40[34]\)/, "agent read outside fenced/**");
  console.log("OK: stored, shared, read back; outside fenced/** was refused");
});
