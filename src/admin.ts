// Human-only commands (ONECLAW_API_KEY, a 1ck_ key): one-time setup, and the audit / risk report.
import { chmodSync, existsSync, readFileSync, writeFileSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { type Client, ok } from "./oneclaw.ts";

export const CANARY = "fenced/_canary/aws-root-key";

export async function setup(c: Client, envFile = ".env", log = console.log) {
  if (existsSync(envFile) && /^ONECLAW_AGENT_API_KEY=./m.test(readFileSync(envFile, "utf8")))
    throw new Error(`${envFile} already has ONECLAW_AGENT_API_KEY. Setup already ran; remove it to start over.`);

  const vaultId = process.env.ONECLAW_VAULT_ID || ok("create vault", await c.vault.create({ name: "prompt-fence" })).id;
  log(`vault      ${vaultId}`);

  // Scoped agent: 5-minute tokens, pinned to this one vault, no Intents/Shroud.
  const created = ok("create agent", await c.agents.create({
    name: "prompt-fence", description: "Moves leaked keys out of commits into the vault",
    token_ttl_seconds: 300, vault_ids: [vaultId],
  }));
  if (!created.api_key) throw new Error("1Claw: agent created without an API key (auth_method must be api_key).");
  log(`agent      ${created.agent.id}  (token TTL 300 s, vault-pinned)`);

  // Deny by default: the agent may only touch fenced/**.
  ok("grant policy", await c.access.grantAgent(vaultId, created.agent.id, ["read", "write"], { secretPathPattern: "fenced/**" }));
  log("policy     read,write on fenced/** only");

  // A decoy credential inside the agent's own scope: anyone dumping fenced/** trips the risk engine.
  const decoy = "AKIA" + randomBytes(8).toString("hex").toUpperCase();
  ok("store canary", await c.secrets.set(vaultId, CANARY, decoy, { type: "api_key", metadata: { honeytoken: true } }));
  await c.risk.createHoneytoken({ vault_id: vaultId, secret_path: CANARY, notes: "prompt-fence canary" });
  log(`honeytoken ${CANARY}`);

  // The agent key is written once to the untracked .env, never printed.
  // The placeholders copied from .env.example are dropped so each var is set exactly once.
  const kept = existsSync(envFile) ? readFileSync(envFile, "utf8").replace(/^ONECLAW_(AGENT_API_KEY|AGENT_ID|VAULT_ID)=[ \t]*$\n?/gm, "") : "";
  const sep = kept && !kept.endsWith("\n") ? "\n" : "";
  writeFileSync(envFile, `${kept}${sep}ONECLAW_AGENT_API_KEY=${created.api_key}\nONECLAW_AGENT_ID=${created.agent.id}\nONECLAW_VAULT_ID=${vaultId}\n`, { mode: 0o600 });
  chmodSync(envFile, 0o600);
  log(`saved      agent key -> ${envFile} (mode 600, not printed)`);
}

export async function report(c: Client, log = console.log) {
  const { events } = ok("query audit log", await c.audit.query({ limit: 50 }));
  const fenced = events.filter((e) => JSON.stringify(e).includes("fenced/"));
  log(`AUDIT  ${fenced.length} of the last ${events.length} events touched fenced/**`);
  for (const e of fenced.slice(0, 15)) log(`  ${e.created_at}  ${e.actor_type.padEnd(5)} ${e.action.padEnd(22)} ${String(e.details?.path ?? e.resource_id)}`);

  const v = ok("verify audit chain", await c.audit.verify({ limit: 500 }));
  log(`CHAIN  ${v.chain_valid ? "valid" : `BROKEN at ${v.broken_at_event_id}`}: ${v.events_verified}/${v.events_checked} events, ${v.scheme.algorithm ?? "HMAC"}`);

  const risk = (await c.risk.listEvents({ limit: 10 })).events;
  log(`RISK   ${risk.length} recent risk event(s)`);
  for (const r of risk) log(`  ${r.occurred_at}  ${r.principal_type} ${r.principal_id}  ${r.event_type}`);
  return { fenced: fenced.length, chainValid: v.chain_valid, risk: risk.length };
}
