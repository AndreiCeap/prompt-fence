import { createClient } from "@1claw/sdk";

export type Client = ReturnType<typeof createClient>;
type Res<T> = { data: T | null; error: { message: string; detail?: string } | null; meta?: { status?: number } };

export function connect(envVar: "ONECLAW_AGENT_API_KEY" | "ONECLAW_API_KEY"): Client {
  const apiKey = process.env[envVar];
  if (!apiKey) throw new Error(`${envVar} is not set. See .env.example.`);
  return createClient({ baseUrl: process.env.ONECLAW_BASE_URL || "https://api.1claw.co", apiKey });
}

// Unwraps an SDK {data, error} response. A 402 is quota or payment: stop, never retry.
export function ok<T>(what: string, r: Res<T>): T {
  if (!r.error) return r.data as T;
  const s = r.meta?.status;
  const hint =
    s === 402 ? " Quota or payment required: check `npx @1claw/cli billing usage`. Not retrying." :
    s === 403 ? " Denied by 1Claw: no policy grants this, or a guardrail/tier limit applies." :
    s === 404 ? " Not found in the vault." :
    s === 410 ? " The secret expired or reached its access limit." : "";
  throw new Error(`1Claw: could not ${what} (${s ?? "?"}): ${r.error.detail ?? r.error.message}.${hint}`);
}

export async function resolveVault(c: Client, id = process.env.ONECLAW_VAULT_ID): Promise<string> {
  if (id) return id;
  const v = ok("list vaults", await c.vault.list()).vaults[0]?.id;
  if (!v) throw new Error("1Claw: this agent can see no vault. Set ONECLAW_VAULT_ID or check the agent's vault_ids.");
  return v;
}

export async function agentId(c: Client, id = process.env.ONECLAW_AGENT_ID): Promise<string> {
  return id || ok("look up this agent", await c.agents.getSelf()).id;
}

// Stores a leaked credential in the vault, then shares it with the human who owns the agent (their 1Claw inbox).
export async function fence(c: Client, vaultId: string, path: string, value: string, metadata: Record<string, unknown>) {
  const s = ok(`store ${path}`, await c.secrets.set(vaultId, path, value, { type: "api_key", metadata }));
  const expires_at = new Date(Date.now() + 7 * 864e5).toISOString();
  const share = await c.sharing.create(s.id, { recipient_type: "creator", expires_at, max_access_count: 3 });
  return { version: s.version, shared: !share.error, shareError: share.error?.detail ?? share.error?.message };
}

// Swaps every 1claw://<path> value for the secret, read just in time. The reason lands in the audit trail.
export async function resolveRefs(c: Client, vaultId: string, env: Record<string, string | undefined>, reason: string) {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(env)) {
    if (!v?.startsWith("1claw://")) continue;
    const path = v.slice("1claw://".length);
    out[k] = ok(`read ${path}`, await c.secrets.get(vaultId, path, { reason })).value;
  }
  return out;
}

// Posts an alert through a 1Claw Execution Intents binding (Pro): the webhook URL stays inside 1Claw.
export async function notify(c: Client, agent: string, binding: string, text: string) {
  const r = ok(`run binding ${binding}`, await c.bindings.execute(agent, {
    binding, intent_type: "http", params: { method: "POST", path: "", body: { content: text, text } },
  }));
  if (r.status !== "success") throw new Error(`1Claw: binding ${binding} ${r.status}${r.error ? `: ${r.error}` : ""}`);
}
