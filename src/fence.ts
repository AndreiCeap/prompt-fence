import type { Line } from "./diff.ts";
import type { Inspect, Threat } from "./guard.ts";

export type Finding = Line & Threat;

// Guard patterns whose match is a credential that can be moved into the vault.
export const VAULTABLE = new Set([
  "aws_key", "stripe_key", "openai_key", "anthropic_key", "github_token", "slack_token", "google_api_key", "oneclaw_key",
]);

// The guard cuts PII matches to 30 chars; the full key is the run of key characters starting there in the line.
export function fullKey(f: Finding): string | null {
  const i = f.text.indexOf(f.location);
  return i < 0 ? null : /^[A-Za-z0-9_-]+/.exec(f.text.slice(i))![0];
}

export const blocks = (f: Threat) => f.severity === "high" || f.severity === "critical";

// These guard rules target shell/tool input and fire on every template string in source code; --strict keeps them.
export const CODE_NOISE = new Set(["command_injection", "encoding_obfuscation"]);

export async function scan(lines: Line[], inspect: Inspect, strict = false): Promise<Finding[]> {
  const out: Finding[] = [];
  for (const l of lines) if (l.text.trim())
    for (const t of await inspect(l.text)) if (strict || !CODE_NOISE.has(t.type)) out.push({ ...l, ...t });
  return out;
}

// PII and credentials are printed masked; injection phrases are shown as-is so the reader can find them.
export const shown = (f: Threat) => (f.type === "pii" ? `${f.location.slice(0, 4)}****` : JSON.stringify(f.location));

export const describe = (f: Finding) =>
  `${blocks(f) ? "BLOCK" : "warn "} ${f.file}:${f.line}  ${f.severity.padEnd(8)} ${f.type}/${f.pattern}  ${shown(f)}`;

// 1Claw paths allow only letters, digits, - and _ between slashes, so config.ts becomes config_ts.
const safe = (s: string) => s.replace(/[^A-Za-z0-9_-]+/g, "_");

// Vault path for a fenced credential: fenced/<repo>/<file>-L<line>-<pattern>.
export const vaultPath = (repo: string, f: Finding) => `fenced/${safe(repo)}/${safe(f.file)}-L${f.line}-${f.pattern}`;

export const ref = (path: string) => `1claw://${path}`;
