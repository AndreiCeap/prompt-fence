#!/usr/bin/env node
import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, readFileSync, writeFileSync } from "node:fs";
import { basename, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { fileLines, git, stagedLines } from "./diff.ts";
import { blocks, describe, fullKey, ref, scan, VAULTABLE, vaultPath, type Finding } from "./fence.ts";
import { startGuard } from "./guard.ts";
import { agentId, connect, fence, notify, resolveRefs, resolveVault } from "./oneclaw.ts";
import { report, setup } from "./admin.ts";

const HOME = resolve(dirname(fileURLToPath(import.meta.url)), "..");
// The linked binary works from any repo: it reads prompt-fence's own .env (variables already set win).
if (existsSync(join(HOME, ".env"))) process.loadEnvFile(join(HOME, ".env"));
const USAGE = `prompt-fence: stop prompt injection, PII and leaked keys before they are committed.

  prompt-fence scan [files...] [--vault] [--notify] [--strict]
                                                      scan staged lines (or files); exit 1 on high/critical
  prompt-fence install [--vault] [--notify]           add a git pre-commit hook to this repo
  prompt-fence run -- <cmd...>                        run cmd with 1claw://path env values read from the vault
  prompt-fence setup                                  (human key) create vault, scoped agent, policy, honeytoken
  prompt-fence report                                 (human key) audit trail, hash-chain check, risk events`;

async function scanCmd(args: string[]) {
  const files = args.filter((a) => !a.startsWith("--"));
  const lines = files.length ? files.flatMap(fileLines) : stagedLines();
  const guard = await startGuard();
  let findings: Finding[];
  try { findings = await scan(lines, guard.inspect, args.includes("--strict")); } finally { await guard.close(); }

  const fenced = new Set<Finding>();
  const keys = findings.filter((f) => VAULTABLE.has(f.pattern));
  if (args.includes("--vault") && keys.length) {
    const c = connect("ONECLAW_AGENT_API_KEY");
    const vaultId = await resolveVault(c);
    const repo = basename(files.length ? process.cwd() : git("rev-parse", "--show-toplevel").trim());
    for (const f of keys) {
      const value = fullKey(f);
      if (!value) continue; // can't pin down the exact key: leave it blocking rather than store a wrong value
      const path = vaultPath(repo, f);
      const r = await fence(c, vaultId, path, value, { file: f.file, line: f.line, pattern: f.pattern, repo, by: "prompt-fence" });
      // Rewrite the file only after the vault confirmed the write, so the key is never lost.
      const text = readFileSync(f.file, "utf8");
      writeFileSync(f.file, text.split(value).join(ref(path)));
      fenced.add(f);
      console.log(`FENCED ${f.file}:${f.line}  ${f.pattern} -> ${ref(path)} (v${r.version}, ${r.shared ? "shared to your 1Claw inbox" : `share failed: ${r.shareError}`})`);
    }
    // shortcut: re-adds the whole file, so unstaged edits in it get staged too; fine for a pre-commit hook.
    if (!files.length) git("add", "--", ...new Set([...fenced].map((f) => f.file)));
  }

  const left = findings.filter((f) => !fenced.has(f));
  for (const f of left) console.log(describe(f));
  const blocked = left.filter(blocks);
  console.log(`prompt-fence: ${lines.length} line(s), ${findings.length} finding(s), ${fenced.size} fenced into 1Claw, ${blocked.length} blocking.`);

  if (args.includes("--notify") && (blocked.length || fenced.size)) {
    const binding = process.env.PROMPT_FENCE_NOTIFY_BINDING;
    if (!binding) throw new Error("--notify needs PROMPT_FENCE_NOTIFY_BINDING (an Execution Intents binding name).");
    const c = connect("ONECLAW_AGENT_API_KEY");
    await notify(c, await agentId(c), binding,
      `prompt-fence: ${blocked.length} blocking finding(s), ${fenced.size} key(s) fenced into 1Claw in ${basename(process.cwd())}.`);
  }
  return blocked.length ? 1 : 0;
}

function install(args: string[]) {
  const hook = join(git("rev-parse", "--git-path", "hooks").trim(), "pre-commit");
  const flags = args.filter((a) => ["--vault", "--notify", "--strict"].includes(a)).join(" ");
  writeFileSync(hook, `#!/bin/sh\n# prompt-fence: 1Claw guard on every commit\nexec node --env-file-if-exists="${HOME}/.env" "${HOME}/src/cli.ts" scan ${flags}\n`);
  chmodSync(hook, 0o755);
  console.log(`installed ${hook}`);
  return 0;
}

async function run(args: string[]) {
  const cmd = args[0] === "--" ? args.slice(1) : args;
  if (!cmd.length) throw new Error("usage: prompt-fence run -- <cmd...>");
  const c = connect("ONECLAW_AGENT_API_KEY");
  const resolved = await resolveRefs(c, await resolveVault(c), process.env, `prompt-fence run: ${basename(cmd[0])}`);
  console.error(`prompt-fence: ${Object.keys(resolved).length} secret(s) injected from 1Claw (values hidden)`);
  return spawnSync(cmd[0], cmd.slice(1), { stdio: "inherit", env: { ...process.env, ...resolved } }).status ?? 1;
}

const [cmd, ...args] = process.argv.slice(2);
const commands: Record<string, () => Promise<number> | number> = {
  scan: () => scanCmd(args),
  install: () => install(args),
  run: () => run(args),
  setup: async () => (await setup(connect("ONECLAW_API_KEY")), 0),
  report: async () => (await report(connect("ONECLAW_API_KEY")), 0),
};
try {
  process.exitCode = commands[cmd] ? await commands[cmd]() : (console.log(USAGE), cmd ? 2 : 0);
} catch (e) {
  console.error(`prompt-fence: ${(e as Error).message}`);
  process.exitCode = 2;
}
