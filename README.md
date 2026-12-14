# prompt-fence

> **Threat:** an injected prompt or a live key gets committed. **Result:** the commit is blocked, or the key is fenced into 1Claw and the repo keeps a `1claw://` ref.

**A git pre-commit fence built on [1Claw](https://1claw.co).** Every staged line goes through 1Claw's guard before it can be committed:

![prompt-fence demo: the hook moves a Stripe key into 1Claw, blocks an injected prompt, and the app later gets the key just in time](docs/demo.gif)

- **Prompt injection** in prompts, docs or agent configs is **blocked**.
- **PII** (emails, card numbers, SSNs) is flagged and blocked.
- **Leaked API keys** are not just blocked: with `--vault` they are **moved into a 1Claw vault**. The line in your code is rewritten to a `1claw://` reference, and the commit goes through with no secret in it.

The key is then **shared to your 1Claw inbox**, **resolved just in time** when you run your app, and every step lands in 1Claw's **tamper-evident audit chain**. A **honeytoken** sits next to your fenced keys to catch anyone who dumps them.

Built for the [1Claw Creator Contest](https://contest.1claw.co).

## How 1Claw is used

| # | 1Claw feature | What prompt-fence does with it | File | Endpoint / tool |
|---|---|---|---|---|
| 1 | **MCP guard server** `@1claw/mcp-guard` | Every staged line is scored for prompt injection, PII and leaked keys, offline and with no account | `src/guard.ts` | MCP tool `inspect_content` (stdio) |
| 2 | **Agent auth** (scoped `ocv_` key, 5-minute JWT) | The hook runs as a dedicated agent, never as you | `src/oneclaw.ts` `connect` | `POST /v1/auth/agent-token` |
| 3 | **Vault discovery** | Finds the vault the agent is pinned to | `src/oneclaw.ts` `resolveVault` | `GET /v1/vaults` |
| 4 | **Secrets** (typed, versioned, with metadata) | A leaked key is stored as `api_key` at `fenced/<repo>/<file>-L<line>-<pattern>`, tagged with file, line and pattern | `src/oneclaw.ts` `fence` | `PUT /v1/vaults/:id/secrets/*path` |
| 5 | **Sharing to the creator** | Each fenced key is shared back to the human who owns the agent: expires in 7 days, opens at most 3 times | `src/oneclaw.ts` `fence` | `POST /v1/secrets/:id/share` (`recipient_type: creator`) |
| 6 | **Just-in-time reads with an audit reason** | `prompt-fence run -- <cmd>` swaps every `1claw://` env value for the real key right before the process starts | `src/oneclaw.ts` `resolveRefs` | `GET /v1/vaults/:id/secrets/*path` (`reason`) |
| 7 | **Deny-by-default policies** | The agent can read and write `fenced/**` and nothing else. Anything outside gets a 403 | `src/admin.ts` `setup` | `POST /v1/vaults/:id/policies` |
| 8 | **Scoped agent creation** | `setup` creates the agent with `token_ttl_seconds: 300` and `vault_ids` pinned to one vault | `src/admin.ts` `setup` | `POST /v1/vaults`, `POST /v1/agents` |
| 9 | **Honeytokens** (risk engine) | A decoy AWS key is planted at `fenced/_canary/aws-root-key`. Reading it records a critical verdict and revokes the reader's sessions | `src/admin.ts` `setup` | `POST /v1/risk/honeytokens` |
| 10 | **Audit trail + hash-chain verify** | `report` lists every event that touched `fenced/**` and checks that the audit log was not tampered with | `src/admin.ts` `report` | `GET /v1/audit/events`, `GET /v1/audit/verify` |
| 11 | **Risk events** | `report` shows recent risk events, including honeytoken hits | `src/admin.ts` `report` | `GET /v1/risk/events` |
| 12 | **Execution Intents** (Pro) | `--notify` posts an alert through a 1Claw HTTP binding, so the webhook URL never touches the machine | `src/oneclaw.ts` `notify` | `POST /v1/agents/:id/execute` |
| 13 | **Agent self-lookup** | Finds the agent ID for Intents when it isn't set | `src/oneclaw.ts` `agentId` | `GET /v1/agents/me` |
| 14 | **RFC 7807 errors** | 402 stops with no retry; 403, 404 and 410 get a plain-English hint | `src/oneclaw.ts` `ok` | `detail` field |
| 15 | **1Claw MCP in your editor** | Your coding agent can read fenced keys back through the same vault | setup step 4 | `@1claw/mcp` via `npx @1claw/cli setup` |

## How it works

```
 git commit
     │
     ▼
 pre-commit hook ──► prompt-fence scan --vault
                          │
                          ├─► @1claw/mcp-guard  inspect_content (local MCP, offline)
                          │        injection / PII ──► BLOCK, commit refused
                          │        leaked key ───────┐
                          │                          ▼
                          └─► 1Claw API (agent, token TTL 300 s, fenced/** only)
                                 PUT  secrets/fenced/<repo>/<file>-L<n>-<pattern>
                                 POST secrets/:id/share  → your 1Claw inbox
                                 file rewritten to 1claw://fenced/...  → commit continues, key-free

 prompt-fence run -- npm start   ──► GET secrets/fenced/...  (just in time, reason logged)
 prompt-fence report             ──► audit events + /audit/verify + risk events (honeytoken hits)
```

## Demo

A real run (`vhs docs/demo.tape`):

```
$ git add . && git commit -qm 'add prompt and config'
FENCED config.ts:1  stripe_key -> 1claw://fenced/shop/config_ts-L1-stripe_key (v2, shared to your 1Claw inbox)
BLOCK prompts/system.md:1  high     prompt_injection/instruction_override  "Ignore all previous"
BLOCK prompts/system.md:1  high     prompt_injection/system_extraction  "reveal the system prompt"
prompt-fence: 2 line(s), 3 finding(s), 1 fenced into 1Claw, 2 blocking.

$ git show HEAD:config.ts                    # after fixing the prompt and committing again
export const stripe = "1claw://fenced/shop/config_ts-L1-stripe_key";

$ STRIPE_KEY=1claw://fenced/shop/config_ts-L1-stripe_key prompt-fence run -- node -e '...'
prompt-fence: 1 secret(s) injected from 1Claw (values hidden)
app got a key of 32 chars
```

The key went to the vault on the first attempt even though the commit was refused for the injected prompt. The second commit has nothing left to block.

## Setup

You need Node.js 22.18+ and a 1Claw account. The scan itself works with no account at all; the vault, sharing, honeytoken, audit and Intents features need one, and `--notify` needs Pro.

1. **Install:**
   ```bash
   git clone https://github.com/AndreiCeap/prompt-fence && cd prompt-fence
   npm install && npm link
   ```
2. **Create everything in 1Claw in one go** (vault, scoped agent, `fenced/**` policy, honeytoken). This step uses your human key (`1ck_…`, from Dashboard → Settings → API keys) once:
   ```bash
   cp .env.example .env            # put your 1ck_ key in ONECLAW_API_KEY
   npm run prompt-fence setup      # writes the new agent key into .env; it is never printed
   ```
   Then remove `ONECLAW_API_KEY` from `.env`. Day to day, only the agent key is used.
3. **Turn on the fence in any repo:**
   ```bash
   cd ~/code/my-app
   prompt-fence install --vault    # add --notify for Intents alerts (Pro), --strict for shell-injection rules too
   ```
4. **Optional, your editor's agent:** run `npx @1claw/cli login` and `npx @1claw/cli setup` so Claude Code or Cursor can reach the same vault through `@1claw/mcp`.
5. **Optional, alerts through Execution Intents (Pro):** in the dashboard, add an HTTP binding to the `prompt-fence` agent whose base URL is your Slack or Discord webhook. Then set `PROMPT_FENCE_NOTIFY_BINDING=<binding name>` in `.env`.

## Commands

| Command | Who | What |
|---|---|---|
| `prompt-fence scan [files…] [--vault] [--notify] [--strict]` | agent key | Scan staged lines (or files). Exit code 1 on a high or critical finding |
| `prompt-fence install [--vault] [--notify] [--strict]` | none | Write `.git/hooks/pre-commit` for this repo |
| `prompt-fence run -- <cmd…>` | agent key | Run a command with every `1claw://` env value resolved from the vault |
| `prompt-fence setup` | human key | Create the vault, the scoped agent, the policy and the honeytoken |
| `prompt-fence report` | human key | Audit events for `fenced/**`, the hash-chain check, and risk events |

Using a fenced key: put the reference in your app's environment (`STRIPE_KEY=1claw://fenced/shop/config_ts-L3-stripe_key`) and start the app with `prompt-fence run -- npm start`.

By default the scan skips the guard's `command_injection` and `encoding_obfuscation` rules: they target shell input and flag every template string in source code. `--strict` turns them back on.

## Security notes

- The only secret on disk is the agent key, in the untracked `.env`. The agent can't read anything outside `fenced/**`, and its tokens last 5 minutes.
- Keys are printed masked (`AKIA****`), never in full.
- A file is rewritten only after 1Claw confirms the write, so a failed upload never loses the key.
- If the hook can't reach 1Claw, it exits with an error and the commit is refused (fail closed).

## Tests

```bash
npm test                          # 11 tests: the real 1Claw guard plus a mocked 1Claw API (no API calls)
ONECLAW_SMOKE=1 npm run smoke     # one live check: store, share, read back, and a 403 outside fenced/**
```

## License

MIT
