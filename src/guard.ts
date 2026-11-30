import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { fileURLToPath } from "node:url";

export type Severity = "low" | "medium" | "high" | "critical";
export type Threat = { type: string; pattern: string; location: string; severity: Severity };
export type Inspect = (content: string) => Promise<Threat[]>;

// Spawns 1Claw's guard MCP server (@1claw/mcp-guard, stdio, offline) and exposes its inspect_content tool.
export async function startGuard(): Promise<{ inspect: Inspect; close: () => Promise<void> }> {
  const server = fileURLToPath(import.meta.resolve("@1claw/mcp-guard"));
  const client = new Client({ name: "prompt-fence", version: "1.0.0" });
  await client.connect(new StdioClientTransport({ command: process.execPath, args: [server], stderr: "ignore" }));
  const inspect: Inspect = async (content) => {
    const res: any = await client.callTool({ name: "inspect_content", arguments: { content } });
    const text = res.content?.[0]?.text;
    if (res.isError || !text) throw new Error(`1Claw guard: inspect_content failed: ${text ?? "no result"}`);
    return JSON.parse(text).threats ?? [];
  };
  return { inspect, close: () => client.close() };
}
