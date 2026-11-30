import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";

export type Line = { file: string; line: number; text: string };

// Added lines of a `git diff -U0` with their line numbers in the new file.
export function addedLines(diff: string): Line[] {
  const out: Line[] = [];
  let file = "", n = 0, header = false;
  for (const l of diff.split("\n")) {
    if (l.startsWith("diff --git ")) header = true;
    else if (header && l.startsWith("+++ ")) file = l.slice(4).replace(/^b\//, "");
    else if (l.startsWith("@@")) { header = false; n = Number(/\+(\d+)/.exec(l)?.[1] ?? 0); }
    else if (!header && l.startsWith("+") && file !== "/dev/null") out.push({ file, line: n++, text: l.slice(1) });
  }
  return out;
}

export const git = (...args: string[]) => execFileSync("git", args, { encoding: "utf8", maxBuffer: 64 << 20 });
export const stagedLines = () => addedLines(git("diff", "--cached", "-U0", "--no-color", "--no-ext-diff"));
export const fileLines = (file: string): Line[] =>
  readFileSync(file, "utf8").split("\n").map((text, i) => ({ file, line: i + 1, text }));
