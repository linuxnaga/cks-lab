import type { CmdCtx, CmdResult } from "../shell";
import { normalizePath } from "../vfs";

export interface ArgSpec {
  bool?: string[];
  string?: string[];
  alias?: Record<string, string>;
  /** openssl-style options: `-name value` where names are multi-letter. */
  singleDashLong?: boolean;
}

export interface ParsedArgs {
  flags: Record<string, string | boolean>;
  multi: Record<string, string[]>;
  positional: string[];
  /** Arguments after a bare `--`. */
  rest: string[];
  unknown: string[];
}

export function parseArgs(args: string[], spec: ArgSpec): ParsedArgs {
  const bool = new Set(spec.bool ?? []);
  const str = new Set(spec.string ?? []);
  const alias = spec.alias ?? {};
  const out: ParsedArgs = { flags: {}, multi: {}, positional: [], rest: [], unknown: [] };
  const canon = (k: string) => alias[k] ?? k;
  const setStr = (k: string, v: string) => {
    out.flags[k] = v;
    (out.multi[k] ??= []).push(v);
  };
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "--") {
      out.rest = args.slice(i + 1);
      break;
    }
    if (a.startsWith("--") && a.length > 2) {
      const eq = a.indexOf("=");
      const key = canon(eq > 0 ? a.slice(2, eq) : a.slice(2));
      if (eq > 0) {
        const v = a.slice(eq + 1);
        if (bool.has(key)) out.flags[key] = v !== "false";
        else setStr(key, v);
      } else if (bool.has(key)) out.flags[key] = true;
      else if (str.has(key)) {
        if (i + 1 < args.length) setStr(key, args[++i]);
        else setStr(key, "");
      } else {
        out.unknown.push(a);
        out.flags[key] = true;
      }
      continue;
    }
    if (spec.singleDashLong && a.startsWith("-") && a.length > 1) {
      const key = canon(a.slice(1));
      if (bool.has(key)) out.flags[key] = true;
      else if (str.has(key)) setStr(key, i + 1 < args.length ? args[++i] : "");
      else {
        out.unknown.push(a);
        out.flags[key] = true;
      }
      continue;
    }
    if (a.startsWith("-") && a.length > 1 && !/^-\d/.test(a)) {
      const body = a.slice(1);
      const first = canon(body[0]);
      if (str.has(first)) {
        if (body.length > 1) setStr(first, body.slice(1) === "=" ? "=" : body.slice(1).replace(/^=/, ""));
        else if (i + 1 < args.length) setStr(first, args[++i]);
        else setStr(first, "");
        continue;
      }
      // combined boolean shorts: -it, -la
      let consumed = false;
      for (let j = 0; j < body.length; j++) {
        const k = canon(body[j]);
        if (str.has(k)) {
          const v = body.slice(j + 1) || (i + 1 < args.length ? args[++i] : "");
          setStr(k, v);
          consumed = true;
          break;
        }
        if (!bool.has(k)) out.unknown.push(`-${body[j]}`);
        out.flags[k] = true;
      }
      void consumed;
      continue;
    }
    out.positional.push(a);
  }
  return out;
}

export function ok(stdout = ""): CmdResult {
  return { stdout, code: 0 };
}

export function fail(stderr: string, code = 1): CmdResult {
  return { stderr: stderr.endsWith("\n") ? stderr : stderr + "\n", code };
}

export function abs(ctx: CmdCtx, p: string): string {
  const home = ctx.rt.state.env.HOME ?? "/root";
  return normalizePath(p.startsWith("~") ? home + p.slice(1) : p, ctx.rt.state.cwd);
}

/** Reads a file argument or stdin when the argument is "-" or missing. */
export function readInput(ctx: CmdCtx, file: string | undefined, name: string): { text?: string; error?: CmdResult } {
  if (!file || file === "-") return { text: ctx.stdin };
  const p = abs(ctx, file);
  if (!ctx.rt.vfs.exists(p)) return { error: fail(`${name}: ${file}: No such file or directory`) };
  if (ctx.rt.vfs.isDir(p)) return { error: fail(`${name}: ${file}: Is a directory`) };
  return { text: ctx.rt.vfs.read(p) };
}

export function table(rows: string[][], gap = 3): string {
  if (!rows.length) return "";
  const widths: number[] = [];
  for (const r of rows) r.forEach((c, i) => (widths[i] = Math.max(widths[i] ?? 0, c.length)));
  return (
    rows
      .map((r) =>
        r
          .map((c, i) => (i === r.length - 1 ? c : c.padEnd(widths[i] + gap)))
          .join("")
          .trimEnd(),
      )
      .join("\n") + "\n"
  );
}

export function age(fromIso: string | undefined, now: number): string {
  if (!fromIso) return "<unknown>";
  const s = Math.max(0, Math.floor((now - Date.parse(fromIso)) / 1000));
  if (s < 120) return `${s}s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m${s % 60 ? `${s % 60}s` : ""}`.replace(/m\d+s$/, (x) => (m >= 10 ? "m" : x));
  const h = Math.floor(m / 60);
  if (h < 24) return `${h}h${m % 60 && h < 10 ? `${m % 60}m` : ""}`;
  const d = Math.floor(h / 24);
  return `${d}d${h % 24 && d < 10 ? `${h % 24}h` : ""}`;
}

export const C = {
  red: (s: string) => `\x1b[31m${s}\x1b[0m`,
  green: (s: string) => `\x1b[32m${s}\x1b[0m`,
  yellow: (s: string) => `\x1b[33m${s}\x1b[0m`,
  blue: (s: string) => `\x1b[34m${s}\x1b[0m`,
  magenta: (s: string) => `\x1b[35m${s}\x1b[0m`,
  cyan: (s: string) => `\x1b[36m${s}\x1b[0m`,
  bold: (s: string) => `\x1b[1m${s}\x1b[0m`,
  dim: (s: string) => `\x1b[2m${s}\x1b[0m`,
};

export function stripAnsi(s: string): string {
  // eslint-disable-next-line no-control-regex
  return s.replace(/\x1b\[[0-9;]*m/g, "");
}
