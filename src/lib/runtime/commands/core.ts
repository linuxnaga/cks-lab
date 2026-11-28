/** GNU coreutils-like commands for the mock node. */
import type { Command, CmdCtx } from "../shell";
import { abs, fail, ok, parseArgs, readInput, C } from "./util";
import { modeToString, basename, normalizeMode, normalizePath } from "../vfs";
import { fromBase64, sha256, sha512, toBase64 } from "../crypto";

function lines(text: string): string[] {
  if (!text) return [];
  const l = text.split("\n");
  if (l[l.length - 1] === "") l.pop();
  return l;
}

function joinLines(l: string[]): string {
  return l.length ? l.join("\n") + "\n" : "";
}

const echo: Command = ({ argv }) => {
  let args = argv.slice(1);
  let newline = true;
  let escapes = false;
  while (args[0] && /^-[neE]+$/.test(args[0])) {
    if (args[0].includes("n")) newline = false;
    if (args[0].includes("e")) escapes = true;
    args = args.slice(1);
  }
  let s = args.join(" ");
  if (escapes) s = s.replace(/\\n/g, "\n").replace(/\\t/g, "\t");
  return ok(s + (newline ? "\n" : ""));
};

const printf: Command = ({ argv }) => {
  const fmt = argv[1] ?? "";
  const args = argv.slice(2);
  let i = 0;
  const out = fmt
    .replace(/%[sd]/g, () => args[i++] ?? "")
    .replace(/\\n/g, "\n")
    .replace(/\\t/g, "\t");
  return ok(out);
};

const cat: Command = (ctx) => {
  const a = parseArgs(ctx.argv.slice(1), { bool: ["n", "A", "e", "T"] });
  // -A shows tabs as ^I and line ends as $; -e only the line ends, -T only the tabs.
  const visible = (text: string) => {
    let t = text;
    if (a.flags.A || a.flags.T) t = t.replace(/\t/g, "^I");
    if (a.flags.A || a.flags.e) t = t.replace(/\n/g, "$\n");
    return t;
  };
  if (!a.positional.length) return ok(visible(ctx.stdin));
  let out = "";
  let err = "";
  for (const f of a.positional) {
    if (f === "-") {
      out += ctx.stdin;
      continue;
    }
    const p = abs(ctx, f);
    if (!ctx.rt.vfs.exists(p)) {
      err += `cat: ${f}: No such file or directory\n`;
      continue;
    }
    if (ctx.rt.vfs.isDir(p)) {
      err += `cat: ${f}: Is a directory\n`;
      continue;
    }
    out += ctx.rt.vfs.read(p);
  }
  out = visible(out);
  if (a.flags.n) out = joinLines(lines(out).map((l, i) => `${String(i + 1).padStart(6)}\t${l}`));
  return { stdout: out, stderr: err, code: err ? 1 : 0 };
};

const ls: Command = (ctx) => {
  const a = parseArgs(ctx.argv.slice(1), { bool: ["l", "a", "A", "h", "d", "1", "R", "t", "r", "S", "n"] });
  const targets = a.positional.length ? a.positional : ["."];
  const vfs = ctx.rt.vfs;
  let out = "";
  let err = "";
  const fmtEntry = (path: string, name: string) => {
    const node = vfs.stat(path)!;
    if (!a.flags.l) return node.type === "dir" ? C.blue(name) : node.mode.includes("7") || node.mode.startsWith("75") ? C.green(name) : name;
    const [u, g] = node.owner.split(":");
    const size = node.type === "dir" ? 4096 : new TextEncoder().encode(node.content).length;
    const d = new Date(node.mtime);
    const months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    const date = `${months[d.getUTCMonth()]} ${String(d.getUTCDate()).padStart(2)} ${String(d.getUTCHours()).padStart(2, "0")}:${String(d.getUTCMinutes()).padStart(2, "0")}`;
    return `${modeToString(node.type, node.mode)} 1 ${u.padEnd(4)} ${(g ?? u).padEnd(4)} ${String(size).padStart(6)} ${date} ${node.type === "dir" ? C.blue(name) : name}`;
  };
  targets.forEach((t, idx) => {
    const p = abs(ctx, t);
    if (!vfs.exists(p)) {
      err += `ls: cannot access '${t}': No such file or directory\n`;
      return;
    }
    if (vfs.isFile(p) || a.flags.d) {
      out += fmtEntry(p, t) + "\n";
      return;
    }
    let names = vfs.list(p);
    if (!a.flags.a && !a.flags.A) names = names.filter((n) => !n.startsWith("."));
    else if (a.flags.a) names = [".", "..", ...names];
    if (a.flags.r) names.reverse();
    if (targets.length > 1) out += `${idx ? "\n" : ""}${t}:\n`;
    if (a.flags.l) {
      out += `total ${names.length * 4}\n`;
      for (const n of names) {
        const full = n === "." ? p : n === ".." ? normalizePath(p + "/..") : normalizePath(`${p}/${n}`);
        out += fmtEntry(full, n) + "\n";
      }
    } else if (names.length) {
      out += names.map((n) => fmtEntry(n === "." || n === ".." ? p : normalizePath(`${p}/${n}`), n)).join(a.flags["1"] ? "\n" : "  ") + "\n";
    }
  });
  return { stdout: out, stderr: err, code: err ? 2 : 0 };
};

const pwd: Command = ({ rt }) => ok(rt.state.cwd + "\n");

const mkdir: Command = (ctx) => {
  const a = parseArgs(ctx.argv.slice(1), { bool: ["p", "v"], string: ["m"] });
  for (const d of a.positional) {
    const p = abs(ctx, d);
    if (ctx.rt.vfs.exists(p)) {
      if (!a.flags.p) return fail(`mkdir: cannot create directory '${d}': File exists`);
      continue;
    }
    const parent = p.slice(0, p.lastIndexOf("/")) || "/";
    if (!a.flags.p && !ctx.rt.vfs.isDir(parent)) return fail(`mkdir: cannot create directory '${d}': No such file or directory`);
    ctx.rt.vfs.mkdirp(p, (a.flags.m as string) || "755");
  }
  return ok();
};

const touch: Command = (ctx) => {
  for (const f of ctx.argv.slice(1).filter((x) => !x.startsWith("-"))) {
    const p = abs(ctx, f);
    if (ctx.rt.vfs.exists(p)) {
      const n = ctx.rt.vfs.stat(p)!;
      n.mtime = ctx.rt.clock();
    } else {
      try {
        ctx.rt.vfs.write(p, "");
      } catch {
        return fail(`touch: cannot touch '${f}': No such file or directory`);
      }
    }
  }
  return ok();
};

const rm: Command = (ctx) => {
  const a = parseArgs(ctx.argv.slice(1), { bool: ["r", "R", "f", "v", "i"] });
  const recursive = !!(a.flags.r || a.flags.R);
  let err = "";
  for (const f of a.positional) {
    const p = abs(ctx, f);
    if (!ctx.rt.vfs.exists(p)) {
      if (!a.flags.f) err += `rm: cannot remove '${f}': No such file or directory\n`;
      continue;
    }
    if (ctx.rt.vfs.isDir(p) && !recursive) {
      err += `rm: cannot remove '${f}': Is a directory\n`;
      continue;
    }
    if (p === "/") {
      err += "rm: it is dangerous to operate recursively on '/'\n";
      continue;
    }
    ctx.rt.vfs.remove(p, true);
  }
  return { stderr: err, code: err ? 1 : 0 };
};

const rmdir: Command = (ctx) => {
  for (const f of ctx.argv.slice(1)) {
    const p = abs(ctx, f);
    if (!ctx.rt.vfs.isDir(p)) return fail(`rmdir: failed to remove '${f}': No such file or directory`);
    if (ctx.rt.vfs.list(p).length) return fail(`rmdir: failed to remove '${f}': Directory not empty`);
    ctx.rt.vfs.remove(p);
  }
  return ok();
};

const cp: Command = (ctx) => {
  const a = parseArgs(ctx.argv.slice(1), { bool: ["r", "R", "p", "f", "v", "a"] });
  if (a.positional.length < 2) return fail("cp: missing destination file operand");
  const dest = abs(ctx, a.positional[a.positional.length - 1]);
  for (const s of a.positional.slice(0, -1)) {
    const src = abs(ctx, s);
    if (!ctx.rt.vfs.exists(src)) return fail(`cp: cannot stat '${s}': No such file or directory`);
    if (ctx.rt.vfs.isDir(src)) {
      if (!(a.flags.r || a.flags.R || a.flags.a)) return fail(`cp: -r not specified; omitting directory '${s}'`);
      const target = ctx.rt.vfs.isDir(dest) ? normalizePath(`${dest}/${basename(src)}`) : dest;
      ctx.rt.vfs.mkdirp(target);
      for (const child of ctx.rt.vfs.walk(src)) {
        const rel = child.slice(src.length);
        const node = ctx.rt.vfs.stat(child)!;
        if (node.type === "dir") ctx.rt.vfs.mkdirp(target + rel, node.mode, node.owner);
        else ctx.rt.vfs.put(target + rel, node.content, node.mode, node.owner);
      }
      continue;
    }
    try {
      ctx.rt.vfs.copy(src, dest);
    } catch (e) {
      return fail(`cp: ${(e as Error).message}`);
    }
  }
  return ok();
};

const mv: Command = (ctx) => {
  const a = parseArgs(ctx.argv.slice(1), { bool: ["f", "v", "i", "n"] });
  if (a.positional.length < 2) return fail("mv: missing destination file operand");
  const dest = abs(ctx, a.positional[a.positional.length - 1]);
  for (const s of a.positional.slice(0, -1)) {
    try {
      ctx.rt.vfs.move(abs(ctx, s), dest);
    } catch (e) {
      return fail(`mv: ${(e as Error).message}`);
    }
  }
  return ok();
};

function symbolicMode(current: string, spec: string): string | null {
  const full = current.padStart(4, "0").slice(-4).split("").map(Number);
  const bits = full.slice(1);
  let special = full[0];
  for (const part of spec.split(",")) {
    const m = part.match(/^([ugoa]*)([+\-=])([rwxst]*)$/);
    if (!m) return null;
    const who = m[1] || "a";
    const val = (m[3].includes("r") ? 4 : 0) + (m[3].includes("w") ? 2 : 0) + (m[3].includes("x") ? 1 : 0);
    const idx = [...new Set(who.replace("a", "ugo").split(""))].map((w) => "ugo".indexOf(w));
    let sp = 0;
    if (m[3].includes("s")) sp |= (idx.includes(0) ? 4 : 0) | (idx.includes(1) ? 2 : 0);
    if (m[3].includes("t")) sp |= 1;
    for (const i of idx) {
      if (m[2] === "+") bits[i] |= val;
      else if (m[2] === "-") bits[i] &= ~val;
      else bits[i] = val;
    }
    if (m[2] === "+") special |= sp;
    else if (m[2] === "-") special &= ~sp;
    else special = (special & ~((idx.includes(0) ? 4 : 0) | (idx.includes(1) ? 2 : 0) | (idx.includes(2) ? 1 : 0))) | sp;
  }
  return normalizeMode(`${special}${bits.join("")}`);
}

const chmod: Command = (ctx) => {
  const a = parseArgs(ctx.argv.slice(1), { bool: ["R", "v"] });
  const [mode, ...files] = a.positional;
  if (!mode || !files.length) return fail("chmod: missing operand");
  for (const f of files) {
    const p = abs(ctx, f);
    const node = ctx.rt.vfs.stat(p);
    if (!node) return fail(`chmod: cannot access '${f}': No such file or directory`);
    const targets = a.flags.R && node.type === "dir" ? [p, ...ctx.rt.vfs.walk(p)] : [p];
    for (const t of targets) {
      const n = ctx.rt.vfs.stat(t)!;
      const next = /^[0-7]{3,4}$/.test(mode) ? normalizeMode(mode) : symbolicMode(n.mode, mode);
      if (!next) return fail(`chmod: invalid mode: '${mode}'`);
      ctx.rt.vfs.chmod(t, next);
    }
  }
  return ok();
};

const chown: Command = (ctx) => {
  const a = parseArgs(ctx.argv.slice(1), { bool: ["R", "v"] });
  const [owner, ...files] = a.positional;
  if (!owner || !files.length) return fail("chown: missing operand");
  const users = (ctx.rt.vfs.isFile("/etc/passwd") ? ctx.rt.vfs.read("/etc/passwd") : "").split("\n").map((l) => l.split(":")[0]);
  const [u] = owner.split(":");
  if (u && !users.includes(u)) return fail(`chown: invalid user: '${owner}'`);
  for (const f of files) {
    const p = abs(ctx, f);
    const node = ctx.rt.vfs.stat(p);
    if (!node) return fail(`chown: cannot access '${f}': No such file or directory`);
    const targets = a.flags.R && node.type === "dir" ? [p, ...ctx.rt.vfs.walk(p)] : [p];
    for (const t of targets) ctx.rt.vfs.chown(t, owner.endsWith(":") ? `${u}:${u}` : owner);
  }
  return ok();
};

const stat: Command = (ctx) => {
  const a = parseArgs(ctx.argv.slice(1), { string: ["c", "format"], alias: { format: "c" } });
  const fmt = a.flags.c as string | undefined;
  let out = "";
  for (const f of a.positional) {
    const p = abs(ctx, f);
    const n = ctx.rt.vfs.stat(p);
    if (!n) return fail(`stat: cannot statx '${f}': No such file or directory`);
    const [u, g] = n.owner.split(":");
    const size = n.type === "dir" ? 4096 : new TextEncoder().encode(n.content).length;
    if (fmt) {
      out +=
        fmt
          .replace(/%a/g, n.mode.replace(/^0+(?=\d{3})/, ""))
          .replace(/%A/g, modeToString(n.type, n.mode))
          .replace(/%U/g, u)
          .replace(/%G/g, g ?? u)
          .replace(/%n/g, f)
          .replace(/%s/g, String(size))
          .replace(/%F/g, n.type === "dir" ? "directory" : "regular file") + "\n";
    } else {
      out += `  File: ${f}\n  Size: ${size}\t\tBlocks: 8          IO Block: 4096   ${n.type === "dir" ? "directory" : "regular file"}\nAccess: (0${n.mode}/${modeToString(n.type, n.mode)})  Uid: (    0/   ${u})   Gid: (    0/   ${g ?? u})\n`;
    }
  }
  return ok(out);
};

function headTail(ctx: CmdCtx, which: "head" | "tail") {
  const args = ctx.argv.slice(1).map((x) => (/^-\d+$/.test(x) ? `-n${x.slice(1)}` : x));
  const a = parseArgs(args, { string: ["n", "c"], bool: ["f", "q"] });
  const n = Number(String(a.flags.n ?? "10").replace(/^\+/, ""));
  const fromStart = String(a.flags.n ?? "").startsWith("+");
  const { text, error } = readInput(ctx, a.positional[0], which);
  if (error) return error;
  const l = lines(text ?? "");
  if (which === "head") return ok(joinLines(l.slice(0, n)));
  return ok(joinLines(fromStart ? l.slice(n - 1) : l.slice(Math.max(0, l.length - n))));
}

const wc: Command = (ctx) => {
  const a = parseArgs(ctx.argv.slice(1), { bool: ["l", "w", "c", "m"] });
  const { text, error } = readInput(ctx, a.positional[0], "wc");
  if (error) return error;
  const t = text ?? "";
  const l = (t.match(/\n/g) ?? []).length;
  const w = t.split(/\s+/).filter(Boolean).length;
  const c = new TextEncoder().encode(t).length;
  const suffix = a.positional[0] ? ` ${a.positional[0]}` : "";
  if (a.flags.l) return ok(`${l}${suffix}\n`);
  if (a.flags.w) return ok(`${w}${suffix}\n`);
  if (a.flags.c || a.flags.m) return ok(`${c}${suffix}\n`);
  return ok(`${String(l).padStart(7)} ${String(w).padStart(7)} ${String(c).padStart(7)}${suffix}\n`);
};

function toRegex(pattern: string, opts: { fixed?: boolean; ignoreCase?: boolean; word?: boolean; extended?: boolean }): RegExp {
  let src = opts.fixed ? pattern.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") : pattern;
  if (!opts.fixed && !opts.extended) {
    // Basic regex: \| \( \) \+ \? are operators, bare ones are literals.
    src = src
      .replace(/\\\|/g, "\u0001")
      .replace(/\\\(/g, "\u0002")
      .replace(/\\\)/g, "\u0003")
      .replace(/\\\+/g, "\u0004")
      .replace(/\\\?/g, "\u0005")
      .replace(/([|()+?{}])/g, "\\$1")
      .replace(/\u0001/g, "|")
      .replace(/\u0002/g, "(")
      .replace(/\u0003/g, ")")
      .replace(/\u0004/g, "+")
      .replace(/\u0005/g, "?");
  }
  src = src.replace(/\[\[:space:\]\]/g, "\\s").replace(/\[\[:digit:\]\]/g, "\\d").replace(/\[\[:alpha:\]\]/g, "[A-Za-z]");
  if (opts.word) src = `\\b(?:${src})\\b`;
  try {
    return new RegExp(src, opts.ignoreCase ? "i" : "");
  } catch {
    return new RegExp(pattern.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), opts.ignoreCase ? "i" : "");
  }
}

const grep: Command = (ctx) => {
  const extended = ctx.argv[0] === "egrep";
  const a = parseArgs(ctx.argv.slice(1), {
    bool: ["i", "v", "n", "c", "r", "R", "l", "L", "E", "F", "o", "w", "q", "s", "h", "H", "x"],
    string: ["e", "A", "B", "C", "m", "include", "f"],
  });
  let patterns = a.multi.e?.length ? a.multi.e : [];
  if (a.multi.f?.length) {
    for (const f of a.multi.f) {
      const p = abs(ctx, f);
      if (!ctx.rt.vfs.isFile(p)) return fail(`grep: ${f}: No such file or directory`, 2);
      patterns = [...patterns, ...ctx.rt.vfs.read(p).split("\n").filter((l) => l !== "")];
    }
  } else if (!patterns.length && a.positional.length) patterns = [a.positional.shift()!];
  if (!patterns.length && !a.multi.f?.length) return fail("Usage: grep [OPTION]... PATTERNS [FILE]...", 2);
  const regexes = patterns.map((p) =>
    a.flags.F && a.flags.x
      ? { test: (l: string) => (a.flags.i ? l.toLowerCase() === p.toLowerCase() : l === p) }
      : toRegex(a.flags.x ? `^(?:${p})$` : p, { fixed: !!a.flags.F, ignoreCase: !!a.flags.i, word: !!a.flags.w, extended: extended || !!a.flags.E || !!a.flags.x }),
  );
  const matchLine = (l: string) => regexes.some((r) => r.test(l)) !== !!a.flags.v;
  const after = Number(a.flags.A ?? a.flags.C ?? 0);
  const before = Number(a.flags.B ?? a.flags.C ?? 0);
  const maxCount = a.flags.m !== undefined ? Number(a.flags.m) : Infinity;
  const recursive = !!(a.flags.r || a.flags.R);
  let files: string[] = a.positional;
  if (recursive && !files.length) files = ["."];
  const sources: { name?: string; text: string }[] = [];
  let err = "";
  if (!files.length) sources.push({ text: ctx.stdin });
  for (const f of files) {
    const p = abs(ctx, f);
    if (!ctx.rt.vfs.exists(p)) {
      if (!a.flags.s) err += `grep: ${f}: No such file or directory\n`;
      continue;
    }
    if (ctx.rt.vfs.isDir(p)) {
      if (!recursive) {
        err += `grep: ${f}: Is a directory\n`;
        continue;
      }
      for (const child of ctx.rt.vfs.walk(p)) {
        if (!ctx.rt.vfs.isFile(child)) continue;
        if (a.flags.include && !new RegExp("^" + String(a.flags.include).replace(/\./g, "\\.").replace(/\*/g, ".*") + "$").test(basename(child))) continue;
        const rel = f === "." ? child.slice(ctx.rt.state.cwd.length + (ctx.rt.state.cwd === "/" ? 0 : 1)) : f.replace(/\/$/, "") + child.slice(p.length);
        sources.push({ name: rel, text: ctx.rt.vfs.read(child) });
      }
    } else sources.push({ name: f, text: ctx.rt.vfs.read(p) });
  }
  const showName = (sources.length > 1 || recursive) && !a.flags.h ? true : !!a.flags.H;
  let out = "";
  let any = false;
  for (const src of sources) {
    const ls = lines(src.text);
    let count = 0;
    const printed = new Set<number>();
    const emit: string[] = [];
    let lastPrinted = -1;
    for (let i = 0; i < ls.length && count < maxCount; i++) {
      if (!matchLine(ls[i])) continue;
      count++;
      if (a.flags.o && !a.flags.v) {
        for (const r of regexes) {
          if (!(r instanceof RegExp)) {
            emit.push(`${showName ? src.name + ":" : ""}${a.flags.n ? i + 1 + ":" : ""}${ls[i]}`);
            continue;
          }
          const g = new RegExp(r.source, r.flags + "g");
          for (const m of ls[i].matchAll(g)) emit.push(`${showName ? src.name + ":" : ""}${a.flags.n ? i + 1 + ":" : ""}${m[0]}`);
        }
        continue;
      }
      const start = Math.max(0, i - before);
      const end = Math.min(ls.length - 1, i + after);
      if ((before || after) && lastPrinted >= 0 && start > lastPrinted + 1) emit.push("--");
      for (let j = start; j <= end; j++) {
        if (printed.has(j)) continue;
        printed.add(j);
        const sep = j === i || matchLine(ls[j]) ? ":" : "-";
        emit.push(`${showName ? src.name + sep : ""}${a.flags.n ? j + 1 + sep : ""}${ls[j]}`);
        lastPrinted = j;
      }
    }
    if (count) any = true;
    if (a.flags.q) continue;
    if (a.flags.l) {
      if (count) out += `${src.name ?? "(standard input)"}\n`;
    } else if (a.flags.L) {
      if (!count) out += `${src.name ?? "(standard input)"}\n`;
    } else if (a.flags.c) out += `${showName ? src.name + ":" : ""}${count}\n`;
    else out += joinLines(emit);
  }
  if (a.flags.q) return { code: any ? 0 : 1, stderr: err };
  return { stdout: out, stderr: err, code: err && !any ? 2 : any ? 0 : 1 };
};

interface SedCmd {
  addr?: { re?: RegExp; line?: number; last?: boolean; to?: { re?: RegExp; line?: number; last?: boolean } };
  op: string;
  arg?: string;
  re?: RegExp;
  repl?: string;
  global?: boolean;
  print?: boolean;
}

function parseSedScript(script: string, extended: boolean): SedCmd[] {
  const cmds: SedCmd[] = [];
  let i = 0;
  const s = script;
  const parseRe = (delim: string): string => {
    let out = "";
    while (i < s.length && s[i] !== delim) {
      if (s[i] === "\\" && s[i + 1] === delim) {
        out += delim;
        i += 2;
        continue;
      }
      if (s[i] === "\\" && i + 1 < s.length) {
        out += s[i] + s[i + 1];
        i += 2;
        continue;
      }
      out += s[i++];
    }
    i++; // skip delim
    return out;
  };
  const toJs = (re: string, flags = "") => {
    let src = re;
    if (!extended) src = src.replace(/\\\(/g, "\u0002").replace(/\\\)/g, "\u0003").replace(/\\\+/g, "\u0004").replace(/\\\|/g, "\u0001").replace(/([()+|?{}])/g, "\\$1").replace(/\u0002/g, "(").replace(/\u0003/g, ")").replace(/\u0004/g, "+").replace(/\u0001/g, "|");
    return new RegExp(src, flags);
  };
  const parseAddr = (): SedCmd["addr"] | undefined => {
    if (s[i] === "/") {
      i++;
      return { re: toJs(parseRe("/")) };
    }
    if (s[i] === "$") {
      i++;
      return { last: true };
    }
    const m = s.slice(i).match(/^\d+/);
    if (m) {
      i += m[0].length;
      return { line: Number(m[0]) };
    }
    return undefined;
  };
  while (i < s.length) {
    while (i < s.length && /[\s;]/.test(s[i])) i++;
    if (i >= s.length) break;
    const addr = parseAddr();
    if (addr && s[i] === ",") {
      i++;
      const to = parseAddr();
      if (to) addr.to = to;
    }
    while (s[i] === " ") i++;
    const op = s[i++];
    if (op === "s") {
      const delim = s[i++];
      const re = parseRe(delim);
      const repl = parseRe(delim);
      let flags = "";
      while (i < s.length && /[gIip0-9]/.test(s[i])) flags += s[i++];
      cmds.push({ addr, op: "s", re: toJs(re, flags.includes("I") || flags.includes("i") ? "i" : ""), repl, global: flags.includes("g"), print: flags.includes("p") });
    } else if (op === "a" || op === "i" || op === "c") {
      let rest = s.slice(i);
      const nl = rest.indexOf("\n");
      if (nl >= 0) rest = rest.slice(0, nl);
      i += rest.length;
      const text = rest.startsWith("\\") ? rest.slice(1).replace(/^\n/, "") : rest.replace(/^\s+/, "");
      cmds.push({ addr, op, arg: text.replace(/\\n/g, "\n") });
    } else if (op === "d" || op === "p" || op === "q") {
      cmds.push({ addr, op });
    } else {
      throw new Error(`-e expression #1, char ${i}: unknown command: \`${op}'`);
    }
  }
  return cmds;
}

function sedReplace(line: string, c: SedCmd): string {
  const repl = (c.repl ?? "").replace(/\\(\d)/g, "$$$1").replace(/(^|[^\\])&/g, "$1$$&").replace(/\\&/g, "&").replace(/\\n/g, "\n").replace(/\\t/g, "\t").replace(/\\\//g, "/");
  const re = c.global ? new RegExp(c.re!.source, c.re!.flags + "g") : c.re!;
  return line.replace(re, repl);
}

export function runSed(text: string, script: string[], quiet: boolean, extended: boolean): string {
  const cmds = script.flatMap((s) => parseSedScript(s, extended));
  const ls = lines(text);
  const out: string[] = [];
  const inRange = new Map<SedCmd, boolean>();
  const matchAddr = (c: SedCmd, l: string, n: number): boolean => {
    if (!c.addr) return true;
    const single = (a: NonNullable<SedCmd["addr"]>) => (a.re ? a.re.test(l) : a.last ? n === ls.length : a.line === n);
    if (!c.addr.to) return single(c.addr);
    if (inRange.get(c)) {
      const t = c.addr.to;
      if (t.re ? t.re.test(l) : t.last ? n === ls.length : (t.line ?? 0) <= n) inRange.set(c, false);
      return true;
    }
    if (single(c.addr)) {
      inRange.set(c, true);
      return true;
    }
    return false;
  };
  outer: for (let idx = 0; idx < ls.length; idx++) {
    let line = ls[idx];
    const n = idx + 1;
    const appends: string[] = [];
    for (const c of cmds) {
      if (!matchAddr(c, line, n)) continue;
      switch (c.op) {
        case "s": {
          const next = sedReplace(line, c);
          if (c.print && next !== line) out.push(next);
          line = next;
          break;
        }
        case "d":
          continue outer;
        case "p":
          out.push(line);
          break;
        case "a":
          appends.push(c.arg ?? "");
          break;
        case "i":
          out.push(c.arg ?? "");
          break;
        case "c":
          out.push(c.arg ?? "");
          continue outer;
        case "q":
          if (!quiet) out.push(line);
          return joinLines(out);
      }
    }
    if (!quiet) out.push(line);
    out.push(...appends);
  }
  return joinLines(out);
}

const sed: Command = (ctx) => {
  const args = ctx.argv.slice(1);
  let inPlace = false;
  let quiet = false;
  let extended = false;
  const scripts: string[] = [];
  const files: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "-i" || a.startsWith("-i") && !a.startsWith("-in")) inPlace = true;
    else if (a === "--in-place") inPlace = true;
    else if (a === "-n" || a === "--quiet") quiet = true;
    else if (a === "-E" || a === "-r") extended = true;
    else if (a === "-e") scripts.push(args[++i] ?? "");
    else if (/^-[nEir]+$/.test(a)) {
      if (a.includes("i")) inPlace = true;
      if (a.includes("n")) quiet = true;
      if (a.includes("E") || a.includes("r")) extended = true;
    } else if (!scripts.length && !files.length && !a.startsWith("-")) scripts.push(a);
    else files.push(a);
  }
  if (!scripts.length) return fail("Usage: sed [OPTION]... {script-only-if-no-other-script} [input-file]...");
  try {
    if (inPlace) {
      if (!files.length) return fail("sed: no input files");
      for (const f of files) {
        const p = abs(ctx, f);
        if (!ctx.rt.vfs.isFile(p)) return fail(`sed: can't read ${f}: No such file or directory`, 2);
        ctx.rt.vfs.write(p, runSed(ctx.rt.vfs.read(p), scripts, quiet, extended));
      }
      return ok();
    }
    let input = "";
    if (!files.length) input = ctx.stdin;
    for (const f of files) {
      const p = abs(ctx, f);
      if (!ctx.rt.vfs.isFile(p)) return fail(`sed: can't read ${f}: No such file or directory`, 2);
      input += ctx.rt.vfs.read(p);
    }
    return ok(runSed(input, scripts, quiet, extended));
  } catch (e) {
    return fail(`sed: ${(e as Error).message}`);
  }
};

const awk: Command = (ctx) => {
  const a = parseArgs(ctx.argv.slice(1), { string: ["F"] });
  const prog = a.positional.shift() ?? "";
  const { text, error } = readInput(ctx, a.positional[0], "awk");
  if (error) return error;
  const fs = a.flags.F as string | undefined;
  const m = prog.match(/^\s*(?:(NR\s*[=<>!]=?\s*\d+|\/(.*?)\/|\$\d+\s*[=!]=\s*"[^"]*")\s*)?(?:\{\s*(.*?)\s*\})?\s*$/s);
  if (!m) return fail(`awk: syntax error in program: ${prog}`, 2);
  const [, cond, re, action] = m;
  const out: string[] = [];
  lines(text ?? "").forEach((line, idx) => {
    const fields = fs ? line.split(fs === "\\t" ? "\t" : fs) : line.trim().split(/\s+/);
    const nr = idx + 1;
    if (cond) {
      if (re !== undefined) {
        if (!new RegExp(re).test(line)) return;
      } else if (cond.startsWith("NR")) {
        const cm = cond.match(/NR\s*([=<>!]=?)\s*(\d+)/)!;
        const v = Number(cm[2]);
        const ops: Record<string, boolean> = { "==": nr === v, "=": nr === v, "!=": nr !== v, ">": nr > v, "<": nr < v, ">=": nr >= v, "<=": nr <= v };
        if (!ops[cm[1]]) return;
      } else {
        const fm = cond.match(/\$(\d+)\s*([=!]=)\s*"([^"]*)"/)!;
        const val = fm[1] === "0" ? line : fields[Number(fm[1]) - 1] ?? "";
        if ((val === fm[3]) !== (fm[2] === "==")) return;
      }
    }
    if (!action || /^print\s*$/.test(action)) {
      out.push(line);
      return;
    }
    const pm = action.match(/^print\s+(.*)$/);
    if (!pm) return;
    const parts = pm[1].split(/\s*,\s*/).map((tok) => {
      const t = tok.trim();
      if (t === "$0") return line;
      if (t === "NF") return String(fields.length);
      if (t === "NR") return String(nr);
      if (t === "$NF") return fields[fields.length - 1] ?? "";
      const fm = t.match(/^\$(\d+)$/);
      if (fm) return fields[Number(fm[1]) - 1] ?? "";
      const sm = t.match(/^"(.*)"$/);
      if (sm) return sm[1];
      if (/[-+*/]/.test(t) && /^[\s$\dNF+\-*/().]+$/.test(t)) {
        const expr = t.replace(/\$NF/g, String(Number(fields[fields.length - 1]) || 0)).replace(/\$(\d+)/g, (_x, n: string) => String(Number(n === "0" ? line : fields[Number(n) - 1]) || 0)).replace(/\bNF\b/g, String(fields.length));
        if (/^[\d\s+\-*/().]+$/.test(expr)) {
          try {
            const v = Function(`"use strict"; return (${expr});`)() as number;
            return Number.isInteger(v) ? String(v) : String(Number(v.toFixed(6)));
          } catch {
            /* fall through */
          }
        }
      }
      return t
        .split(/\s+/)
        .map((x) => (x.match(/^\$(\d+)$/) ? fields[Number(x.slice(1)) - 1] ?? "" : x.replace(/^"|"$/g, "")))
        .join("");
    });
    out.push(parts.join(" "));
  });
  return ok(joinLines(out));
};

const cut: Command = (ctx) => {
  const a = parseArgs(ctx.argv.slice(1), { string: ["d", "f", "c"] });
  const { text, error } = readInput(ctx, a.positional[0], "cut");
  if (error) return error;
  const delim = (a.flags.d as string) ?? "\t";
  const spec = String(a.flags.f ?? a.flags.c ?? "1");
  const pick = (n: number) =>
    spec.split(",").some((r) => {
      const [s, e] = r.split("-");
      const start = s ? Number(s) : 1;
      const end = r.includes("-") ? (e ? Number(e) : Infinity) : start;
      return n >= start && n <= end;
    });
  return ok(
    joinLines(
      lines(text ?? "").map((l) => {
        if (a.flags.c) return l.split("").filter((_, i) => pick(i + 1)).join("");
        return l.split(delim).filter((_, i) => pick(i + 1)).join(delim);
      }),
    ),
  );
};

const sort: Command = (ctx) => {
  const a = parseArgs(ctx.argv.slice(1), { bool: ["r", "n", "u"], string: ["k", "t"] });
  const { text, error } = readInput(ctx, a.positional[0], "sort");
  if (error) return error;
  let l = lines(text ?? "");
  l.sort(a.flags.n ? (x, y) => parseFloat(x) - parseFloat(y) : (x, y) => x.localeCompare(y));
  if (a.flags.r) l.reverse();
  if (a.flags.u) l = [...new Set(l)];
  return ok(joinLines(l));
};

const uniq: Command = (ctx) => {
  const a = parseArgs(ctx.argv.slice(1), { bool: ["c", "d"] });
  const { text, error } = readInput(ctx, a.positional[0], "uniq");
  if (error) return error;
  const out: [string, number][] = [];
  for (const l of lines(text ?? "")) {
    if (out.length && out[out.length - 1][0] === l) out[out.length - 1][1]++;
    else out.push([l, 1]);
  }
  return ok(joinLines(out.filter(([, n]) => !a.flags.d || n > 1).map(([l, n]) => (a.flags.c ? `${String(n).padStart(7)} ${l}` : l))));
};

const tr: Command = (ctx) => {
  const a = parseArgs(ctx.argv.slice(1), { bool: ["d", "s"] });
  const expand = (s: string) => s.replace(/a-z/g, "abcdefghijklmnopqrstuvwxyz").replace(/A-Z/g, "ABCDEFGHIJKLMNOPQRSTUVWXYZ").replace(/0-9/g, "0123456789").replace(/\\n/g, "\n").replace(/\\t/g, "\t").replace(/\[:upper:\]/g, "ABCDEFGHIJKLMNOPQRSTUVWXYZ").replace(/\[:lower:\]/g, "abcdefghijklmnopqrstuvwxyz");
  const [set1 = "", set2 = ""] = a.positional.map(expand);
  let t = ctx.stdin;
  if (a.flags.d) t = t.split("").filter((c) => !set1.includes(c)).join("");
  else t = t.split("").map((c) => (set1.includes(c) ? set2[Math.min(set1.indexOf(c), set2.length - 1)] ?? c : c)).join("");
  return ok(t);
};

const base64: Command = (ctx) => {
  const a = parseArgs(ctx.argv.slice(1), { bool: ["d", "decode", "w0", "i"], string: ["w"] });
  const { text, error } = readInput(ctx, a.positional[0], "base64");
  if (error) return error;
  if (a.flags.d || a.flags.decode) {
    try {
      return ok(fromBase64(text ?? ""));
    } catch {
      return fail("base64: invalid input");
    }
  }
  const enc = toBase64(text ?? "");
  const wrap = a.flags.w !== undefined ? Number(a.flags.w) : 76;
  return ok((wrap > 0 ? enc.match(new RegExp(`.{1,${wrap}}`, "g"))?.join("\n") ?? "" : enc) + "\n");
};

function hashCmd(algo: "sha256" | "sha512"): Command {
  return (ctx) => {
    const a = parseArgs(ctx.argv.slice(1), { bool: ["c", "check", "quiet", "status"] });
    const fn = algo === "sha256" ? sha256 : sha512;
    if (a.flags.c || a.flags.check) {
      const { text, error } = readInput(ctx, a.positional[0], `${algo}sum`);
      if (error) return error;
      let out = "";
      let failed = 0;
      for (const l of lines(text ?? "")) {
        const m = l.trim().match(/^([0-9a-f]+)\s+\*?(.+)$/i);
        if (!m) continue;
        const p = abs(ctx, m[2]);
        if (!ctx.rt.vfs.isFile(p)) {
          out += `${algo}sum: ${m[2]}: No such file or directory\n${m[2]}: FAILED open or read\n`;
          failed++;
          continue;
        }
        const good = fn(ctx.rt.vfs.read(p)) === m[1].toLowerCase();
        if (!good) failed++;
        out += `${m[2]}: ${good ? "OK" : "FAILED"}\n`;
      }
      if (failed) out += `${algo}sum: WARNING: ${failed} computed checksum${failed > 1 ? "s" : ""} did NOT match\n`;
      return { stdout: a.flags.status ? "" : out, code: failed ? 1 : 0 };
    }
    if (!a.positional.length) return ok(`${fn(ctx.stdin)}  -\n`);
    let out = "";
    for (const f of a.positional) {
      const p = abs(ctx, f);
      if (!ctx.rt.vfs.isFile(p)) return fail(`${algo}sum: ${f}: No such file or directory`);
      out += `${fn(ctx.rt.vfs.read(p))}  ${f}\n`;
    }
    return ok(out);
  };
}

const find: Command = (ctx) => {
  const args = ctx.argv.slice(1);
  const roots: string[] = [];
  let i = 0;
  while (i < args.length && !args[i].startsWith("-")) roots.push(args[i++]);
  if (!roots.length) roots.push(".");
  const preds: ((p: string) => boolean)[] = [];
  let maxDepth = Infinity;
  let exec: { cmd: string[]; batch: boolean } | undefined;
  for (; i < args.length; i++) {
    const a = args[i];
    const v = args[i + 1];
    if (a === "-name" || a === "-iname") {
      const re = new RegExp("^" + v.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*").replace(/\?/g, ".") + "$", a === "-iname" ? "i" : "");
      preds.push((p) => re.test(basename(p)));
      i++;
    } else if (a === "-type") {
      preds.push((p) => (v === "d" ? ctx.rt.vfs.isDir(p) : ctx.rt.vfs.isFile(p)));
      i++;
    } else if (a === "-maxdepth") {
      maxDepth = Number(v);
      i++;
    } else if (a === "-perm") {
      const raw = v.replace(/^[-/]/, "");
      const sym: Record<string, string> = { "u=s": "4000", "g=s": "2000", "u+s": "4000", "g+s": "2000", "o=t": "1000", "+t": "1000", "o+w": "0002", "o=w": "0002", "g+w": "0020", "g=w": "0020", "o+x": "0001", "a+w": "0222" };
      const want = (sym[raw] ?? raw).padStart(4, "0").slice(-4);
      preds.push((p) => {
        const mode = ctx.rt.vfs.stat(p)!.mode.padStart(4, "0").slice(-4);
        if (v.startsWith("-")) return [0, 1, 2, 3].every((k) => (Number(mode[k]) & Number(want[k])) === Number(want[k]));
        if (v.startsWith("/")) return [0, 1, 2, 3].some((k) => (Number(mode[k]) & Number(want[k])) !== 0);
        return mode === want;
      });
      i++;
    } else if (a === "-user") {
      preds.push((p) => ctx.rt.vfs.stat(p)!.owner.split(":")[0] === v);
      i++;
    } else if (a === "-group") {
      preds.push((p) => ctx.rt.vfs.stat(p)!.owner.split(":")[1] === v);
      i++;
    } else if (a === "-nouser" || a === "-nogroup") {
      const db = ctx.rt.vfs.isFile(a === "-nouser" ? "/etc/passwd" : "/etc/group") ? ctx.rt.vfs.read(a === "-nouser" ? "/etc/passwd" : "/etc/group") : "";
      const names = new Set(db.split("\n").filter(Boolean).flatMap((l) => [l.split(":")[0], l.split(":")[2]]));
      preds.push((p) => !names.has(ctx.rt.vfs.stat(p)!.owner.split(":")[a === "-nouser" ? 0 : 1]));
    } else if (a === "-exec") {
      const end = args.findIndex((x, k) => k > i && (x === ";" || x === "\\;" || x === "+"));
      if (end < 0) return fail("find: missing argument to `-exec'");
      exec = { cmd: args.slice(i + 1, end), batch: args[end] === "+" };
      i = end;
    } else if (a === "-newer" || a === "-mmin" || a === "-mtime") {
      i++;
    }
  }
  const out: string[] = [];
  for (const r of roots) {
    const p = abs(ctx, r);
    if (!ctx.rt.vfs.exists(p)) return fail(`find: '${r}': No such file or directory`);
    const all = [p, ...ctx.rt.vfs.walk(p)];
    for (const x of all) {
      const depth = x === p ? 0 : x.slice(p.length).split("/").filter(Boolean).length;
      if (depth > maxDepth) continue;
      if (preds.every((f) => f(x))) out.push(r === "." ? (x === p ? "." : "." + x.slice(p === "/" ? 0 : p.length)) : p === "/" && r.startsWith("/") ? x : r.replace(/\/$/, "") + x.slice(p.length));
    }
  }
  if (exec) {
    const q = (x: string) => (/[\s'"$]/.test(x) ? `'${x.replace(/'/g, "'\\''")}'` : x);
    const runs = exec.batch ? [exec.cmd.flatMap((c) => (c === "{}" ? out : [c]))] : out.map((m) => exec!.cmd.map((c) => c.replace(/\{\}/g, m)));
    let text = "";
    let code = 0;
    for (const argv of runs) {
      const res = ctx.run(argv.map(q).join(" "));
      text += res.output;
      if (res.code) code = 1;
    }
    return { stdout: text, code };
  }
  return ok(joinLines(out));
};

const tee: Command = (ctx) => {
  const a = parseArgs(ctx.argv.slice(1), { bool: ["a"] });
  for (const f of a.positional) {
    try {
      ctx.rt.vfs.write(abs(ctx, f), ctx.stdin, { append: !!a.flags.a });
    } catch (e) {
      return fail(`tee: ${(e as Error).message}`);
    }
  }
  return ok(ctx.stdin);
};

const diff: Command = (ctx) => {
  const files = ctx.argv.slice(1).filter((x) => !x.startsWith("-"));
  if (files.length < 2) return fail("diff: missing operand", 2);
  const [x, y] = files.map((f) => readInput(ctx, f, "diff"));
  if (x.error) return x.error;
  if (y.error) return y.error;
  const la = lines(x.text ?? "");
  const lb = lines(y.text ?? "");
  // LCS based line diff
  const n = la.length;
  const m = lb.length;
  const dp: number[][] = Array.from({ length: n + 1 }, () => new Array(m + 1).fill(0));
  for (let i = n - 1; i >= 0; i--) for (let j = m - 1; j >= 0; j--) dp[i][j] = la[i] === lb[j] ? dp[i + 1][j + 1] + 1 : Math.max(dp[i + 1][j], dp[i][j + 1]);
  const out: string[] = [];
  let i = 0;
  let j = 0;
  while (i < n || j < m) {
    if (i < n && j < m && la[i] === lb[j]) {
      i++;
      j++;
    } else if (j < m && (i >= n || dp[i][j + 1] >= dp[i + 1][j])) {
      out.push(`> ${lb[j]}`);
      j++;
    } else {
      out.push(`< ${la[i]}`);
      i++;
    }
  }
  return { stdout: joinLines(out), code: out.length ? 1 : 0 };
};

const xargs: Command = (ctx) => {
  const cmd = ctx.argv.slice(1);
  const items = ctx.stdin.split(/\s+/).filter(Boolean);
  const res = ctx.run([...(cmd.length ? cmd : ["echo"]), ...items].map((x) => (/[\s'"$]/.test(x) ? `'${x.replace(/'/g, "'\\''")}'` : x)).join(" "));
  return { stdout: res.output, code: res.code };
};

const which: Command = (ctx) => {
  const map: Record<string, string> = { kubectl: "/usr/bin/kubectl", kubelet: "/usr/bin/kubelet", kubeadm: "/usr/bin/kubeadm", "kube-bench": "/usr/local/bin/kube-bench", trivy: "/usr/local/bin/trivy", kubesec: "/usr/local/bin/kubesec", cosign: "/usr/local/bin/cosign", hadolint: "/usr/local/bin/hadolint", "kube-linter": "/usr/local/bin/kube-linter", jq: "/usr/bin/jq", falco: "/usr/bin/falco", crictl: "/usr/bin/crictl", apparmor_parser: "/usr/sbin/apparmor_parser", openssl: "/usr/bin/openssl", containerd: "/usr/bin/containerd", runc: "/usr/sbin/runc" };
  let out = "";
  let code = 0;
  for (const n of ctx.argv.slice(1)) {
    if (map[n] && ctx.rt.vfs.exists(map[n])) out += map[n] + "\n";
    else if (map[n]) code = 1;
    else out += `/usr/bin/${n}\n`;
  }
  return { stdout: out, code };
};

const date: Command = (ctx) => {
  const d = new Date(ctx.rt.clock());
  if (ctx.argv[1] === "+%s") return ok(`${Math.floor(d.getTime() / 1000)}\n`);
  return ok(d.toUTCString().replace("GMT", "UTC") + "\n");
};

const uname: Command = (ctx) => {
  const a = ctx.argv.slice(1).join(" ");
  if (a.includes("-r")) return ok("5.15.0-122-generic\n");
  if (a.includes("-a")) return ok(`Linux ${ctx.rt.state.hostname} 5.15.0-122-generic #132-Ubuntu SMP x86_64 x86_64 x86_64 GNU/Linux\n`);
  return ok("Linux\n");
};

const help: Command = () =>
  ok(
    [
      C.bold("CKS Mock Node - available commands"),
      "",
      `${C.cyan("Kubernetes")}   kubectl (k), kubeadm, kubelet, crictl, etcdctl`,
      `${C.cyan("Security")}     kube-bench, trivy, kubesec, kube-linter, cosign, hadolint, falco, apparmor_parser, aa-status, aa-enforce, aa-complain, openssl, sha256sum, sha512sum`,
      `${C.cyan("System")}       systemctl, journalctl, service, ps, ss, netstat, curl, wget, nc, apt, dpkg, reboot`,
      `${C.cyan("Host")}         sysctl, lsmod, modprobe, rmmod, ufw, useradd, usermod, userdel, gpasswd, passwd, chage, getent, id, sudo -l, visudo -c, sshd -T`,
      `${C.cyan("Files")}        ls, cat, cd, pwd, mkdir, touch, rm, cp, mv, chmod, chown, stat, find, tree, vi, vim, nano`,
      `${C.cyan("Text")}         grep, sed, awk, cut, sort, uniq, tr, head, tail, wc, base64, diff, tee, xargs, echo`,
      "",
      "Shell features: pipes, &&, ||, ;, > >> 2>&1 redirects, heredocs (cat <<EOF > file), $(cmd), $VAR, globs, Tab completion, history (Up/Down).",
      "Editors: vi/vim (use :wq, :q!, :w) and nano (Ctrl+O save, Ctrl+X exit) open in the editor pane.",
      "",
    ].join("\n"),
  );

const tree: Command = (ctx) => {
  const target = abs(ctx, ctx.argv[1] ?? ".");
  if (!ctx.rt.vfs.isDir(target)) return fail(`${ctx.argv[1]} [error opening dir]`);
  const out: string[] = [ctx.argv[1] ?? "."];
  let dirs = 0;
  let files = 0;
  const walk = (p: string, prefix: string) => {
    const kids = ctx.rt.vfs.list(p);
    kids.forEach((k, i) => {
      const last = i === kids.length - 1;
      const full = normalizePath(`${p}/${k}`);
      const isDir = ctx.rt.vfs.isDir(full);
      if (isDir) dirs++;
      else files++;
      out.push(`${prefix}${last ? "└── " : "├── "}${isDir ? C.blue(k) : k}`);
      if (isDir) walk(full, prefix + (last ? "    " : "│   "));
    });
  };
  walk(target, "");
  return ok(out.join("\n") + `\n\n${dirs} directories, ${files} files\n`);
};

/** `test` / `[`: file, string and integer tests with `!`, `-a` and `-o`. */
const testCmd: Command = (ctx) => {
  let args = ctx.argv.slice(1);
  if (ctx.argv[0] === "[") {
    if (args[args.length - 1] !== "]") return fail("-bash: [: missing `]'", 2);
    args = args.slice(0, -1);
  }
  const node = (p: string) => ctx.rt.vfs.stat(abs(ctx, p));
  const unary = (op: string, v: string): boolean | undefined => {
    const n = node(v);
    switch (op) {
      case "-e":
        return !!n;
      case "-f":
        return n?.type === "file";
      case "-d":
        return n?.type === "dir";
      case "-s":
        return n?.type === "file" && n.content.length > 0;
      case "-x":
        return !!n && (parseInt(n.mode, 8) & 0o111) !== 0;
      case "-r":
      case "-w":
        return !!n;
      case "-z":
        return v.length === 0;
      case "-n":
        return v.length > 0;
      default:
        return undefined;
    }
  };
  const one = (xs: string[]): boolean => {
    if (xs[0] === "!") return !one(xs.slice(1));
    if (xs.length === 0) return false;
    if (xs.length === 1) return xs[0].length > 0;
    if (xs.length === 2) return unary(xs[0], xs[1]) ?? false;
    const [a, op, b] = xs;
    const na = Number(a);
    const nb = Number(b);
    switch (op) {
      case "=":
      case "==":
        return a === b;
      case "!=":
        return a !== b;
      case "-eq":
        return na === nb;
      case "-ne":
        return na !== nb;
      case "-gt":
        return na > nb;
      case "-ge":
        return na >= nb;
      case "-lt":
        return na < nb;
      case "-le":
        return na <= nb;
      default:
        return false;
    }
  };
  const or = args.indexOf("-o");
  if (or > 0) return { code: one(args.slice(0, or)) || one(args.slice(or + 1)) ? 0 : 1 };
  const and = args.indexOf("-a");
  if (and > 0 && args.length > 3) return { code: one(args.slice(0, and)) && one(args.slice(and + 1)) ? 0 : 1 };
  return { code: one(args) ? 0 : 1 };
};

export const CORE_COMMANDS: Record<string, Command> = {
  test: testCmd,
  "[": testCmd,
  echo,
  printf,
  cat,
  less: cat,
  more: cat,
  ls,
  ll: (ctx) => ls({ ...ctx, argv: ["ls", "-la", ...ctx.argv.slice(1)] }),
  pwd,
  mkdir,
  touch,
  rm,
  rmdir,
  cp,
  mv,
  chmod,
  chown,
  stat,
  head: (ctx) => headTail(ctx, "head"),
  tail: (ctx) => headTail(ctx, "tail"),
  wc,
  grep,
  egrep: grep,
  sed,
  awk,
  cut,
  sort,
  uniq,
  tr,
  base64,
  sha256sum: hashCmd("sha256"),
  sha512sum: hashCmd("sha512"),
  find,
  tee,
  diff,
  xargs,
  which,
  date,
  uname,
  help,
  tree,
  whoami: () => ok("root\n"),
  id: () => ok("uid=0(root) gid=0(root) groups=0(root)\n"),
  hostname: (ctx) => ok(ctx.rt.state.hostname + "\n"),
  clear: () => ({ clear: true }),
  reset: () => ({ clear: true }),
  env: (ctx) => ok(Object.entries(ctx.rt.state.env).map(([k, v]) => `${k}=${v}`).join("\n") + "\n"),
  true: () => ok(),
  false: () => ({ code: 1 }),
  sleep: () => ok(),
  exit: () => ok("logout\nThis is a lab environment: the session stays open. Use the Reset button to start over.\n"),
  logout: () => ok("This is a lab environment: the session stays open.\n"),
  sudo: (ctx) => {
    const rest = ctx.argv.slice(1).filter((x, i) => !(i === 0 && (x === "-i" || x === "-s" || x === "su")));
    if (!rest.length) return ok();
    const res = ctx.run(rest.map((x) => (/[\s'"$|&;<>]/.test(x) ? `'${x.replace(/'/g, "'\\''")}'` : x)).join(" "));
    return { stdout: res.output, code: res.code };
  },
  su: () => ok(),
  ssh: (ctx) => ok(`Note: '${ctx.argv.slice(1).join(" ")}' - in this simulator all node-level tasks run directly on controlplane. You are already root on the node you need.\n`),
  man: (ctx) => ok(`No manual entry for ${ctx.argv[1] ?? ""}. Try '${ctx.argv[1] ?? "kubectl"} --help'.\n`),
  file: (ctx) => {
    const p = abs(ctx, ctx.argv[1] ?? "");
    if (!ctx.rt.vfs.exists(p)) return fail(`${ctx.argv[1]}: cannot open (No such file or directory)`);
    const c = ctx.rt.vfs.isFile(p) ? ctx.rt.vfs.read(p) : "";
    return ok(`${ctx.argv[1]}: ${ctx.rt.vfs.isDir(p) ? "directory" : c.startsWith("\u007fELF") ? "ELF 64-bit LSB executable, x86-64, statically linked, stripped" : c.includes("BEGIN CERTIFICATE") ? "PEM certificate" : "ASCII text"}\n`);
  },
};
