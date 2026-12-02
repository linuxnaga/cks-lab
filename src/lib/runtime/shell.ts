/**
 * A small bash-compatible interpreter: quoting, $VAR / $(...) expansion, globbing,
 * pipes, &&/||/;, redirections (> >> < 2> 2>&1 &>), heredocs and aliases.
 */
import type { MockRuntime, EditorSession } from "./runtime";
import { COMMANDS } from "./commands";
import { normalizePath, dirname, basename } from "./vfs";
import { completeKubectl } from "./commands/kubectl-complete";

export interface ExecOutcome {
  output: string;
  code: number;
  editor?: EditorSession;
  clear?: boolean;
}

export interface CmdCtx {
  rt: MockRuntime;
  argv: string[];
  stdin: string;
  /** Run a nested command line (for xargs, sudo, watch, kubectl exec...). */
  run: (line: string) => ExecOutcome;
}

export interface CmdResult {
  stdout?: string;
  stderr?: string;
  code?: number;
  editor?: EditorSession;
  clear?: boolean;
}

export type Command = (ctx: CmdCtx) => CmdResult;

type Token = { t: "word"; v: string; glob: boolean } | { t: "op"; v: string; body?: string };

interface Redirect {
  op: string;
  target?: string;
  body?: string;
}

interface SimpleCommand {
  argv: string[];
  globs: boolean[];
  redirects: Redirect[];
  assignments: [string, string][];
}

interface Unit {
  line: string;
  heredocs: string[];
}

class ShellSyntaxError extends Error {}

const HEREDOC_RE = /<<(-?)\s*(['"]?)([A-Za-z_][A-Za-z0-9_]*)\2/g;

export class Shell {
  constructor(private rt: MockRuntime) {}

  private lastCode = 0;
  private scriptDepth = 0;

  // -------------------------------------------------------------------------
  // Input splitting
  // -------------------------------------------------------------------------

  private quoteState(line: string, start: { single: boolean; double: boolean } = { single: false, double: false }) {
    let { single, double } = start;
    for (let i = 0; i < line.length; i++) {
      const c = line[i];
      if (c === "\\" && !single) {
        i++;
        continue;
      }
      if (c === "'" && !double) single = !single;
      else if (c === '"' && !single) double = !double;
    }
    return { single, double };
  }

  private heredocMarkers(line: string): { strip: boolean; delim: string }[] {
    // Ignore markers inside quotes by masking quoted sections.
    // Quoted delimiters (<<'EOF', <<"EOF") must survive the masking.
    const masked = line
      .replace(/(<<-?\s*)(['"])([A-Za-z_][A-Za-z0-9_]*)\2/g, (_m, op: string, _q: string, d: string) => `${op} ${d} `)
      .replace(/'[^']*'/g, (m) => " ".repeat(m.length))
      .replace(/"[^"]*"/g, (m) => " ".repeat(m.length));
    const out: { strip: boolean; delim: string }[] = [];
    HEREDOC_RE.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = HEREDOC_RE.exec(masked))) {
      if (masked[m.index + 2] === "<") continue; // here-string <<<
      out.push({ strip: m[1] === "-", delim: line.slice(m.index, m.index + m[0].length).match(/([A-Za-z_][A-Za-z0-9_]*)['"]?$/)![1] });
    }
    return out;
  }

  private splitUnits(input: string): { units: Unit[]; incomplete: boolean } {
    const lines = input.replace(/\r\n?/g, "\n").split("\n");
    const units: Unit[] = [];
    let i = 0;
    let incomplete = false;
    while (i < lines.length) {
      let line = lines[i++];
      // Backslash continuation and multi-line quotes
      while (i <= lines.length) {
        const q = this.quoteState(line);
        if (q.single || q.double) {
          if (i >= lines.length) {
            incomplete = true;
            break;
          }
          line += "\n" + lines[i++];
          continue;
        }
        if (/(^|[^\\])\\$/.test(line)) {
          if (i >= lines.length) {
            incomplete = true;
            line = line.slice(0, -1);
            break;
          }
          line = line.slice(0, -1) + lines[i++];
          continue;
        }
        if (/(\||&&|\|\|)\s*$/.test(line) && !/^\s*#/.test(line)) {
          if (i >= lines.length) {
            incomplete = true;
            break;
          }
          line += " " + lines[i++];
          continue;
        }
        break;
      }
      // Multi-line for/while loops: gather lines until the matching `done`.
      if (/^\s*(for|while)\s/.test(line)) {
        const depth = () => (line.match(/(^|[;\s])(for|while)\s/g) ?? []).length - (line.match(/(^|[;\s])done(?=$|[\s;|&])/g) ?? []).length;
        while (depth() > 0) {
          if (i >= lines.length) {
            incomplete = true;
            break;
          }
          const nextLine = lines[i++].trim();
          if (!nextLine) continue;
          line += /(\bdo|\bthen|;)\s*$/.test(line) ? " " + nextLine : "; " + nextLine;
        }
      }
      const markers = this.heredocMarkers(line);
      const heredocs: string[] = [];
      for (const mk of markers) {
        const body: string[] = [];
        let closed = false;
        while (i < lines.length) {
          const l = lines[i++];
          const cmp = mk.strip ? l.replace(/^\t+/, "") : l;
          if (cmp.trim() === mk.delim) {
            closed = true;
            break;
          }
          body.push(mk.strip ? l.replace(/^\t+/, "") : l);
        }
        if (!closed) incomplete = true;
        heredocs.push(body.length ? body.join("\n") + "\n" : "");
      }
      units.push({ line, heredocs });
    }
    return { units, incomplete };
  }

  needsContinuation(input: string): boolean {
    return this.splitUnits(input).incomplete;
  }

  // -------------------------------------------------------------------------
  // Tokenizer with expansion
  // -------------------------------------------------------------------------

  private expandVar(name: string): string {
    if (name === "?") return String(this.lastCode);
    if (name === "$") return "4242";
    if (name === "HOSTNAME") return this.rt.state.hostname;
    if (name === "PWD") return this.rt.state.cwd;
    return this.rt.state.env[name] ?? "";
  }

  private findClosingParen(s: string, start: number): number {
    let depth = 1;
    let single = false;
    let double = false;
    for (let i = start; i < s.length; i++) {
      const c = s[i];
      if (c === "\\" && !single) {
        i++;
        continue;
      }
      if (c === "'" && !double) single = !single;
      else if (c === '"' && !single) double = !double;
      else if (!single && !double) {
        if (c === "(") depth++;
        else if (c === ")") {
          depth--;
          if (depth === 0) return i;
        }
      }
    }
    return -1;
  }

  private tokenize(line: string, heredocs: string[]): Token[] {
    const tokens: Token[] = [];
    let word = "";
    let inWord = false;
    let glob = false;
    let hd = 0;
    const push = () => {
      if (inWord) tokens.push({ t: "word", v: word, glob });
      word = "";
      inWord = false;
      glob = false;
    };
    const addUnquoted = (s: string) => {
      // word splitting
      const parts = s.split(/[ \t\n]+/);
      parts.forEach((p, idx) => {
        if (idx > 0) push();
        if (p) {
          word += p;
          inWord = true;
          if (/[*?]/.test(p)) glob = true;
        }
      });
    };
    let i = 0;
    while (i < line.length) {
      const c = line[i];
      if (c === " " || c === "\t" || c === "\n") {
        push();
        i++;
        continue;
      }
      if (c === "#" && !inWord) break;
      if (c === "\\") {
        if (i + 1 < line.length) {
          word += line[i + 1];
          inWord = true;
        }
        i += 2;
        continue;
      }
      if (c === "'") {
        const end = line.indexOf("'", i + 1);
        if (end < 0) throw new ShellSyntaxError("unexpected EOF while looking for matching `''");
        word += line.slice(i + 1, end);
        inWord = true;
        i = end + 1;
        continue;
      }
      if (c === '"') {
        i++;
        inWord = true;
        while (i < line.length && line[i] !== '"') {
          const d = line[i];
          if (d === "\\" && i + 1 < line.length && '"\\$`'.includes(line[i + 1])) {
            word += line[i + 1];
            i += 2;
            continue;
          }
          if (d === "$") {
            const { value, next } = this.readDollar(line, i);
            word += value;
            i = next;
            continue;
          }
          word += d;
          i++;
        }
        if (i >= line.length) throw new ShellSyntaxError("unexpected EOF while looking for matching `\"'");
        i++;
        continue;
      }
      if (c === "$") {
        const { value, next, literal } = this.readDollar(line, i);
        if (literal) {
          word += value;
          inWord = true;
        } else addUnquoted(value);
        i = next;
        continue;
      }
      if (c === "`") {
        const end = line.indexOf("`", i + 1);
        if (end < 0) throw new ShellSyntaxError("unexpected EOF while looking for matching ``'");
        addUnquoted(this.substitute(line.slice(i + 1, end)));
        i = end + 1;
        continue;
      }
      // Operators
      const rest = line.slice(i);
      const opMatch = rest.match(/^(2>&1|&>>|&>|2>>|2>|1>>|1>|>>|>\||>|<<<|<<-|<<|<|\|\||\||&&|;|&)/);
      if (opMatch && !(opMatch[0].startsWith("2") && inWord) && !(opMatch[0].startsWith("1") && inWord)) {
        push();
        let op = opMatch[0];
        if (op === "1>") op = ">";
        if (op === "1>>") op = ">>";
        if (op === ">|") op = ">";
        i += opMatch[0].length;
        if (op === "<<" || op === "<<-") {
          // consume delimiter word
          const m = line.slice(i).match(/^\s*(['"]?)([A-Za-z_][A-Za-z0-9_]*)\1/);
          if (m) i += m[0].length;
          const raw = heredocs[hd++] ?? "";
          tokens.push({ t: "op", v: "<<", body: m && m[1] ? raw : this.expandText(raw) });
          continue;
        }
        tokens.push({ t: "op", v: op });
        continue;
      }
      if (c === "*" || c === "?") glob = true;
      word += c;
      inWord = true;
      i++;
    }
    push();
    return tokens;
  }

  /** Expands $VAR, ${VAR} and $(cmd) in free text (unquoted heredoc bodies). */
  private expandText(text: string): string {
    let out = "";
    let i = 0;
    while (i < text.length) {
      const c = text[i];
      if (c === "\\" && (text[i + 1] === "$" || text[i + 1] === "\\" || text[i + 1] === "`")) {
        out += text[i + 1];
        i += 2;
        continue;
      }
      if (c === "$") {
        const d = this.readDollar(text, i);
        out += d.value;
        i = d.next;
        continue;
      }
      out += c;
      i++;
    }
    return out;
  }

  private readDollar(line: string, i: number): { value: string; next: number; literal?: boolean } {
    const n = line[i + 1];
    if (n === "(") {
      if (line[i + 2] === "(") {
        const end = line.indexOf("))", i + 3);
        const expr = line.slice(i + 3, end);
        let val = "0";
        if (/^[\d\s+\-*/()]+$/.test(expr)) {
          try {
            val = String(Math.trunc(Function(`"use strict";return (${expr})`)() as number));
          } catch {
            val = "0";
          }
        }
        return { value: val, next: end + 2 };
      }
      const end = this.findClosingParen(line, i + 2);
      if (end < 0) throw new ShellSyntaxError("unexpected EOF while looking for matching `)'");
      return { value: this.substitute(line.slice(i + 2, end)), next: end + 1 };
    }
    if (n === "{") {
      const end = line.indexOf("}", i + 2);
      if (end < 0) throw new ShellSyntaxError("bad substitution");
      const inner = line.slice(i + 2, end);
      const def = inner.match(/^([A-Za-z_][A-Za-z0-9_]*):-(.*)$/);
      if (def) return { value: this.expandVar(def[1]) || def[2], next: end + 1 };
      if (inner.startsWith("#")) return { value: String(this.expandVar(inner.slice(1)).length), next: end + 1 };
      return { value: this.expandVar(inner), next: end + 1 };
    }
    const m = line.slice(i + 1).match(/^([A-Za-z_][A-Za-z0-9_]*|\?|\$|[0-9]|#|@|\*)/);
    if (!m) return { value: "$", next: i + 1, literal: true };
    return { value: this.expandVar(m[1]), next: i + 1 + m[1].length };
  }

  private substitute(cmd: string): string {
    const res = this.runInternal(cmd, true);
    return res.output.replace(/\n+$/, "");
  }

  // -------------------------------------------------------------------------
  // Parser
  // -------------------------------------------------------------------------

  private parse(tokens: Token[]): { pipeline: SimpleCommand[]; sep: string }[] {
    const out: { pipeline: SimpleCommand[]; sep: string }[] = [];
    let pipeline: SimpleCommand[] = [];
    let cmd: SimpleCommand = { argv: [], globs: [], redirects: [], assignments: [] };
    const endCmd = () => {
      if (cmd.argv.length || cmd.redirects.length || cmd.assignments.length) pipeline.push(cmd);
      cmd = { argv: [], globs: [], redirects: [], assignments: [] };
    };
    for (let i = 0; i < tokens.length; i++) {
      const tk = tokens[i];
      if (tk.t === "word") {
        const m = tk.v.match(/^([A-Za-z_][A-Za-z0-9_]*)=(.*)$/s);
        if (m && cmd.argv.length === 0) cmd.assignments.push([m[1], m[2]]);
        else {
          cmd.argv.push(tk.v);
          cmd.globs.push(tk.glob);
        }
        continue;
      }
      switch (tk.v) {
        case "|":
          if (!cmd.argv.length) throw new ShellSyntaxError("syntax error near unexpected token `|'");
          endCmd();
          break;
        case "&&":
        case "||":
        case ";":
        case "&":
          endCmd();
          if (!pipeline.length && tk.v !== ";" && tk.v !== "&") throw new ShellSyntaxError(`syntax error near unexpected token \`${tk.v}'`);
          if (pipeline.length) out.push({ pipeline, sep: tk.v === "&" ? ";" : tk.v });
          pipeline = [];
          break;
        case "<<":
          cmd.redirects.push({ op: "<<", body: tk.body });
          break;
        case "2>&1":
          cmd.redirects.push({ op: "2>&1" });
          break;
        default: {
          const next = tokens[i + 1];
          if (!next || next.t !== "word") throw new ShellSyntaxError("syntax error near unexpected token `newline'");
          if (tk.v === "<<<") cmd.redirects.push({ op: "<<", body: next.v + "\n" });
          else cmd.redirects.push({ op: tk.v, target: next.v });
          i++;
        }
      }
    }
    endCmd();
    if (pipeline.length) out.push({ pipeline, sep: ";" });
    return out;
  }

  // -------------------------------------------------------------------------
  // Execution
  // -------------------------------------------------------------------------

  run(input: string): ExecOutcome {
    return this.runInternal(input, false);
  }

  private runInternal(input: string, captureOnly: boolean): ExecOutcome {
    let output = "";
    let code = 0;
    let clear = false;
    try {
      const { units } = this.splitUnits(input);
      for (const unit of units) {
        // Process substitution is only used for shell completion (`source <(kubectl completion bash)`).
        unit.line = unit.line.replace(/(^|[;&|]\s*)(source|\.)\s+<\([^)]*\)/g, "$1true");
        const loop = unit.line.match(/^\s*for\s+([A-Za-z_][A-Za-z0-9_]*)\s+in\s+([\s\S]*?)\s*;\s*do\s+([\s\S]*?)\s*;?\s*done\s*(?:;\s*([\s\S]*)|((?:\||\d?>)[\s\S]*))?$/);
        if (loop) {
          let items: string[];
          try {
            items = this.tokenize(loop[2], []).flatMap((tk) => (tk.t !== "word" ? [] : tk.glob ? this.rt.vfs.glob(tk.v, this.rt.state.cwd) : [tk.v]));
          } catch (e) {
            if (!(e instanceof ShellSyntaxError)) throw e;
            output += `-bash: ${e.message}\n`;
            code = 2;
            continue;
          }
          let loopOut = "";
          for (const item of items) {
            this.rt.state.env[loop[1]] = item;
            const res = this.runInternal(loop[3], captureOnly);
            loopOut += res.output;
            code = res.code;
            if (res.editor) return { output: output + loopOut, code, editor: res.editor };
          }
          this.lastCode = code;
          if (loop[5]?.trim()) {
            // `done | cmd` and `done > file`: feed the loop's output through the rest of the line.
            const tmp = `/tmp/.loop-${this.rt.state.history.length}-${items.length}`;
            this.rt.vfs.write(tmp, loopOut);
            const res = this.runInternal(`cat ${tmp} ${loop[5]}`, captureOnly);
            this.rt.vfs.remove(tmp);
            loopOut = res.output;
            code = res.code;
            this.lastCode = code;
          }
          output += loopOut;
          if (loop[4]?.trim()) {
            const res = this.runInternal(loop[4], captureOnly);
            output += res.output;
            code = res.code;
          }
          continue;
        }
        // `$?` and variables assigned earlier on the line must see the effect of the commands before them, so expand each list element in turn.
        const parts = (unit.line.includes("$?") || (unit.line.includes("$") && /(^|[;&|]\s*)[A-Za-z_][A-Za-z0-9_]*=/.test(unit.line))) && !unit.heredocs.length ? splitList(unit.line) : undefined;
        if (parts && parts.length > 1) {
          let prev = ";";
          for (const part of parts) {
            if ((prev === "&&" && code !== 0) || (prev === "||" && code === 0)) {
              prev = part.sep;
              continue;
            }
            const res = this.runInternal(part.text, captureOnly);
            output += res.output;
            code = res.code;
            this.lastCode = code;
            if (res.clear) {
              clear = true;
              output = "";
            }
            if (res.editor) return { output, code, editor: res.editor };
            prev = part.sep;
          }
          continue;
        }
        let parsed: { pipeline: SimpleCommand[]; sep: string }[];
        try {
          parsed = this.parse(this.tokenize(unit.line, unit.heredocs));
        } catch (e) {
          if (e instanceof ShellSyntaxError) {
            output += `-bash: ${e.message}\n`;
            code = 2;
            this.lastCode = code;
            continue;
          }
          throw e;
        }
        let prevSep = ";";
        for (const { pipeline, sep } of parsed) {
          if ((prevSep === "&&" && code !== 0) || (prevSep === "||" && code === 0)) {
            prevSep = sep;
            continue;
          }
          const res = this.runPipeline(pipeline, captureOnly);
          output += res.output;
          code = res.code;
          this.lastCode = code;
          if (res.clear) {
            clear = true;
            output = "";
          }
          if (res.editor) return { output, code, editor: res.editor };
          prevSep = sep;
        }
      }
    } catch (e) {
      if (e instanceof ScriptExit) e.output = output + e.output;
      throw e;
    }
    return { output, code, clear };
  }

  private expandGlobs(cmd: SimpleCommand): string[] {
    const out: string[] = [];
    cmd.argv.forEach((a, idx) => {
      if (cmd.globs[idx] && idx > 0) out.push(...this.rt.vfs.glob(a, this.rt.state.cwd));
      else out.push(a);
    });
    return out;
  }

  private writeRedirect(target: string, data: string, append: boolean): string | undefined {
    if (target === "/dev/null") return undefined;
    if (target === "/dev/stdout" || target === "/dev/stderr") return undefined;
    const path = normalizePath(target, this.rt.state.cwd);
    try {
      if (this.rt.vfs.isDir(path)) return `-bash: ${target}: Is a directory\n`;
      if (!this.rt.vfs.isDir(dirname(path))) return `-bash: ${target}: No such file or directory\n`;
      this.rt.vfs.write(path, data, { append });
    } catch (e) {
      return `-bash: ${(e as Error).message}\n`;
    }
    return undefined;
  }

  private runPipeline(pipeline: SimpleCommand[], captureOnly: boolean): ExecOutcome {
    let stdin = "";
    let output = "";
    let code = 0;
    for (let idx = 0; idx < pipeline.length; idx++) {
      const cmd = pipeline[idx];
      const last = idx === pipeline.length - 1;
      for (const r of cmd.redirects) {
        if (r.op === "<<") stdin = r.body ?? "";
        if (r.op === "<") {
          const p = normalizePath(r.target!, this.rt.state.cwd);
          if (!this.rt.vfs.isFile(p)) {
            output += `-bash: ${r.target}: No such file or directory\n`;
            return { output, code: 1 };
          }
          stdin = this.rt.vfs.read(p);
        }
      }
      if (!cmd.argv.length) {
        for (const [k, v] of cmd.assignments) this.rt.state.env[k] = v;
        for (const r of cmd.redirects) if (r.op === ">" && r.target) this.writeRedirect(r.target, "", false);
        stdin = "";
        code = 0;
        continue;
      }
      let argv = this.expandGlobs(cmd);
      const alias = this.rt.state.aliases[argv[0]];
      if (alias) argv = [...alias.split(/\s+/).filter(Boolean), ...argv.slice(1)];
      const saved: Record<string, string | undefined> = {};
      for (const [k, v] of cmd.assignments) {
        saved[k] = this.rt.state.env[k];
        this.rt.state.env[k] = v;
      }
      const res = this.invoke(argv, stdin);
      for (const [k] of cmd.assignments) {
        if (saved[k] === undefined) delete this.rt.state.env[k];
        else this.rt.state.env[k] = saved[k]!;
      }
      if (res.editor) {
        if (captureOnly) return { output: output + "Vim: Warning: Output is not to a terminal\n", code: 1 };
        return { output, code: 0, editor: res.editor };
      }
      if (res.clear) return { output: "", code: 0, clear: true };
      let stdout = res.stdout ?? "";
      let stderr = res.stderr ?? "";
      code = res.code ?? 0;
      // File descriptor semantics: each redirection points fd 1 or fd 2 somewhere, in order.
      type Target = { kind: "default" } | { kind: "file"; path: string; append: boolean };
      let fd1: Target = { kind: "default" };
      let fd2: Target = { kind: "default" };
      let fd2IsStdout = false;
      for (const r of cmd.redirects) {
        switch (r.op) {
          case "2>&1":
            fd2 = fd1;
            fd2IsStdout = fd1.kind === "default";
            break;
          case ">":
          case ">>":
            fd1 = { kind: "file", path: r.target!, append: r.op === ">>" };
            break;
          case "&>":
          case "&>>":
            fd1 = { kind: "file", path: r.target!, append: r.op === "&>>" };
            fd2 = fd1;
            fd2IsStdout = false;
            break;
          case "2>":
          case "2>>":
            fd2 = { kind: "file", path: r.target!, append: r.op === "2>>" };
            fd2IsStdout = false;
            break;
        }
      }
      const writes = new Map<string, { append: boolean; text: string }>();
      const send = (t: Target, text: string) => {
        if (t.kind !== "file") return false;
        const w = writes.get(t.path) ?? { append: t.append, text: "" };
        w.text += text;
        writes.set(t.path, w);
        return true;
      };
      let outText = "";
      let errText = "";
      if (!send(fd1, stdout)) outText += stdout;
      if (!send(fd2, stderr)) {
        if (fd2IsStdout) outText += stderr;
        else errText += stderr;
      }
      for (const [path, w] of writes) {
        const err = this.writeRedirect(path, w.text, w.append);
        if (err) {
          errText += err;
          code = 1;
        }
      }
      const stdoutRedirected = fd1.kind === "file";
      output += errText;
      if (last) output += outText;
      else stdin = stdoutRedirected && !fd2IsStdout ? "" : outText;
    }
    return { output, code };
  }

  invoke(argv: string[], stdin: string): CmdResult {
    const [name] = argv;
    if (name === "cd") return this.cd(argv[1]);
    if (name === "export") {
      for (const a of argv.slice(1)) {
        const m = a.match(/^([A-Za-z_][A-Za-z0-9_]*)=(.*)$/s);
        if (m) this.rt.state.env[m[1]] = m[2];
      }
      if (argv.length === 1) return { stdout: Object.entries(this.rt.state.env).map(([k, v]) => `declare -x ${k}="${v}"`).join("\n") + "\n" };
      return {};
    }
    if (name === "unset") {
      for (const a of argv.slice(1)) delete this.rt.state.env[a];
      return {};
    }
    if (name === "alias") {
      if (argv.length === 1) return { stdout: Object.entries(this.rt.state.aliases).map(([k, v]) => `alias ${k}='${v}'`).join("\n") + "\n" };
      for (const a of argv.slice(1)) {
        const m = a.match(/^([^=]+)=(.*)$/s);
        if (m) this.rt.state.aliases[m[1]] = m[2];
      }
      return {};
    }
    if (name === "exit") {
      const n = Number(argv[1] ?? this.lastCode);
      if (this.scriptDepth > 0) throw new ScriptExit(Number.isFinite(n) ? n : 2);
      return { code: Number.isFinite(n) ? n : 0 };
    }
    if (name === "set") return {};
    if ((name === "bash" || name === "sh") && argv[1] === "-c" && argv[2] !== undefined) return this.runScript(argv[2], argv.slice(3), "bash");
    if ((name === "bash" || name === "sh") && argv[1] && !argv[1].startsWith("-")) {
      const p = normalizePath(argv[1], this.rt.state.cwd);
      if (!this.rt.vfs.isFile(p)) return { stderr: `${name}: ${argv[1]}: No such file or directory\n`, code: 127 };
      return this.runScript(this.rt.vfs.read(p), argv.slice(2), argv[1]);
    }
    if (name === "source" || name === ".") {
      if (!argv[1] || argv[1].startsWith("<(") || argv[1] === "<") return {};
      const p = normalizePath(argv[1].replace(/^~(?=\/|$)/, this.rt.state.env.HOME ?? "/root"), this.rt.state.cwd);
      if (!this.rt.vfs.isFile(p)) return { stderr: `-bash: ${argv[1]}: No such file or directory\n`, code: 1 };
      return this.runScript(this.rt.vfs.read(p), argv.slice(2), argv[1], true);
    }
    if (name === "complete") return {};
    if (name === "history") {
      const h = this.rt.state.history;
      return { stdout: h.map((l, i) => `${String(i + 1).padStart(5)}  ${l}`).join("\n") + "\n" };
    }
    const fn = COMMANDS[name] ?? (name.includes("/") ? COMMANDS[basename(name)] : undefined);
    if (!fn) {
      if (name.startsWith("./") || name.startsWith("/")) {
        const p = normalizePath(name, this.rt.state.cwd);
        if (!this.rt.vfs.exists(p)) return { stderr: `-bash: ${name}: No such file or directory\n`, code: 127 };
        const node = this.rt.vfs.stat(p) as { mode?: string } | undefined;
        const executable = this.rt.vfs.isFile(p) && /[1357]/.test(String(node?.mode ?? "").slice(-3));
        const text = executable ? this.rt.vfs.read(p) : "";
        if (executable && (text.startsWith("#!") || !/[\x00-\x08]/.test(text.slice(0, 200)))) return this.runScript(text, argv.slice(1), name);
        return { stderr: `-bash: ${name}: Permission denied\n`, code: 126 };
      }
      return { stderr: `${name}: command not found\n`, code: 127 };
    }
    try {
      return fn({ rt: this.rt, argv, stdin, run: (line) => this.runInternal(line, true) });
    } catch (e) {
      return { stderr: `${name}: ${(e as Error).message}\n`, code: 1 };
    }
  }

  /** Runs a shell script: positional parameters, `exit` and the script's own output. */
  private runScript(text: string, args: string[], name: string, sourced = false): CmdResult {
    const cwd = this.rt.state.cwd;
    const saved: Record<string, string | undefined> = {};
    const params: Record<string, string> = { "0": name, "#": String(args.length), "@": args.join(" "), "*": args.join(" ") };
    args.forEach((v, i) => (params[String(i + 1)] = v));
    for (let i = 1; i <= 9; i++) params[String(i)] ??= "";
    for (const [k, v] of Object.entries(params)) {
      saved[k] = this.rt.state.env[k];
      this.rt.state.env[k] = v;
    }
    this.scriptDepth++;
    let output = "";
    let code = 0;
    try {
      const body = text.replace(/^#!.*\n/, "");
      const res = this.runInternal(body, true);
      output = res.output;
      code = res.code;
    } catch (e) {
      if (!(e instanceof ScriptExit)) throw e;
      output = e.output;
      code = e.code;
    } finally {
      this.scriptDepth--;
      if (!sourced) this.rt.state.cwd = cwd;
      for (const [k, v] of Object.entries(saved)) {
        if (v === undefined) delete this.rt.state.env[k];
        else this.rt.state.env[k] = v;
      }
    }
    return { stdout: output, code };
  }

  private cd(target?: string): CmdResult {
    const home = this.rt.state.env.HOME ?? "/root";
    let t = target ?? home;
    if (t === "-") t = this.rt.state.env.OLDPWD ?? this.rt.state.cwd;
    if (t.startsWith("~")) t = home + t.slice(1);
    const p = normalizePath(t, this.rt.state.cwd);
    if (!this.rt.vfs.exists(p)) return { stderr: `-bash: cd: ${target}: No such file or directory\n`, code: 1 };
    if (!this.rt.vfs.isDir(p)) return { stderr: `-bash: cd: ${target}: Not a directory\n`, code: 1 };
    this.rt.state.env.OLDPWD = this.rt.state.cwd;
    this.rt.state.cwd = p;
    return {};
  }

  // -------------------------------------------------------------------------
  // Completion
  // -------------------------------------------------------------------------

  complete(line: string): { replacement: string; options: string[] } {
    const m = line.match(/^(.*?)([^\s|;&]*)$/s);
    const head = m?.[1] ?? "";
    const partial = m?.[2] ?? "";
    const segment = head.split(/\||&&|;|\|\|/).pop() ?? "";
    const words = segment.trim().split(/\s+/).filter(Boolean);
    let candidates: string[];
    let isPath = false;
    if (words.length === 0) {
      candidates = [...Object.keys(COMMANDS), "cd", "export", "alias", "history", ...Object.keys(this.rt.state.aliases)];
    } else {
      const cmd = this.rt.state.aliases[words[0]]?.split(/\s+/)[0] ?? words[0];
      const k = cmd === "kubectl" ? completeKubectl(this.rt, words.slice(1), partial) : null;
      if (k) candidates = k;
      else {
        candidates = this.pathCandidates(partial);
        isPath = true;
      }
    }
    const matches = Array.from(new Set(candidates.filter((c) => c.startsWith(partial)))).sort();
    if (matches.length === 0) return { replacement: line, options: [] };
    if (matches.length === 1) {
      const only = matches[0];
      const suffix = isPath && only.endsWith("/") ? "" : " ";
      return { replacement: head + only + suffix, options: [] };
    }
    let prefix = matches[0];
    for (const mm of matches) while (!mm.startsWith(prefix)) prefix = prefix.slice(0, -1);
    const display = isPath ? matches.map((x) => x.replace(/\/$/, "").split("/").pop()! + (x.endsWith("/") ? "/" : "")) : matches;
    return { replacement: head + prefix, options: display };
  }

  private pathCandidates(partial: string): string[] {
    const home = this.rt.state.env.HOME ?? "/root";
    const expanded = partial.startsWith("~") ? home + partial.slice(1) : partial;
    const slash = expanded.lastIndexOf("/");
    const dirPart = slash >= 0 ? expanded.slice(0, slash + 1) : "";
    const dirAbs = normalizePath(dirPart || ".", this.rt.state.cwd);
    if (!this.rt.vfs.isDir(dirAbs)) return [];
    const shownDir = partial.startsWith("~") ? "~" + dirPart.slice(home.length) : dirPart;
    return this.rt.vfs.list(dirAbs).map((name) => {
      const full = normalizePath(`${dirAbs}/${name}`);
      return shownDir + name + (this.rt.vfs.isDir(full) ? "/" : "");
    });
  }
}

/** Splits a command list at top-level `;`, `&&` and `||`, keeping quotes and `$(...)` intact. */
function splitList(line: string): { text: string; sep: string }[] {
  const out: { text: string; sep: string }[] = [];
  let cur = "";
  let quote: string | undefined;
  let depth = 0;
  let loops = 0;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (quote) {
      if (c === "\\" && quote === '"' && i + 1 < line.length) {
        cur += c + line[++i];
        continue;
      }
      if (c === quote) quote = undefined;
      cur += c;
      continue;
    }
    if (c === "\\" && i + 1 < line.length) {
      cur += c + line[++i];
      continue;
    }
    if (c === "'" || c === '"') {
      quote = c;
      cur += c;
      continue;
    }
    if (c === "$" && line[i + 1] === "(") {
      depth++;
      cur += "$(";
      i++;
      continue;
    }
    if (c === ")" && depth > 0) {
      depth--;
      cur += c;
      continue;
    }
    // Keep `for ... done` and `while ... done` loops together as one element.
    if (depth === 0 && /[a-z]/.test(c) && (i === 0 || /[\s;&|(]/.test(line[i - 1]))) {
      const word = line.slice(i).match(/^[a-z]+/)![0];
      const next = line[i + word.length];
      if (next === undefined || /[\s;&|)]/.test(next)) {
        if (word === "for" || word === "while") loops++;
        else if (word === "done" && loops > 0) loops--;
      }
      cur += word;
      i += word.length - 1;
      continue;
    }
    if (depth === 0 && loops === 0 && (c === ";" || ((c === "&" || c === "|") && line[i + 1] === c))) {
      const sep = c === ";" ? ";" : c + c;
      if (cur.trim()) out.push({ text: cur, sep });
      cur = "";
      if (sep.length === 2) i++;
      continue;
    }
    cur += c;
  }
  if (cur.trim()) out.push({ text: cur, sep: ";" });
  return out;
}

/** Thrown by `exit` inside a script; carries the output produced so far. */
class ScriptExit extends Error {
  output = "";
  constructor(public code: number) {
    super("exit");
  }
}
