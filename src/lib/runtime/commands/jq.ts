/**
 * A jq subset: paths (.a.b, .[0], .[], .a[]?), pipes, comma, select(), map(), length,
 * keys, has(), comparisons with and/or/not, string and number literals, -r and -c.
 */
import type { Command } from "../shell";
import { abs, fail } from "./util";
import { toBase64 } from "../crypto";

type J = unknown;

class JqError extends Error {}

type Tok = { t: "id" | "str" | "num" | "op"; v: string };

function lex(src: string): Tok[] {
  const out: Tok[] = [];
  let i = 0;
  while (i < src.length) {
    const c = src[i];
    if (/\s/.test(c)) {
      i++;
      continue;
    }
    if (c === '"') {
      let j = i + 1;
      let s = "";
      while (j < src.length && src[j] !== '"') {
        if (src[j] === "\\" && j + 1 < src.length) {
          const n = src[j + 1];
          s += n === "n" ? "\n" : n === "t" ? "\t" : n;
          j += 2;
        } else s += src[j++];
      }
      out.push({ t: "str", v: s });
      i = j + 1;
      continue;
    }
    if (/[0-9]/.test(c)) {
      const m = src.slice(i).match(/^\d+(\.\d+)?/)!;
      out.push({ t: "num", v: m[0] });
      i += m[0].length;
      continue;
    }
    if (/[A-Za-z_$@]/.test(c)) {
      const m = src.slice(i).match(/^[A-Za-z_$@][A-Za-z0-9_]*/)!;
      out.push({ t: "id", v: m[0] });
      i += m[0].length;
      continue;
    }
    const two = src.slice(i, i + 2);
    if (["==", "!=", "<=", ">=", "//"].includes(two)) {
      out.push({ t: "op", v: two });
      i += 2;
      continue;
    }
    if ("|,.[]()<>?{}:+-".includes(c)) {
      out.push({ t: "op", v: c });
      i++;
      continue;
    }
    throw new JqError(`syntax error, unexpected INVALID_CHARACTER (Unix shell quoting issues?) at <top-level>, line 1:\n${src}`);
  }
  return out;
}

type F = (input: J) => J[];

class P {
  i = 0;
  constructor(private t: Tok[], private src: string) {}
  peek(v?: string) {
    const x = this.t[this.i];
    return x && (v === undefined || (x.t === "op" && x.v === v) || (x.t === "id" && x.v === v)) ? x : undefined;
  }
  err(): never {
    throw new JqError(`syntax error, unexpected ${this.t[this.i]?.v ?? "end of file"} at <top-level>, line 1:\n${this.src}`);
  }
  eat(v: string) {
    if (!this.peek(v)) this.err();
    this.i++;
  }
  pipe(): F {
    let l = this.comma();
    while (this.peek("|")) {
      this.i++;
      const r = this.comma();
      const a = l;
      l = (x) => a(x).flatMap(r);
    }
    return l;
  }
  comma(): F {
    let l = this.alt();
    while (this.peek(",")) {
      this.i++;
      const r = this.alt();
      const a = l;
      l = (x) => [...a(x), ...r(x)];
    }
    return l;
  }
  alt(): F {
    let l = this.or();
    while (this.peek("//")) {
      this.i++;
      const r = this.or();
      const a = l;
      l = (x) => {
        const v = a(x).filter((y) => y !== null && y !== false && y !== undefined);
        return v.length ? v : r(x);
      };
    }
    return l;
  }
  or(): F {
    let l = this.and();
    while (this.peek("or")) {
      this.i++;
      const r = this.and();
      const a = l;
      l = (x) => a(x).flatMap((p) => (truthy(p) ? [true] : r(x).map(truthy)));
    }
    return l;
  }
  and(): F {
    let l = this.cmp();
    while (this.peek("and")) {
      this.i++;
      const r = this.cmp();
      const a = l;
      l = (x) => a(x).flatMap((p) => (!truthy(p) ? [false] : r(x).map(truthy)));
    }
    return l;
  }
  cmp(): F {
    const l = this.add();
    const op = this.t[this.i];
    if (op && op.t === "op" && ["==", "!=", "<", ">", "<=", ">="].includes(op.v)) {
      this.i++;
      const r = this.add();
      return (x) =>
        l(x).flatMap((a) =>
          r(x).map((b) => {
            switch (op.v) {
              case "==":
                return JSON.stringify(a) === JSON.stringify(b);
              case "!=":
                return JSON.stringify(a) !== JSON.stringify(b);
              case "<":
                return (a as number) < (b as number);
              case ">":
                return (a as number) > (b as number);
              case "<=":
                return (a as number) <= (b as number);
              default:
                return (a as number) >= (b as number);
            }
          }),
        );
    }
    return l;
  }
  add(): F {
    let l = this.postfix();
    while (this.peek("+") || this.peek("-")) {
      const op = this.t[this.i++].v;
      const r = this.postfix();
      const a = l;
      l = (x) =>
        a(x).flatMap((p) =>
          r(x).map((q) => {
            if (op === "-") return (p as number) - (q as number);
            if (typeof p === "number" && typeof q === "number") return p + q;
            if (typeof p === "string" && typeof q === "string") return p + q;
            if (Array.isArray(p) && Array.isArray(q)) return [...p, ...q];
            if (p === null) return q;
            throw new JqError(`${typeName(p)} and ${typeName(q)} cannot be added`);
          }),
        );
    }
    return l;
  }
  postfix(): F {
    let f = this.primary();
    for (;;) {
      if (this.peek("[")) {
        f = this.bracket(f);
      } else if (this.peek(".") && this.t[this.i + 1]?.t === "id") {
        this.i++;
        const name = this.t[this.i++].v;
        f = compose(f, this.opt((x) => [field(x, name)]));
      } else if (this.peek(".") && this.t[this.i + 1]?.t === "op" && this.t[this.i + 1].v === "[") {
        this.i++;
      } else return f;
    }
  }
  opt(f: F): F {
    if (this.peek("?")) {
      this.i++;
      return (x) => {
        try {
          return f(x);
        } catch {
          return [];
        }
      };
    }
    return f;
  }
  bracket(base: F): F {
    this.eat("[");
    if (this.peek("]")) {
      this.i++;
      const step: F = (x) => {
        if (Array.isArray(x)) return x;
        if (x && typeof x === "object") return Object.values(x);
        throw new JqError(`Cannot iterate over ${typeName(x)}`);
      };
      return compose(base, this.opt(step));
    }
    const idx = this.pipe();
    this.eat("]");
    const step: F = (x) =>
      idx(x).map((k) => {
        if (typeof k === "number") {
          if (x === null) return null;
          if (!Array.isArray(x)) throw new JqError(`Cannot index ${typeName(x)} with number`);
          return x[k < 0 ? x.length + k : k] ?? null;
        }
        return field(x, String(k));
      });
    return compose(base, this.opt(step));
  }
  primary(): F {
    const tk = this.t[this.i];
    if (!tk) this.err();
    if (tk.t === "op" && tk.v === ".") {
      this.i++;
      const nx = this.t[this.i];
      if (nx?.t === "id") {
        this.i++;
        return this.opt((x) => [field(x, nx.v)]);
      }
      if (nx?.t === "str") {
        this.i++;
        return this.opt((x) => [field(x, nx.v)]);
      }
      return (x) => [x];
    }
    if (tk.t === "str") {
      this.i++;
      return () => [tk.v];
    }
    if (tk.t === "num") {
      this.i++;
      return () => [Number(tk.v)];
    }
    if (tk.t === "op" && tk.v === "(") {
      this.i++;
      const f = this.pipe();
      this.eat(")");
      return f;
    }
    if (tk.t === "op" && tk.v === "[") {
      this.i++;
      if (this.peek("]")) {
        this.i++;
        return () => [[]];
      }
      const f = this.pipe();
      this.eat("]");
      return (x) => [f(x)];
    }
    if (tk.t === "op" && tk.v === "{") {
      this.i++;
      const entries: [string, F][] = [];
      while (!this.peek("}")) {
        const k = this.t[this.i++];
        if (!k || (k.t !== "id" && k.t !== "str")) this.err();
        if (this.peek(":")) {
          this.i++;
          entries.push([k.v, this.alt()]);
        } else entries.push([k.v, (x) => [field(x, k.v)]]);
        if (this.peek(",")) this.i++;
      }
      this.eat("}");
      return (x) => [Object.fromEntries(entries.map(([k, f]) => [k, f(x)[0] ?? null]))];
    }
    if (tk.t === "id") {
      this.i++;
      const arg = (): F => {
        this.eat("(");
        const f = this.pipe();
        this.eat(")");
        return f;
      };
      switch (tk.v) {
        case "true":
          return () => [true];
        case "false":
          return () => [false];
        case "null":
          return () => [null];
        case "not":
          return (x) => [!truthy(x)];
        case "length":
          return (x) => [x === null ? 0 : typeof x === "string" || Array.isArray(x) ? x.length : typeof x === "object" ? Object.keys(x as object).length : Math.abs(x as number)];
        case "keys":
          return (x) => [Array.isArray(x) ? x.map((_, i) => i) : Object.keys((x as object) ?? {}).sort()];
        case "type":
          return (x) => [typeName(x)];
        case "tostring":
        case "@text":
          return (x) => [typeof x === "string" ? x : JSON.stringify(x)];
        case "@json":
          return (x) => [JSON.stringify(x)];
        case "@tsv":
        case "@csv": {
          const csv = tk.v === "@csv";
          const cell = (v: J) => (v === null ? "" : typeof v === "string" ? (csv ? `"${v.replace(/"/g, '""')}"` : v.replace(/\\/g, "\\\\").replace(/\t/g, "\\t").replace(/\n/g, "\\n")) : typeof v === "object" ? JSON.stringify(v) : String(v));
          return (x) => {
            if (!Array.isArray(x)) throw new JqError(`${typeName(x)} (${JSON.stringify(x)}) cannot be ${csv ? "csv" : "tsv"}-formatted, only an array can be`);
            return [x.map(cell).join(csv ? "," : "\t")];
          };
        }
        case "@base64":
          return (x) => [toBase64(typeof x === "string" ? x : JSON.stringify(x))];
        case "tonumber":
          return (x) => [Number(x)];
        case "ascii_downcase":
          return (x) => [String(x).toLowerCase()];
        case "ascii_upcase":
          return (x) => [String(x).toUpperCase()];
        case "sort":
          return (x) => [[...(x as J[])].sort((a, b) => (JSON.stringify(a) < JSON.stringify(b) ? -1 : 1))];
        case "unique":
          return (x) => [[...new Map((x as J[]).map((v) => [JSON.stringify(v), v])).values()].sort((a, b) => (JSON.stringify(a) < JSON.stringify(b) ? -1 : 1))];
        case "add":
          return (x) => [(x as J[]).reduce((a: J, b: J) => (a === null ? b : typeof a === "number" ? a + (b as number) : typeof a === "string" ? a + String(b) : Array.isArray(a) ? [...a, ...(b as J[])] : { ...(a as object), ...(b as object) }), null)];
        case "empty":
          return () => [];
        case "select": {
          const f = arg();
          return (x) => (f(x).some(truthy) ? [x] : []);
        }
        case "map": {
          const f = arg();
          return (x) => [(Array.isArray(x) ? x : Object.values((x as object) ?? {})).flatMap(f)];
        }
        case "has": {
          const f = arg();
          return (x) => f(x).map((k) => (Array.isArray(x) ? Number(k) < x.length : !!x && typeof x === "object" && Object.prototype.hasOwnProperty.call(x, String(k))));
        }
        case "contains": {
          const f = arg();
          return (x) => f(x).map((b) => (typeof x === "string" ? x.includes(String(b)) : JSON.stringify(x).includes(JSON.stringify(b).replace(/^[[{]|[\]}]$/g, ""))));
        }
        case "test":
        case "startswith":
        case "endswith": {
          const f = arg();
          return (x) => f(x).map((b) => (tk.v === "test" ? new RegExp(String(b)).test(String(x)) : tk.v === "startswith" ? String(x).startsWith(String(b)) : String(x).endsWith(String(b))));
        }
        case "join": {
          const f = arg();
          return (x) => f(x).map((sep) => (x as J[]).map((v) => (v === null ? "" : String(v))).join(String(sep)));
        }
        case "to_entries":
          return (x) => [Object.entries((x as object) ?? {}).map(([key, value]) => ({ key, value }))];
      }
      throw new JqError(`${tk.v}/0 is not defined at <top-level>, line 1:\n${this.src}`);
    }
    return this.err();
  }
}

function compose(a: F, b: F): F {
  return (x) => a(x).flatMap(b);
}

function field(x: J, name: string): J {
  if (x === null || x === undefined) return null;
  if (typeof x !== "object" || Array.isArray(x)) throw new JqError(`Cannot index ${typeName(x)} with "${name}"`);
  return (x as Record<string, J>)[name] ?? null;
}

const truthy = (v: J) => v !== null && v !== false && v !== undefined;
const typeName = (v: J) => (v === null || v === undefined ? "null" : Array.isArray(v) ? "array" : typeof v);

function fmt(v: J, raw: boolean, compact: boolean): string {
  if (raw && typeof v === "string") return v;
  return compact ? JSON.stringify(v) : JSON.stringify(v, null, 2);
}

export const jq: Command = (ctx) => {
  const args = ctx.argv.slice(1);
  let raw = false;
  let compact = false;
  const rest: string[] = [];
  for (const a of args) {
    if (/^-[rcjM]+$/.test(a) && a !== "-") {
      if (a.includes("r") || a.includes("j")) raw = true;
      if (a.includes("c")) compact = true;
    } else if (a === "--raw-output") raw = true;
    else if (a === "--compact-output") compact = true;
    else rest.push(a);
  }
  const [filter = ".", file] = rest;
  let text = ctx.stdin;
  if (file) {
    const p = abs(ctx, file);
    if (!ctx.rt.vfs.isFile(p)) return fail(`jq: error: Could not open ${file}: No such file or directory`, 2);
    text = ctx.rt.vfs.read(p);
  }
  let f: F;
  try {
    const p = new P(lex(filter), filter);
    f = p.pipe();
    if (p.i < lex(filter).length) p.err();
  } catch (e) {
    return fail(`jq: error: ${(e as Error).message}\njq: 1 compile error`, 3);
  }
  const inputs: J[] = [];
  const src = text.trim();
  if (!src) return { stdout: "", code: 0 };
  try {
    inputs.push(JSON.parse(src));
  } catch {
    // Several concatenated JSON documents, one per line.
    try {
      for (const line of src.split("\n").filter((l) => l.trim())) inputs.push(JSON.parse(line));
    } catch {
      return fail(`jq: error (at <stdin>:1): Cannot parse input as JSON`, 2);
    }
  }
  let out = "";
  try {
    for (const input of inputs) for (const v of f(input)) out += fmt(v ?? null, raw, compact) + "\n";
  } catch (e) {
    return { stdout: out, stderr: `jq: error (at <stdin>:0): ${(e as Error).message}\n`, code: 5 };
  }
  return { stdout: out, code: 0 };
};
