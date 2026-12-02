/**
 * A compact interpreter for the subset of CEL (Common Expression Language) used by
 * ValidatingAdmissionPolicy: literals, field access, has(), indexing, the
 * all/exists/exists_one/map/filter macros, string and list functions, `in`, ternaries
 * and the usual operators. Errors match the wording of the Kubernetes CEL library.
 */

export class CelError extends Error {}

type Tok = { t: "num" | "str" | "id" | "op"; v: string; pos: number };

const OPS = ["&&", "||", "==", "!=", "<=", ">=", "<", ">", "!", "+", "-", "*", "/", "%", "?", ":", ".", ",", "(", ")", "[", "]", "{", "}"];

function tokenize(src: string): Tok[] {
  const out: Tok[] = [];
  let i = 0;
  while (i < src.length) {
    const ch = src[i];
    if (/\s/.test(ch)) {
      i++;
      continue;
    }
    if (/[0-9]/.test(ch)) {
      const m = src.slice(i).match(/^(\d+\.\d+|\d+)u?/)!;
      out.push({ t: "num", v: m[0].replace(/u$/, ""), pos: i });
      i += m[0].length;
      continue;
    }
    if (ch === "'" || ch === '"') {
      const triple = src.startsWith(ch.repeat(3), i);
      const end = triple ? ch.repeat(3) : ch;
      let j = i + end.length;
      let s = "";
      while (j < src.length && !src.startsWith(end, j)) {
        if (src[j] === "\\" && j + 1 < src.length) {
          const n = src[j + 1];
          s += n === "n" ? "\n" : n === "t" ? "\t" : n;
          j += 2;
        } else s += src[j++];
      }
      if (j >= src.length) throw new CelError(`ERROR: <input>:1:${i + 1}: Syntax error: token recognition error at: '${src.slice(i)}'`);
      out.push({ t: "str", v: s, pos: i });
      i = j + end.length;
      continue;
    }
    if (/[A-Za-z_]/.test(ch)) {
      const m = src.slice(i).match(/^[A-Za-z_][A-Za-z0-9_]*/)!;
      out.push({ t: "id", v: m[0], pos: i });
      i += m[0].length;
      continue;
    }
    const op = OPS.find((o) => src.startsWith(o, i));
    if (!op) throw new CelError(`ERROR: <input>:1:${i + 1}: Syntax error: token recognition error at: '${ch}'`);
    out.push({ t: "op", v: op, pos: i });
    i += op.length;
  }
  return out;
}

export type Node =
  | { k: "lit"; v: unknown }
  | { k: "id"; name: string }
  | { k: "sel"; obj: Node; field: string }
  | { k: "idx"; obj: Node; index: Node }
  | { k: "call"; fn: string; target?: Node; args: Node[] }
  | { k: "list"; items: Node[] }
  | { k: "map"; entries: [Node, Node][] }
  | { k: "un"; op: string; arg: Node }
  | { k: "bin"; op: string; l: Node; r: Node }
  | { k: "cond"; c: Node; a: Node; b: Node };

const MACROS = ["all", "exists", "exists_one", "map", "filter"];

class Parser {
  i = 0;
  constructor(private toks: Tok[], private src: string) {}
  peek(v?: string): Tok | undefined {
    const t = this.toks[this.i];
    return v === undefined || (t && t.t === "op" && t.v === v) ? t : undefined;
  }
  err(msg?: string): never {
    const t = this.toks[this.i];
    const col = t ? t.pos + 1 : this.src.length + 1;
    throw new CelError(`ERROR: <input>:1:${col}: Syntax error: ${msg ?? (t ? `mismatched input '${t.v}'` : "unexpected end of input")}`);
  }
  eat(v: string): void {
    if (!this.peek(v)) this.err(`missing '${v}' at '${this.toks[this.i]?.v ?? "<EOF>"}'`);
    this.i++;
  }
  parse(): Node {
    const n = this.expr();
    if (this.i < this.toks.length) this.err(`extraneous input '${this.toks[this.i].v}'`);
    return n;
  }
  expr(): Node {
    const c = this.or();
    if (this.peek("?")) {
      this.i++;
      const a = this.or();
      this.eat(":");
      const b = this.expr();
      return { k: "cond", c, a, b };
    }
    return c;
  }
  or(): Node {
    let l = this.and();
    while (this.peek("||")) {
      this.i++;
      l = { k: "bin", op: "||", l, r: this.and() };
    }
    return l;
  }
  and(): Node {
    let l = this.rel();
    while (this.peek("&&")) {
      this.i++;
      l = { k: "bin", op: "&&", l, r: this.rel() };
    }
    return l;
  }
  rel(): Node {
    let l = this.add();
    for (;;) {
      const t = this.toks[this.i];
      if (t && ((t.t === "op" && ["==", "!=", "<", "<=", ">", ">="].includes(t.v)) || (t.t === "id" && t.v === "in"))) {
        this.i++;
        l = { k: "bin", op: t.v, l, r: this.add() };
      } else return l;
    }
  }
  add(): Node {
    let l = this.mul();
    while (this.peek("+") || this.peek("-")) {
      const op = this.toks[this.i++].v;
      l = { k: "bin", op, l, r: this.mul() };
    }
    return l;
  }
  mul(): Node {
    let l = this.unary();
    while (this.peek("*") || this.peek("/") || this.peek("%")) {
      const op = this.toks[this.i++].v;
      l = { k: "bin", op, l, r: this.unary() };
    }
    return l;
  }
  unary(): Node {
    if (this.peek("!")) {
      this.i++;
      return { k: "un", op: "!", arg: this.unary() };
    }
    if (this.peek("-")) {
      this.i++;
      return { k: "un", op: "-", arg: this.unary() };
    }
    return this.member();
  }
  args(): Node[] {
    this.eat("(");
    const out: Node[] = [];
    if (!this.peek(")")) {
      out.push(this.expr());
      while (this.peek(",")) {
        this.i++;
        out.push(this.expr());
      }
    }
    this.eat(")");
    return out;
  }
  member(): Node {
    let n = this.primary();
    for (;;) {
      if (this.peek(".")) {
        this.i++;
        const t = this.toks[this.i];
        if (!t || t.t !== "id") this.err();
        this.i++;
        if (this.peek("(")) n = { k: "call", fn: t.v, target: n, args: this.args() };
        else n = { k: "sel", obj: n, field: t.v };
      } else if (this.peek("[")) {
        this.i++;
        const index = this.expr();
        this.eat("]");
        n = { k: "idx", obj: n, index };
      } else return n;
    }
  }
  primary(): Node {
    const t = this.toks[this.i];
    if (!t) this.err();
    if (t.t === "num") {
      this.i++;
      return { k: "lit", v: Number(t.v) };
    }
    if (t.t === "str") {
      this.i++;
      return { k: "lit", v: t.v };
    }
    if (t.t === "id") {
      this.i++;
      if (t.v === "true" || t.v === "false") return { k: "lit", v: t.v === "true" };
      if (t.v === "null") return { k: "lit", v: null };
      if (this.peek("(")) return { k: "call", fn: t.v, args: this.args() };
      return { k: "id", name: t.v };
    }
    if (t.v === "(") {
      this.i++;
      const e = this.expr();
      this.eat(")");
      return e;
    }
    if (t.v === "[") {
      this.i++;
      const items: Node[] = [];
      if (!this.peek("]")) {
        items.push(this.expr());
        while (this.peek(",")) {
          this.i++;
          if (this.peek("]")) break;
          items.push(this.expr());
        }
      }
      this.eat("]");
      return { k: "list", items };
    }
    if (t.v === "{") {
      this.i++;
      const entries: [Node, Node][] = [];
      if (!this.peek("}")) {
        do {
          if (this.peek(",")) this.i++;
          if (this.peek("}")) break;
          const key = this.expr();
          this.eat(":");
          entries.push([key, this.expr()]);
        } while (this.peek(","));
      }
      this.eat("}");
      return { k: "map", entries };
    }
    return this.err();
  }
}

export function celParse(src: string): Node {
  if (!src.trim()) throw new CelError("ERROR: <input>:1:1: Syntax error: mismatched input '<EOF>'");
  return new Parser(tokenize(src), src).parse();
}

const typeName = (v: unknown): string =>
  v === null || v === undefined ? "null_type" : Array.isArray(v) ? "list" : typeof v === "object" ? "map" : typeof v === "number" ? (Number.isInteger(v) ? "int" : "double") : typeof v === "boolean" ? "bool" : "string";

function noOverload(fn: string, ...vals: unknown[]): never {
  throw new CelError(`no such overload: ${fn}(${vals.map(typeName).join(", ")})`);
}

function eq(a: unknown, b: unknown): boolean {
  if (Array.isArray(a) && Array.isArray(b)) return a.length === b.length && a.every((x, i) => eq(x, b[i]));
  if (a && b && typeof a === "object" && typeof b === "object") {
    const ka = Object.keys(a as object);
    return ka.length === Object.keys(b as object).length && ka.every((k) => eq((a as Record<string, unknown>)[k], (b as Record<string, unknown>)[k]));
  }
  return (a ?? null) === (b ?? null);
}

type Env = Record<string, unknown>;

function select(obj: unknown, field: string): unknown {
  if (obj && typeof obj === "object" && !Array.isArray(obj)) {
    if (!Object.prototype.hasOwnProperty.call(obj, field)) throw new CelError(`no such key: ${field}`);
    return (obj as Record<string, unknown>)[field];
  }
  throw new CelError(`no such key: ${field}`);
}

function evalNode(n: Node, env: Env): unknown {
  switch (n.k) {
    case "lit":
      return n.v;
    case "id":
      if (!(n.name in env)) throw new CelError(`undeclared reference to '${n.name}'`);
      return env[n.name];
    case "sel":
      return select(evalNode(n.obj, env), n.field);
    case "idx": {
      const o = evalNode(n.obj, env);
      const i = evalNode(n.index, env);
      if (Array.isArray(o)) {
        if (typeof i !== "number") noOverload("_[_]", o, i);
        if (i < 0 || i >= o.length) throw new CelError(`index out of bounds: ${i}`);
        return o[i];
      }
      if (o && typeof o === "object") {
        if (!Object.prototype.hasOwnProperty.call(o, String(i))) throw new CelError(`no such key: ${String(i)}`);
        return (o as Record<string, unknown>)[String(i)];
      }
      return noOverload("_[_]", o, i);
    }
    case "list":
      return n.items.map((x) => evalNode(x, env));
    case "map":
      return Object.fromEntries(n.entries.map(([k, v]) => [String(evalNode(k, env)), evalNode(v, env)]));
    case "un": {
      const v = evalNode(n.arg, env);
      if (n.op === "!") return typeof v === "boolean" ? !v : noOverload("!_", v);
      return typeof v === "number" ? -v : noOverload("-_", v);
    }
    case "cond": {
      const c = evalNode(n.c, env);
      if (typeof c !== "boolean") noOverload("_?_:_", c);
      return c ? evalNode(n.a, env) : evalNode(n.b, env);
    }
    case "bin":
      return evalBinary(n, env);
    case "call":
      return evalCall(n, env);
  }
}

function evalBinary(n: Extract<Node, { k: "bin" }>, env: Env): unknown {
  if (n.op === "&&" || n.op === "||") {
    // CEL logical operators are commutative over errors: false && error == false.
    const short = n.op === "||";
    let lerr: unknown;
    let l: unknown;
    try {
      l = evalNode(n.l, env);
      if (l === short) return short;
    } catch (e) {
      lerr = e;
    }
    const r = evalNode(n.r, env);
    if (r === short) return short;
    if (lerr) throw lerr;
    if (typeof l !== "boolean" || typeof r !== "boolean") noOverload(`_${n.op}_`, l, r);
    return !short;
  }
  const l = evalNode(n.l, env);
  const r = evalNode(n.r, env);
  switch (n.op) {
    case "==":
      return eq(l, r);
    case "!=":
      return !eq(l, r);
    case "in":
      if (Array.isArray(r)) return r.some((x) => eq(x, l));
      if (r && typeof r === "object") return Object.prototype.hasOwnProperty.call(r, String(l));
      return noOverload("@in", l, r);
    case "<":
    case "<=":
    case ">":
    case ">=": {
      if (!((typeof l === "number" && typeof r === "number") || (typeof l === "string" && typeof r === "string"))) noOverload(`_${n.op}_`, l, r);
      const a = l as number | string;
      const b = r as number | string;
      return n.op === "<" ? a < b : n.op === "<=" ? a <= b : n.op === ">" ? a > b : a >= b;
    }
    case "+":
      if (typeof l === "number" && typeof r === "number") return l + r;
      if (typeof l === "string" && typeof r === "string") return l + r;
      if (Array.isArray(l) && Array.isArray(r)) return [...l, ...r];
      return noOverload("_+_", l, r);
    case "-":
    case "*":
    case "/":
    case "%":
      if (typeof l !== "number" || typeof r !== "number") noOverload(`_${n.op}_`, l, r);
      if ((n.op === "/" || n.op === "%") && r === 0) throw new CelError(n.op === "/" ? "division by zero" : "modulus by zero");
      return n.op === "-" ? l - r : n.op === "*" ? l * r : n.op === "/" ? (Number.isInteger(l) && Number.isInteger(r) ? Math.trunc(l / r) : l / r) : l % r;
  }
  throw new CelError(`unknown operator ${n.op}`);
}

function hasField(arg: Node, env: Env): boolean {
  if (arg.k !== "sel") throw new CelError("invalid argument to has() macro");
  const obj = evalNode(arg.obj, env);
  return !!obj && typeof obj === "object" && !Array.isArray(obj) && Object.prototype.hasOwnProperty.call(obj, arg.field);
}

function evalCall(n: Extract<Node, { k: "call" }>, env: Env): unknown {
  if (!n.target) {
    if (n.fn === "has") {
      if (n.args.length !== 1) throw new CelError("found no matching overload for 'has'");
      return hasField(n.args[0], env);
    }
    const a = n.args.map((x) => evalNode(x, env));
    switch (n.fn) {
      case "size":
        return sizeOf(a[0]);
      case "string":
        return typeof a[0] === "string" ? a[0] : JSON.stringify(a[0]);
      case "int":
        if (typeof a[0] === "number") return Math.trunc(a[0]);
        if (typeof a[0] === "string" && /^-?\d+$/.test(a[0])) return Number(a[0]);
        return noOverload("int", a[0]);
      case "type":
        return typeName(a[0]);
    }
    throw new CelError(`undeclared reference to '${n.fn}'`);
  }
  if (MACROS.includes(n.fn)) {
    const target = evalNode(n.target, env);
    const v = n.args[0];
    if (n.args.length !== 2 || v.k !== "id") throw new CelError(`found no matching overload for '${n.fn}'`);
    const items: unknown[] = Array.isArray(target) ? target : target && typeof target === "object" ? Object.keys(target) : noOverload(n.fn, target);
    const body = n.args[1];
    const run = (x: unknown) => evalNode(body, { ...env, [v.name]: x });
    switch (n.fn) {
      case "all": {
        let err: unknown;
        for (const x of items) {
          try {
            const r = run(x);
            if (r === false) return false;
            if (r !== true) noOverload("all", r);
          } catch (e) {
            err ??= e;
          }
        }
        if (err) throw err;
        return true;
      }
      case "exists": {
        let err: unknown;
        for (const x of items) {
          try {
            if (run(x) === true) return true;
          } catch (e) {
            err ??= e;
          }
        }
        if (err) throw err;
        return false;
      }
      case "exists_one":
        return items.filter((x) => run(x) === true).length === 1;
      case "map":
        return items.map(run);
      case "filter":
        return items.filter((x) => run(x) === true);
    }
  }
  const t = evalNode(n.target, env);
  const a = n.args.map((x) => evalNode(x, env));
  const str = (fn: string): string => (typeof t === "string" ? t : noOverload(fn, t, ...a));
  const strArg = (fn: string, i = 0): string => (typeof a[i] === "string" ? (a[i] as string) : noOverload(fn, t, ...a));
  switch (n.fn) {
    case "size":
      return sizeOf(t);
    case "startsWith":
      return str(n.fn).startsWith(strArg(n.fn));
    case "endsWith":
      return str(n.fn).endsWith(strArg(n.fn));
    case "contains":
      return str(n.fn).includes(strArg(n.fn));
    case "matches":
      try {
        return new RegExp(strArg(n.fn)).test(str(n.fn));
      } catch {
        throw new CelError(`invalid regex: ${a[0]}`);
      }
    case "lowerAscii":
      return str(n.fn).toLowerCase();
    case "upperAscii":
      return str(n.fn).toUpperCase();
    case "trim":
      return str(n.fn).trim();
    case "split":
      return str(n.fn).split(strArg(n.fn));
    case "indexOf":
      return str(n.fn).indexOf(strArg(n.fn));
    case "replace":
      return str(n.fn).split(strArg(n.fn)).join(strArg(n.fn, 1));
    case "join":
      if (!Array.isArray(t)) noOverload("join", t);
      return t.map(String).join(typeof a[0] === "string" ? a[0] : "");
  }
  throw new CelError(`found no matching overload for '${n.fn}' applied to '${typeName(t)}'`);
}

function sizeOf(v: unknown): number {
  if (typeof v === "string" || Array.isArray(v)) return v.length;
  if (v && typeof v === "object") return Object.keys(v).length;
  return noOverload("size", v);
}

export function celEval(src: string | Node, env: Env): unknown {
  const n = typeof src === "string" ? celParse(src) : src;
  return evalNode(n, env);
}
