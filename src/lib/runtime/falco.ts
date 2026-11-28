/**
 * A compact Falco rules engine: lists, macros, rules (with append/override/enabled),
 * condition evaluation over simulated syscall events, and output formatting.
 */
import YAML from "yaml";

export type FalcoEvent = Record<string, string | number | boolean>;

export interface FalcoRule {
  rule: string;
  desc: string;
  condition: string;
  output: string;
  priority: string;
  enabled: boolean;
  tags?: string[];
  source: string;
}

export interface FalcoRuleset {
  rules: FalcoRule[];
  macros: Record<string, string>;
  lists: Record<string, string[]>;
  errors: string[];
}

export function loadRuleset(files: { path: string; content: string }[]): FalcoRuleset {
  const rs: FalcoRuleset = { rules: [], macros: {}, lists: {}, errors: [] };
  for (const f of files) {
    let doc: unknown;
    try {
      doc = YAML.parse(f.content);
    } catch (e) {
      rs.errors.push(`${f.path}: ${(e as Error).message.split("\n")[0]}`);
      continue;
    }
    if (doc === null || doc === undefined) continue;
    if (!Array.isArray(doc)) {
      rs.errors.push(`${f.path}: Rules content is not yaml array of objects`);
      continue;
    }
    for (const item of doc as Record<string, unknown>[]) {
      if (!item || typeof item !== "object") continue;
      const override = item.override as Record<string, string> | undefined;
      const append = item.append === true;
      if ("list" in item) {
        const name = String(item.list);
        const items = ((item.items as unknown[]) ?? []).map(String);
        rs.lists[name] = append || override?.items === "append" ? [...(rs.lists[name] ?? []), ...items] : items;
      } else if ("macro" in item) {
        const name = String(item.macro);
        const cond = String(item.condition ?? "");
        rs.macros[name] = append || override?.condition === "append" ? `${rs.macros[name] ?? ""} ${cond}` : cond;
      } else if ("rule" in item) {
        const name = String(item.rule);
        const existing = rs.rules.find((r) => r.rule === name);
        if (existing && (append || override || (Object.keys(item).length <= 2 && "enabled" in item))) {
          if (item.condition) existing.condition = append || override?.condition === "append" ? `${existing.condition} ${item.condition}` : String(item.condition);
          if (item.output) existing.output = override?.output === "append" ? `${existing.output} ${item.output}` : String(item.output);
          if (item.priority) existing.priority = String(item.priority);
          if (item.desc) existing.desc = String(item.desc);
          if ("enabled" in item) existing.enabled = item.enabled !== false;
          continue;
        }
        if (!item.condition || !item.output || !item.priority) {
          rs.errors.push(`${f.path}: Rule "${name}" is missing required fields (desc, condition, output, priority)`);
          continue;
        }
        const rule: FalcoRule = { rule: name, desc: String(item.desc ?? ""), condition: String(item.condition), output: String(item.output).trim(), priority: String(item.priority).toUpperCase(), enabled: item.enabled !== false, tags: item.tags as string[] | undefined, source: f.path };
        if (existing) rs.rules[rs.rules.indexOf(existing)] = rule;
        else rs.rules.push(rule);
      }
    }
  }
  return rs;
}

// ---------------------------------------------------------------------------
// Condition parser
// ---------------------------------------------------------------------------

type Tok = { t: "lp" } | { t: "rp" } | { t: "comma" } | { t: "word"; v: string } | { t: "str"; v: string } | { t: "op"; v: string };

function lex(src: string): Tok[] {
  const out: Tok[] = [];
  let i = 0;
  while (i < src.length) {
    const c = src[i];
    if (/\s/.test(c)) {
      i++;
      continue;
    }
    if (c === "(") {
      out.push({ t: "lp" });
      i++;
      continue;
    }
    if (c === ")") {
      out.push({ t: "rp" });
      i++;
      continue;
    }
    if (c === ",") {
      out.push({ t: "comma" });
      i++;
      continue;
    }
    if (c === '"' || c === "'") {
      const end = src.indexOf(c, i + 1);
      out.push({ t: "str", v: src.slice(i + 1, end < 0 ? undefined : end) });
      i = end < 0 ? src.length : end + 1;
      continue;
    }
    const op = src.slice(i).match(/^(!=|<=|>=|=|<|>)/);
    if (op) {
      out.push({ t: "op", v: op[0] });
      i += op[0].length;
      continue;
    }
    let j = i;
    while (j < src.length && !/[\s(),=<>!]/.test(src[j])) j++;
    if (j === i) j++;
    out.push({ t: "word", v: src.slice(i, j) });
    i = j;
  }
  return out;
}

const WORD_OPS = new Set(["in", "intersects", "startswith", "endswith", "contains", "icontains", "pmatch", "glob", "exists", "bcontains"]);

type Node =
  | { k: "and" | "or"; a: Node; b: Node }
  | { k: "not"; a: Node }
  | { k: "macro"; name: string }
  | { k: "cmp"; field: string; op: string; values: string[] };

class Parser {
  i = 0;
  constructor(private toks: Tok[], private rs: FalcoRuleset, private depth = 0) {}
  peek() {
    return this.toks[this.i];
  }
  next() {
    return this.toks[this.i++];
  }
  parseExpr(): Node {
    let left = this.parseAnd();
    while (this.peek()?.t === "word" && (this.peek() as { v: string }).v === "or") {
      this.next();
      left = { k: "or", a: left, b: this.parseAnd() };
    }
    return left;
  }
  parseAnd(): Node {
    let left = this.parseNot();
    while (this.peek()?.t === "word" && (this.peek() as { v: string }).v === "and") {
      this.next();
      left = { k: "and", a: left, b: this.parseNot() };
    }
    return left;
  }
  parseNot(): Node {
    const p = this.peek();
    if (p?.t === "word" && p.v === "not") {
      this.next();
      return { k: "not", a: this.parseNot() };
    }
    return this.parsePrimary();
  }
  parseValues(): string[] {
    const p = this.peek();
    if (p?.t === "lp") {
      this.next();
      const vals: string[] = [];
      while (this.peek() && this.peek()!.t !== "rp") {
        const tk = this.next();
        if (tk.t === "word" || tk.t === "str") {
          if (tk.t === "word" && this.rs.lists[tk.v]) vals.push(...this.expandList(tk.v));
          else vals.push(tk.v);
        }
      }
      this.next();
      return vals;
    }
    const tk = this.next();
    if (!tk) throw new Error("unexpected end of condition");
    if (tk.t === "word" || tk.t === "str") return [tk.v];
    throw new Error("expected value");
  }
  expandList(name: string, seen = new Set<string>()): string[] {
    if (seen.has(name)) return [];
    seen.add(name);
    return (this.rs.lists[name] ?? []).flatMap((v) => (this.rs.lists[v] ? this.expandList(v, seen) : [v]));
  }
  parsePrimary(): Node {
    const tk = this.next();
    if (!tk) throw new Error("unexpected end of condition");
    if (tk.t === "lp") {
      const e = this.parseExpr();
      if (this.next()?.t !== "rp") throw new Error("missing closing parenthesis");
      return e;
    }
    if (tk.t !== "word") throw new Error(`unexpected token in condition`);
    const nxt = this.peek();
    if (nxt?.t === "op") {
      this.next();
      return { k: "cmp", field: tk.v, op: nxt.v, values: this.parseValues() };
    }
    if (nxt?.t === "word" && WORD_OPS.has(nxt.v)) {
      this.next();
      if (nxt.v === "exists") return { k: "cmp", field: tk.v, op: "exists", values: [] };
      return { k: "cmp", field: tk.v, op: nxt.v, values: this.parseValues() };
    }
    if (this.rs.macros[tk.v] !== undefined) {
      if (this.depth > 20) throw new Error("macro recursion too deep");
      return { k: "macro", name: tk.v };
    }
    if (tk.v.includes(".")) throw new Error(`invalid condition near '${tk.v}': missing operator`);
    throw new Error(`undefined macro '${tk.v}' used in filter`);
  }
}

export function compileCondition(cond: string, rs: FalcoRuleset, depth = 0): Node {
  const p = new Parser(lex(cond), rs, depth);
  const node = p.parseExpr();
  if (p.i < lex(cond).length) throw new Error(`unexpected token after end of condition near position ${p.i}`);
  return node;
}

function field(e: FalcoEvent, name: string): string | number | boolean | undefined {
  if (name in e) return e[name];
  if (name === "fd.directory" && typeof e["fd.name"] === "string") {
    const s = String(e["fd.name"]);
    return s.slice(0, s.lastIndexOf("/")) || "/";
  }
  if (name === "fd.filename" && typeof e["fd.name"] === "string") return String(e["fd.name"]).split("/").pop();
  if (name === "container.image" && e["container.image.repository"]) return `${e["container.image.repository"]}:${e["container.image.tag"] ?? "latest"}`;
  if (name === "proc.exepath" && e["proc.name"]) return `/bin/${e["proc.name"]}`;
  if (name === "proc.aname" || name.startsWith("proc.aname[")) return e["proc.pname"];
  return undefined;
}

export function evalNode(n: Node, e: FalcoEvent, rs: FalcoRuleset, depth = 0): boolean {
  switch (n.k) {
    case "and":
      return evalNode(n.a, e, rs, depth) && evalNode(n.b, e, rs, depth);
    case "or":
      return evalNode(n.a, e, rs, depth) || evalNode(n.b, e, rs, depth);
    case "not":
      return !evalNode(n.a, e, rs, depth);
    case "macro":
      return evalNode(compileCondition(rs.macros[n.name], rs, depth + 1), e, rs, depth + 1);
    case "cmp": {
      const v = field(e, n.field);
      if (n.op === "exists") return v !== undefined;
      if (v === undefined) return n.op === "!=";
      const s = String(v);
      const vals = n.values;
      switch (n.op) {
        case "=":
          return vals.some((x) => x === s || (x === "true" && v === true) || (x === "false" && v === false));
        case "!=":
          return !vals.some((x) => x === s);
        case "<":
          return Number(v) < Number(vals[0]);
        case ">":
          return Number(v) > Number(vals[0]);
        case "<=":
          return Number(v) <= Number(vals[0]);
        case ">=":
          return Number(v) >= Number(vals[0]);
        case "in":
        case "intersects":
          return vals.includes(s);
        case "pmatch":
          return vals.some((x) => s === x || s.startsWith(x.replace(/\/$/, "") + "/"));
        case "startswith":
          return s.startsWith(vals[0]);
        case "endswith":
          return s.endsWith(vals[0]);
        case "contains":
        case "bcontains":
          return s.includes(vals[0]);
        case "icontains":
          return s.toLowerCase().includes(vals[0].toLowerCase());
        case "glob":
          return new RegExp("^" + vals[0].replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*").replace(/\?/g, ".") + "$").test(s);
      }
      return false;
    }
  }
}

const PRIORITY_NAME: Record<string, string> = { EMERGENCY: "Emergency", ALERT: "Alert", CRITICAL: "Critical", ERROR: "Error", WARNING: "Warning", NOTICE: "Notice", INFORMATIONAL: "Informational", INFO: "Informational", DEBUG: "Debug" };

export function formatOutput(rule: FalcoRule, e: FalcoEvent): string {
  const time = String(e["evt.time"] ?? "09:41:12.482915203");
  const body = rule.output.replace(/\s+/g, " ").replace(/%([a-zA-Z0-9_.\[\]]+)/g, (_m, f: string) => {
    const v = field(e, f);
    return v === undefined ? "<NA>" : String(v);
  });
  return `${time}: ${PRIORITY_NAME[rule.priority] ?? rule.priority} ${body}`;
}

export function evaluate(rs: FalcoRuleset, events: FalcoEvent[]): { alerts: string[]; errors: string[] } {
  const alerts: string[] = [];
  const errors: string[] = [...rs.errors];
  const compiled: { rule: FalcoRule; node: Node }[] = [];
  for (const r of rs.rules) {
    if (!r.enabled) continue;
    try {
      compiled.push({ rule: r, node: compileCondition(r.condition, rs) });
    } catch (err) {
      errors.push(`Rule "${r.rule}" (${r.source}): ${(err as Error).message}`);
    }
  }
  for (const e of events) for (const { rule, node } of compiled) if (evalNode(node, e, rs)) alerts.push(formatOutput(rule, e));
  return { alerts, errors };
}
