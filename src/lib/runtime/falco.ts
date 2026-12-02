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
  exceptions?: FalcoException[];
}

export interface FalcoException {
  name: string;
  fields: string[] | string;
  comps?: string[] | string;
  values?: unknown[];
}

function mergeExceptions(existing: FalcoException[] | undefined, extra: FalcoException[]): FalcoException[] {
  const out = (existing ?? []).map((e) => ({ ...e, values: [...(e.values ?? [])] }));
  for (const x of extra) {
    const same = out.find((e) => e.name === x.name);
    if (same) same.values = [...(same.values ?? []), ...(x.values ?? [])];
    else out.push({ ...x, values: [...(x.values ?? [])] });
  }
  return out;
}

const quote = (v: unknown) => `"${String(v).replace(/"/g, '\\"')}"`;

/** The condition a rule effectively evaluates: its own condition minus its exceptions. */
export function effectiveCondition(rule: FalcoRule): string {
  const parts: string[] = [];
  for (const ex of rule.exceptions ?? []) {
    const fields = Array.isArray(ex.fields) ? ex.fields : [ex.fields];
    const single = !Array.isArray(ex.fields);
    const comps = Array.isArray(ex.comps) ? ex.comps : fields.map(() => (ex.comps as string | undefined) ?? (single ? "in" : "="));
    for (const v of ex.values ?? []) {
      if (single) {
        const vals = Array.isArray(v) ? v : [v];
        const op = comps[0] ?? "in";
        parts.push(op === "in" ? `${fields[0]} in (${vals.map(quote).join(", ")})` : `${fields[0]} ${op} ${quote(vals[0])}`);
        continue;
      }
      const vals = Array.isArray(v) ? v : [v];
      const conj = fields.map((f, i) => {
        const op = comps[i] ?? "=";
        const val = vals[i];
        return op === "in" ? `${f} in (${(Array.isArray(val) ? val : [val]).map(quote).join(", ")})` : `${f} ${op} ${quote(val)}`;
      });
      parts.push(`(${conj.join(" and ")})`);
    }
  }
  return parts.length ? `(${rule.condition}) and not (${parts.join(" or ")})` : rule.condition;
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
          if (item.priority) existing.priority = String(item.priority).toUpperCase();
          if (Array.isArray(item.exceptions)) existing.exceptions = append || override?.exceptions === "append" ? mergeExceptions(existing.exceptions, item.exceptions as FalcoException[]) : (item.exceptions as FalcoException[]);
          if (item.desc) existing.desc = String(item.desc);
          if ("enabled" in item) existing.enabled = item.enabled !== false;
          continue;
        }
        if (!item.condition || !item.output || !item.priority) {
          rs.errors.push(`${f.path}: Rule "${name}" is missing required fields (desc, condition, output, priority)`);
          continue;
        }
        const rule: FalcoRule = { rule: name, desc: String(item.desc ?? ""), condition: String(item.condition), output: String(item.output).trim(), priority: String(item.priority).toUpperCase(), enabled: item.enabled !== false, tags: item.tags as string[] | undefined, source: f.path, exceptions: Array.isArray(item.exceptions) ? (item.exceptions as FalcoException[]) : undefined };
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
    // `evt.dir=<` and `evt.dir=>`: the direction markers look like operators.
    if (tk.t === "op" && (tk.v === "<" || tk.v === ">")) return [tk.v];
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

export const PRIORITIES = ["EMERGENCY", "ALERT", "CRITICAL", "ERROR", "WARNING", "NOTICE", "INFORMATIONAL", "DEBUG"];
const prioIndex = (p: string) => {
  const u = p.toUpperCase() === "INFO" ? "INFORMATIONAL" : p.toUpperCase();
  const i = PRIORITIES.indexOf(u);
  return i < 0 ? PRIORITIES.length : i;
};

export interface FalcoAlert {
  rule: FalcoRule;
  event: FalcoEvent;
  text: string;
}

/** Evaluates events against the ruleset; `minPriority` drops less severe rules, like falco.yaml's `priority`. */
export function evaluateDetailed(rs: FalcoRuleset, events: FalcoEvent[], minPriority = "DEBUG"): { alerts: FalcoAlert[]; errors: string[] } {
  const alerts: FalcoAlert[] = [];
  const errors: string[] = [...rs.errors];
  const compiled: { rule: FalcoRule; node: Node }[] = [];
  for (const r of rs.rules) {
    if (!r.enabled) continue;
    try {
      compiled.push({ rule: r, node: compileCondition(effectiveCondition(r), rs) });
    } catch (err) {
      errors.push(`Rule "${r.rule}" (${r.source}): ${(err as Error).message}`);
    }
  }
  const max = prioIndex(minPriority);
  for (const e of events) for (const { rule, node } of compiled) if (prioIndex(rule.priority) <= max && evalNode(node, e, rs)) alerts.push({ rule, event: e, text: formatOutput(rule, e) });
  return { alerts, errors };
}

export function evaluate(rs: FalcoRuleset, events: FalcoEvent[], minPriority = "DEBUG"): { alerts: string[]; errors: string[] } {
  const res = evaluateDetailed(rs, events, minPriority);
  return { alerts: res.alerts.map((a) => a.text), errors: res.errors };
}

/** An alert in Falco's json_output format. */
export function alertJson(a: FalcoAlert, hostname: string): string {
  const fields: Record<string, unknown> = {};
  for (const m of a.rule.output.matchAll(/%([a-zA-Z0-9_.\[\]]+)/g)) {
    const v = field(a.event, m[1]);
    fields[m[1]] = v === undefined ? null : v;
  }
  const text = a.text.replace(/^\S+: \S+ /, "");
  const t = String(a.event["evt.datetime"] ?? `2026-01-15T${String(a.event["evt.time"] ?? "09:41:12.482915203")}Z`);
  return JSON.stringify({ hostname, output: `${String(a.event["evt.time"] ?? "09:41:12.482915203")}: ${PRIORITY_NAME[a.rule.priority] ?? a.rule.priority} ${text}`, output_fields: fields, priority: PRIORITY_NAME[a.rule.priority] ?? a.rule.priority, rule: a.rule.rule, source: "syscall", tags: a.rule.tags ?? [], time: t });
}
