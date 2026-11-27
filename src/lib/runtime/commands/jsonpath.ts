/** Minimal kubectl JSONPath: {.a.b}, [*], [n], ['k.e.y'], [?(@.x=="y")], {range}{end}, string literals. */

type Seg = { key: string } | { index: number } | { all: true } | { filter: { path: Seg[]; op: string; value?: string } } | { recursive: string };

function parsePath(p: string): Seg[] {
  const segs: Seg[] = [];
  let i = 0;
  const s = p.trim().replace(/^\$/, "").replace(/^@/, "");
  while (i < s.length) {
    if (s.startsWith("..", i)) {
      i += 2;
      let j = i;
      while (j < s.length && /[A-Za-z0-9_\-]/.test(s[j])) j++;
      segs.push({ recursive: s.slice(i, j) });
      i = j;
      continue;
    }
    if (s[i] === ".") {
      i++;
      let j = i;
      let key = "";
      while (j < s.length && s[j] !== "." && s[j] !== "[") {
        if (s[j] === "\\" && s[j + 1] === ".") {
          key += ".";
          j += 2;
          continue;
        }
        key += s[j++];
      }
      if (key === "*") segs.push({ all: true });
      else if (key) segs.push({ key });
      i = j;
      continue;
    }
    if (s[i] === "[") {
      let depth = 1;
      let j = i + 1;
      while (j < s.length && depth) {
        if (s[j] === "[") depth++;
        if (s[j] === "]") depth--;
        j++;
      }
      const inner = s.slice(i + 1, j - 1).trim();
      i = j;
      if (inner === "*") segs.push({ all: true });
      else if (/^-?\d+$/.test(inner)) segs.push({ index: Number(inner) });
      else if (/^['"].*['"]$/.test(inner)) segs.push({ key: inner.slice(1, -1) });
      else if (inner.startsWith("?(")) {
        const body = inner.slice(2, -1).trim();
        const m = body.match(/^@((?:\.[^=!<> ]+|\[[^\]]+\])+)\s*(==|!=)?\s*(?:"([^"]*)"|'([^']*)'|(\S+))?$/);
        if (m) segs.push({ filter: { path: parsePath(m[1]), op: m[2] ?? "exists", value: m[3] ?? m[4] ?? m[5] } });
      } else segs.push({ key: inner });
      continue;
    }
    // bare key at start (e.g. "items[*]")
    let j = i;
    while (j < s.length && s[j] !== "." && s[j] !== "[") j++;
    segs.push({ key: s.slice(i, j) });
    i = j;
  }
  return segs;
}

function walk(values: unknown[], segs: Seg[]): unknown[] {
  let cur = values;
  for (const seg of segs) {
    const next: unknown[] = [];
    for (const v of cur) {
      if (v === null || v === undefined) continue;
      if ("key" in seg) {
        if (typeof v === "object" && !Array.isArray(v) && seg.key in (v as object)) next.push((v as Record<string, unknown>)[seg.key]);
      } else if ("index" in seg) {
        if (Array.isArray(v)) {
          const idx = seg.index < 0 ? v.length + seg.index : seg.index;
          if (v[idx] !== undefined) next.push(v[idx]);
        }
      } else if ("all" in seg) {
        if (Array.isArray(v)) next.push(...v);
        else if (typeof v === "object") next.push(...Object.values(v as object));
      } else if ("filter" in seg) {
        if (!Array.isArray(v)) continue;
        for (const item of v) {
          const got = walk([item], seg.filter.path);
          if (seg.filter.op === "exists" ? got.length > 0 : seg.filter.op === "==" ? got.some((g) => String(g) === seg.filter.value) : !got.some((g) => String(g) === seg.filter.value)) next.push(item);
        }
      } else if ("recursive" in seg) {
        const visit = (x: unknown) => {
          if (x && typeof x === "object") {
            if (!Array.isArray(x) && seg.recursive in (x as object)) next.push((x as Record<string, unknown>)[seg.recursive]);
            for (const c of Object.values(x as object)) visit(c);
          }
        };
        visit(v);
      }
    }
    cur = next;
  }
  return cur;
}

function fmt(v: unknown): string {
  if (v === null || v === undefined) return "";
  if (typeof v === "object") return JSON.stringify(v);
  return String(v);
}

export function evalPath(obj: unknown, path: string): unknown[] {
  return walk([obj], parsePath(path));
}

export function jsonpath(obj: unknown, template: string): string {
  let t = template.trim();
  if ((t.startsWith("'") && t.endsWith("'")) || (t.startsWith('"') && t.endsWith('"'))) t = t.slice(1, -1);
  if (!t.includes("{")) t = `{${t}}`;
  type Node = { type: "text"; v: string } | { type: "expr"; v: string } | { type: "range"; path: string; body: Node[] };
  const tokens: { type: "text" | "expr"; v: string }[] = [];
  let i = 0;
  while (i < t.length) {
    const open = t.indexOf("{", i);
    if (open < 0) {
      tokens.push({ type: "text", v: t.slice(i) });
      break;
    }
    if (open > i) tokens.push({ type: "text", v: t.slice(i, open) });
    let depth = 1;
    let j = open + 1;
    let inStr = false;
    while (j < t.length && depth) {
      if (t[j] === '"') inStr = !inStr;
      if (!inStr) {
        if (t[j] === "{") depth++;
        if (t[j] === "}") depth--;
      }
      j++;
    }
    tokens.push({ type: "expr", v: t.slice(open + 1, j - 1).trim() });
    i = j;
  }
  const parse = (start: number): [Node[], number] => {
    const nodes: Node[] = [];
    let k = start;
    while (k < tokens.length) {
      const tk = tokens[k];
      if (tk.type === "expr" && tk.v === "end") return [nodes, k + 1];
      if (tk.type === "expr" && tk.v.startsWith("range ")) {
        const [body, next] = parse(k + 1);
        nodes.push({ type: "range", path: tk.v.slice(6).trim(), body });
        k = next;
        continue;
      }
      nodes.push(tk);
      k++;
    }
    return [nodes, k];
  };
  const [ast] = parse(0);
  const render = (nodes: Node[], ctx: unknown): string =>
    nodes
      .map((n) => {
        if (n.type === "text") return n.v;
        if (n.type === "range") return evalPath(ctx, n.path).map((item) => render(n.body, item)).join("");
        if (/^".*"$/.test(n.v)) return n.v.slice(1, -1).replace(/\\n/g, "\n").replace(/\\t/g, "\t");
        return evalPath(ctx, n.v).map(fmt).join(" ");
      })
      .join("");
  return render(ast, obj);
}
