/**
 * In-memory POSIX-like virtual filesystem used by the mock node.
 * State is a plain object so it can be serialized to IndexedDB.
 */

export interface FileNode {
  type: "file" | "dir";
  content: string;
  mode: string; // octal string e.g. "644"
  owner: string; // "user:group"
  mtime: number;
}

export type VfsState = Record<string, FileNode>;

export class VfsError extends Error {
  constructor(message: string) {
    super(message);
  }
}

export function normalizePath(path: string, cwd = "/"): string {
  const raw = path.startsWith("/") ? path : `${cwd}/${path}`;
  const parts: string[] = [];
  for (const seg of raw.split("/")) {
    if (!seg || seg === ".") continue;
    if (seg === "..") parts.pop();
    else parts.push(seg);
  }
  return "/" + parts.join("/");
}

export function dirname(path: string): string {
  const p = normalizePath(path);
  if (p === "/") return "/";
  const idx = p.lastIndexOf("/");
  return idx <= 0 ? "/" : p.slice(0, idx);
}

export function basename(path: string): string {
  const p = normalizePath(path);
  return p === "/" ? "/" : p.slice(p.lastIndexOf("/") + 1);
}

export class Vfs {
  state: VfsState;
  private clock: () => number;

  constructor(state?: VfsState, clock: () => number = () => Date.now()) {
    this.clock = clock;
    this.state = state ?? {};
    if (!this.state["/"]) this.state["/"] = { type: "dir", content: "", mode: "755", owner: "root:root", mtime: clock() };
  }

  exists(path: string): boolean {
    return !!this.state[normalizePath(path)];
  }

  stat(path: string): FileNode | undefined {
    return this.state[normalizePath(path)];
  }

  isDir(path: string): boolean {
    return this.stat(path)?.type === "dir";
  }

  isFile(path: string): boolean {
    return this.stat(path)?.type === "file";
  }

  mkdirp(path: string, mode = "755", owner = "root:root"): void {
    const p = normalizePath(path);
    if (p === "/") return;
    const parent = dirname(p);
    if (!this.exists(parent)) this.mkdirp(parent, "755", "root:root");
    const existing = this.state[p];
    if (existing && existing.type === "file") throw new VfsError(`cannot create directory '${path}': File exists`);
    if (!existing) this.state[p] = { type: "dir", content: "", mode, owner, mtime: this.clock() };
  }

  read(path: string): string {
    const node = this.stat(path);
    if (!node) throw new VfsError(`${path}: No such file or directory`);
    if (node.type === "dir") throw new VfsError(`${path}: Is a directory`);
    return node.content;
  }

  write(path: string, content: string, opts: { mode?: string; owner?: string; append?: boolean } = {}): void {
    const p = normalizePath(path);
    const existing = this.state[p];
    if (existing?.type === "dir") throw new VfsError(`${path}: Is a directory`);
    const parent = dirname(p);
    if (!this.exists(parent)) throw new VfsError(`${path}: No such file or directory`);
    if (!this.isDir(parent)) throw new VfsError(`${path}: Not a directory`);
    this.state[p] = {
      type: "file",
      content: opts.append && existing ? existing.content + content : content,
      mode: normalizeMode(opts.mode ?? existing?.mode ?? "644"),
      owner: opts.owner ?? existing?.owner ?? "root:root",
      mtime: this.clock(),
    };
  }

  /** Write, creating parent directories as needed. Used for seeding. */
  put(path: string, content: string, mode = "644", owner = "root:root"): void {
    this.mkdirp(dirname(path));
    this.write(path, content, { mode, owner });
  }

  remove(path: string, recursive = false): void {
    const p = normalizePath(path);
    const node = this.state[p];
    if (!node) throw new VfsError(`cannot remove '${path}': No such file or directory`);
    if (node.type === "dir") {
      const children = this.list(p);
      if (children.length && !recursive) throw new VfsError(`cannot remove '${path}': Is a directory`);
      for (const key of Object.keys(this.state)) if (key.startsWith(p + "/")) delete this.state[key];
    }
    delete this.state[p];
  }

  list(path: string): string[] {
    const p = normalizePath(path);
    const prefix = p === "/" ? "/" : p + "/";
    const out: string[] = [];
    for (const key of Object.keys(this.state)) {
      if (key === p || !key.startsWith(prefix)) continue;
      const rest = key.slice(prefix.length);
      if (!rest.includes("/")) out.push(rest);
    }
    return out.sort();
  }

  /** All descendant paths (files and dirs) of a directory. */
  walk(path: string): string[] {
    const p = normalizePath(path);
    const prefix = p === "/" ? "/" : p + "/";
    return Object.keys(this.state)
      .filter((k) => k !== p && k.startsWith(prefix))
      .sort();
  }

  chmod(path: string, mode: string): void {
    const node = this.stat(path);
    if (!node) throw new VfsError(`cannot access '${path}': No such file or directory`);
    node.mode = normalizeMode(mode);
    node.mtime = this.clock();
  }

  chown(path: string, owner: string): void {
    const node = this.stat(path);
    if (!node) throw new VfsError(`cannot access '${path}': No such file or directory`);
    node.owner = owner.includes(":") ? owner : `${owner}:${node.owner.split(":")[1] ?? owner}`;
  }

  copy(src: string, dest: string): void {
    const node = this.stat(src);
    if (!node) throw new VfsError(`cannot stat '${src}': No such file or directory`);
    if (node.type === "dir") throw new VfsError(`-r not specified; omitting directory '${src}'`);
    const target = this.isDir(dest) ? normalizePath(`${dest}/${basename(src)}`) : normalizePath(dest);
    this.write(target, node.content, { mode: node.mode, owner: node.owner });
  }

  move(src: string, dest: string): void {
    const s = normalizePath(src);
    const node = this.stat(s);
    if (!node) throw new VfsError(`cannot stat '${src}': No such file or directory`);
    const target = this.isDir(dest) ? normalizePath(`${dest}/${basename(s)}`) : normalizePath(dest);
    if (!this.isDir(dirname(target))) throw new VfsError(`cannot move '${src}' to '${dest}': No such file or directory`);
    if (node.type === "dir") {
      for (const key of Object.keys(this.state)) {
        if (key === s || key.startsWith(s + "/")) {
          this.state[target + key.slice(s.length)] = this.state[key];
          delete this.state[key];
        }
      }
    } else {
      this.state[target] = { ...node, mtime: this.clock() };
      delete this.state[s];
    }
  }

  /** Expands simple shell globs (`*`, `?`) against the filesystem, in any path segment. */
  glob(pattern: string, cwd: string): string[] {
    if (!/[*?]/.test(pattern)) return [pattern];
    const abs = normalizePath(pattern, cwd);
    const segRe = (seg: string) => new RegExp("^" + seg.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*").replace(/\?/g, ".") + "$");
    let dirs = ["/"];
    const segs = abs.split("/").filter(Boolean);
    segs.forEach((seg, i) => {
      const last = i === segs.length - 1;
      const next: string[] = [];
      for (const d of dirs) {
        const join = (name: string) => (d === "/" ? `/${name}` : `${d}/${name}`);
        if (!/[*?]/.test(seg)) {
          const p = join(seg);
          if (last ? this.exists(p) : this.isDir(p)) next.push(p);
          continue;
        }
        const re = segRe(seg);
        for (const name of this.list(d)) {
          if (!re.test(name) || name.startsWith(".") !== seg.startsWith(".")) continue;
          const p = join(name);
          if (last || this.isDir(p)) next.push(p);
        }
      }
      dirs = next;
    });
    const matches = dirs.map((m) => (pattern.startsWith("/") ? m : relativize(m, cwd, pattern)));
    return matches.length ? matches : [pattern];
  }
}

function relativize(abs: string, cwd: string, original: string): string {
  const prefix = cwd === "/" ? "/" : cwd + "/";
  if (!original.startsWith("..") && abs.startsWith(prefix)) return abs.slice(prefix.length);
  return abs;
}

export function modeToString(type: FileNode["type"], mode: string): string {
  const full = mode.padStart(4, "0").slice(-4);
  const special = Number(full[0]);
  const map = ["---", "--x", "-w-", "-wx", "r--", "r-x", "rw-", "rwx"];
  const parts = full.slice(1).split("").map((d) => map[Number(d)] ?? "---");
  const mark = (i: number, bit: number, ch: string) => {
    if (!(special & bit)) return;
    const p = parts[i];
    parts[i] = p.slice(0, 2) + (p[2] === "x" ? ch : ch.toUpperCase());
  };
  mark(0, 4, "s");
  mark(1, 2, "s");
  mark(2, 1, "t");
  return (type === "dir" ? "d" : "-") + parts.join("");
}

/** Normalises an octal mode: special bits are kept only when set ("4755"), otherwise three digits ("755"). */
export function normalizeMode(mode: string): string {
  const full = mode.padStart(4, "0").slice(-4);
  return full[0] === "0" ? full.slice(1) : full;
}
