/**
 * docker / podman for building and publishing images on the node. Images live in
 * /var/lib/containers/storage/images.json; `push` to localhost:5000 publishes to the node's
 * registry (/var/lib/registry/catalog.json), which the cluster pulls from.
 */
import type { Command, CmdCtx, CmdResult } from "../shell";
import { abs, fail, ok, parseArgs, table } from "./util";
import { sha256 } from "../crypto";
import { lookupImage, normalizeImage } from "../images";

export const IMAGE_STORE = "/var/lib/containers/storage/images.json";
export const REGISTRY_CATALOG = "/var/lib/registry/catalog.json";
export const LOCAL_REGISTRY = "localhost:5000";

export interface BuiltImage {
  /** Every name the image is tagged with (repo:tag). */
  names: string[];
  id: string;
  base: string;
  user?: string;
  workdir?: string;
  env: Record<string, string>;
  cmd?: string[];
  entrypoint?: string[];
  exposed: string[];
  labels: Record<string, string>;
  files: string[];
  created: string;
  size: string;
  layers: string[];
}

function load(ctx: CmdCtx, path: string): BuiltImage[] {
  if (!ctx.rt.vfs.isFile(path)) return [];
  try {
    return JSON.parse(ctx.rt.vfs.read(path)) as BuiltImage[];
  } catch {
    return [];
  }
}

function save(ctx: CmdCtx, path: string, list: BuiltImage[]): void {
  ctx.rt.vfs.mkdirp(path.slice(0, path.lastIndexOf("/")));
  ctx.rt.vfs.write(path, JSON.stringify(list, null, 2) + "\n");
}

/** An image in the node's registry (used by the cluster when pulling from localhost:5000). */
export function registryImage(read: (p: string) => string | undefined, image: string): BuiltImage | undefined {
  const raw = read(REGISTRY_CATALOG);
  if (!raw) return undefined;
  try {
    return (JSON.parse(raw) as BuiltImage[]).find((i) => i.names.includes(normalizeImage(image)));
  } catch {
    return undefined;
  }
}

export function registryHas(read: (p: string) => string | undefined, image: string): boolean {
  return !!registryImage(read, image);
}

/** Splits a Dockerfile JSON or shell form argument list. */
function argList(raw: string): string[] {
  const t = raw.trim();
  if (t.startsWith("[")) {
    try {
      return (JSON.parse(t) as unknown[]).map(String);
    } catch {
      return ["/bin/sh", "-c", t];
    }
  }
  return ["/bin/sh", "-c", t];
}

function knownBase(ref: string, local: BuiltImage[]): boolean {
  const r = normalizeImage(ref);
  if (local.some((i) => i.names.includes(r))) return true;
  if (lookupImage(r)) return true;
  return /^(nginx|busybox|alpine|redis|httpd|python|node|golang|ubuntu|debian|gcr\.io\/distroless\/[a-z0-9-]+|registry\.k8s\.io\/[a-z-]+|nginxinc\/nginx-unprivileged|eclipse-temurin|postgres|mysql)(:[A-Za-z0-9._-]+)?(@sha256:[0-9a-f]{64})?$/.test(r);
}

function build(ctx: CmdCtx, args: string[], tool: string): CmdResult {
  const a = parseArgs(args, { string: ["t", "tag", "f", "file", "build-arg", "target", "platform"], bool: ["no-cache", "q", "quiet", "pull"], alias: { tag: "t", file: "f", quiet: "q" } });
  const ctxDir = a.positional[0];
  if (!ctxDir) return fail(`ERROR: "${tool} build" requires exactly 1 argument.\nUsage:  ${tool} build [OPTIONS] PATH | URL | -`);
  const root = abs(ctx, ctxDir).replace(/\/$/, "") || "/";
  if (!ctx.rt.vfs.isDir(root)) return fail(`ERROR: unable to prepare context: path "${ctxDir}" not found`);
  const file = a.flags.f ? abs(ctx, String(a.flags.f)) : `${root}/Dockerfile`;
  const alt = `${root}/Containerfile`;
  const dockerfile = ctx.rt.vfs.isFile(file) ? file : !a.flags.f && ctx.rt.vfs.isFile(alt) ? alt : undefined;
  if (!dockerfile) return fail(`ERROR: failed to solve: failed to read dockerfile: open ${a.flags.f ?? "Dockerfile"}: no such file or directory`);
  const store = load(ctx, IMAGE_STORE);
  const buildArgs = Object.fromEntries((a.multi["build-arg"] ?? []).map((x) => [x.split("=")[0], x.split("=").slice(1).join("=")]));
  const lines = ctx.rt.vfs.read(dockerfile).replace(/\\\n/g, " ").split("\n").map((l) => l.trim()).filter((l) => l && !l.startsWith("#"));
  const img: BuiltImage = { names: [], id: "", base: "", env: {}, exposed: [], labels: {}, files: [], created: new Date(ctx.rt.clock()).toISOString(), size: "", layers: [] };
  const out: string[] = [];
  const steps = lines.filter((l) => !/^ARG\s/i.test(l) || img.base).length;
  let step = 0;
  const vars: Record<string, string> = { ...buildArgs };
  const stages = new Map<string, string[]>();
  const stageNames = new Map<string, number>();
  let currentStage = "0";
  const subst = (s: string) => s.replace(/\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?/g, (m, k: string) => vars[k] ?? img.env[k] ?? m);
  for (const raw of lines) {
    const m = raw.match(/^([A-Za-z]+)\s+([\s\S]*)$/);
    if (!m) return fail(`${out.join("")}ERROR: failed to solve: dockerfile parse error on line ${lines.indexOf(raw) + 1}: unknown instruction: ${raw.split(/\s/)[0].toUpperCase()}`);
    const instr = m[1].toUpperCase();
    const rest = subst(m[2]);
    step++;
    out.push(`STEP ${step}/${steps}: ${instr} ${m[2]}\n`);
    switch (instr) {
      case "ARG": {
        const [k, v] = rest.split("=");
        if (vars[k] === undefined) vars[k] = v ?? "";
        break;
      }
      case "FROM": {
        const [ref, asKw, stageName] = rest.split(/\s+/);
        if (img.base) {
          stages.set(String(stages.size), [...img.files]);
          Object.assign(img, { user: undefined, workdir: undefined, env: {}, cmd: undefined, entrypoint: undefined, exposed: [], files: [], labels: {} });
        }
        currentStage = asKw && /^as$/i.test(asKw) && stageName ? stageName : String(stages.size);
        if (!knownBase(ref, store)) return fail(`${out.join("")}Error: creating build container: initializing source docker://${normalizeImage(ref)}: reading manifest ${normalizeImage(ref).split(":")[1] ?? "latest"} in docker.io/library/${normalizeImage(ref).split(":")[0]}: manifest unknown`);
        img.base = normalizeImage(ref);
        const parent = store.find((i) => i.names.includes(img.base));
        if (parent) Object.assign(img, { user: parent.user, workdir: parent.workdir, env: { ...parent.env }, cmd: parent.cmd, entrypoint: parent.entrypoint, exposed: [...parent.exposed], files: [...parent.files] });
        stageNames.set(currentStage, stages.size);
        break;
      }
      case "RUN":
        if (!img.base) return fail(`${out.join("")}Error: no FROM statement found`);
        if (/\bapt-get install\b/.test(rest) && /alpine|busybox/.test(img.base)) return fail(`${out.join("")}/bin/sh: apt-get: not found\nError: building at STEP "RUN ${rest}": while running runtime: exit status 127`);
        if (/\bapk add\b/.test(rest) && !/alpine/.test(img.base)) return fail(`${out.join("")}/bin/sh: 1: apk: not found\nError: building at STEP "RUN ${rest}": while running runtime: exit status 127`);
        if (/(^|[;&|]\s*)(false|exit [1-9])/.test(rest)) return fail(`${out.join("")}Error: building at STEP "RUN ${rest}": while running runtime: exit status 1`);
        break;
      case "COPY":
      case "ADD": {
        if (!img.base) return fail(`${out.join("")}Error: no FROM statement found`);
        const fromStage = rest.match(/--from=(\S+)/)?.[1];
        const parts = rest.split(/\s+/).filter((x) => !x.startsWith("--"));
        const dest = parts.pop() ?? "/";
        if (fromStage !== undefined) {
          if (!stageNames.has(fromStage) && !knownBase(fromStage, store)) return fail(`${out.join("")}Error: building at STEP "${instr} ${rest}": no stage or image found with name ${fromStage}`);
          for (const src of parts) img.files.push(dest.endsWith("/") ? `${dest}${src.split("/").filter(Boolean).pop() ?? src}` : dest);
          break;
        }
        for (const src of parts) {
          if (/^https?:/.test(src)) continue;
          const p = `${root}/${src.replace(/^\.\//, "")}`.replace(/\/\.?$/, "");
          if (!ctx.rt.vfs.exists(p)) return fail(`${out.join("")}Error: building at STEP "${instr} ${rest}": checking on sources under "${root}": copier: stat: "/${src.replace(/^\.\//, "")}": no such file or directory`);
          const base = src.split("/").filter(Boolean).pop() ?? src;
          img.files.push(dest.endsWith("/") ? `${dest}${base}` : dest);
        }
        break;
      }
      case "USER":
        img.user = rest.trim();
        break;
      case "WORKDIR":
        img.workdir = rest.trim();
        break;
      case "ENV": {
        const kv = rest.includes("=") ? [...rest.matchAll(/([A-Za-z_][A-Za-z0-9_]*)=("[^"]*"|\S+)/g)].map((x) => [x[1], x[2].replace(/^"|"$/g, "")]) : [[rest.split(/\s+/)[0], rest.split(/\s+/).slice(1).join(" ")]];
        for (const [k, v] of kv) img.env[k] = v;
        break;
      }
      case "EXPOSE":
        img.exposed.push(...rest.split(/\s+/).map((p) => (p.includes("/") ? p : `${p}/tcp`)));
        break;
      case "CMD":
        img.cmd = argList(rest);
        break;
      case "ENTRYPOINT":
        img.entrypoint = argList(rest);
        break;
      case "LABEL":
        for (const x of rest.matchAll(/([A-Za-z0-9._-]+)=("[^"]*"|\S+)/g)) img.labels[x[1]] = x[2].replace(/^"|"$/g, "");
        break;
      case "HEALTHCHECK":
      case "STOPSIGNAL":
      case "VOLUME":
      case "SHELL":
      case "ONBUILD":
        break;
      default:
        return fail(`${out.join("")}Error: parsing Dockerfile: unknown instruction: ${instr}`);
    }
    const layer = sha256(`${img.base}:${step}:${raw}:${JSON.stringify(vars)}`).slice(0, 12);
    img.layers.push(layer);
    out.push(`--> ${layer}\n`);
  }
  if (!img.base) return fail("Error: no FROM statement found");
  img.id = sha256(JSON.stringify({ ...img, created: "", names: [] })).slice(0, 64);
  img.size = `${40 + (parseInt(img.id.slice(0, 4), 16) % 160)}.${parseInt(img.id.slice(4, 5), 16)} MB`;
  const tags = (a.multi.t ?? []).map(normalizeImage);
  for (const t of tags) for (const other of store) other.names = other.names.filter((n) => n !== t);
  img.names = tags;
  const kept = store.filter((i) => i.names.length || i.id === img.id);
  const existing = kept.find((i) => i.id === img.id);
  if (existing) existing.names = [...new Set([...existing.names, ...img.names])];
  else kept.push(img);
  save(ctx, IMAGE_STORE, kept);
  if (a.flags.q) return ok(`${img.id}\n`);
  return ok(`${out.join("")}${tags.map((t) => `COMMIT ${t}\n`).join("")}--> ${img.id.slice(0, 12)}\n${tags.map((t) => `Successfully tagged ${t.includes("/") && t.split("/")[0].includes(".") ? t : `localhost/${t}`}\n`).join("")}${img.id}\n`);
}

function findImage(store: BuiltImage[], ref: string): BuiltImage | undefined {
  const r = normalizeImage(ref.replace(/^localhost\/(?!.*:5000)/, ""));
  return store.find((i) => i.names.includes(r) || i.id.startsWith(ref));
}

function fmtInspect(img: BuiltImage, format: string | undefined): string {
  const doc = {
    Id: `sha256:${img.id}`,
    RepoTags: img.names,
    Created: img.created,
    Config: {
      User: img.user ?? "",
      Env: Object.entries(img.env).map(([k, v]) => `${k}=${v}`),
      Cmd: img.cmd ?? null,
      Entrypoint: img.entrypoint ?? null,
      WorkingDir: img.workdir ?? "",
      ExposedPorts: Object.fromEntries(img.exposed.map((p) => [p, {}])),
      Labels: img.labels,
    },
    RootFS: { Type: "layers", Layers: img.layers.map((l) => `sha256:${sha256(l)}`) },
  };
  if (!format) return JSON.stringify([doc], null, 4) + "\n";
  return (
    format.replace(/\{\{\s*(json\s+)?\.([A-Za-z.]+)\s*\}\}/g, (_m, json: string | undefined, path: string) => {
      let cur: unknown = doc;
      for (const k of path.split(".")) cur = (cur as Record<string, unknown> | undefined)?.[k];
      if (json || (cur !== null && typeof cur === "object")) return JSON.stringify(cur);
      return cur === undefined || cur === null ? "<no value>" : String(cur);
    }) + "\n"
  );
}

export function containerTool(tool: "docker" | "podman"): Command {
  return (ctx) => {
    const [sub, ...args] = ctx.argv.slice(1);
    const store = load(ctx, IMAGE_STORE);
    switch (sub) {
      case "version":
      case "--version":
        return ok(tool === "podman" ? "podman version 4.9.3\n" : "Docker version 26.1.3, build b72abbb\n");
      case "build":
        return build(ctx, args, tool);
      case "image":
        if (args[0] === "ls" || args[0] === "list") return containerTool(tool)({ ...ctx, argv: [tool, "images", ...args.slice(1)] });
        if (args[0] === "inspect" || args[0] === "rm" || args[0] === "tag" || args[0] === "push" || args[0] === "save" || args[0] === "history") return containerTool(tool)({ ...ctx, argv: [tool, args[0] === "rm" ? "rmi" : args[0], ...args.slice(1)] });
        return fail(`Error: unrecognized command \`${tool} image ${args[0] ?? ""}\``);
      case "images": {
        const rows = [["REPOSITORY", "TAG", "IMAGE ID", "CREATED", "SIZE"]];
        for (const i of store) {
          for (const n of i.names) {
            const tag = n.slice(n.lastIndexOf(":") + 1);
            const repo = n.slice(0, n.lastIndexOf(":"));
            rows.push([tool === "podman" && !repo.split("/")[0].includes(".") && !repo.startsWith("localhost") ? `localhost/${repo}` : repo, tag, i.id.slice(0, 12), "About a minute ago", i.size]);
          }
          if (!i.names.length) rows.push(["<none>", "<none>", i.id.slice(0, 12), "About a minute ago", i.size]);
        }
        return ok(table(rows));
      }
      case "tag": {
        const [src, dst] = args;
        if (!src || !dst) return fail(`Error: ${tool} tag requires exactly 2 arguments`);
        const img = findImage(store, src);
        if (!img) return fail(`Error: ${src}: image not known`);
        const n = normalizeImage(dst);
        for (const other of store) other.names = other.names.filter((x) => x !== n);
        img.names.push(n);
        save(ctx, IMAGE_STORE, store);
        return ok();
      }
      case "rmi": {
        const a = parseArgs(args, { bool: ["f", "force"] });
        let left = store;
        const out: string[] = [];
        for (const ref of a.positional) {
          const img = findImage(left, ref);
          if (!img) return fail(`Error: ${ref}: image not known`);
          const n = normalizeImage(ref);
          if (img.names.includes(n) && img.names.length > 1) {
            img.names = img.names.filter((x) => x !== n);
            out.push(`Untagged: ${n}`);
          } else {
            left = left.filter((x) => x !== img);
            out.push(`Untagged: ${img.names.join(", ")}`, `Deleted: ${img.id}`);
          }
        }
        save(ctx, IMAGE_STORE, left);
        return ok(out.join("\n") + "\n");
      }
      case "inspect": {
        const a = parseArgs(args, { string: ["format", "f", "type"], alias: { f: "format" } });
        const img = findImage(store, a.positional[0] ?? "");
        if (!img) return fail(`Error: no such object: "${a.positional[0] ?? ""}"`);
        return ok(fmtInspect(img, a.flags.format as string | undefined));
      }
      case "history": {
        const img = findImage(store, args[0] ?? "");
        if (!img) return fail(`Error: ${args[0] ?? ""}: image not known`);
        return ok(table([["ID", "CREATED", "CREATED BY", "SIZE"], ...img.layers.slice().reverse().map((l, i) => [l, "About a minute ago", i === img.layers.length - 1 ? `FROM ${img.base}` : "/bin/sh -c #(nop)", "0B"])]));
      }
      case "push": {
        const a = parseArgs(args, { bool: ["tls-verify", "q", "quiet"], string: ["creds", "authfile"] });
        const ref = a.positional[0];
        if (!ref) return fail(`Error: ${tool} push requires at least 1 argument`);
        const img = findImage(store, ref);
        if (!img) return fail(`Error: ${ref}: image not known`);
        const target = normalizeImage(a.positional[1] ?? ref);
        const registry = target.split("/")[0];
        if (registry !== LOCAL_REGISTRY) {
          if (!target.includes("/") || !registry.includes(".") && !registry.includes(":")) return fail(`Error: trying to reuse blob sha256:${sha256(img.id).slice(0, 64)} at destination: checking whether a blob sha256:${sha256(img.id).slice(0, 64)} exists in docker.io/${target}: requested access to the resource is denied`);
          return fail(`Error: pinging container registry ${registry}: Get "https://${registry}/v2/": dial tcp: lookup ${registry}: no such host`);
        }
        const catalog = load(ctx, REGISTRY_CATALOG).filter((i) => !i.names.includes(target));
        catalog.push({ ...img, names: [target] });
        save(ctx, REGISTRY_CATALOG, catalog);
        return ok(`Getting image source signatures\nCopying blob ${sha256(img.id).slice(0, 12)} done\nCopying config ${img.id.slice(0, 12)} done\nWriting manifest to image destination\n`);
      }
      case "save": {
        const a = parseArgs(args, { string: ["o", "output", "format"], alias: { output: "o" } });
        const ref = a.positional[0];
        const img = ref ? findImage(store, ref) : undefined;
        if (!img) return fail(`Error: ${ref ?? ""}: image not known`);
        if (!a.flags.o) return fail("Error: refusing to save to terminal. Use -o flag or redirect");
        const dest = abs(ctx, String(a.flags.o));
        ctx.rt.vfs.write(dest, `{{binary:oci-archive ${img.names[0] ?? img.id}}}\n${JSON.stringify({ ...img, names: [normalizeImage(ref!)] })}\n`);
        return ok(tool === "podman" ? "Copying blob done\nCopying config done\nWriting manifest to image destination\n" : "");
      }
      case "load": {
        const a = parseArgs(args, { string: ["i", "input"], alias: { input: "i" } });
        const src = a.flags.i ? abs(ctx, String(a.flags.i)) : undefined;
        if (!src || !ctx.rt.vfs.isFile(src)) return fail(`Error: open ${a.flags.i ?? ""}: no such file or directory`);
        const json = ctx.rt.vfs.read(src).split("\n").find((l) => l.startsWith("{\""));
        if (!json) return fail("Error: payload does not match any of the supported image formats");
        const img = JSON.parse(json) as BuiltImage;
        save(ctx, IMAGE_STORE, [...store.filter((i) => i.id !== img.id), img]);
        return ok(`Loaded image: ${img.names.join(", ")}\n`);
      }
      case "run": {
        const a = parseArgs(args, { bool: ["rm", "d", "detach", "i", "t", "it"], string: ["name", "p", "e", "env", "user", "u", "entrypoint"] });
        const ref = a.positional[0];
        const img = ref ? findImage(store, ref) : undefined;
        if (!img) {
          if (ref && knownBase(ref, store)) return ok();
          return fail(`Error: ${ref ?? ""}: image not known`);
        }
        const cmd = a.positional.length > 1 ? a.positional.slice(1) : [...(img.entrypoint ?? []), ...(img.cmd ?? [])];
        const line = cmd.join(" ");
        const echo = [...line.matchAll(/echo\s+("[^"]*"|'[^']*'|[^;&|]+)/g)].map((m) => m[1].trim().replace(/^["']|["']$/g, "").replace(/\$\{?([A-Za-z_]+)\}?/g, (_x, k: string) => img.env[k] ?? ""));
        if (cmd[0] === "whoami" || cmd[0] === "id") return ok(`${img.user ?? "root"}\n`);
        if (cmd[0] === "env" || cmd[0] === "printenv") return ok(Object.entries({ PATH: "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", ...img.env }).filter(([k]) => !cmd[1] || k === cmd[1]).map(([k, v]) => (cmd[1] ? v : `${k}=${v}`)).join("\n") + "\n");
        if (a.flags.d || a.flags.detach) return ok(`${sha256(`${img.id}:run`).slice(0, 64)}\n`);
        return ok(echo.length ? echo.join("\n") + "\n" : "");
      }
      case "ps":
        return ok(table([["CONTAINER ID", "IMAGE", "COMMAND", "CREATED", "STATUS", "PORTS", "NAMES"]]));
      case "login":
        return ok("Login Succeeded!\n");
      default:
        return fail(`Error: unrecognized command \`${tool} ${sub ?? ""}\`\nTry '${tool} --help' for more information`);
    }
  };
}
