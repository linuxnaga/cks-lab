/** hadolint: Dockerfile linter with the common DL rules, inline ignores and .hadolint.yaml. */
import YAML from "yaml";
import type { Command } from "../shell";
import { abs, fail, ok, parseArgs } from "./util";

type Level = "error" | "warning" | "info" | "style";
const LEVELS: Level[] = ["style", "info", "warning", "error"];

interface Finding {
  line: number;
  code: string;
  level: Level;
  message: string;
}

const RULES: Record<string, [Level, string]> = {
  DL3000: ["error", "Use absolute WORKDIR"],
  DL3002: ["warning", "Last USER should not be root"],
  DL3004: ["error", "Do not use sudo as it leads to unpredictable behavior. Use a tool like gosu to enforce root"],
  DL3006: ["warning", "Always tag the version of an image explicitly"],
  DL3007: ["warning", "Using latest is prone to errors if the image will ever update. Pin the version explicitly to a release tag"],
  DL3008: ["warning", "Pin versions in apt get install. Instead of `apt-get install <package>` use `apt-get install <package>=<version>`"],
  DL3009: ["info", "Delete the apt-get lists after installing something"],
  DL3013: ["warning", "Pin versions in pip. Instead of `pip install <package>` use `pip install <package>==<version>` or `pip install --requirement <requirements file>`"],
  DL3015: ["info", "Avoid additional packages by specifying `--no-install-recommends`"],
  DL3018: ["warning", "Pin versions in apk add. Instead of `apk add <package>` use `apk add <package>=<version>`"],
  DL3019: ["info", "Use the `--no-cache` switch to avoid the need to use `--update` and remove `/var/cache/apk/*` when done installing packages"],
  DL3020: ["error", "Use COPY instead of ADD for files and folders"],
  DL3025: ["warning", "Use arguments JSON notation for CMD and ENTRYPOINT arguments"],
  DL3042: ["warning", "Avoid use of cache directory with pip. Use `pip install --no-cache-dir <package>`"],
  DL4006: ["warning", "Set the SHELL option -o pipefail before RUN with a pipe in it. If you are using /bin/sh in an alpine image or if your shell is symlinked to busybox then consider explicitly setting your SHELL to /bin/ash, or disable this check"],
};

interface Instruction {
  line: number;
  op: string;
  args: string;
  ignore: string[];
}

function instructions(text: string): Instruction[] {
  const out: Instruction[] = [];
  const lines = text.split("\n");
  let pendingIgnore: string[] = [];
  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i];
    const t = raw.trim();
    if (!t) continue;
    if (t.startsWith("#")) {
      const m = t.match(/^#\s*hadolint\s+ignore=([A-Z0-9,\s]+)/);
      if (m) pendingIgnore = m[1].split(",").map((s) => s.trim()).filter(Boolean);
      continue;
    }
    const start = i;
    let body = t;
    while (body.endsWith("\\") && i + 1 < lines.length) {
      body = body.slice(0, -1) + " " + lines[++i].trim();
    }
    const m = body.match(/^(\S+)\s*(.*)$/);
    if (!m) continue;
    out.push({ line: start + 1, op: m[1].toUpperCase(), args: m[2], ignore: pendingIgnore });
    pendingIgnore = [];
  }
  return out;
}

const segments = (cmd: string) => cmd.split(/&&|;|\|\||\|/).map((s) => s.trim());

export function lintDockerfile(text: string): Finding[] {
  const found: Finding[] = [];
  const add = (ins: Instruction, code: string) => {
    if (ins.ignore.includes(code)) return;
    found.push({ line: ins.line, code, level: RULES[code][0], message: RULES[code][1] });
  };
  const ins = instructions(text);
  const stages = new Set<string>();
  let pipefail = false;
  let lastUser: Instruction | undefined;
  for (const x of ins) {
    if (x.op === "FROM") {
      const parts = x.args.split(/\s+/).filter((p) => !p.startsWith("--"));
      const image = parts[0] ?? "";
      const alias = parts[1]?.toUpperCase() === "AS" ? parts[2] : undefined;
      const name = image.split("@")[0];
      const hasTag = /:[^/]+$/.test(name);
      if (!image.includes("@") && image !== "scratch" && !stages.has(image) && !image.startsWith("$")) {
        if (!hasTag) add(x, "DL3006");
        else if (name.endsWith(":latest")) add(x, "DL3007");
      }
      if (alias) stages.add(alias);
      pipefail = false;
      lastUser = undefined;
    } else if (x.op === "SHELL") {
      pipefail = /pipefail/.test(x.args);
    } else if (x.op === "USER") {
      lastUser = x;
    } else if (x.op === "WORKDIR") {
      const dir = x.args.trim().replace(/^["']|["']$/g, "");
      if (!dir.startsWith("/") && !dir.startsWith("$") && !/^[A-Za-z]:/.test(dir)) add(x, "DL3000");
    } else if (x.op === "ADD") {
      const srcs = x.args.split(/\s+/).filter((p) => !p.startsWith("--")).slice(0, -1);
      if (srcs.some((s) => !/^https?:\/\//.test(s) && !/\.(tar|tar\.gz|tgz|tar\.bz2|tar\.xz|txz|zip)$/.test(s))) add(x, "DL3020");
    } else if (x.op === "CMD" || x.op === "ENTRYPOINT") {
      if (!x.args.trim().startsWith("[")) add(x, "DL3025");
    } else if (x.op === "RUN") {
      const cmd = x.args;
      const segs = segments(cmd);
      if (segs.some((s) => /^sudo\b/.test(s))) add(x, "DL3004");
      const apt = segs.filter((s) => /^apt-get\s+(?:\S+\s+)*install\b/.test(s));
      if (apt.length) {
        const unpinned = apt.some((s) => s.replace(/^apt-get\s+(?:\S+\s+)*install\b/, "").split(/\s+/).filter((w) => w && !w.startsWith("-")).some((w) => !w.includes("=")));
        if (unpinned) add(x, "DL3008");
        if (apt.some((s) => !/--no-install-recommends/.test(s))) add(x, "DL3015");
        if (!/rm\s+-(rf|fr|r)\s+\/var\/lib\/apt\/lists/.test(cmd)) add(x, "DL3009");
      }
      const apk = segs.filter((s) => /^apk\s+(?:\S+\s+)*add\b/.test(s));
      if (apk.length) {
        if (apk.some((s) => s.replace(/^apk\s+(?:\S+\s+)*add\b/, "").split(/\s+/).filter((w) => w && !w.startsWith("-")).some((w) => !w.includes("=")))) add(x, "DL3018");
        if (apk.some((s) => !/--no-cache/.test(s))) add(x, "DL3019");
      }
      const pip = segs.filter((s) => /^pip3?\s+install\b/.test(s));
      if (pip.length) {
        const pkgs = pip.flatMap((s) => {
          const words = s.replace(/^pip3?\s+install\b/, "").split(/\s+/).filter(Boolean);
          const out: string[] = [];
          for (let i = 0; i < words.length; i++) {
            if (words[i] === "-r" || words[i] === "--requirement" || words[i] === "-c") {
              i++;
              continue;
            }
            if (!words[i].startsWith("-")) out.push(words[i]);
          }
          return out;
        });
        if (pkgs.some((p) => !/[=<>~]=?/.test(p) && !p.startsWith(".") && !p.includes("/"))) add(x, "DL3013");
        if (pip.some((s) => !/--no-cache-dir/.test(s))) add(x, "DL3042");
      }
      if (/[^|]\|[^|]/.test(cmd) && !pipefail) add(x, "DL4006");
    }
  }
  if (lastUser && /^(root|0)(:.*)?$/.test(lastUser.args.trim())) add(lastUser, "DL3002");
  return found.sort((p, q) => p.line - q.line || p.code.localeCompare(q.code));
}

export const hadolint: Command = (ctx) => {
  const a = parseArgs(ctx.argv.slice(1), { bool: ["no-fail", "V", "version", "h", "help", "no-color", "N"], string: ["ignore", "failure-threshold", "t", "format", "f", "config", "c"] });
  if (a.flags.V || a.flags.version) return ok("Haskell Dockerfile Linter 2.12.0\n");
  if (a.flags.h || a.flags.help) return ok("hadolint - Dockerfile Linter written in Haskell\n\nUsage: hadolint [-v|--verbose] [-c|--config FILENAME] [DOCKERFILE...]\n                [--file-path-in-report FILEPATHINREPORT] [--no-fail]\n                [--no-color] [-V|--version] [-f|--format ARG]\n                [--error RULECODE] [--warning RULECODE] [--info RULECODE]\n                [--style RULECODE] [--ignore RULECODE]\n                [--trusted-registry REGISTRY (e.g. docker.io)]\n                [-t|--failure-threshold THRESHOLD]\n");
  const ignored = new Set(a.multi.ignore ?? []);
  let threshold = String(a.flags["failure-threshold"] ?? a.flags.t ?? "info");
  const cfgPath = (a.flags.config ?? a.flags.c) as string | undefined;
  const cfgFile = cfgPath ? abs(ctx, cfgPath) : [abs(ctx, ".hadolint.yaml"), abs(ctx, ".hadolint.yml")].find((p) => ctx.rt.vfs.isFile(p));
  if (cfgPath && !ctx.rt.vfs.isFile(cfgFile!)) return fail(`Error: config file ${cfgPath} does not exist`);
  if (cfgFile && ctx.rt.vfs.isFile(cfgFile)) {
    try {
      const cfg = (YAML.parse(ctx.rt.vfs.read(cfgFile)) ?? {}) as { ignored?: string[]; "failure-threshold"?: string };
      for (const r of cfg.ignored ?? []) ignored.add(r);
      if (cfg["failure-threshold"] && !a.flags["failure-threshold"] && !a.flags.t) threshold = cfg["failure-threshold"];
    } catch (e) {
      return fail(`Error: failed to parse ${cfgFile}: ${(e as Error).message.split("\n")[0]}`);
    }
  }
  const targets = a.positional.length ? a.positional : ["-"];
  const format = String(a.flags.format ?? a.flags.f ?? "tty");
  const all: (Finding & { file: string })[] = [];
  for (const t of targets) {
    let text: string;
    if (t === "-") text = ctx.stdin;
    else {
      const p = abs(ctx, t);
      if (!ctx.rt.vfs.isFile(p)) return fail(`${t}: openBinaryFile: does not exist (No such file or directory)`);
      text = ctx.rt.vfs.read(p);
    }
    for (const x of lintDockerfile(text)) if (!ignored.has(x.code)) all.push({ ...x, file: t });
  }
  const failing = threshold === "none" ? [] : all.filter((x) => LEVELS.indexOf(x.level) >= LEVELS.indexOf(threshold as Level));
  const code = a.flags["no-fail"] || !failing.length ? 0 : 1;
  if (format === "json") return { stdout: JSON.stringify(all.map((x) => ({ code: x.code, column: 1, file: x.file, level: x.level, line: x.line, message: x.message }))) + "\n", code };
  return { stdout: all.map((x) => `${x.file}:${x.line} ${x.code} ${x.level}: ${x.message}`).join("\n") + (all.length ? "\n" : ""), code };
};
