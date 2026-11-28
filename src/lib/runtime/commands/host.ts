/** Host hardening tools: sysctl, kernel modules, ufw, local accounts, sudo, sshd and reboot. */
import type { Command, CmdCtx, CmdResult } from "../shell";
import { abs, fail, ok, parseArgs } from "./util";
import { DEFAULT_SYSCTLS, KERNEL_RELEASE, MODULES, modprobeConfig, modprobeLoad, normalizeSysctlValue, parseSysctlConf, sysctlFiles, validSysctlValue, type UfwRule } from "../host";
import { readSshdConfig, renderSshdT } from "../sshd";
import { NODE_IP } from "../control-plane";
import { CAPABILITIES, capDecode } from "../confinement";

// ---------------------------------------------------------------------------
// capsh (libcap2-bin)
// ---------------------------------------------------------------------------

const capsh: Command = (ctx) => {
  const dec = ctx.argv.find((x) => x.startsWith("--decode="));
  if (dec) {
    const hex = dec.slice("--decode=".length);
    if (!/^(0x)?[0-9a-fA-F]{1,16}$/.test(hex)) return fail(`capsh: invalid capability set ${hex}`);
    const names = capDecode(hex).map((c) => `cap_${c.toLowerCase()}`);
    return ok(`0x${hex.replace(/^0x/, "").padStart(16, "0")}=${names.join(",")}\n`);
  }
  if (ctx.argv.includes("--print") || ctx.argv.length === 1) {
    const all = CAPABILITIES.map((c) => `cap_${c.toLowerCase()}`).join(",");
    return ok(`Current: =ep\nBounding set =${all}\nAmbient set =\nCurrent IAB: \nSecurebits: 00/0x0/1'b0 (no-new-privs=0)\n secure-noroot: no (unlocked)\n secure-no-suid-fixup: no (unlocked)\n secure-keep-caps: no (unlocked)\n secure-no-ambient-raise: no (unlocked)\nuid=0(root) euid=0(root)\ngid=0(root)\ngroups=0(root)\nGuessed mode: HYBRID (4)\n`);
  }
  return fail("usage: capsh [args ...]\n  --decode=xxx   decode a hex string to a list of caps\n  --print        display capability relevant state");
};

// ---------------------------------------------------------------------------
// sysctl
// ---------------------------------------------------------------------------

function sysctls(ctx: CmdCtx): Record<string, string> {
  return (ctx.rt.state.sysctls ??= { ...DEFAULT_SYSCTLS });
}

function setSysctl(ctx: CmdCtx, rawKey: string, rawValue: string): { line?: string; error?: string } {
  const key = rawKey.trim().replace(/\//g, ".");
  const value = rawValue.trim();
  if (!(key in DEFAULT_SYSCTLS)) return { error: `sysctl: cannot stat /proc/sys/${key.replace(/\./g, "/")}: No such file or directory` };
  if (!validSysctlValue(key, value)) return { error: `sysctl: setting key "${key}": Invalid argument` };
  sysctls(ctx)[key] = normalizeSysctlValue(value);
  return { line: `${key} = ${value.split(/\s+/).join(" ")}` };
}

function applyFile(ctx: CmdCtx, file: string, quiet: boolean): { out: string; err: string } {
  let out = "";
  let err = "";
  for (const { key, value } of parseSysctlConf(ctx.rt.vfs.read(file))) {
    const res = setSysctl(ctx, key, value);
    if (res.error) err += res.error + "\n";
    else if (!quiet) out += res.line + "\n";
  }
  return { out, err };
}

const sysctl: Command = (ctx) => {
  const a = parseArgs(ctx.argv.slice(1), { bool: ["n", "e", "q", "a", "A", "X", "w", "N", "b", "system", "all", "values", "quiet", "write", "ignore", "load"], string: ["p", "pattern", "r"], alias: { values: "n", quiet: "q", write: "w", ignore: "e", all: "a" } });
  const s = sysctls(ctx);
  const quiet = !!a.flags.q;
  const fmt = (k: string) => (a.flags.n ? s[k].replace(/\t/g, "\t") : a.flags.N ? k : `${k} = ${s[k]}`);
  if (a.flags.system) {
    let out = "";
    let err = "";
    for (const f of sysctlFiles(ctx.rt.vfs)) {
      out += `* Applying ${f} ...\n`;
      const r = applyFile(ctx, f, quiet);
      out += r.out;
      err += r.err;
    }
    return { stdout: out, stderr: err, code: 0 };
  }
  if (a.flags.p !== undefined || ctx.argv.includes("-p") || ctx.argv.includes("--load")) {
    const files = a.multi.p?.filter(Boolean).length ? a.multi.p.filter(Boolean) : a.positional.length ? a.positional : ["/etc/sysctl.conf"];
    let out = "";
    let err = "";
    for (const f of files) {
      const p = abs(ctx, f);
      if (!ctx.rt.vfs.isFile(p)) return fail(`sysctl: cannot open "${f}": No such file or directory`, 255);
      const r = applyFile(ctx, p, quiet);
      out += r.out;
      err += r.err;
    }
    return { stdout: out, stderr: err, code: err ? 255 : 0 };
  }
  if (a.flags.a || a.flags.A || a.flags.X || !a.positional.length) {
    if (!a.flags.a && !a.flags.A && !a.flags.X) return fail("sysctl: no variables specified\nTry `sysctl --help' for more information.", 255);
    const re = a.flags.r ? new RegExp(String(a.flags.r)) : undefined;
    return ok(Object.keys(s).sort().filter((k) => !re || re.test(k)).map(fmt).join("\n") + "\n");
  }
  let out = "";
  let err = "";
  for (let i = 0; i < a.positional.length; i++) {
    const arg = a.positional[i];
    if (arg.includes("=")) {
      const [k, ...rest] = arg.split("=");
      const res = setSysctl(ctx, k, rest.join("="));
      if (res.error) err += res.error + "\n";
      else if (!quiet) out += res.line + "\n";
      continue;
    }
    if (a.flags.w) {
      err += `sysctl: "${arg}" must be of the form name=value\n`;
      continue;
    }
    const key = arg.replace(/\//g, ".");
    if (s[key] === undefined) {
      if (!a.flags.e) err += `sysctl: cannot stat /proc/sys/${key.replace(/\./g, "/")}: No such file or directory\n`;
      continue;
    }
    out += fmt(key) + "\n";
  }
  return { stdout: out, stderr: err, code: err ? 255 : 0 };
};

// ---------------------------------------------------------------------------
// Kernel modules
// ---------------------------------------------------------------------------

function loaded(ctx: CmdCtx): string[] {
  return (ctx.rt.state.modules ??= []);
}

const lsmod: Command = (ctx) => {
  const mods = loaded(ctx);
  const rows = [...mods].reverse().map((m) => {
    const info = MODULES[m];
    const holders = (info?.deps ?? "").split(",").filter((d) => d && mods.includes(d));
    return `${m.padEnd(19)} ${String(info?.size ?? 16384).padStart(8)}  ${holders.length}${holders.length ? " " + holders.join(",") : ""}`;
  });
  return ok(["Module                  Size  Used by", ...rows].join("\n") + "\n");
};

function modulePath(m: string): string {
  return `/lib/modules/${KERNEL_RELEASE}/${MODULES[m]?.path ?? `kernel/${m}.ko`}`;
}

function unload(ctx: CmdCtx, name: string, tool: "rmmod" | "modprobe"): { error?: string } {
  const m = name.replace(/-/g, "_");
  const mods = loaded(ctx);
  if (!MODULES[m]) return { error: tool === "rmmod" ? `rmmod: ERROR: Module ${m} is not currently loaded` : `modprobe: FATAL: Module ${m} not found.` };
  if (!mods.includes(m)) return tool === "rmmod" ? { error: `rmmod: ERROR: Module ${m} is not currently loaded` } : {};
  if (MODULES[m].required) {
    const holders = (MODULES[m].deps ?? "").split(",").filter((d) => d && mods.includes(d));
    return { error: tool === "rmmod" ? `rmmod: ERROR: Module ${m} is in use${holders.length ? ` by: ${holders.join(" ")}` : ""}` : `modprobe: FATAL: Module ${m} is in use.` };
  }
  ctx.rt.state.modules = mods.filter((x) => x !== m);
  return {};
}

const modprobe: Command = (ctx) => {
  const a = parseArgs(ctx.argv.slice(1), { bool: ["r", "n", "v", "q", "a", "c", "remove", "dry-run", "verbose", "quiet", "all", "show-depends", "showconfig", "ignore-install", "first-time"], string: [], alias: { remove: "r", "dry-run": "n", verbose: "v", quiet: "q", all: "a", showconfig: "c" } });
  if (a.flags.c) {
    const cfg = modprobeConfig(ctx.rt.vfs);
    return ok([...[...cfg.blacklist].map((m) => `blacklist ${m}`), ...Object.entries(cfg.install).map(([m, c]) => `install ${m} ${c}`)].join("\n") + "\n");
  }
  const names = a.flags.a || a.flags.r ? a.positional : a.positional.slice(0, 1);
  if (!names.length) return fail("modprobe: ERROR: missing parameters. See -h.");
  let out = "";
  for (const name of names) {
    const m = name.replace(/-/g, "_");
    if (a.flags.r) {
      if (a.flags.n) {
        if (a.flags.v && loaded(ctx).includes(m)) out += `rmmod ${m}\n`;
        continue;
      }
      const r = unload(ctx, m, "modprobe");
      if (r.error) return { stdout: out, stderr: r.error + "\n", code: 1 };
      if (a.flags.v && !r.error) out += `rmmod ${m}\n`;
      continue;
    }
    const res = a.flags["ignore-install"] ? { load: !!MODULES[m], error: MODULES[m] ? undefined : `modprobe: FATAL: Module ${name} not found in directory /lib/modules/${KERNEL_RELEASE}` } : modprobeLoad(ctx.rt.vfs, m);
    const isLoaded = loaded(ctx).includes(m);
    if (a.flags["show-depends"]) {
      if (!MODULES[m]) return fail(`modprobe: FATAL: Module ${name} not found in directory /lib/modules/${KERNEL_RELEASE}`);
      out += "install" in res && res.install ? `install ${res.install}\n` : `insmod ${modulePath(m)}\n`;
      continue;
    }
    if (a.flags.n) {
      if (!MODULES[m]) return fail(`modprobe: FATAL: Module ${name} not found in directory /lib/modules/${KERNEL_RELEASE}`);
      if (a.flags.v && "install" in res && res.install) out += `install ${res.install}\n`;
      else if (a.flags.v && !isLoaded) out += `insmod ${modulePath(m)}\n`;
      continue;
    }
    if (res.error && !a.flags.q) return { stdout: out, stderr: res.error + "\n", code: 1 };
    if (res.error) return { stdout: out, code: 1 };
    if (a.flags.v) out += "install" in res && res.install ? `install ${res.install}\n` : isLoaded ? "" : `insmod ${modulePath(m)}\n`;
    if (res.load && !isLoaded) loaded(ctx).push(m);
  }
  return ok(out);
};

const rmmod: Command = (ctx) => {
  const names = ctx.argv.slice(1).filter((x) => !x.startsWith("-"));
  if (!names.length) return fail("rmmod: ERROR: missing module name.");
  for (const n of names) {
    const r = unload(ctx, n.replace(/\.ko$/, "").split("/").pop()!, "rmmod");
    if (r.error) return fail(r.error);
  }
  return ok();
};

const insmod: Command = (ctx) => {
  const file = ctx.argv.slice(1).find((x) => !x.startsWith("-"));
  if (!file) return fail("insmod: ERROR: missing filename.");
  const m = file.split("/").pop()!.replace(/\.ko(\.zst|\.xz)?$/, "").replace(/-/g, "_");
  if (!MODULES[m]) return fail(`insmod: ERROR: could not load module ${file}: No such file or directory`);
  if (loaded(ctx).includes(m)) return fail(`insmod: ERROR: could not insert module ${file}: File exists`);
  loaded(ctx).push(m);
  return ok();
};

const modinfo: Command = (ctx) => {
  const name = ctx.argv.slice(1).find((x) => !x.startsWith("-"));
  const m = (name ?? "").replace(/-/g, "_");
  if (!MODULES[m]) return fail(`modinfo: ERROR: Module ${name ?? ""} not found.`);
  return ok(`filename:       ${modulePath(m)}\ndescription:    ${MODULES[m].description ?? m}\nlicense:        GPL\nname:           ${m}\nvermagic:       ${KERNEL_RELEASE} SMP mod_unload modversions\n`);
};

// ---------------------------------------------------------------------------
// ufw
// ---------------------------------------------------------------------------

const SERVICES: Record<string, string> = { ssh: "22/tcp", http: "80/tcp", https: "443/tcp", ftp: "21/tcp", telnet: "23/tcp", smtp: "25/tcp", dns: "53", domain: "53" };

function ufwState(ctx: CmdCtx) {
  return (ctx.rt.state.ufw ??= { enabled: false, incoming: "deny", outgoing: "allow", rules: [] });
}

function ruleTo(r: UfwRule): string {
  return r.port ? `${r.port}${r.proto ? "/" + r.proto : ""}` : "Anywhere";
}

function ruleText(r: UfwRule): string {
  if (r.from === "Anywhere" && r.port) return `${r.action.toLowerCase()} ${ruleTo(r)}`;
  return `${r.action.toLowerCase()} from ${r.from === "Anywhere" ? "any" : r.from}${r.port ? ` to any port ${r.port}` : ""}${r.proto ? ` proto ${r.proto}` : ""}`;
}

function parseUfwRule(action: UfwRule["action"], words: string[]): { rule?: UfwRule; error?: string } {
  const w = words.filter((x) => x !== "in");
  const rule: UfwRule = { action, port: "", proto: "", from: "Anywhere" };
  if (w.length === 1 && !["from", "to", "proto"].includes(w[0])) {
    const spec = SERVICES[w[0]] ?? w[0];
    const m = spec.match(/^(\d+(?::\d+)?(?:,\d+(?::\d+)?)*)(?:\/(tcp|udp))?$/);
    if (!m) return { error: `ERROR: Could not find a profile matching '${w[0]}'` };
    rule.port = m[1];
    rule.proto = (m[2] as UfwRule["proto"]) ?? "";
  } else {
    for (let i = 0; i < w.length; i++) {
      const k = w[i];
      const v = w[i + 1];
      if (k === "from") {
        if (!v) return { error: "ERROR: Wrong number of arguments" };
        if (v !== "any" && !/^\d+\.\d+\.\d+\.\d+(\/\d+)?$/.test(v)) return { error: "ERROR: Bad source address" };
        rule.from = v === "any" ? "Anywhere" : v;
        i++;
      } else if (k === "to") {
        if (!v) return { error: "ERROR: Wrong number of arguments" };
        if (v !== "any" && !/^\d+\.\d+\.\d+\.\d+(\/\d+)?$/.test(v)) return { error: "ERROR: Bad destination address" };
        i++;
      } else if (k === "port") {
        if (!v || !/^\d+(:\d+)?(,\d+(:\d+)?)*$/.test(v)) return { error: "ERROR: Bad port" };
        rule.port = v;
        i++;
      } else if (k === "proto") {
        if (v !== "tcp" && v !== "udp") return { error: `ERROR: Unsupported protocol '${v ?? ""}'` };
        rule.proto = v;
        i++;
      } else return { error: `ERROR: Invalid syntax` };
    }
  }
  if (/[:,]/.test(rule.port) && !rule.proto) return { error: "ERROR: Must specify 'tcp' or 'udp' with multiple ports" };
  return { rule };
}

const ufw: Command = (ctx) => {
  const args = ctx.argv.slice(1);
  const force = args.includes("--force");
  const dry = args.includes("--dry-run");
  const words = args.filter((x) => x !== "--force" && x !== "--dry-run");
  const st = ufwState(ctx);
  const [sub, ...rest] = words;
  const confirmed = force || /^y/i.test(ctx.stdin.trim());
  const writeConf = () => {
    const p = "/etc/ufw/ufw.conf";
    if (ctx.rt.vfs.isFile(p)) ctx.rt.vfs.write(p, ctx.rt.vfs.read(p).replace(/^ENABLED=.*$/m, `ENABLED=${st.enabled ? "yes" : "no"}`));
  };
  switch (sub) {
    case "status": {
      if (!st.enabled) return ok("Status: inactive\n");
      const verbose = rest[0] === "verbose";
      const numbered = rest[0] === "numbered";
      let out = "Status: active\n";
      if (verbose) out += `Logging: on (low)\nDefault: ${st.incoming} (incoming), ${st.outgoing} (outgoing), disabled (routed)\nNew profiles: skip\n`;
      if (!st.rules.length) return ok(out);
      const rows: [string, string, string][] = [];
      for (const r of st.rules) rows.push([ruleTo(r), verbose || numbered ? `${r.action} IN` : r.action, r.from]);
      for (const r of st.rules) if (r.from === "Anywhere") rows.push([`${ruleTo(r)} (v6)`.replace("Anywhere (v6)", "Anywhere (v6)"), verbose || numbered ? `${r.action} IN` : r.action, "Anywhere (v6)"]);
      out += "\n" + (numbered ? "     " : "") + "To".padEnd(27) + "Action".padEnd(12) + "From\n" + (numbered ? "     " : "") + "--".padEnd(27) + "------".padEnd(12) + "----\n";
      rows.forEach(([to, action, from], i) => {
        out += (numbered ? `[${String(i + 1).padStart(2)}] ` : "") + to.padEnd(27) + action.padEnd(12) + from + "\n";
      });
      return ok(out + "\n");
    }
    case "enable":
      if (!confirmed) return { stdout: "Command may disrupt existing ssh connections. Proceed with operation (y|n)? Aborted\n", code: 1 };
      if (!dry) {
        st.enabled = true;
        writeConf();
      }
      return ok(`${force ? "" : "Command may disrupt existing ssh connections. Proceed with operation (y|n)? "}Firewall is active and enabled on system startup\n`);
    case "disable":
      if (!dry) {
        st.enabled = false;
        writeConf();
      }
      return ok("Firewall stopped and disabled on system startup\n");
    case "reload":
      return ok(st.enabled ? "Firewall reloaded\n" : "Firewall not enabled (skipping reload)\n");
    case "reset":
      if (!confirmed) return { stdout: "Resetting all rules to installed defaults. Proceed with operation (y|n)? Aborted\n", code: 1 };
      Object.assign(st, { enabled: false, incoming: "deny", outgoing: "allow", rules: [] });
      writeConf();
      return ok("Backing up 'user.rules' to '/etc/ufw/user.rules.20260115_090000'\nBacking up 'user6.rules' to '/etc/ufw/user6.rules.20260115_090000'\n");
    case "default": {
      const [policy, direction = "incoming"] = rest;
      if (!["allow", "deny", "reject"].includes(policy ?? "")) return fail("ERROR: Unsupported policy '" + (policy ?? "") + "'");
      const dir = direction === "in" ? "incoming" : direction === "out" ? "outgoing" : direction;
      if (dir !== "incoming" && dir !== "outgoing" && dir !== "routed") return fail(`ERROR: Unsupported direction '${direction}'`);
      if (dir !== "routed") st[dir] = policy as "allow" | "deny" | "reject";
      return ok(`Default ${dir} policy changed to '${policy}'\n(be sure to update your rules accordingly)\n`);
    }
    case "allow":
    case "deny":
    case "reject":
    case "limit":
    case "insert": {
      let position: number | undefined;
      let action: string = sub;
      let ruleWords = rest;
      if (sub === "insert") {
        position = Number(rest[0]);
        action = rest[1];
        ruleWords = rest.slice(2);
        if (!position || position < 1 || position > st.rules.length) return fail(`ERROR: Invalid position '${rest[0]}'`);
        if (!["allow", "deny", "reject", "limit"].includes(action)) return fail("ERROR: Invalid syntax");
      }
      if (!ruleWords.length) return fail("ERROR: Invalid syntax");
      const res = parseUfwRule(action.toUpperCase() as UfwRule["action"], ruleWords);
      if (res.error) return fail(res.error);
      const r = res.rule!;
      const dup = st.rules.some((x) => x.action === r.action && x.port === r.port && x.proto === r.proto && x.from === r.from);
      if (dup) return ok(`Skipping adding existing rule${r.from === "Anywhere" ? "\nSkipping adding existing rule (v6)" : ""}\n`);
      if (!dry) {
        if (position) st.rules.splice(position - 1, 0, r);
        else st.rules.push(r);
      }
      return ok(`${position ? "Rule inserted" : "Rules updated"}${r.from === "Anywhere" ? `\n${position ? "Rule inserted" : "Rules updated"} (v6)` : ""}\n`);
    }
    case "delete": {
      if (/^\d+$/.test(rest[0] ?? "")) {
        const n = Number(rest[0]);
        const r = st.rules[n - 1];
        if (!r) return fail("ERROR: Could not find rule '" + rest[0] + "'");
        if (!confirmed) return { stdout: `Deleting:\n ${ruleText(r)}\nProceed with operation (y|n)? Aborted\n`, code: 1 };
        st.rules.splice(n - 1, 1);
        return ok(`Deleting:\n ${ruleText(r)}\nProceed with operation (y|n)? Rule deleted\n`);
      }
      const res = parseUfwRule((rest[0] ?? "").toUpperCase() as UfwRule["action"], rest.slice(1));
      if (res.error || !["ALLOW", "DENY", "REJECT", "LIMIT"].includes(res.rule!.action)) return fail(res.error ?? "ERROR: Invalid syntax");
      const r = res.rule!;
      const idx = st.rules.findIndex((x) => x.action === r.action && x.port === r.port && x.proto === r.proto && x.from === r.from);
      if (idx < 0) return ok("Could not delete non-existent rule\n");
      st.rules.splice(idx, 1);
      return ok(`Rule deleted${r.from === "Anywhere" ? "\nRule deleted (v6)" : ""}\n`);
    }
    case "show":
      if (rest[0] !== "added") return fail(`ERROR: Unsupported report '${rest[0] ?? ""}'`);
      return ok(`Added user rules (see 'ufw status' for running firewall):\n${st.rules.length ? st.rules.map((r) => `ufw ${ruleText(r)}`).join("\n") : "(None)"}\n`);
    case "logging":
      return ok(`Logging ${rest[0] === "off" ? "disabled" : "enabled"}\n`);
    case "app":
      return ok("Available applications:\n  OpenSSH\n");
    case "version":
    case "--version":
      return ok("ufw 0.36.1\nCopyright 2008-2021 Canonical Ltd.\n");
    default:
      return fail("ERROR: Invalid syntax\n\nUsage: ufw COMMAND\n\nCommands:\n enable                          enables the firewall\n disable                         disables the firewall\n default ARG                     set default policy\n allow ARGS                      add allow rule\n deny ARGS                       add deny rule\n reject ARGS                     add reject rule\n limit ARGS                      add limit rule\n delete RULE|NUM                 delete RULE\n insert NUM RULE                 insert RULE at NUM\n reset                           reset firewall\n status                          show firewall status\n status numbered                 show firewall status as numbered list of RULES\n status verbose                  show verbose firewall status\n");
  }
};

// ---------------------------------------------------------------------------
// Local accounts
// ---------------------------------------------------------------------------

type Rows = string[][];

function readDb(ctx: CmdCtx, path: string): Rows {
  if (!ctx.rt.vfs.isFile(path)) return [];
  return ctx.rt.vfs.read(path).split("\n").filter(Boolean).map((l) => l.split(":"));
}

function writeDb(ctx: CmdCtx, path: string, rows: Rows): void {
  ctx.rt.vfs.write(path, rows.map((r) => r.join(":")).join("\n") + "\n");
}

function today(ctx: CmdCtx): number {
  return Math.floor(ctx.rt.clock() / 86400000);
}

function dayOf(spec: string): number | undefined {
  if (/^-?\d+$/.test(spec)) return Number(spec);
  const t = Date.parse(spec + "T00:00:00Z");
  return Number.isNaN(t) ? undefined : Math.floor(t / 86400000);
}

function fmtDay(d: number, style: "short" | "long" = "long"): string {
  const dt = new Date(d * 86400000);
  if (style === "short") return `${String(dt.getUTCMonth() + 1).padStart(2, "0")}/${String(dt.getUTCDate()).padStart(2, "0")}/${dt.getUTCFullYear()}`;
  return dt.toLocaleDateString("en-US", { month: "short", day: "2-digit", year: "numeric", timeZone: "UTC" });
}

function findUser(ctx: CmdCtx, name: string): string[] | undefined {
  return readDb(ctx, "/etc/passwd").find((r) => r[0] === name || (/^\d+$/.test(name) && r[2] === name));
}

function groupsOf(ctx: CmdCtx, user: string[]): { name: string; gid: string }[] {
  const groups = readDb(ctx, "/etc/group");
  const primary = groups.find((g) => g[2] === user[3]);
  const extra = groups.filter((g) => g !== primary && (g[3] ?? "").split(",").includes(user[0]));
  return [...(primary ? [{ name: primary[0], gid: primary[2] }] : [{ name: user[3], gid: user[3] }]), ...extra.map((g) => ({ name: g[0], gid: g[2] }))];
}

function editGroups(ctx: CmdCtx, fn: (rows: Rows) => void): void {
  const rows = readDb(ctx, "/etc/group");
  fn(rows);
  writeDb(ctx, "/etc/group", rows);
  if (ctx.rt.vfs.isFile("/etc/gshadow")) {
    const gs = readDb(ctx, "/etc/gshadow");
    const next = rows.map((g) => {
      const old = gs.find((x) => x[0] === g[0]);
      return [g[0], old?.[1] ?? "!", old?.[2] ?? "", g[3] ?? ""];
    });
    writeDb(ctx, "/etc/gshadow", next);
  }
}

function setMembership(ctx: CmdCtx, user: string, groupNames: string[], append: boolean): string | undefined {
  const rows = readDb(ctx, "/etc/group");
  const missing = groupNames.find((g) => !rows.some((r) => r[0] === g || r[2] === g));
  if (missing) return `group '${missing}' does not exist`;
  editGroups(ctx, (groups) => {
    for (const g of groups) {
      const members = (g[3] ?? "").split(",").filter(Boolean);
      const wanted = groupNames.includes(g[0]) || groupNames.includes(g[2]);
      const has = members.includes(user);
      if (wanted && !has) members.push(user);
      if (!wanted && has && !append) members.splice(members.indexOf(user), 1);
      g[3] = members.join(",");
    }
  });
  return undefined;
}

const useradd: Command = (ctx) => {
  const a = parseArgs(ctx.argv.slice(1), { bool: ["m", "M", "r", "U", "N", "create-home", "no-create-home", "system"], string: ["s", "d", "u", "g", "G", "c", "e", "k", "p", "shell", "home-dir", "uid", "gid", "groups", "comment", "expiredate"], alias: { shell: "s", "home-dir": "d", uid: "u", gid: "g", groups: "G", comment: "c", expiredate: "e", "create-home": "m", system: "r" } });
  const name = a.positional[0];
  if (!name) return fail("Usage: useradd [options] LOGIN", 2);
  if (!/^[a-z_][a-z0-9_-]*\$?$/.test(name)) return fail(`useradd: invalid user name '${name}'`, 3);
  const passwd = readDb(ctx, "/etc/passwd");
  if (passwd.some((r) => r[0] === name)) return fail(`useradd: user '${name}' already exists`, 9);
  const groups = readDb(ctx, "/etc/group");
  const used = new Set(passwd.map((r) => Number(r[2])));
  let uid = a.flags.u ? Number(a.flags.u) : 0;
  if (a.flags.u && used.has(uid)) return fail(`useradd: UID ${uid} is not unique`, 4);
  if (!a.flags.u) {
    uid = a.flags.r ? 999 : 1000;
    while (used.has(uid)) uid += a.flags.r ? -1 : 1;
  }
  let gid = String(uid);
  if (a.flags.g) {
    const g = groups.find((r) => r[0] === a.flags.g || r[2] === a.flags.g);
    if (!g) return fail(`useradd: group '${a.flags.g}' does not exist`, 6);
    gid = g[2];
  } else if (groups.some((r) => r[0] === name)) return fail(`useradd: group ${name} exists - if you want to add this user to that group, use -g.`, 9);
  const extra = a.flags.G ? String(a.flags.G).split(",").filter(Boolean) : [];
  const missing = extra.find((g) => !groups.some((r) => r[0] === g));
  if (missing) return fail(`useradd: group '${missing}' does not exist`, 6);
  const home = String(a.flags.d ?? `/home/${name}`);
  const shell = String(a.flags.s ?? "/bin/sh");
  if (!a.flags.g) {
    while (groups.some((r) => r[2] === gid)) gid = String(Number(gid) + 1);
    editGroups(ctx, (rows) => rows.push([name, "x", gid, ""]));
  }
  writeDb(ctx, "/etc/passwd", [...passwd, [name, "x", String(uid), gid, String(a.flags.c ?? ""), home, shell]]);
  const expire = a.flags.e ? dayOf(String(a.flags.e)) : undefined;
  writeDb(ctx, "/etc/shadow", [...readDb(ctx, "/etc/shadow"), [name, "!", String(today(ctx)), "0", "99999", "7", "", expire !== undefined ? String(expire) : "", ""]]);
  if (extra.length) setMembership(ctx, name, extra, true);
  if (a.flags.m && !ctx.rt.vfs.exists(home)) {
    ctx.rt.vfs.mkdirp(home, "750", `${name}:${groupNameOf(ctx, gid)}`);
    for (const f of ctx.rt.vfs.list("/etc/skel")) ctx.rt.vfs.write(`${home}/${f}`, ctx.rt.vfs.read(`/etc/skel/${f}`), { owner: `${name}:${groupNameOf(ctx, gid)}` });
  }
  return ok();
};

function groupNameOf(ctx: CmdCtx, gid: string): string {
  return readDb(ctx, "/etc/group").find((g) => g[2] === gid)?.[0] ?? gid;
}

const adduser: Command = (ctx) => {
  const a = parseArgs(ctx.argv.slice(1), { bool: ["disabled-password", "disabled-login", "system", "quiet", "q", "no-create-home"], string: ["gecos", "shell", "home", "uid", "ingroup"] });
  if (a.positional.length === 2) {
    const [user, group] = a.positional;
    if (!findUser(ctx, user)) return fail(`adduser: The user \`${user}' does not exist.`);
    const err = setMembership(ctx, user, [group], true);
    if (err) return fail(`adduser: The group \`${group}' does not exist.`);
    return ok(`Adding user \`${user}' to group \`${group}' ...\nAdding user ${user} to group ${group}\nDone.\n`);
  }
  const name = a.positional[0];
  if (!name) return fail("adduser: Only one or two names allowed.");
  const res = useradd({ ...ctx, argv: ["useradd", ...(a.flags["no-create-home"] ? [] : ["-m"]), "-s", String(a.flags.shell ?? "/bin/bash"), "-c", String(a.flags.gecos ?? ""), ...(a.flags.home ? ["-d", String(a.flags.home)] : []), ...(a.flags.uid ? ["-u", String(a.flags.uid)] : []), name] });
  if (res.code) return { ...res, stderr: (res.stderr ?? "").replace(/^useradd: user '(.+)' already exists/, "adduser: The user `$1' already exists.") };
  const u = findUser(ctx, name)!;
  return ok(`Adding user \`${name}' ...\nAdding new group \`${name}' (${u[3]}) ...\nAdding new user \`${name}' (${u[2]}) with group \`${name}' ...\nCreating home directory \`${u[5]}' ...\nCopying files from \`/etc/skel' ...\n`);
};

const userdel: Command = (ctx) => {
  const a = parseArgs(ctx.argv.slice(1), { bool: ["r", "f", "remove", "force"], string: [], alias: { remove: "r", force: "f" } });
  const name = a.positional[0];
  if (!name) return fail("Usage: userdel [options] LOGIN", 2);
  const user = findUser(ctx, name);
  if (!user) return fail(`userdel: user '${name}' does not exist`, 6);
  if (name === "root") return fail("userdel: user root is currently used by process 1", 8);
  writeDb(ctx, "/etc/passwd", readDb(ctx, "/etc/passwd").filter((r) => r[0] !== name));
  writeDb(ctx, "/etc/shadow", readDb(ctx, "/etc/shadow").filter((r) => r[0] !== name));
  const stillUsed = readDb(ctx, "/etc/passwd").some((r) => r[3] === user[3]);
  editGroups(ctx, (rows) => {
    for (const g of rows) g[3] = (g[3] ?? "").split(",").filter((m) => m && m !== name).join(",");
    const idx = rows.findIndex((g) => g[0] === name && g[2] === user[3] && !g[3]);
    if (idx >= 0 && !stillUsed) rows.splice(idx, 1);
  });
  let err = "";
  if (a.flags.r) {
    if (ctx.rt.vfs.exists(`/var/mail/${name}`)) ctx.rt.vfs.remove(`/var/mail/${name}`, true);
    else err += `userdel: ${name} mail spool (/var/mail/${name}) not found\n`;
    if (ctx.rt.vfs.exists(user[5]) && user[5] !== "/" && user[5].startsWith("/home/")) ctx.rt.vfs.remove(user[5], true);
    else if (!ctx.rt.vfs.exists(user[5])) err += `userdel: ${name} home directory (${user[5]}) not found\n`;
  }
  return { stderr: err, code: 0 };
};

const deluser: Command = (ctx) => {
  const a = parseArgs(ctx.argv.slice(1), { bool: ["remove-home", "remove-all-files", "quiet", "q", "system"], string: [] });
  if (a.positional.length === 2) {
    const [user, group] = a.positional;
    const g = readDb(ctx, "/etc/group").find((r) => r[0] === group);
    if (!findUser(ctx, user)) return fail(`/usr/sbin/deluser: The user \`${user}' does not exist.`, 2);
    if (!g || !(g[3] ?? "").split(",").includes(user)) return fail(`/usr/sbin/deluser: The user \`${user}' is not a member of group \`${group}'.`, 6);
    editGroups(ctx, (rows) => {
      const row = rows.find((r) => r[0] === group)!;
      row[3] = row[3].split(",").filter((m) => m !== user).join(",");
    });
    return ok(`Removing user \`${user}' from group \`${group}' ...\nDone.\n`);
  }
  const name = a.positional[0];
  if (!name || !findUser(ctx, name)) return fail(`/usr/sbin/deluser: The user \`${name ?? ""}' does not exist.`, 2);
  const res = userdel({ ...ctx, argv: ["userdel", ...(a.flags["remove-home"] || a.flags["remove-all-files"] ? ["-r"] : []), name] });
  if (res.code) return res;
  return ok(`${a.flags["remove-home"] ? "Looking for files to backup/remove ...\nRemoving files ...\n" : ""}Removing user \`${name}' ...\nDone.\n`);
};

const usermod: Command = (ctx) => {
  const a = parseArgs(ctx.argv.slice(1), { bool: ["L", "U", "a", "m", "lock", "unlock", "append", "move-home"], string: ["s", "d", "G", "g", "e", "c", "l", "u", "shell", "home", "groups", "gid", "expiredate", "comment", "login"], alias: { lock: "L", unlock: "U", append: "a", "move-home": "m", shell: "s", home: "d", groups: "G", gid: "g", expiredate: "e", comment: "c", login: "l" } });
  const name = a.positional[0];
  if (!name) return fail("Usage: usermod [options] LOGIN", 2);
  const passwd = readDb(ctx, "/etc/passwd");
  const user = passwd.find((r) => r[0] === name);
  if (!user) return fail(`usermod: user '${name}' does not exist`, 6);
  const shadow = readDb(ctx, "/etc/shadow");
  let sh = shadow.find((r) => r[0] === name);
  if (!sh) {
    sh = [name, "!", String(today(ctx)), "0", "99999", "7", "", "", ""];
    shadow.push(sh);
  }
  if (a.flags.L && a.flags.U) return fail("usermod: the -L, -p, and -U flags are exclusive", 2);
  if (a.flags.L && !sh[1].startsWith("!")) sh[1] = "!" + sh[1];
  if (a.flags.U) {
    if (sh[1] === "!") return fail("usermod: unlocking the user's password would result in a passwordless account.\nYou should set a password with usermod -p to unlock this user's password.", 0);
    sh[1] = sh[1].replace(/^!/, "");
  }
  if (a.flags.e !== undefined) {
    const v = String(a.flags.e);
    const d = v === "" || v === "-1" ? "" : dayOf(v);
    if (d === undefined) return fail(`usermod: invalid date '${v}'`, 3);
    sh[7] = String(d);
  }
  if (a.flags.s) user[6] = String(a.flags.s);
  if (a.flags.c !== undefined) user[4] = String(a.flags.c);
  if (a.flags.g) {
    const g = readDb(ctx, "/etc/group").find((r) => r[0] === a.flags.g || r[2] === a.flags.g);
    if (!g) return fail(`usermod: group '${a.flags.g}' does not exist`, 6);
    user[3] = g[2];
  }
  if (a.flags.d) {
    const old = user[5];
    user[5] = String(a.flags.d);
    if (a.flags.m && ctx.rt.vfs.exists(old)) ctx.rt.vfs.move(old, user[5]);
  }
  if (a.flags.G !== undefined) {
    if (a.flags.a && !a.flags.G) return fail("usermod: no flags given", 2);
    const err = setMembership(ctx, name, String(a.flags.G).split(",").filter(Boolean), !!a.flags.a);
    if (err) return fail(`usermod: ${err}`, 6);
  } else if (a.flags.a) return fail("usermod: -a flag is only allowed with the -G flag\nUsage: usermod [options] LOGIN", 2);
  writeDb(ctx, "/etc/passwd", passwd);
  writeDb(ctx, "/etc/shadow", shadow);
  return ok();
};

const groupadd: Command = (ctx) => {
  const a = parseArgs(ctx.argv.slice(1), { bool: ["r", "f", "system", "force"], string: ["g", "gid"], alias: { gid: "g", system: "r", force: "f" } });
  const name = a.positional[0];
  if (!name) return fail("Usage: groupadd [options] GROUP", 2);
  const rows = readDb(ctx, "/etc/group");
  if (rows.some((r) => r[0] === name)) return a.flags.f ? ok() : fail(`groupadd: group '${name}' already exists`, 9);
  let gid = a.flags.g ? Number(a.flags.g) : a.flags.r ? 999 : 1000;
  if (a.flags.g && rows.some((r) => Number(r[2]) === gid)) return fail(`groupadd: GID '${gid}' already exists`, 4);
  while (rows.some((r) => Number(r[2]) === gid)) gid += a.flags.r ? -1 : 1;
  editGroups(ctx, (g) => g.push([name, "x", String(gid), ""]));
  return ok();
};

const groupdel: Command = (ctx) => {
  const name = ctx.argv.slice(1).find((x) => !x.startsWith("-"));
  if (!name) return fail("Usage: groupdel [options] GROUP", 2);
  const g = readDb(ctx, "/etc/group").find((r) => r[0] === name);
  if (!g) return fail(`groupdel: group '${name}' does not exist`, 6);
  const owner = readDb(ctx, "/etc/passwd").find((u) => u[3] === g[2]);
  if (owner) return fail(`groupdel: cannot remove the primary group of user '${owner[0]}'`, 8);
  editGroups(ctx, (rows) => rows.splice(rows.findIndex((r) => r[0] === name), 1));
  return ok();
};

const gpasswd: Command = (ctx) => {
  const a = parseArgs(ctx.argv.slice(1), { bool: [], string: ["a", "d", "M", "add", "delete", "members"], alias: { add: "a", delete: "d", members: "M" } });
  const group = a.positional[0];
  if (!group) return fail("Usage: gpasswd [option] GROUP", 2);
  const g = readDb(ctx, "/etc/group").find((r) => r[0] === group);
  if (!g) return fail(`gpasswd: group '${group}' does not exist in /etc/group`, 3);
  const members = (g[3] ?? "").split(",").filter(Boolean);
  if (a.flags.a) {
    const u = String(a.flags.a);
    if (!findUser(ctx, u)) return fail(`gpasswd: user '${u}' does not exist`, 3);
    if (!members.includes(u)) members.push(u);
    editGroups(ctx, (rows) => (rows.find((r) => r[0] === group)![3] = members.join(",")));
    return ok(`Adding user ${u} to group ${group}\n`);
  }
  if (a.flags.d) {
    const u = String(a.flags.d);
    if (!members.includes(u)) return fail(`gpasswd: user '${u}' is not a member of '${group}'`, 3);
    editGroups(ctx, (rows) => (rows.find((r) => r[0] === group)![3] = members.filter((m) => m !== u).join(",")));
    return ok(`Removing user ${u} from group ${group}\n`);
  }
  if (a.flags.M !== undefined) {
    editGroups(ctx, (rows) => (rows.find((r) => r[0] === group)![3] = String(a.flags.M)));
    return ok();
  }
  return fail("gpasswd: changing passwords of groups is not supported in the simulator; use -a, -d or -M");
};

function passwdStatus(ctx: CmdCtx, name: string): string | undefined {
  const sh = readDb(ctx, "/etc/shadow").find((r) => r[0] === name);
  if (!sh) return undefined;
  const hash = sh[1];
  const st = hash.startsWith("!") || hash.startsWith("*") ? "L" : hash === "" ? "NP" : "P";
  return `${name} ${st} ${fmtDay(Number(sh[2] || today(ctx)), "short")} ${sh[3] || "0"} ${sh[4] || "99999"} ${sh[5] || "7"} ${sh[6] || "-1"}`;
}

const passwd: Command = (ctx) => {
  const a = parseArgs(ctx.argv.slice(1), { bool: ["l", "u", "S", "d", "e", "a", "lock", "unlock", "status", "delete", "expire", "all"], string: ["n", "x", "w", "i"], alias: { lock: "l", unlock: "u", status: "S", delete: "d", expire: "e", all: "a" } });
  const name = a.positional[0] ?? "root";
  if (a.flags.S && a.flags.a) return ok(readDb(ctx, "/etc/shadow").map((r) => passwdStatus(ctx, r[0])).join("\n") + "\n");
  if (!findUser(ctx, name)) return fail(`passwd: user '${name}' does not exist`, 1);
  const shadow = readDb(ctx, "/etc/shadow");
  const sh = shadow.find((r) => r[0] === name);
  if (!sh) return fail(`passwd: user '${name}' does not exist in /etc/shadow`);
  if (a.flags.S) return ok(passwdStatus(ctx, name) + "\n");
  if (a.flags.l) {
    if (!sh[1].startsWith("!")) sh[1] = "!" + sh[1];
  } else if (a.flags.u) {
    if (sh[1] === "!" || sh[1] === "!*") return fail("passwd: unlocking the password would result in a passwordless account.\nYou should set a password with usermod -p to unlock the password of this account.", 3);
    sh[1] = sh[1].replace(/^!/, "");
  } else if (a.flags.d) sh[1] = "";
  else if (a.flags.e) sh[2] = "0";
  else if (a.flags.x || a.flags.n || a.flags.w || a.flags.i) {
    if (a.flags.n) sh[3] = String(a.flags.n);
    if (a.flags.x) sh[4] = String(a.flags.x);
    if (a.flags.w) sh[5] = String(a.flags.w);
    if (a.flags.i) sh[6] = String(a.flags.i);
  } else return fail("passwd: interactive password prompts are not available in the simulator. Use: echo 'user:password' | chpasswd");
  writeDb(ctx, "/etc/shadow", shadow);
  return ok("passwd: password expiry information changed.\n");
};

const chpasswd: Command = (ctx) => {
  const shadow = readDb(ctx, "/etc/shadow");
  for (const line of ctx.stdin.split("\n").filter(Boolean)) {
    const [user, pw] = line.split(":");
    const sh = shadow.find((r) => r[0] === user);
    if (!sh) return fail(`chpasswd: (user ${user}) pam_chauthtok() failed, error:\nAuthentication token manipulation error\nchpasswd: (line 1, user ${user}) password not changed`);
    sh[1] = `$y$j9T$${(pw ?? "").length.toString(36)}salt$hash${user}`;
    sh[2] = String(today(ctx));
  }
  writeDb(ctx, "/etc/shadow", shadow);
  return ok();
};

const chage: Command = (ctx) => {
  const a = parseArgs(ctx.argv.slice(1), { bool: ["l", "list"], string: ["E", "M", "m", "W", "I", "d", "expiredate", "maxdays", "mindays", "warndays", "inactive", "lastday"], alias: { list: "l", expiredate: "E", maxdays: "M", mindays: "m", warndays: "W", inactive: "I", lastday: "d" } });
  const name = a.positional[0];
  if (!name) return fail("Usage: chage [options] LOGIN", 2);
  const shadow = readDb(ctx, "/etc/shadow");
  const sh = shadow.find((r) => r[0] === name);
  if (!sh) return fail(`chage: user '${name}' does not exist in /etc/passwd`, 1);
  if (a.flags.l) {
    const last = Number(sh[2]);
    const max = Number(sh[4] || 99999);
    const exp = sh[7] ? fmtDay(Number(sh[7])) : "never";
    return ok(`Last password change\t\t\t\t\t: ${sh[2] === "0" ? "password must be changed" : fmtDay(last)}\nPassword expires\t\t\t\t\t: ${max >= 99999 ? "never" : fmtDay(last + max)}\nPassword inactive\t\t\t\t\t: never\nAccount expires\t\t\t\t\t\t: ${exp}\nMinimum number of days between password change\t\t: ${sh[3] || 0}\nMaximum number of days between password change\t\t: ${sh[4] || 99999}\nNumber of days of warning before password expires\t: ${sh[5] || 7}\n`);
  }
  if (a.flags.E !== undefined) {
    const v = String(a.flags.E);
    const d = v === "-1" ? "" : dayOf(v);
    if (d === undefined) return fail(`chage: invalid date '${v}'`, 2);
    sh[7] = String(d);
  }
  if (a.flags.M) sh[4] = String(a.flags.M);
  if (a.flags.m) sh[3] = String(a.flags.m);
  if (a.flags.W) sh[5] = String(a.flags.W);
  if (a.flags.I) sh[6] = String(a.flags.I);
  if (a.flags.d !== undefined) sh[2] = String(dayOf(String(a.flags.d)) ?? sh[2]);
  writeDb(ctx, "/etc/shadow", shadow);
  return ok();
};

const getent: Command = (ctx) => {
  const [db, ...keys] = ctx.argv.slice(1).filter((x) => !x.startsWith("-"));
  const path = { passwd: "/etc/passwd", group: "/etc/group", shadow: "/etc/shadow", gshadow: "/etc/gshadow", hosts: "/etc/hosts" }[db ?? ""];
  if (!path) return fail(`Unknown database: ${db ?? ""}\nTry \`getent --help' or \`getent --usage' for more information.`, 1);
  if (!ctx.rt.vfs.isFile(path)) return { code: 2 };
  const lines = ctx.rt.vfs.read(path).split("\n").filter(Boolean);
  if (!keys.length) return ok(lines.join("\n") + "\n");
  const out = keys.map((k) => (db === "hosts" ? lines.find((l) => l.split(/\s+/).includes(k)) : lines.find((l) => l.split(":")[0] === k || (/^\d+$/.test(k) && l.split(":")[2] === k)))).filter(Boolean);
  return out.length === keys.length ? ok(out.join("\n") + "\n") : { stdout: out.length ? out.join("\n") + "\n" : "", code: 2 };
};

const id: Command = (ctx) => {
  const args = ctx.argv.slice(1);
  const name = args.find((x) => !x.startsWith("-")) ?? "root";
  const user = findUser(ctx, name);
  if (!user) return fail(`id: '${name}': no such user`);
  const groups = groupsOf(ctx, user);
  if (args.includes("-u")) return ok(user[2] + "\n");
  if (args.includes("-g")) return ok(user[3] + "\n");
  if (args.includes("-Gn") || (args.includes("-G") && args.includes("-n"))) return ok(groups.map((g) => g.name).join(" ") + "\n");
  if (args.includes("-G")) return ok(groups.map((g) => g.gid).join(" ") + "\n");
  if (args.includes("-un") || (args.includes("-u") && args.includes("-n"))) return ok(user[0] + "\n");
  return ok(`uid=${user[2]}(${user[0]}) gid=${user[3]}(${groups[0].name}) groups=${groups.map((g) => `${g.gid}(${g.name})`).join(",")}\n`);
};

const groups: Command = (ctx) => {
  const names = ctx.argv.slice(1);
  if (!names.length) return ok(groupsOf(ctx, findUser(ctx, "root")!).map((g) => g.name).join(" ") + "\n");
  let out = "";
  for (const n of names) {
    const u = findUser(ctx, n);
    if (!u) return { stdout: out, stderr: `groups: '${n}': no such user\n`, code: 1 };
    out += `${n} : ${groupsOf(ctx, u).map((g) => g.name).join(" ")}\n`;
  }
  return ok(out);
};

const su: Command = (ctx) => {
  const a = parseArgs(ctx.argv.slice(1).filter((x) => x !== "-"), { bool: ["l", "login", "m", "p"], string: ["c", "s", "command", "shell"], alias: { command: "c", shell: "s", login: "l" } });
  const name = a.positional[0] ?? "root";
  const user = findUser(ctx, name);
  if (!user) return fail(`su: user ${name} does not exist or the user entry does not contain all the required fields`);
  const sh = readDb(ctx, "/etc/shadow").find((r) => r[0] === name);
  if (sh?.[7] && Number(sh[7]) <= today(ctx)) return fail("Your account has expired; please contact your system administrator.\nsu: Authentication failure");
  const shell = String(a.flags.s ?? user[6]);
  if (/nologin$/.test(shell)) return fail("This account is currently not available.");
  if (/\/false$/.test(shell)) return { code: 1 };
  const cmd = a.flags.c ? String(a.flags.c).trim() : "";
  if (!cmd) return ok(name === "root" ? "" : `\x1b[33mnote:\x1b[0m the simulator keeps you as root; use su -c '<command>' ${name} to check what ${name} can run.\n`);
  if (/^(whoami|id -un)$/.test(cmd)) return ok(`${name}\n`);
  if (/^id(\s|$)/.test(cmd)) return id({ ...ctx, argv: ["id", name] });
  if (/^sudo\s+-l$/.test(cmd)) return sudoList(ctx, name);
  if (/^sudo\s/.test(cmd)) return sudoAs(ctx, name, cmd.replace(/^sudo\s+(-n\s+)?/, ""));
  const res = ctx.run(cmd);
  return { stdout: res.output, code: res.code };
};

// ---------------------------------------------------------------------------
// sudo
// ---------------------------------------------------------------------------

interface SudoRule {
  who: string;
  runas: string;
  tags: string[];
  commands: string[];
  file: string;
}

function sudoersFiles(ctx: CmdCtx): string[] {
  const files = ["/etc/sudoers"];
  const main = ctx.rt.vfs.isFile("/etc/sudoers") ? ctx.rt.vfs.read("/etc/sudoers") : "";
  for (const m of main.matchAll(/^[@#]includedir\s+(\S+)/gm)) {
    const dir = m[1];
    if (!ctx.rt.vfs.isDir(dir)) continue;
    for (const f of ctx.rt.vfs.list(dir)) if (!f.includes(".") && !f.endsWith("~") && ctx.rt.vfs.isFile(`${dir}/${f}`)) files.push(`${dir}/${f}`);
  }
  for (const m of main.matchAll(/^[@#]include\s+(\S+)/gm)) if (ctx.rt.vfs.isFile(m[1])) files.push(m[1]);
  return files;
}

function sudoLines(text: string): { line: string; n: number }[] {
  const out: { line: string; n: number }[] = [];
  const raw = text.split("\n");
  for (let i = 0; i < raw.length; i++) {
    let l = raw[i];
    const n = i + 1;
    while (l.endsWith("\\") && i + 1 < raw.length) l = l.slice(0, -1) + " " + raw[++i].trim();
    const t = l.trim();
    if (!t || (t.startsWith("#") && !/^#include/.test(t))) continue;
    out.push({ line: t, n });
  }
  return out;
}

const SPEC_RE = /^(%?[\w.@:%+-]+(?:\s*,\s*%?[\w.@:%+-]+)*)\s+([\w.,!-]+)\s*=\s*(?:\(([^)]*)\)\s*)?((?:(?:NO)?(?:PASSWD|EXEC|SETENV|LOG_INPUT|LOG_OUTPUT):\s*)*)(.+)$/;

function checkSudoLine(line: string): boolean {
  if (/^Defaults([:@!>][^\s]+)?\s+\S/.test(line)) return true;
  if (/^(User|Runas|Host|Cmnd)_Alias\s+[A-Z][A-Z0-9_]*\s*=\s*\S/.test(line)) return true;
  if (/^[@#]include(dir)?\s+\S+$/.test(line)) return true;
  const m = line.match(SPEC_RE);
  if (!m) return false;
  return m[5].split(",").map((c) => c.trim()).every((c) => /^!?(\/\S+.*|ALL|[A-Z][A-Z0-9_]*|sudoedit\s+\S+)$/.test(c));
}

function parseSudoers(ctx: CmdCtx): { rules: SudoRule[]; aliases: Record<string, string[]> } {
  const rules: SudoRule[] = [];
  const aliases: Record<string, string[]> = {};
  for (const file of sudoersFiles(ctx)) {
    for (const { line } of sudoLines(ctx.rt.vfs.read(file))) {
      const al = line.match(/^(User|Runas|Host|Cmnd)_Alias\s+([A-Z][A-Z0-9_]*)\s*=\s*(.+)$/);
      if (al) {
        aliases[al[2]] = al[3].split(",").map((x) => x.trim());
        continue;
      }
      if (/^(Defaults|[@#]include)/.test(line)) continue;
      const m = line.match(SPEC_RE);
      if (!m) continue;
      for (const who of m[1].split(",").map((x) => x.trim())) rules.push({ who, runas: m[3] ?? "root", tags: (m[4] ?? "").split(":").map((t) => t.trim()).filter(Boolean), commands: m[5].split(",").map((c) => c.trim()), file });
    }
  }
  return { rules, aliases };
}

function rulesFor(ctx: CmdCtx, name: string): SudoRule[] {
  const user = findUser(ctx, name);
  if (!user) return [];
  const groupNames = groupsOf(ctx, user).map((g) => g.name);
  const { rules, aliases } = parseSudoers(ctx);
  const matches = (who: string): boolean => {
    if (who === "ALL") return true;
    if (who.startsWith("%")) return groupNames.includes(who.slice(1));
    if (aliases[who]) return aliases[who].some(matches);
    return who === name;
  };
  return rules.filter((r) => matches(r.who)).map((r) => ({ ...r, commands: r.commands.flatMap((c) => aliases[c] ?? [c]) }));
}

function sudoList(ctx: CmdCtx, name: string): CmdResult {
  if (!findUser(ctx, name)) return fail(`sudo: unknown user ${name}`);
  const bad = sudoersPermissionError(ctx);
  if (bad) return fail(bad);
  const rules = rulesFor(ctx, name);
  const host = ctx.rt.state.hostname;
  if (!rules.length) return ok(`User ${name} is not allowed to run sudo on ${host}.\n`);
  const defaults = `Matching Defaults entries for ${name} on ${host}:\n    env_reset, mail_badpass, secure_path=/usr/local/sbin\\:/usr/local/bin\\:/usr/sbin\\:/usr/bin\\:/sbin\\:/bin\\:/snap/bin, use_pty\n\n`;
  return ok(defaults + `User ${name} may run the following commands on ${host}:\n` + rules.map((r) => `    (${r.runas.replace(/\s*:\s*/, " : ")}) ${r.tags.map((t) => t + ": ").join("")}${r.commands.join(", ")}`).join("\n") + "\n");
}

function sudoersPermissionError(ctx: CmdCtx): string | undefined {
  for (const f of sudoersFiles(ctx)) {
    const st = ctx.rt.vfs.stat(f)!;
    const mode = parseInt(st.mode, 8);
    if (mode & 0o002) return `sudo: ${f} is world writable\nsudo: no valid sudoers sources found, quitting\nsudo: error initializing audit plugin sudoers_audit`;
    if (!st.owner.startsWith("root:")) return `sudo: ${f} is owned by uid ${st.owner.split(":")[0] === "candidate" ? 1000 : 1001}, should be 0\nsudo: no valid sudoers sources found, quitting\nsudo: error initializing audit plugin sudoers_audit`;
  }
  for (const f of sudoersFiles(ctx)) {
    const bad = sudoLines(ctx.rt.vfs.read(f)).find((l) => !checkSudoLine(l.line));
    if (bad) return `${f}:${bad.n}:1: syntax error\n${bad.line}\n^\nsudo: no valid sudoers sources found, quitting\nsudo: error initializing audit plugin sudoers_audit`;
  }
  return undefined;
}

function sudoAs(ctx: CmdCtx, name: string, cmd: string): CmdResult {
  const rules = rulesFor(ctx, name);
  const bin = cmd.split(/\s+/)[0];
  const allowed = rules.find((r) => r.commands.some((c) => c === "ALL" || c === bin || cmd === c || (c.endsWith("*") && cmd.startsWith(c.slice(0, -1)))) && !r.commands.some((c) => c === `!${bin}` || c === `!${cmd}`));
  if (!allowed) return fail(`Sorry, user ${name} is not allowed to execute '${cmd}' as root on ${ctx.rt.state.hostname}.`);
  if (!allowed.tags.includes("NOPASSWD")) return fail("sudo: a terminal is required to read the password; either use the -S option to read from standard input or configure an askpass helper\nsudo: a password is required");
  const res = ctx.run(cmd);
  return { stdout: res.output, code: res.code };
}

const sudo: Command = (ctx) => {
  const args = ctx.argv.slice(1);
  if (args[0] === "-l" || args[0] === "--list" || (args.includes("-l") && args.includes("-U"))) {
    const uIdx = args.indexOf("-U");
    return sudoList(ctx, uIdx >= 0 ? args[uIdx + 1] ?? "" : "root");
  }
  const bad = sudoersPermissionError(ctx);
  if (bad) return fail(bad);
  if (args[0] === "-u" && args[1]) {
    const res = ctx.run(args.slice(2).map((x) => (/[\s'"$|&;<>]/.test(x) ? `'${x.replace(/'/g, "'\\''")}'` : x)).join(" "));
    return { stdout: res.output, code: res.code };
  }
  const rest = args.filter((x, i) => !(i === 0 && (x === "-i" || x === "-s" || x === "su" || x === "-n" || x === "-E")));
  if (!rest.length) return ok();
  const res = ctx.run(rest.map((x) => (/[\s'"$|&;<>]/.test(x) ? `'${x.replace(/'/g, "'\\''")}'` : x)).join(" "));
  return { stdout: res.output, code: res.code };
};

const visudo: Command = (ctx) => {
  const a = parseArgs(ctx.argv.slice(1), { bool: ["c", "q", "s", "check", "quiet", "strict"], string: ["f", "file"], alias: { check: "c", quiet: "q", file: "f", strict: "s" } });
  if (!a.flags.c) return fail("visudo: interactive editing is not available in the simulator. Edit the file with vi and validate it with: visudo -c" + (a.flags.f ? ` -f ${a.flags.f}` : ""));
  const files = a.flags.f ? [abs(ctx, String(a.flags.f))] : sudoersFiles(ctx);
  let out = "";
  let err = "";
  for (const f of files) {
    if (!ctx.rt.vfs.isFile(f)) {
      err += `visudo: unable to open ${f}: No such file or directory\n`;
      continue;
    }
    const bad = sudoLines(ctx.rt.vfs.read(f)).find((l) => !checkSudoLine(l.line));
    if (bad) {
      err += `${f}:${bad.n}:1: syntax error\n${bad.line}\n^\n`;
      continue;
    }
    const st = ctx.rt.vfs.stat(f)!;
    if (!a.flags.f && st.mode !== "440") {
      err += `${f}: bad permissions, should be mode 0440\n`;
      continue;
    }
    if (!a.flags.f && !st.owner.startsWith("root:")) {
      err += `${f}: wrong owner (uid, gid) should be (0, 0)\n`;
      continue;
    }
    if (!a.flags.q) out += `${f}: parsed OK\n`;
  }
  return { stdout: out, stderr: err, code: err ? 1 : 0 };
};

// ---------------------------------------------------------------------------
// sshd / ssh
// ---------------------------------------------------------------------------

const sshd: Command = (ctx) => {
  const a = parseArgs(ctx.argv.slice(1), { bool: ["T", "t", "D", "d"], string: ["f", "C"] });
  const cfg = readSshdConfig(ctx.rt.vfs, a.flags.f ? abs(ctx, String(a.flags.f)) : undefined);
  if (cfg.errors.length) {
    const file = cfg.errors[0].split(/[: ]/)[0];
    return { stderr: cfg.errors.join("\n") + `\n${file}: terminating, ${cfg.errors.length} bad configuration options\n`, code: 255 };
  }
  if (a.flags.T) return ok(renderSshdT(cfg));
  if (a.flags.t) return ok();
  return fail("sshd re-exec requires execution with an absolute path; manage the daemon with: systemctl restart ssh");
};

const LOCAL_HOSTS = new Set(["localhost", "127.0.0.1", "controlplane", NODE_IP, "::1"]);

const ssh: Command = (ctx) => {
  const a = parseArgs(ctx.argv.slice(1), { bool: ["v", "q", "T", "t", "N", "4", "6", "A"], string: ["o", "p", "i", "l"] });
  const target = a.positional[0];
  if (!target) return fail("usage: ssh [-46AaCfGgKkMNnqsTtVvXxYy] [-B bind_interface]\n           [-b bind_address] [-c cipher_spec] [-D [bind_address:]port]\n           [-i identity_file] [-l login_name] [-o option] [-p port] destination [command [argument ...]]", 255);
  const [userPart, hostPart] = target.includes("@") ? target.split("@") : [String(a.flags.l ?? "root"), target];
  if (!LOCAL_HOSTS.has(hostPart)) return ok(`\x1b[33mnote:\x1b[0m '${ctx.argv.slice(1).join(" ")}' - in this simulator all node-level tasks run directly on controlplane. You are already root on the node you need.\n`);
  const port = Number(a.flags.p ?? 22);
  const svc = ctx.rt.state.services.ssh;
  if (!svc?.active || (svc.port ?? 22) !== port) return fail(`ssh: connect to host ${hostPart} port ${port}: Connection refused`, 255);
  const loaded = svc.loaded ?? {};
  const opts = Object.fromEntries((a.multi.o ?? []).map((o) => o.split("=")).map(([k, v]) => [k.toLowerCase(), v ?? ""]));
  const methods = [loaded.pubkeyauthentication !== "no" ? "publickey" : "", loaded.passwordauthentication !== "no" ? "password" : "", loaded.kbdinteractiveauthentication === "yes" ? "keyboard-interactive" : ""].filter(Boolean);
  const preferred = (opts.preferredauthentications ?? "").split(",").filter(Boolean);
  if (preferred.length && !preferred.some((m) => methods.includes(m))) return fail(`${userPart}@${hostPart}: Permission denied (${methods.join(",")}).`, 255);
  if (opts.batchmode === "yes" || preferred.length) return fail(`${userPart}@${hostPart}: Permission denied (${methods.join(",")}).`, 255);
  return fail(`${methods.includes("password") ? `${userPart}@${hostPart}'s password: \nPermission denied, please try again.\n` : ""}${userPart}@${hostPart}: Permission denied (${methods.join(",")}).`, 255);
};

// ---------------------------------------------------------------------------
// reboot
// ---------------------------------------------------------------------------

const reboot: Command = (ctx) => {
  if (ctx.argv[0] === "shutdown" && !ctx.argv.includes("-r")) return fail("shutdown: powering off the lab node is disabled. Use 'reboot' to simulate a restart.");
  ctx.rt.reboot();
  return ok(`\x1b[33mnote:\x1b[0m the node rebooted. Kernel parameters, modules, AppArmor profiles and enabled services were reloaded from disk; anything changed only at runtime is gone.\n`);
};

export const HOST_COMMANDS: Record<string, Command> = {
  sysctl,
  lsmod,
  modprobe,
  rmmod,
  insmod,
  modinfo,
  ufw,
  useradd,
  adduser,
  userdel,
  deluser,
  usermod,
  groupadd,
  groupdel,
  gpasswd,
  passwd,
  chpasswd,
  chage,
  getent,
  id,
  groups,
  su,
  sudo,
  visudo,
  sshd,
  "/usr/sbin/sshd": sshd,
  ssh,
  reboot,
  shutdown: reboot,
  capsh,
};
