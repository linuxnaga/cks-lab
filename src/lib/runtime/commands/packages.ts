/** Host package management: apt, apt-get, apt-cache, apt-mark and dpkg. */
import type { Command, CmdCtx, CmdResult } from "../shell";
import { CATALOG, compareDebVersions, defaultPackages, type InstalledPackage } from "../packages";
import { fail, ok, parseArgs } from "./util";

const READING = "Reading package lists... Done\nBuilding dependency tree... Done\nReading state information... Done\n";

function db(ctx: CmdCtx): Record<string, InstalledPackage> {
  return (ctx.rt.state.packages ??= defaultPackages());
}

function latest(name: string): string | undefined {
  const v = CATALOG[name]?.versions;
  return v?.[v.length - 1];
}

function update(): CmdResult {
  return ok(
    "Hit:1 http://archive.ubuntu.com/ubuntu jammy InRelease\nHit:2 http://archive.ubuntu.com/ubuntu jammy-updates InRelease\nHit:3 http://security.ubuntu.com/ubuntu jammy-security InRelease\nHit:4 https://prod-cdn.packages.k8s.io/repositories/isv:/kubernetes:/core:/stable:/v1.31/deb  InRelease\nHit:5 https://download.falco.org/packages/deb stable InRelease\n" +
      READING +
      "All packages are up to date.\n",
  );
}

function install(ctx: CmdCtx, specs: string[], flags: Record<string, string | boolean>): CmdResult {
  if (!specs.length) return ok(READING + "0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n");
  const pkgs = db(ctx);
  const plan: { name: string; from?: string; to: string }[] = [];
  for (const spec of specs) {
    const [name, wanted] = spec.split("=");
    const entry = CATALOG[name];
    if (!entry) return { stdout: READING, stderr: `E: Unable to locate package ${name}\n`, code: 100 };
    const to = wanted ?? latest(name)!;
    if (!entry.versions.includes(to)) return { stdout: READING, stderr: `E: Version '${to}' for '${name}' was not found\n`, code: 100 };
    const from = pkgs[name]?.version;
    if (from !== to) plan.push({ name, from, to });
  }
  let out = READING;
  if (!plan.length) return ok(out + specs.map((s) => `${s.split("=")[0]} is already the newest version (${pkgs[s.split("=")[0]].version}).\n`).join("") + "0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n");
  const held = plan.filter((p) => pkgs[p.name]?.held);
  const downgraded = plan.filter((p) => p.from && compareDebVersions(p.to, p.from) < 0);
  const upgraded = plan.filter((p) => p.from && compareDebVersions(p.to, p.from) > 0);
  const fresh = plan.filter((p) => !p.from);
  if (held.length) out += `The following held packages will be changed:\n  ${held.map((p) => p.name).join(" ")}\n`;
  if (upgraded.length) out += `The following packages will be upgraded:\n  ${upgraded.map((p) => p.name).join(" ")}\n`;
  if (downgraded.length) out += `The following packages will be DOWNGRADED:\n  ${downgraded.map((p) => p.name).join(" ")}\n`;
  if (fresh.length) out += `The following NEW packages will be installed:\n  ${fresh.map((p) => p.name).join(" ")}\n`;
  out += `${upgraded.length} upgraded, ${fresh.length} newly installed, ${downgraded.length} downgraded, 0 to remove and 0 not upgraded.\n`;
  if (held.length && !flags["allow-change-held-packages"]) {
    return { stdout: out, stderr: "E: Held packages were changed and -y was used without --allow-change-held-packages.\n", code: 100 };
  }
  if (downgraded.length && !flags["allow-downgrades"]) return { stdout: out, stderr: "E: Packages were downgraded and -y was used without --allow-downgrades.\n", code: 100 };
  if (!flags.y && !flags.yes && !flags["assume-yes"]) return { stdout: out + "Do you want to continue? [Y/n] Abort.\n", code: 1 };
  for (const p of plan) {
    ctx.rt.installPackageFiles(p.name, p.to);
    out += `Get:${plan.indexOf(p) + 1} ${CATALOG[p.name].repo.split("  ")[0]} ${p.name} ${p.to} [10.2 MB]\n`;
  }
  for (const p of plan) out += `${p.from ? `Preparing to unpack .../${p.name}_${p.to}_amd64.deb ...\nUnpacking ${p.name} (${p.to}) over (${p.from}) ...` : `Selecting previously unselected package ${p.name}.\nUnpacking ${p.name} (${p.to}) ...`}\nSetting up ${p.name} (${p.to}) ...\n`;
  return ok(out);
}

function remove(ctx: CmdCtx, names: string[], flags: Record<string, string | boolean>, purge: boolean): CmdResult {
  const pkgs = db(ctx);
  const missing = names.filter((n) => !pkgs[n]);
  const present = names.filter((n) => pkgs[n]);
  let out = READING;
  for (const n of missing) {
    const entry = CATALOG[n];
    if (!entry) continue;
    const leftovers = [...Object.keys(entry.configFiles ?? {}), ...(entry.configDirs ?? [])].filter((f) => ctx.rt.vfs.exists(f));
    if (purge && leftovers.length) {
      for (const f of leftovers) if (ctx.rt.vfs.exists(f)) ctx.rt.vfs.remove(f, true);
      out += `The following packages will be REMOVED:\n  ${n}*\nPurging configuration files for ${n} (${entry.versions[entry.versions.length - 1]}) ...\n`;
    } else out += `Package '${n}' is not installed, so not removed\n`;
  }
  const unknown = missing.find((n) => !CATALOG[n]);
  if (unknown) return { stdout: READING, stderr: `E: Unable to locate package ${unknown}\n`, code: 100 };
  if (!present.length) return ok(out + "0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n");
  const held = present.filter((n) => pkgs[n].held);
  out += `The following packages will be REMOVED:\n  ${present.map((n) => n + (purge ? "*" : "")).join(" ")}\n0 upgraded, 0 newly installed, ${present.length} to remove and 0 not upgraded.\n`;
  if (held.length && !flags["allow-change-held-packages"]) return { stdout: out, stderr: "E: Held packages were changed and -y was used without --allow-change-held-packages.\n", code: 100 };
  if (!flags.y && !flags.yes && !flags["assume-yes"]) return { stdout: out + "Do you want to continue? [Y/n] Abort.\n", code: 1 };
  for (const n of present) {
    const v = pkgs[n].version;
    ctx.rt.removePackage(n, purge);
    out += `Removing ${n} (${v}) ...\n${purge ? `Purging configuration files for ${n} (${v}) ...\n` : ""}`;
  }
  return ok(out);
}

function listInstalled(ctx: CmdCtx, pattern?: string): CmdResult {
  const re = pattern ? new RegExp("^" + pattern.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*").replace(/\?/g, ".") + "$") : null;
  const rows = Object.entries(db(ctx))
    .filter(([n]) => !re || re.test(n))
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([n, p]) => `${n}/${CATALOG[n]?.repo.includes("k8s") ? "unknown" : "jammy-updates"},now ${p.version} amd64 [installed${p.held ? ",upgradable to: " + latest(n) : ""}]`.replace(/,upgradable to: (.+)\]$/, (_m, v) => (v === p.version ? "]" : `,upgradable to: ${v}]`)));
  return ok("Listing... Done\n" + rows.join("\n") + (rows.length ? "\n" : ""));
}

const aptGet: Command = (ctx) => {
  const a = parseArgs(ctx.argv.slice(1), { bool: ["y", "yes", "assume-yes", "q", "qq", "allow-change-held-packages", "allow-downgrades", "installed", "upgradable", "purge", "no-install-recommends"], string: ["o"] });
  const [sub, ...rest] = a.positional;
  switch (sub) {
    case "update":
      return update();
    case "install":
      return install(ctx, rest, a.flags);
    case "upgrade": {
      const pkgs = db(ctx);
      const kept = Object.keys(pkgs).filter((n) => pkgs[n].held && latest(n) !== pkgs[n].version);
      const up = Object.keys(pkgs).filter((n) => !pkgs[n].held && latest(n) && latest(n) !== pkgs[n].version);
      const res = up.length ? install(ctx, up, a.flags) : ok(READING + "Calculating upgrade... Done\n");
      return { ...res, stdout: (res.stdout ?? "") + (kept.length ? `The following packages have been kept back:\n  ${kept.join(" ")}\n` : "") + (up.length ? "" : "0 upgraded, 0 newly installed, 0 to remove and " + kept.length + " not upgraded.\n") };
    }
    case "remove":
    case "purge":
    case "autoremove":
      if (sub === "autoremove") return ok(READING + "0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n");
      return remove(ctx, rest, a.flags, sub === "purge" || !!a.flags.purge);
    case "list":
      return listInstalled(ctx, rest[0]);
    case "show": {
      const n = rest[0];
      const entry = n ? CATALOG[n] : undefined;
      if (!entry) return fail(`E: No packages found`, 100);
      const v = db(ctx)[n]?.version ?? latest(n);
      return ok(`Package: ${n}\nVersion: ${v}\nPriority: optional\nInstalled-Size: 51.2 MB\nAPT-Sources: ${entry.repo}\nDescription: ${entry.description}\n`);
    }
    case undefined:
      return fail("apt 2.4.13 (amd64)\nUsage: apt [options] command\n\nMost used commands:\n  list - list packages based on package names\n  install - install packages\n  remove - remove packages\n  update - update list of available packages\n  upgrade - upgrade the system by installing/upgrading packages\n", 1);
    default:
      return fail(`E: Invalid operation ${sub}`, 100);
  }
};

const aptCache: Command = (ctx) => {
  const [sub, ...names] = ctx.argv.slice(1).filter((x) => !x.startsWith("-"));
  if (sub === "madison") {
    let out = "";
    for (const n of names) for (const v of [...(CATALOG[n]?.versions ?? [])].reverse()) out += `${n.padStart(10)} | ${v.padEnd(10)} | ${CATALOG[n].repo}\n`;
    return names.some((n) => !CATALOG[n]) ? { stdout: out, stderr: `N: Unable to locate package ${names.find((n) => !CATALOG[n])}\n`, code: 0 } : ok(out);
  }
  if (sub === "policy") {
    let out = "";
    for (const n of names) {
      const entry = CATALOG[n];
      if (!entry) continue;
      const cur = db(ctx)[n]?.version;
      out += `${n}:\n  Installed: ${cur ?? "(none)"}\n  Candidate: ${latest(n)}\n  Version table:\n`;
      for (const v of [...entry.versions].reverse()) out += ` ${v === cur ? "***" : "   "} ${v} 500\n        500 ${entry.repo.split("  ")[0]}\n`;
    }
    return ok(out);
  }
  if (sub === "show") return aptGet({ ...ctx, argv: ["apt-get", "show", ...names] });
  return fail(`E: Invalid operation ${sub ?? ""}`, 100);
};

const aptMark: Command = (ctx) => {
  const [sub, ...names] = ctx.argv.slice(1).filter((x) => !x.startsWith("-"));
  const pkgs = db(ctx);
  if (sub === "showhold") return ok(Object.keys(pkgs).filter((n) => pkgs[n].held).sort().map((n) => n + "\n").join(""));
  if (sub !== "hold" && sub !== "unhold") return fail(`E: Invalid operation ${sub ?? ""}`, 100);
  if (!names.length) return fail("E: No packages found", 100);
  let out = "";
  for (const n of names) {
    if (!pkgs[n]) return { stdout: out, stderr: `E: Unable to locate package ${n}\n`, code: 100 };
    const was = !!pkgs[n].held;
    pkgs[n].held = sub === "hold";
    out += sub === "hold" ? (was ? `${n} was already set on hold.\n` : `${n} set on hold.\n`) : was ? `Canceled hold on ${n}.\n` : `${n} was already not on hold.\n`;
  }
  return ok(out);
};

const dpkg: Command = (ctx) => {
  const args = ctx.argv.slice(1);
  const pkgs = db(ctx);
  if (args[0] === "-l" || args[0] === "--list") {
    const pattern = args[1];
    const re = pattern ? new RegExp("^" + pattern.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*") + "$") : null;
    const leftover = (n: string) => !pkgs[n] && [...Object.keys(CATALOG[n]?.configFiles ?? {}), ...(CATALOG[n]?.configDirs ?? [])].some((f) => ctx.rt.vfs.exists(f));
    const names = [...Object.keys(pkgs), ...Object.keys(CATALOG).filter(leftover)].filter((n) => !re || re.test(n)).sort();
    if (pattern && !names.length) return fail(`dpkg-query: no packages found matching ${pattern}`);
    const head = "Desired=Unknown/Install/Remove/Purge/Hold\n| Status=Not/Inst/Conf-files/Unpacked/halF-conf/Half-inst/trig-aWait/Trig-pend\n|/ Err?=(none)/Reinst-required (Status,Err: uppercase=bad)\n||/ Name                 Version                      Architecture Description\n+++-====================-============================-============-================================\n";
    return ok(head + names.map((n) => `${!pkgs[n] ? "rc" : pkgs[n].held ? "hi" : "ii"}  ${n.padEnd(20)} ${(pkgs[n]?.version ?? CATALOG[n].versions[CATALOG[n].versions.length - 1]).padEnd(28)} amd64        ${CATALOG[n]?.description ?? ""}`).join("\n") + "\n");
  }
  if (args[0] === "-s" || args[0] === "--status") {
    const n = args[1];
    if (!n || !pkgs[n]) return fail(`dpkg-query: package '${n ?? ""}' is not installed and no information is available`);
    return ok(`Package: ${n}\nStatus: ${pkgs[n].held ? "hold" : "install"} ok installed\nVersion: ${pkgs[n].version}\nDescription: ${CATALOG[n]?.description ?? ""}\n`);
  }
  if (args[0] === "-L") {
    const n = args[1];
    if (!n || !pkgs[n]) return fail(`dpkg-query: package '${n ?? ""}' is not installed`);
    return ok(Object.keys(CATALOG[n]?.binaries ?? {}).join("\n") + "\n");
  }
  if (args[0] === "-S") {
    const path = args[1] ?? "";
    const owner = Object.keys(pkgs).find((n) => Object.keys(CATALOG[n]?.binaries ?? {}).includes(path));
    return owner ? ok(`${owner}: ${path}\n`) : fail(`dpkg-query: no path found matching pattern ${path}`);
  }
  return fail("dpkg: need an action option\nType dpkg --help for help about installing and deinstalling packages [*];\nUse 'apt' or 'aptitude' for user-friendly package management;", 2);
};

export const PACKAGE_COMMANDS: Record<string, Command> = {
  apt: aptGet,
  "apt-get": aptGet,
  "apt-cache": aptCache,
  "apt-mark": aptMark,
  dpkg,
  "dpkg-query": dpkg,
};
