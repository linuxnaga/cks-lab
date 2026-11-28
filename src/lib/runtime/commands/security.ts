/** trivy, falco, AppArmor tools and openssl. */
import YAML from "yaml";
import type { Command, CmdCtx } from "../shell";
import { abs, fail, ok, parseArgs, C } from "./util";
import { lookupImage, normalizeImage, type Severity } from "../images";
import { decodePem, encodePem, formatSubject, makeCert, makeKey, modulusFor, sha256, subjectCN, toBase64 } from "../crypto";
import { shortHash } from "../k8s";
import { evaluate, loadRuleset } from "../falco";
import { parseApparmorProfile } from "../apparmor";
import { dockerfileMisconfigs, imageSbom, isDockerfile, sbomImage, secretFindings } from "./supply-chain";

export { parseApparmorProfile };

// ---------------------------------------------------------------------------
// trivy
// ---------------------------------------------------------------------------

const TRIVY_NOW = "2026-01-15T09:00:00Z";
const SEV_ORDER: Severity[] = ["UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"];

function boxTable(headers: string[], rows: string[][]): string {
  const widths = headers.map((h, i) => Math.max(h.length, ...rows.map((r) => r[i].length)));
  const line = (l: string, m: string, r: string) => l + widths.map((w) => "─".repeat(w + 2)).join(m) + r;
  const fmt = (cells: string[]) => "│" + cells.map((c, i) => ` ${c.padEnd(widths[i])} `).join("│") + "│";
  return [line("┌", "┬", "┐"), fmt(headers), line("├", "┼", "┤"), ...rows.map(fmt), line("└", "┴", "┘")].join("\n") + "\n";
}

interface Misconfig {
  id: string;
  severity: Severity;
  title: string;
}

export function manifestMisconfigs(text: string): Misconfig[] {
  const out: Misconfig[] = [];
  let docs: unknown[];
  try {
    docs = YAML.parseAllDocuments(text).map((d) => d.toJSON());
  } catch {
    return out;
  }
  for (const d of docs) {
    if (!d || typeof d !== "object") continue;
    const o = d as Record<string, unknown>;
    const spec = (o.kind === "Pod" ? o.spec : ((o.spec as Record<string, unknown> | undefined)?.template as Record<string, unknown> | undefined)?.spec) as Record<string, unknown> | undefined;
    if (!spec) continue;
    const psc = (spec.securityContext ?? {}) as Record<string, unknown>;
    for (const c of ((spec.containers as Record<string, unknown>[]) ?? [])) {
      const sc = (c.securityContext ?? {}) as Record<string, unknown>;
      const name = String(c.name);
      if (sc.privileged === true) out.push({ id: "KSV017", severity: "HIGH", title: `Container '${name}' should set 'securityContext.privileged' to false` });
      if (sc.allowPrivilegeEscalation !== false) out.push({ id: "KSV001", severity: "MEDIUM", title: `Container '${name}' should set 'securityContext.allowPrivilegeEscalation' to false` });
      if (!(((sc.capabilities as Record<string, unknown> | undefined)?.drop as string[] | undefined) ?? []).includes("ALL")) out.push({ id: "KSV003", severity: "LOW", title: `Container '${name}' should add 'ALL' to 'securityContext.capabilities.drop'` });
      if ((sc.runAsNonRoot ?? psc.runAsNonRoot) !== true) out.push({ id: "KSV012", severity: "MEDIUM", title: `Container '${name}' should set 'securityContext.runAsNonRoot' to true` });
      if (sc.readOnlyRootFilesystem !== true) out.push({ id: "KSV014", severity: "HIGH", title: `Container '${name}' should set 'securityContext.readOnlyRootFilesystem' to true` });
      if (!(c.resources as Record<string, unknown> | undefined)?.limits) out.push({ id: "KSV011", severity: "LOW", title: `Container '${name}' should set 'resources.limits.cpu'` });
      if (String(c.image ?? "").endsWith(":latest") || !String(c.image ?? "").includes(":")) out.push({ id: "KSV013", severity: "MEDIUM", title: `Container '${name}' should specify an image tag` });
    }
    if (spec.hostNetwork) out.push({ id: "KSV009", severity: "HIGH", title: "Pod should not set 'spec.hostNetwork' to true" });
    if (spec.hostPID) out.push({ id: "KSV010", severity: "HIGH", title: "Pod should not set 'spec.hostPID' to true" });
    if (((spec.volumes as Record<string, unknown>[]) ?? []).some((v) => v.hostPath)) out.push({ id: "KSV023", severity: "MEDIUM", title: "Pod should not mount hostPath volumes" });
  }
  return out;
}

export const trivy: Command = (ctx) => {
  const [mode, ...rest] = ctx.argv.slice(1);
  if (!mode || mode === "--help" || mode === "-h") return ok("Usage:\n  trivy [global flags] command [flags] target\n\nScanning Commands\n  config      Scan config files for misconfigurations\n  filesystem  Scan local filesystem\n  image       Scan a container image\n");
  if (mode === "--version" || mode === "-v" || mode === "version") return ok("Version: 0.56.2\nVulnerability DB:\n  Version: 2\n  UpdatedAt: 2026-01-15 06:12:44 +0000 UTC\n");
  const a = parseArgs(rest, { bool: ["q", "quiet", "ignore-unfixed", "no-progress", "list-all-pkgs", "skip-db-update", "offline-scan"], string: ["severity", "s", "format", "f", "exit-code", "o", "output", "scanners", "input", "timeout", "cache-dir", "ignorefile", "include-namespaces", "exclude-namespaces", "report", "include-kinds"] });
  const sevs = String(a.flags.severity ?? a.flags.s ?? "UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL").toUpperCase().split(",") as Severity[];
  const format = String(a.flags.format ?? a.flags.f ?? "table");
  const exitCode = Number(a.flags["exit-code"] ?? 0);
  const outFile = (a.flags.o ?? a.flags.output) as string | undefined;
  const quiet = !!(a.flags.q || a.flags.quiet);
  const banner = quiet ? "" : `${C.dim("2026-01-15T09:00:00Z")}\t${C.blue("INFO")}\t${mode === "config" || mode === "conf" ? "[misconfig] Misconfiguration scanning is enabled" : "[vuln] Vulnerability scanning is enabled"}\n${mode === "image" || mode === "i" ? `${C.dim("2026-01-15T09:00:00Z")}\t${C.blue("INFO")}\t[secret] Secret scanning is enabled\n` : ""}`;
  const write = (text: string, code = 0) => {
    if (outFile) {
      ctx.rt.vfs.write(abs(ctx, outFile), text.replace(/\x1b\[[0-9;]*m/g, ""));
      return { stdout: "", stderr: banner, code };
    }
    return { stdout: text, stderr: banner, code };
  };
  const ignorePath = abs(ctx, String(a.flags.ignorefile ?? ".trivyignore"));
  const ignored = new Set<string>();
  if (ctx.rt.vfs.isFile(ignorePath)) {
    for (const raw of ctx.rt.vfs.read(ignorePath).split("\n")) {
      const line = raw.replace(/#.*$/, "").trim();
      if (!line) continue;
      const [id, ...opts] = line.split(/\s+/);
      const exp = opts.find((o) => o.startsWith("exp:"))?.slice(4);
      if (exp && Date.parse(exp) <= Date.parse(TRIVY_NOW)) continue;
      ignored.add(id);
    }
  } else if (a.flags.ignorefile) return fail(`${C.red("FATAL")}\tFatal error\tfilter error: unable to read the ignore file: open ${a.flags.ignorefile}: no such file or directory`);
  const scanImage = (ref: string, targetName?: string) => {
    const info = lookupImage(ref)!;
    if (!info) return fail(`${C.red("FATAL")}\tFatal error\tinit error: unable to initialize a scanner: unable to find the specified image "${ref}" in ["docker" "containerd" "podman" "remote"]: 4 errors occurred:\n\t* remote error: GET https://index.docker.io/v2/${normalizeImage(ref).split(":")[0]}/manifests/${normalizeImage(ref).split(":")[1]}: MANIFEST_UNKNOWN: manifest unknown`);
    let vulns = info.vulns.filter((v) => sevs.includes(v.severity));
    if (a.flags["ignore-unfixed"]) vulns = vulns.filter((v) => v.fixed);
    vulns = vulns.filter((v) => !ignored.has(v.id));
    const imageScanners = String(a.flags.scanners ?? (targetName ? "vuln" : "vuln,secret")).split(",");
    if (!imageScanners.includes("vuln")) vulns = [];
    const secrets = imageScanners.includes("secret") ? (info.secrets ?? []).map((f) => ({ ...f, found: secretFindings(f.content).filter((x) => sevs.includes(x.severity)) })).filter((f) => f.found.length) : [];
    const counts = Object.fromEntries(SEV_ORDER.map((s) => [s, vulns.filter((v) => v.severity === s).length])) as Record<Severity, number>;
    const code = (vulns.length || secrets.length) && exitCode ? exitCode : 0;
    if (format === "json") {
      return write(JSON.stringify({ SchemaVersion: 2, ArtifactName: ref, ArtifactType: "container_image", Metadata: { OS: { Family: info.os.split(" ")[0], Name: info.os.split(" ")[1] ?? "" }, RepoDigests: [`${normalizeImage(ref).split(":")[0]}@${info.digest}`] }, Results: [...(imageScanners.includes("vuln") ? [{ Target: `${ref} (${info.os})`, Class: "os-pkgs", Vulnerabilities: vulns.map((v) => ({ VulnerabilityID: v.id, PkgName: v.pkg, InstalledVersion: v.installed, FixedVersion: v.fixed, Severity: v.severity, Title: v.title })) }] : []), ...secrets.map((f) => ({ Target: f.path, Class: "secret", Secrets: f.found.map((x) => ({ RuleID: x.id, Category: x.title.split(" ")[0], Severity: x.severity, Title: x.title, StartLine: x.line, EndLine: x.line, Match: x.match, Layer: { CreatedBy: f.layer } })) }))] }, null, 2) + "\n", code);
    }
    const secretText = secrets
      .map((f) => {
        const head = `${f.path} (secrets)`;
        return `\n${head}\n${"=".repeat(head.length)}\nTotal: ${f.found.length} (${SEV_ORDER.filter((x) => sevs.includes(x)).map((x) => `${x}: ${f.found.filter((y) => y.severity === x).length}`).join(", ")})\n\n` + f.found.map((x) => `${x.severity}: ${x.title} (${x.id})\n${"═".repeat(60)}\n${x.title}\n${"─".repeat(60)}\n ${f.path}:${x.line} (added by '${f.layer}')\n${"─".repeat(60)}\n ${x.line} [ ${x.match}\n${"─".repeat(60)}\n\n`).join("");
      })
      .join("");
    if (!imageScanners.includes("vuln")) return write(secretText || "\n", code);
    const target = `${targetName ?? ref} (${info.os})`;
    let text = `\n${target}\n${"=".repeat(target.length)}\nTotal: ${vulns.length} (${sevs.filter((s) => SEV_ORDER.includes(s)).sort((x, y) => SEV_ORDER.indexOf(x) - SEV_ORDER.indexOf(y)).map((s) => `${s}: ${counts[s]}`).join(", ")})\n\n`;
    if (vulns.length) {
      const sorted = [...vulns].sort((x, y) => x.pkg.localeCompare(y.pkg) || SEV_ORDER.indexOf(y.severity) - SEV_ORDER.indexOf(x.severity));
      text += boxTable(["Library", "Vulnerability", "Severity", "Status", "Installed Version", "Fixed Version", "Title"], sorted.map((v) => [v.pkg, v.id, v.severity, v.fixed ? "fixed" : "affected", v.installed, v.fixed, v.title.length > 50 ? v.title.slice(0, 47) + "..." : v.title]));
    }
    return write(text + secretText, code);
  };
  if (mode === "k8s" || mode === "kubernetes") {
    const report = String(a.flags.report ?? "summary");
    if (!["summary", "all"].includes(report)) return fail(`${C.red("FATAL")}\tFatal error\tinvalid report type: ${report}`);
    if (!ctx.rt.componentHealth("kube-apiserver").running) return fail(`${C.red("FATAL")}\tFatal error\tfailed getting k8s cluster: Get "https://172.30.1.2:6443/version": dial tcp 172.30.1.2:6443: connect: connection refused`);
    const incl = a.flags["include-namespaces"] ? String(a.flags["include-namespaces"]).split(",") : undefined;
    const excl = String(a.flags["exclude-namespaces"] ?? "").split(",").filter(Boolean);
    const kinds = a.flags["include-kinds"] ? String(a.flags["include-kinds"]).split(",").map((k) => k.toLowerCase()) : undefined;
    const scanners = String(a.flags.scanners ?? "vuln,misconfig").split(",");
    const resources: { ns: string; kind: string; name: string; images: string[]; yaml: string }[] = [];
    for (const kind of ["Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob", "Pod"]) {
      if (kinds && !kinds.includes(kind.toLowerCase())) continue;
      for (const o of ctx.rt.cluster.list(kind, null)) {
        const ns = o.metadata.namespace ?? "default";
        if ((incl && !incl.includes(ns)) || excl.includes(ns)) continue;
        if (kind === "Pod" && (o.metadata.ownerReferences?.length || ns === "kube-system")) continue;
        if (kind === "Job" && o.metadata.ownerReferences?.length) continue;
        const spec = (o as { spec?: Record<string, unknown> }).spec ?? {};
        const podSpec = (kind === "Pod" ? spec : kind === "CronJob" ? ((((spec.jobTemplate as Record<string, unknown>)?.spec as Record<string, unknown>)?.template as Record<string, unknown>)?.spec) : (spec.template as Record<string, unknown>)?.spec) as Record<string, unknown> | undefined;
        const cs = [...(((podSpec?.initContainers as Record<string, unknown>[]) ?? [])), ...(((podSpec?.containers as Record<string, unknown>[]) ?? []))];
        const asPod = { apiVersion: "v1", kind: "Pod", metadata: { name: o.metadata.name }, spec: podSpec ?? {} };
        resources.push({ ns, kind, name: o.metadata.name, images: [...new Set(cs.map((c) => String(c.image ?? "")).filter(Boolean))], yaml: YAML.stringify(asPod) });
      }
    }
    resources.sort((x, y) => x.ns.localeCompare(y.ns) || x.kind.localeCompare(y.kind) || x.name.localeCompare(y.name));
    const vulnsOf = (ref: string) => {
      let v = (lookupImage(ref)?.vulns ?? []).filter((x) => sevs.includes(x.severity));
      if (a.flags["ignore-unfixed"]) v = v.filter((x) => x.fixed);
      return v.filter((x) => !ignored.has(x.id));
    };
    const rows = resources.map((r) => ({
      ...r,
      vulns: scanners.includes("vuln") ? r.images.flatMap((i) => vulnsOf(i).map((v) => ({ ...v, image: i }))) : [],
      misconfigs: scanners.includes("misconfig") ? manifestMisconfigs(r.yaml).filter((m) => sevs.includes(m.severity)) : [],
    }));
    const total = rows.reduce((n, r) => n + r.vulns.length + r.misconfigs.length, 0);
    const code = total && exitCode ? exitCode : 0;
    const cluster = "kubernetes-admin@kubernetes";
    if (format === "json") {
      const doc = { ClusterName: cluster, Resources: rows.map((r) => ({ Namespace: r.ns, Kind: r.kind, Name: r.name, Results: [...r.images.map((i) => ({ Target: `${i} (${lookupImage(i)?.os ?? "unknown"})`, Class: "os-pkgs", Vulnerabilities: r.vulns.filter((v) => v.image === i).map((v) => ({ VulnerabilityID: v.id, PkgName: v.pkg, InstalledVersion: v.installed, FixedVersion: v.fixed, Severity: v.severity, Title: v.title })) })), ...(r.misconfigs.length ? [{ Target: `${r.kind}/${r.name}`, Class: "config", Misconfigurations: r.misconfigs.map((m) => ({ ID: m.id, AVDID: m.id.replace(/^([A-Z]+)(\d+)$/, (_, p: string, n: string) => `AVD-${p}-${n.padStart(4, "0")}`), Severity: m.severity, Title: m.title })) }] : [])] })) };
      return write(JSON.stringify(doc, null, 2) + "\n", code);
    }
    if (report === "all") {
      let text = "";
      for (const r of rows) {
        for (const i of r.images) {
          const v = r.vulns.filter((x) => x.image === i);
          if (!v.length) continue;
          const target = `${r.ns}/${r.kind}/${r.name} (${lookupImage(i)?.os ?? "unknown"})`;
          text += `\n${target}\n${"=".repeat(target.length)}\nImage: ${i}\nTotal: ${v.length} (${SEV_ORDER.filter((x) => sevs.includes(x)).map((x) => `${x}: ${v.filter((y) => y.severity === x).length}`).join(", ")})\n\n`;
          text += boxTable(["Library", "Vulnerability", "Severity", "Status", "Installed Version", "Fixed Version", "Title"], [...v].sort((x, y) => x.pkg.localeCompare(y.pkg)).map((x) => [x.pkg, x.id, x.severity, x.fixed ? "fixed" : "affected", x.installed, x.fixed, x.title.length > 50 ? x.title.slice(0, 47) + "..." : x.title]));
        }
        if (r.misconfigs.length) {
          const target = `${r.ns}/${r.kind}/${r.name} (kubernetes)`;
          text += `\n${target}\n${"=".repeat(target.length)}\nFailures: ${r.misconfigs.length}\n\n` + r.misconfigs.map((m) => `${m.id.replace(/^([A-Z]+)(\d+)$/, (_, p: string, n: string) => `AVD-${p}-${n.padStart(4, "0")}`)} (${m.severity}): ${m.title}\n`).join("");
        }
      }
      return write(text || "\n", code);
    }
    const SEV5: Severity[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"];
    const cnt = (list: { severity: Severity }[]) => SEV5.map((x) => {
      const n = list.filter((y) => y.severity === x).length;
      return n ? String(n) : "";
    });
    const body = rows.map((r) => [r.ns, `${r.kind}/${r.name}`, ...cnt(r.vulns), ...cnt(r.misconfigs)]);
    const w0 = Math.max(9, ...body.map((b) => b[0].length));
    const w1 = Math.max(8, ...body.map((b) => b[1].length));
    const cw = Math.max(1, ...body.flatMap((b) => b.slice(2).map((c) => c.length)));
    const groupW = 5 * (cw + 2) + 4;
    const centre = (t: string, w: number) => {
      const l = Math.floor((w - t.length) / 2);
      return " ".repeat(Math.max(0, l)) + t + " ".repeat(Math.max(0, w - t.length - l));
    };
    const cells = (xs: string[]) => xs.map((c) => ` ${c.padStart(cw)} `).join("│");
    const sub = Array(5).fill("─".repeat(cw + 2)).join("┬");
    const subMid = Array(5).fill("─".repeat(cw + 2)).join("┼");
    const subEnd = Array(5).fill("─".repeat(cw + 2)).join("┴");
    const lines = [
      `┌${"─".repeat(w0 + 2)}┬${"─".repeat(w1 + 2)}┬${"─".repeat(groupW)}┬${"─".repeat(groupW)}┐`,
      `│ ${"Namespace".padEnd(w0)} │ ${centre("Resource", w1)} │${centre("Vulnerabilities", groupW)}│${centre("Misconfigurations", groupW)}│`,
      `│ ${"".padEnd(w0)} │ ${"".padEnd(w1)} ├${sub}┼${sub}┤`,
      `│ ${"".padEnd(w0)} │ ${"".padEnd(w1)} │${cells(["C", "H", "M", "L", "U"])}│${cells(["C", "H", "M", "L", "U"])}│`,
      `├${"─".repeat(w0 + 2)}┼${"─".repeat(w1 + 2)}┼${subMid}┼${subMid}┤`,
      ...body.map((b) => `│ ${b[0].padEnd(w0)} │ ${b[1].padEnd(w1)} │${cells(b.slice(2, 7))}│${cells(b.slice(7))}│`),
      `└${"─".repeat(w0 + 2)}┴${"─".repeat(w1 + 2)}┴${subEnd}┴${subEnd}┘`,
    ];
    return write(`\nSummary Report for ${cluster}\n\n\nWorkload Assessment\n${lines.join("\n")}\nSeverities: C=CRITICAL H=HIGH M=MEDIUM L=LOW U=UNKNOWN\n`, code);
  }
  if (mode === "image" || mode === "i") {
    const ref = a.positional[0] ?? (a.flags.input as string | undefined);
    if (!ref) return fail("FATAL\tFatal error\timage name is required");
    const info = lookupImage(ref);
    if (!info) return fail(`${C.red("FATAL")}\tFatal error\tinit error: unable to initialize a scanner: unable to find the specified image "${ref}" in ["docker" "containerd" "podman" "remote"]: 4 errors occurred:\n\t* remote error: GET https://index.docker.io/v2/${normalizeImage(ref).split(":")[0]}/manifests/${normalizeImage(ref).split(":")[1]}: MANIFEST_UNKNOWN: manifest unknown`);
    if (["spdx-json", "spdx", "cyclonedx"].includes(format)) {
      const sbom = imageSbom(ref, format)!;
      const note = quiet ? "" : `${C.dim("2026-01-15T09:00:00Z")}\t${C.blue("INFO")}\t"--format ${format}" disables security scanning. Specify "--scanners vuln" explicitly if you want to include vulnerabilities in the "${format}" report.\n`;
      if (outFile) {
        ctx.rt.vfs.write(abs(ctx, outFile), sbom);
        return { stdout: "", stderr: note, code: 0 };
      }
      return { stdout: sbom, stderr: note, code: 0 };
    }
    return scanImage(ref);
  }
  if (mode === "sbom") {
    const file = a.positional[0];
    if (!file) return fail("FATAL\tFatal error\tSBOM file path is required");
    const p = abs(ctx, file);
    if (!ctx.rt.vfs.isFile(p)) return fail(`FATAL\tFatal error\tstat ${file}: no such file or directory`);
    const { ref } = sbomImage(ctx.rt.vfs.read(p));
    if (!ref || !lookupImage(ref)) return fail(`FATAL\tFatal error\tscan error: scan failed: failed analysis: SBOM decode error: failed to detect SBOM format`);
    return scanImage(ref, file);
  }
  if (mode === "config" || mode === "conf" || mode === "fs" || mode === "filesystem") {
    const target = a.positional[0];
    if (!target) return fail("FATAL\tFatal error\ttarget is required");
    const p = abs(ctx, target);
    if (!ctx.rt.vfs.exists(p)) return fail(`FATAL\tFatal error\tstat ${target}: no such file or directory`);
    const scanners = String(a.flags.scanners ?? (mode === "config" || mode === "conf" ? "misconfig" : "vuln,secret")).split(",");
    const all = ctx.rt.vfs.isDir(p) ? ctx.rt.vfs.walk(p) : [p];
    if (scanners.includes("secret")) {
      let text = "";
      let total = 0;
      for (const f of all) {
        const found = secretFindings(ctx.rt.vfs.read(f)).filter((x) => sevs.includes(x.severity));
        if (!found.length) continue;
        total += found.length;
        const rel = f.replace(ctx.rt.state.cwd + "/", "");
        text += `\n${rel} (secrets)\n${"=".repeat(rel.length + 10)}\nTotal: ${found.length} (${SEV_ORDER.filter((x) => sevs.includes(x)).map((x) => `${x}: ${found.filter((y) => y.severity === x).length}`).join(", ")})\n\n`;
        for (const x of found) text += `${x.severity}: ${x.title} (${x.id})\n${"═".repeat(60)}\n${x.title}\n${"─".repeat(60)}\n ${rel}:${x.line}\n${"─".repeat(60)}\n ${x.line} [ ${x.match}\n${"─".repeat(60)}\n\n`;
      }
      if (!scanners.includes("misconfig")) return write(text || "\n", total && exitCode ? exitCode : 0);
    }
    const files = all.filter((f) => /\.ya?ml$/.test(f) || isDockerfile(f));
    let text = "";
    let total = 0;
    for (const f of files) {
      const docker = isDockerfile(f);
      let mc = (docker ? dockerfileMisconfigs(ctx.rt.vfs.read(f)) : manifestMisconfigs(ctx.rt.vfs.read(f))).filter((m) => sevs.includes(m.severity));
      if (!mc.length) continue;
      total += mc.length;
      const rel = f.replace(ctx.rt.state.cwd + "/", "");
      text += `\n${rel} (${docker ? "dockerfile" : "kubernetes"})\n${"=".repeat(rel.length + (docker ? 13 : 13))}\nTests: ${mc.length + 10} (SUCCESSES: 10, FAILURES: ${mc.length})\nFailures: ${mc.length} (${SEV_ORDER.map((s) => `${s}: ${mc.filter((m) => m.severity === s).length}`).join(", ")})\n\n`;
      mc = mc.sort((x, y) => SEV_ORDER.indexOf(y.severity) - SEV_ORDER.indexOf(x.severity));
      const avd = (id: string) => id.replace(/^([A-Z]+)(\d+)$/, (_, p: string, n: string) => `AVD-${p}-${n.padStart(4, "0")}`);
      for (const m of mc) text += `${avd(m.id)} (${m.severity}): ${m.title}\n${"═".repeat(60)}\nSee https://avd.aquasec.com/misconfig/${m.id.toLowerCase()}\n${"─".repeat(60)}\n ${rel}\n${"─".repeat(60)}\n\n`;
    }
    return write(text || "\n", total && exitCode ? exitCode : 0);
  }
  return fail(`Error: unknown command "${mode}" for "trivy"`);
};

// ---------------------------------------------------------------------------
// Falco
// ---------------------------------------------------------------------------

export function falcoRuleFiles(ctx: CmdCtx, extra?: string[]): { path: string; content: string }[] {
  const vfs = ctx.rt.vfs;
  let list: string[] = ["/etc/falco/falco_rules.yaml", "/etc/falco/falco_rules.local.yaml", "/etc/falco/rules.d"];
  try {
    const cfg = YAML.parse(vfs.read("/etc/falco/falco.yaml")) as { rules_files?: string[]; rules_file?: string[] };
    list = cfg.rules_files ?? cfg.rules_file ?? list;
  } catch {
    /* default list */
  }
  if (extra?.length) list = extra;
  const files: { path: string; content: string }[] = [];
  for (const p of list) {
    if (vfs.isDir(p)) for (const f of vfs.list(p)) files.push({ path: `${p}/${f}`, content: vfs.read(`${p}/${f}`) });
    else if (vfs.isFile(p)) files.push({ path: p, content: vfs.read(p) });
  }
  return files;
}

/** Alerts of the running Falco service (rules as loaded at its last restart). */
export function falcoAlerts(ctx: CmdCtx): { alerts: string[]; errors: string[] } {
  return { alerts: ctx.rt.falcoAlertLines(), errors: [] };
}

export const falco: Command = (ctx) => {
  const a = parseArgs(ctx.argv.slice(1), { bool: ["version", "L", "list", "dry-run", "U", "unbuffered"], string: ["validate", "V", "r", "M", "c", "o", "A"] });
  if (a.flags.version) return ok("Falco version: 0.39.1 (x86_64)\nLibs version:  0.18.1\nPlugin API:    3.7.0\nEngine:        0.43.0\nDriver:\n  API version:    8.0.0\n  Schema version: 2.0.0\n  Default driver: 7.3.0+driver\n");
  const validate = (a.multi.validate ?? a.multi.V) as string[] | undefined;
  if (validate?.length) {
    let out = "";
    let bad = false;
    for (const f of validate) {
      const p = abs(ctx, f);
      if (!ctx.rt.vfs.isFile(p)) return fail(`Error: Could not open file ${f} for reading`);
      const rs = loadRuleset([{ path: f, content: ctx.rt.vfs.read(p) }]);
      const base = loadRuleset(falcoRuleFiles(ctx).filter((x) => x.path !== p));
      const merged = loadRuleset([...falcoRuleFiles(ctx).filter((x) => x.path !== p), { path: f, content: ctx.rt.vfs.read(p) }]);
      const { errors } = evaluate(merged, []);
      void base;
      // Overrides of rules defined in other loaded files are valid in context.
      const errs = [...merged.errors.filter((e) => e.startsWith(`${f}:`)), ...errors.filter((e) => e.includes(f))];
      void rs;
      if (errs.length) {
        bad = true;
        out += `${f}: Invalid\n${errs.map((e) => `  ERROR ${e}`).join("\n")}\n`;
      } else out += `${f}: Ok\n`;
    }
    return { stdout: out, code: bad ? 1 : 0 };
  }
  if (a.flags.L || a.flags.list) {
    const rs = loadRuleset(falcoRuleFiles(ctx));
    return ok(rs.rules.map((r) => `${r.rule.padEnd(45)} ${r.desc}`).join("\n") + "\n");
  }
  // Foreground run: `falco` or `falco -r file -M 30` prints alerts for simulated events.
  const extra = a.multi.r;
  const rs = loadRuleset(falcoRuleFiles(ctx, extra));
  const res = evaluate(rs, ctx.rt.state.falcoEvents ?? []);
  if (res.errors.length) return fail(`Error: ${res.errors[0]}`);
  const head = `Thu Jan 15 09:41:10 2026: Falco version: 0.39.1 (x86_64)\nThu Jan 15 09:41:10 2026: Loading rules from:\n${(extra ?? ["/etc/falco/falco_rules.yaml", "/etc/falco/falco_rules.local.yaml"]).map((f) => `Thu Jan 15 09:41:10 2026:    ${f} | schema validation: ok`).join("\n")}\nThu Jan 15 09:41:10 2026: Starting health webserver with threadiness 2, listening on 0.0.0.0:8765\nThu Jan 15 09:41:10 2026: Loaded event sources: syscall\nThu Jan 15 09:41:10 2026: Enabled event sources: syscall\nThu Jan 15 09:41:10 2026: Opening 'syscall' source with modern BPF probe.\n`;
  const outPath = a.flags.o as string | undefined;
  void outPath;
  return ok(head + res.alerts.join("\n") + (res.alerts.length ? "\n" : "") + (a.flags.M ? `Events detected: ${res.alerts.length}\nRule counts by severity:\n` : ""));
};

// ---------------------------------------------------------------------------
// AppArmor
// ---------------------------------------------------------------------------

export const apparmorParser: Command = (ctx) => {
  const a = parseArgs(ctx.argv.slice(1), { bool: ["q", "r", "a", "R", "C", "complain", "replace", "add", "remove", "v", "W", "K", "T", "N", "names"], string: [] });
  if (!a.positional.length) return fail("apparmor_parser: No profiles specified");
  let out = "";
  for (const f of a.positional) {
    const p = abs(ctx, f);
    const files = ctx.rt.vfs.isDir(p) ? ctx.rt.vfs.list(p).map((x) => `${p}/${x}`).filter((x) => ctx.rt.vfs.isFile(x)) : [p];
    if (!ctx.rt.vfs.exists(p)) return fail(`File ${f} not found, skipping...`);
    for (const file of files) {
      const res = parseApparmorProfile(ctx.rt.vfs.read(file), file);
      if (res.error) return fail(res.error);
      for (const prof of res.profiles) {
        if (a.flags.N || a.flags.names) {
          out += prof.name + "\n";
          continue;
        }
        if (a.flags.R || a.flags.remove) {
          if (!ctx.rt.state.apparmor[prof.name]) return fail(`apparmor_parser: Unable to remove "${prof.name}".  Profile doesn't exist`);
          delete ctx.rt.state.apparmor[prof.name];
          delete ctx.rt.state.apparmorRules?.[prof.name];
          if (a.flags.v) out += `Removal succeeded for "${prof.name}".\n`;
          continue;
        }
        const existed = !!ctx.rt.state.apparmor[prof.name];
        if (existed && a.flags.a && !a.flags.r) return fail(`Profile already exists\napparmor_parser: Unable to add "${prof.name}".  Profile already exists`);
        ctx.rt.state.apparmor[prof.name] = a.flags.C || a.flags.complain || prof.complain ? "complain" : "enforce";
        (ctx.rt.state.apparmorRules ??= {})[prof.name] = prof.rules;
        if (a.flags.v) out += `${existed ? "Replacement" : "Addition"} succeeded for "${prof.name}".\n`;
      }
    }
  }
  return ok(out);
};

export const aaStatus: Command = (ctx) => {
  const entries = Object.entries(ctx.rt.state.apparmor).sort((x, y) => x[0].localeCompare(y[0]));
  const enforce = entries.filter(([, m]) => m === "enforce").map(([n]) => n);
  const complain = entries.filter(([, m]) => m === "complain").map(([n]) => n);
  const pods = ctx.rt.cluster.list("Pod", null).filter((p) => {
    const containers = ((p.spec as Record<string, unknown>).containers as Record<string, unknown>[]) ?? [];
    return containers.some((c) => {
      const prof = ((c.securityContext as Record<string, unknown> | undefined)?.appArmorProfile ?? ((p.spec as Record<string, unknown>).securityContext as Record<string, unknown> | undefined)?.appArmorProfile) as Record<string, string> | undefined;
      return prof?.type === "Localhost" && !!ctx.rt.state.apparmor[prof.localhostProfile];
    });
  });
  if (ctx.argv.includes("--enabled")) return ok();
  if (ctx.argv.includes("--json")) return ok(JSON.stringify({ version: "1", profiles: Object.fromEntries(entries), processes: {} }) + "\n");
  return ok(
    [
      "apparmor module is loaded.",
      `${entries.length} profiles are loaded.`,
      `${enforce.length} profiles are in enforce mode.`,
      ...enforce.map((n) => `   ${n}`),
      `${complain.length} profiles are in complain mode.`,
      ...complain.map((n) => `   ${n}`),
      "0 profiles are in kill mode.",
      "0 profiles are in unconfined mode.",
      `${pods.length + 2} processes have profiles defined.`,
      `${pods.length + 2} processes are in enforce mode.`,
      "   /usr/sbin/chronyd (712) ",
      "   /usr/sbin/chronyd (715) ",
      ...pods.map((p, i) => `   ${p.metadata.name} (${31000 + i * 7}) `),
      "0 processes are in complain mode.",
      "0 processes are unconfined but have a profile defined.",
      "",
    ].join("\n"),
  );
};

function setMode(mode: "enforce" | "complain"): Command {
  return (ctx) => {
    let out = "";
    for (const f of ctx.argv.slice(1)) {
      const p = abs(ctx, f.startsWith("/") || f.includes("/") ? f : `/etc/apparmor.d/${f}`);
      if (!ctx.rt.vfs.isFile(p)) return fail(`Profile for ${f} not found, skipping`);
      const res = parseApparmorProfile(ctx.rt.vfs.read(p), p);
      if (res.error) return fail(res.error);
      // Like the real tools, rewrite the profile flags on disk so the mode survives a reload or reboot.
      const text = ctx.rt.vfs.read(p).replace(/^(\s*(?:profile\s+)?\S+(?:\s+\/\S+)?)(?:\s+flags=\(([^)]*)\))?(\s*\{\s*)$/m, (_m, head: string, flags: string | undefined, tail: string) => {
        const set = (flags ?? "").split(",").map((f) => f.trim()).filter((f) => f && f !== "complain" && f !== "enforce");
        if (mode === "complain") set.push("complain");
        return `${head}${set.length ? ` flags=(${set.join(",")})` : ""}${tail}`;
      });
      ctx.rt.vfs.write(p, text);
      for (const prof of res.profiles) {
        ctx.rt.state.apparmor[prof.name] = mode;
        (ctx.rt.state.apparmorRules ??= {})[prof.name] = prof.rules;
        out += `Setting ${p} to ${mode} mode.\n`;
      }
    }
    return ok(out);
  };
}

// ---------------------------------------------------------------------------
// openssl
// ---------------------------------------------------------------------------

function newKeyId(ctx: CmdCtx, seed: string): string {
  return `gen-${shortHash(seed + ":" + ctx.rt.state.history.length + ":" + ctx.rt.clock(), 10)}`;
}

function readPem(ctx: CmdCtx, file: string | undefined): { text?: string; error?: string } {
  if (!file) return { text: ctx.stdin };
  const p = abs(ctx, file);
  if (!ctx.rt.vfs.isFile(p)) return { error: `Could not open file or uri for loading certificate from ${file}\n40F7B8E1A27F0000:error:16000069:STORE routines:ossl_store_get0_loader_int:unregistered scheme:../crypto/store/store_register.c:237:scheme=file` };
  return { text: ctx.rt.vfs.read(p) };
}

export const openssl: Command = (ctx) => {
  const [sub, ...rest] = ctx.argv.slice(1);
  const a = parseArgs(rest, {
    bool: ["noout", "text", "subject", "issuer", "dates", "enddate", "startdate", "serial", "modulus", "nodes", "noenc", "x509", "new", "CAcreateserial", "fingerprint", "pubout", "base64", "hex", "pubkey", "checkend", "sha256", "noverify", "verify", "req", "check", "d"],
    string: ["in", "out", "key", "keyout", "newkey", "subj", "days", "CA", "CAkey", "CAfile", "addext", "ext", "set_serial", "extfile", "extensions", "inform", "outform", "passout", "passin", "name", "pkeyopt", "algorithm"],
    singleDashLong: true,
  });
  const save = (path: string, content: string, mode = "644") => {
    const p = abs(ctx, path);
    ctx.rt.vfs.write(p, content, { mode });
  };
  switch (sub) {
    case "version":
      return ok("OpenSSL 3.0.2 15 Mar 2022 (Library: OpenSSL 3.0.2 15 Mar 2022)\n");
    case "genrsa":
    case "genpkey": {
      const bits = Number(a.positional[0] ?? 2048);
      const out = a.flags.out as string | undefined;
      const pem = makeKey(newKeyId(ctx, String(out)), bits);
      if (out) {
        save(out, pem, "600");
        return ok();
      }
      return ok(pem);
    }
    case "rand": {
      const n = Number(a.positional[a.positional.length - 1] ?? 32);
      const bytes = Array.from({ length: n }, (_, i) => String.fromCharCode(parseInt(sha256(`${ctx.rt.clock()}:${ctx.rt.state.history.length}:${i}`).slice(0, 2), 16)));
      if (a.flags.hex) return ok(bytes.map((b) => b.charCodeAt(0).toString(16).padStart(2, "0")).join("") + "\n");
      return ok(btoa(bytes.join("")) + "\n");
    }
    case "req": {
      const subj = a.flags.subj as string | undefined;
      if (!subj) return fail("req: no -subj provided; interactive prompts are not available in the simulator. Use -subj \"/CN=example.com\"");
      if (!/^\/?[A-Za-z]+=/.test(subj)) return fail(`req: Can't parse subject: "${subj}"`);
      const subject = subj.startsWith("/") ? subj : "/" + subj;
      let keyId: string;
      if (a.flags.newkey) {
        keyId = newKeyId(ctx, subject);
        const keyout = (a.flags.keyout as string) ?? "privkey.pem";
        save(keyout, makeKey(keyId, Number(String(a.flags.newkey).split(":")[1] ?? 2048)), "600");
      } else if (a.flags.key) {
        const k = readPem(ctx, a.flags.key as string);
        if (k.error) return fail(k.error);
        const meta = decodePem(k.text ?? "");
        if (meta?.kind !== "key") return fail("req: Could not read private key");
        keyId = meta.keyId;
      } else return fail("req: -key or -newkey is required");
      const sans = (a.multi.addext ?? []).filter((x) => x.startsWith("subjectAltName=")).flatMap((x) => x.slice("subjectAltName=".length).split(","));
      const out = a.flags.out as string | undefined;
      const pem = a.flags.x509
        ? makeCert({ subject, days: Number(a.flags.days ?? 30), keyId, sans: sans.length ? sans : undefined, now: ctx.rt.clock() })
        : encodePem({ kind: "csr", subject, keyId });
      if (out) {
        save(out, pem);
        return { stderr: a.flags.newkey ? ".....+++++\n.....+++++\n-----\n" : "", code: 0 };
      }
      return ok(pem);
    }
    case "x509": {
      const src = readPem(ctx, a.flags.in as string | undefined);
      if (src.error) return fail(src.error);
      const meta = decodePem(src.text ?? "");
      if (a.flags.req || (meta && meta.kind === "csr")) {
        if (!meta || meta.kind !== "csr") return fail("x509: unable to load X509 request");
        const ca = readPem(ctx, a.flags.CA as string | undefined);
        const caKey = readPem(ctx, a.flags.CAkey as string | undefined);
        let issuer = meta.subject;
        if (a.flags.CA) {
          if (ca.error) return fail(ca.error);
          const cm = decodePem(ca.text ?? "");
          if (cm?.kind !== "cert") return fail("x509: unable to load CA certificate");
          if (caKey.error) return fail(caKey.error);
          const km = decodePem(caKey.text ?? "");
          if (km?.kind !== "key" || km.keyId !== cm.keyId) return fail("x509: CA certificate and CA private key do not match");
          issuer = cm.subject;
        }
        const pem = makeCert({ subject: meta.subject, issuer, days: Number(a.flags.days ?? 30), keyId: meta.keyId, now: ctx.rt.clock() });
        if (a.flags.out) {
          save(a.flags.out as string, pem);
          return { stderr: `Certificate request self-signature ok\nsubject=${formatSubject(meta.subject)}\n`, code: 0 };
        }
        return ok(pem);
      }
      if (!meta || meta.kind !== "cert") return fail("Could not read certificate from " + (a.flags.in ?? "<stdin>") + "\nUnable to load certificate");
      let out = "";
      if (a.flags.subject) out += `subject=${formatSubject(meta.subject)}\n`;
      if (a.flags.issuer) out += `issuer=${formatSubject(meta.issuer)}\n`;
      if (a.flags.dates || a.flags.startdate) out += `notBefore=${meta.notBefore}\n`;
      if (a.flags.dates || a.flags.enddate) out += `notAfter=${meta.notAfter}\n`;
      if (a.flags.serial) out += `serial=${meta.serial.toUpperCase()}\n`;
      if (a.flags.modulus) out += `Modulus=${modulusFor(meta.keyId)}\n`;
      if (a.flags.fingerprint) out += `SHA256 Fingerprint=${sha256(src.text ?? "").toUpperCase().match(/.{2}/g)!.join(":")}\n`;
      if (a.flags.ext === "subjectAltName") out += `X509v3 Subject Alternative Name: \n    ${(meta.sans ?? []).join(", ")}\n`;
      if (a.flags.text) {
        out += `Certificate:\n    Data:\n        Version: 3 (0x2)\n        Serial Number: ${meta.serial.match(/.{2}/g)!.join(":")}\n        Signature Algorithm: sha256WithRSAEncryption\n        Issuer: ${formatSubject(meta.issuer)}\n        Validity\n            Not Before: ${meta.notBefore}\n            Not After : ${meta.notAfter}\n        Subject: ${formatSubject(meta.subject)}\n        Subject Public Key Info:\n            Public Key Algorithm: rsaEncryption\n                Public-Key: (${meta.keyBits ?? 2048} bit)\n        X509v3 extensions:\n            X509v3 Key Usage: critical\n                Digital Signature, Key Encipherment${meta.isCA ? ", Certificate Sign" : ""}\n            X509v3 Basic Constraints: critical\n                CA:${meta.isCA ? "TRUE" : "FALSE"}\n${meta.sans?.length ? `            X509v3 Subject Alternative Name: \n                ${meta.sans.join(", ")}\n` : ""}    Signature Algorithm: sha256WithRSAEncryption\n`;
      }
      if (!a.flags.noout && !out) out = src.text ?? "";
      else if (!a.flags.noout) out += src.text ?? "";
      if (a.flags.out) {
        save(a.flags.out as string, src.text ?? "");
        return ok();
      }
      return ok(out);
    }
    case "rsa":
    case "pkey": {
      const src = readPem(ctx, a.flags.in as string | undefined);
      if (src.error) return fail(src.error);
      const meta = decodePem(src.text ?? "");
      if (meta?.kind !== "key") return fail("Could not read private key from " + (a.flags.in ?? "<stdin>"));
      if (a.flags.modulus) return ok(`Modulus=${modulusFor(meta.keyId)}\n`);
      if (a.flags.pubout) return ok(`-----BEGIN PUBLIC KEY-----\n${toBase64("pub:" + meta.keyId)}\n-----END PUBLIC KEY-----\n`);
      if (a.flags.text) return ok(`Private-Key: (${meta.bits} bit, 2 primes)\nmodulus:\n    ${modulusFor(meta.keyId).toLowerCase().match(/.{2}/g)!.slice(0, 15).join(":")}...\npublicExponent: 65537 (0x10001)\n`);
      if (a.flags.check || a.flags.check) return ok("RSA key ok\n");
      return ok(src.text ?? "");
    }
    case "verify": {
      const caFile = a.flags.CAfile as string | undefined;
      const certFile = a.positional[0];
      const cert = readPem(ctx, certFile);
      if (cert.error) return fail(cert.error);
      const cm = decodePem(cert.text ?? "");
      if (cm?.kind !== "cert") return fail("verify: unable to load certificate");
      if (!caFile) return fail(`CN = ${subjectCN(cm.subject)}\nerror 20 at 0 depth lookup: unable to get local issuer certificate\nerror ${certFile}: verification failed`, 2);
      const ca = readPem(ctx, caFile);
      if (ca.error) return fail(ca.error);
      const am = decodePem(ca.text ?? "");
      if (am?.kind !== "cert") return fail("verify: unable to load CA");
      if (am.subject !== cm.issuer) return fail(`CN = ${subjectCN(cm.subject)}\nerror 20 at 0 depth lookup: unable to get local issuer certificate\nerror ${certFile}: verification failed`, 2);
      return ok(`${certFile}: OK\n`);
    }
    case "dgst":
    case "sha256": {
      const f = a.positional[0];
      const src = readPem(ctx, f);
      if (src.error) return fail(src.error);
      return ok(`SHA2-256(${f ?? "stdin"})= ${sha256(src.text ?? "")}\n`);
    }
    case "base64": {
      const src = readPem(ctx, a.flags.in as string | undefined);
      return ok(rest.includes("-d") ? atob((src.text ?? "").replace(/\s+/g, "")) : toBase64(src.text ?? "") + "\n");
    }
    case "s_client":
      return ok("CONNECTED(00000003)\nThe simulator does not open raw TLS sockets. Use: curl -kv https://<host>\n");
    default:
      return fail(`Invalid command '${sub ?? ""}'; type "help" for a list.`);
  }
};

export const SECURITY_COMMANDS: Record<string, Command> = {
  trivy,
  falco,
  apparmor_parser: apparmorParser,
  "aa-status": aaStatus,
  apparmor_status: aaStatus,
  "aa-enforce": setMode("enforce"),
  "aa-complain": setMode("complain"),
  openssl,
};
