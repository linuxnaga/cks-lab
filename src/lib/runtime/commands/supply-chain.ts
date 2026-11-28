/** Supply chain tooling: kubesec, trivy SBOM output and scanning, Dockerfile and secret checks. */
import YAML from "yaml";
import type { Command, CmdCtx } from "../shell";
import { abs, fail, ok, parseArgs } from "./util";
import { imagePackages, imageRepoDigest, lookupImage, type Severity } from "../images";
import { sha256 } from "../crypto";
import { jq } from "./jq";
import { cosign } from "./cosign";
import { hadolint } from "./hadolint";
import { kubeLinter } from "./kube-linter";

type Spec = Record<string, unknown>;

const TRIVY_VERSION = "0.56.2";
const NOW = "2026-01-15T09:00:00+00:00";

// ---------------------------------------------------------------------------
// SBOM
// ---------------------------------------------------------------------------

const uuid = (seed: string) => {
  const h = sha256(seed);
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-4${h.slice(13, 16)}-a${h.slice(17, 20)}-${h.slice(20, 32)}`;
};

/** An SBOM for an image in SPDX JSON, SPDX tag-value or CycloneDX JSON. */
export function imageSbom(ref: string, format: string): string | undefined {
  const info = lookupImage(ref);
  if (!info) return undefined;
  const pkgs = imagePackages(ref);
  const repoDigest = imageRepoDigest(ref) ?? "";
  if (format === "cyclonedx") {
    return (
      JSON.stringify(
        {
          $schema: "http://cyclonedx.org/schema/bom-1.6.schema.json",
          bomFormat: "CycloneDX",
          specVersion: "1.6",
          serialNumber: `urn:uuid:${uuid(`cdx-${ref}`)}`,
          version: 1,
          metadata: {
            timestamp: NOW,
            tools: { components: [{ type: "application", group: "aquasecurity", name: "trivy", version: TRIVY_VERSION }] },
            component: { "bom-ref": `pkg:oci/${ref}`, type: "container", name: ref, properties: [{ name: "aquasecurity:trivy:RepoDigest", value: repoDigest }, { name: "aquasecurity:trivy:SchemaVersion", value: "2" }] },
          },
          components: [
            { "bom-ref": uuid(`os-${ref}`), type: "operating-system", name: info.os.split(" ")[0], version: info.os.split(" ")[1] ?? "" },
            ...pkgs.map((p) => ({ "bom-ref": p.purl, type: "library", name: p.name, version: p.version, purl: p.purl })),
          ],
        },
        null,
        2,
      ) + "\n"
    );
  }
  const spdxId = (name: string) => `SPDXRef-Package-${sha256(name).slice(0, 16)}`;
  if (format === "spdx") {
    let out = `SPDXVersion: SPDX-2.3\nDataLicense: CC0-1.0\nSPDXID: SPDXRef-DOCUMENT\nDocumentName: ${ref}\nDocumentNamespace: http://aquasecurity.github.io/trivy/container_image/${ref}-${uuid(`spdx-${ref}`)}\nCreator: Organization: aquasecurity\nCreator: Tool: trivy-${TRIVY_VERSION}\nCreated: 2026-01-15T09:00:00Z\n`;
    for (const p of pkgs) out += `\n##### Package: ${p.name}\n\nPackageName: ${p.name}\nSPDXID: ${spdxId(p.name)}\nPackageVersion: ${p.version}\nPackageSupplier: NOASSERTION\nPackageDownloadLocation: NONE\nFilesAnalyzed: false\nExternalRef: PACKAGE-MANAGER purl ${p.purl}\n`;
    return out;
  }
  return (
    JSON.stringify(
      {
        spdxVersion: "SPDX-2.3",
        dataLicense: "CC0-1.0",
        SPDXID: "SPDXRef-DOCUMENT",
        name: ref,
        documentNamespace: `http://aquasecurity.github.io/trivy/container_image/${ref}-${uuid(`spdx-${ref}`)}`,
        creationInfo: { creators: ["Organization: aquasecurity", `Tool: trivy-${TRIVY_VERSION}`], created: "2026-01-15T09:00:00Z" },
        packages: [
          { name: ref, SPDXID: "SPDXRef-ContainerImage", versionInfo: repoDigest.split("@")[1] ?? "", downloadLocation: "NONE", filesAnalyzed: false, primaryPackagePurpose: "CONTAINER" },
          ...pkgs.map((p) => ({ name: p.name, SPDXID: spdxId(p.name), versionInfo: p.version, supplier: "NOASSERTION", downloadLocation: "NONE", filesAnalyzed: false, externalRefs: [{ referenceCategory: "PACKAGE-MANAGER", referenceType: "purl", referenceLocator: p.purl }] })),
        ],
        relationships: [{ spdxElementId: "SPDXRef-DOCUMENT", relationshipType: "DESCRIBES", relatedSpdxElement: "SPDXRef-ContainerImage" }],
      },
      null,
      2,
    ) + "\n"
  );
}

/** The image an SBOM file describes (SPDX JSON, SPDX tag-value or CycloneDX). */
export function sbomImage(content: string): { ref?: string; format?: string } {
  try {
    const doc = JSON.parse(content) as Spec;
    if (doc.bomFormat === "CycloneDX") return { ref: String(((doc.metadata as Spec | undefined)?.component as Spec | undefined)?.name ?? ""), format: "cyclonedx" };
    if (doc.spdxVersion) return { ref: String(doc.name ?? ""), format: "spdx-json" };
  } catch {
    const m = content.match(/^DocumentName: (.+)$/m);
    if (m && /^SPDXVersion:/m.test(content)) return { ref: m[1].trim(), format: "spdx" };
  }
  return {};
}

// ---------------------------------------------------------------------------
// Dockerfile misconfigurations (trivy config)
// ---------------------------------------------------------------------------

export interface DockerfileFinding {
  id: string;
  severity: Severity;
  title: string;
}

interface Instruction {
  cmd: string;
  args: string;
  line: number;
}

function dockerInstructions(text: string): Instruction[] {
  const out: Instruction[] = [];
  const lines = text.split("\n");
  for (let i = 0; i < lines.length; i++) {
    let l = lines[i];
    const start = i;
    while (l.trimEnd().endsWith("\\") && i + 1 < lines.length) l = l.trimEnd().slice(0, -1) + " " + lines[++i].trim();
    const t = l.trim();
    if (!t || t.startsWith("#")) continue;
    const m = t.match(/^(\w+)\s*(.*)$/);
    if (m) out.push({ cmd: m[1].toUpperCase(), args: m[2], line: start + 1 });
  }
  return out;
}

const SECRET_ENV = /(PASSWORD|PASSWD|SECRET|TOKEN|API_KEY|APIKEY|ACCESS_KEY|PRIVATE_KEY)/i;

export function dockerfileMisconfigs(text: string): DockerfileFinding[] {
  const ins = dockerInstructions(text);
  const out: DockerfileFinding[] = [];
  const froms = ins.filter((i) => i.cmd === "FROM");
  const stages = new Set(froms.map((f) => f.args.match(/\sAS\s+(\S+)/i)?.[1]?.toLowerCase()).filter(Boolean));
  for (const f of froms) {
    const image = f.args.replace(/^--platform=\S+\s+/, "").split(/\s+/)[0];
    if (stages.has(image.toLowerCase()) || image === "scratch") continue;
    const last = image.split("/").pop() ?? "";
    if (!image.includes("@") && (!last.includes(":") || last.endsWith(":latest"))) out.push({ id: "DS001", severity: "MEDIUM", title: `Specify a tag in the 'FROM' statement for image '${image.split(":")[0]}'` });
  }
  // USER is checked for the final stage only.
  const lastFrom = ins.lastIndexOf(froms[froms.length - 1]);
  const users = ins.slice(lastFrom).filter((i) => i.cmd === "USER");
  const lastUser = users[users.length - 1]?.args.trim().split(":")[0];
  if (!lastUser) out.push({ id: "DS002", severity: "HIGH", title: "Specify at least 1 USER command in Dockerfile with non-root user as argument" });
  else if (lastUser === "root" || lastUser === "0") out.push({ id: "DS002", severity: "HIGH", title: "Last USER command in Dockerfile should not be 'root'" });
  for (const i of ins) {
    if (i.cmd === "ADD" && !/^\S*https?:\/\//.test(i.args.split(/\s+/).find((x) => !x.startsWith("--")) ?? "") && !/\.(tar|tgz|tar\.gz|tar\.xz)\s/.test(i.args + " ")) out.push({ id: "DS005", severity: "LOW", title: `Consider using 'COPY ${i.args}' command instead of 'ADD ${i.args}'` });
    if (i.cmd === "RUN" && /apt-get\s+(-\S+\s+)*install/.test(i.args) && !/--no-install-recommends/.test(i.args)) out.push({ id: "DS029", severity: "HIGH", title: `'--no-install-recommends' flag is missed: '${i.args}'` });
    if (i.cmd === "RUN" && /\bsudo\b/.test(i.args)) out.push({ id: "DS010", severity: "CRITICAL", title: `Using 'sudo' in Dockerfile should be avoided` });
    if (i.cmd === "EXPOSE" && i.args.split(/\s+/).some((p) => p.split("/")[0] === "22")) out.push({ id: "DS004", severity: "CRITICAL", title: "Port 22 should not be exposed in Dockerfile" });
    if ((i.cmd === "ENV" || i.cmd === "ARG") && SECRET_ENV.test(i.args.split(/[=\s]/)[0])) out.push({ id: "DS031", severity: "CRITICAL", title: `Possible exposure of secret env "${i.args.split(/[=\s]/)[0]}" in ${i.cmd}` });
  }
  if (!ins.some((i) => i.cmd === "HEALTHCHECK")) out.push({ id: "DS026", severity: "LOW", title: "Add HEALTHCHECK instruction in your Dockerfile" });
  return out;
}

export function isDockerfile(path: string): boolean {
  const base = path.split("/").pop() ?? "";
  return /^Dockerfile(\..+)?$/i.test(base) || /\.Dockerfile$/i.test(base) || /^Containerfile$/.test(base);
}

// ---------------------------------------------------------------------------
// Secret scanning (trivy fs --scanners secret)
// ---------------------------------------------------------------------------

const SECRET_RULES: { id: string; title: string; severity: Severity; re: RegExp }[] = [
  { id: "aws-access-key-id", title: "AWS Access Key ID", severity: "CRITICAL", re: /\b(AKIA|ASIA)[0-9A-Z]{16}\b/ },
  { id: "aws-secret-access-key", title: "AWS Secret Access Key", severity: "CRITICAL", re: /aws_?secret_?access_?key\s*[=:]\s*["']?[A-Za-z0-9/+=]{40}/i },
  { id: "github-pat", title: "GitHub Personal Access Token", severity: "CRITICAL", re: /\bghp_[0-9A-Za-z]{36}\b/ },
  { id: "private-key", title: "Asymmetric Private Key", severity: "HIGH", re: /-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----/ },
  { id: "stripe-secret-token", title: "Stripe Secret Key", severity: "CRITICAL", re: /\bsk_live_[0-9a-zA-Z]{24,}\b/ },
];

export function secretFindings(text: string): { id: string; title: string; severity: Severity; line: number; match: string }[] {
  const out: { id: string; title: string; severity: Severity; line: number; match: string }[] = [];
  text.split("\n").forEach((l, i) => {
    for (const r of SECRET_RULES) {
      const m = l.match(r.re);
      if (m) out.push({ id: r.id, title: r.title, severity: r.severity, line: i + 1, match: l.replace(m[0], "*".repeat(Math.min(m[0].length, 40))).trim() });
    }
  });
  return out;
}

// ---------------------------------------------------------------------------
// kubesec
// ---------------------------------------------------------------------------

interface KubesecRule {
  id: string;
  selector: string;
  reason: string;
  points: number;
  test: (pod: Spec, containers: Spec[], meta: Spec) => boolean;
}

const sc = (c: Spec) => (c.securityContext ?? {}) as Spec;
const caps = (c: Spec) => ((sc(c).capabilities ?? {}) as { add?: string[]; drop?: string[] });

const CRITICAL: KubesecRule[] = [
  { id: "Privileged", selector: "containers[] .securityContext .privileged == true", reason: "Privileged containers can allow almost completely unrestricted host access", points: -30, test: (_, cs) => cs.some((c) => sc(c).privileged === true) },
  { id: "CapSysAdmin", selector: "containers[] .securityContext .capabilities .add == SYS_ADMIN", reason: "CAP_SYS_ADMIN is the most privileged capability and should always be avoided", points: -30, test: (_, cs) => cs.some((c) => (caps(c).add ?? []).includes("SYS_ADMIN")) },
  { id: "HostNetwork", selector: ".spec .hostNetwork == true", reason: "Sharing the host's network namespace permits processes in the pod to communicate with processes bound to the host's loopback adapter", points: -9, test: (p) => p.hostNetwork === true },
  { id: "HostPID", selector: ".spec .hostPID == true", reason: "Sharing the host's PID namespace allows visibility of processes on the host, potentially leaking information such as environment variables and configuration", points: -9, test: (p) => p.hostPID === true },
  { id: "HostIPC", selector: ".spec .hostIPC == true", reason: "Sharing the host's IPC namespace allows container processes to communicate with processes on the host", points: -9, test: (p) => p.hostIPC === true },
  { id: "DockerSock", selector: "volumes[] .hostPath .path == /var/run/docker.sock", reason: "Mounting the docker.socket leaks information about other containers and can allow container breakout", points: -9, test: (p) => ((p.volumes as Spec[] | undefined) ?? []).some((v) => /docker\.sock|containerd\.sock/.test(String((v.hostPath as Spec | undefined)?.path ?? ""))) },
  { id: "AllowPrivilegeEscalation", selector: "containers[] .securityContext .allowPrivilegeEscalation == true", reason: "Ensure a non-root process can not gain more privileges", points: -7, test: (_, cs) => cs.some((c) => sc(c).allowPrivilegeEscalation === true) },
];

const ADVISE: KubesecRule[] = [
  { id: "ApparmorAny", selector: ".metadata .annotations .\"container.apparmor.security.beta.kubernetes.io/nginx\"", reason: "Well defined AppArmor policies may provide greater protection from unknown threats. WARNING: NOT PRODUCTION READY", points: 3, test: (p, cs, m) => !!(sc(p).appArmorProfile || cs.some((c) => sc(c).appArmorProfile) || Object.keys((m.annotations as Spec | undefined) ?? {}).some((k) => k.startsWith("container.apparmor"))) },
  { id: "ServiceAccountName", selector: ".spec .serviceAccountName", reason: "Service accounts restrict Kubernetes API access and should be configured with least privilege", points: 3, test: (p) => !!p.serviceAccountName && p.serviceAccountName !== "default" },
  { id: "SeccompAny", selector: ".metadata .annotations .\"container.seccomp.security.alpha.kubernetes.io/pod\"", reason: "Seccomp profiles set minimum privilege and secure against unknown threats", points: 1, test: (p, cs) => !!(sc(p).seccompProfile || cs.some((c) => sc(c).seccompProfile)) },
  { id: "LimitsCPU", selector: "containers[] .resources .limits .cpu", reason: "Enforcing CPU limits prevents DOS via resource exhaustion", points: 1, test: (_, cs) => cs.length > 0 && cs.every((c) => !!((c.resources as Spec | undefined)?.limits as Spec | undefined)?.cpu) },
  { id: "LimitsMemory", selector: "containers[] .resources .limits .memory", reason: "Enforcing memory limits prevents DOS via resource exhaustion", points: 1, test: (_, cs) => cs.length > 0 && cs.every((c) => !!((c.resources as Spec | undefined)?.limits as Spec | undefined)?.memory) },
  { id: "RequestsCPU", selector: "containers[] .resources .requests .cpu", reason: "Enforcing CPU requests aids a fair balancing of resources across the cluster", points: 1, test: (_, cs) => cs.length > 0 && cs.every((c) => !!((c.resources as Spec | undefined)?.requests as Spec | undefined)?.cpu) },
  { id: "RequestsMemory", selector: "containers[] .resources .requests .memory", reason: "Enforcing memory requests aids a fair balancing of resources across the cluster", points: 1, test: (_, cs) => cs.length > 0 && cs.every((c) => !!((c.resources as Spec | undefined)?.requests as Spec | undefined)?.memory) },
  { id: "CapDropAny", selector: "containers[] .securityContext .capabilities .drop", reason: "Reducing kernel capabilities available to a container limits its attack surface", points: 1, test: (_, cs) => cs.length > 0 && cs.every((c) => (caps(c).drop ?? []).length > 0) },
  { id: "CapDropAll", selector: "containers[] .securityContext .capabilities .drop | index(\"ALL\")", reason: "Drop all capabilities and add only those required to reduce syscall attack surface", points: 1, test: (_, cs) => cs.length > 0 && cs.every((c) => (caps(c).drop ?? []).includes("ALL")) },
  { id: "ReadOnlyRootFilesystem", selector: "containers[] .securityContext .readOnlyRootFilesystem == true", reason: "An immutable root filesystem can prevent malicious binaries being added to PATH and increase attack cost", points: 1, test: (_, cs) => cs.length > 0 && cs.every((c) => sc(c).readOnlyRootFilesystem === true) },
  { id: "RunAsNonRoot", selector: "containers[] .securityContext .runAsNonRoot == true", reason: "Force the running image to run as a non-root user to ensure least privilege", points: 1, test: (p, cs) => cs.length > 0 && cs.every((c) => (sc(c).runAsNonRoot ?? sc(p).runAsNonRoot) === true) },
  { id: "RunAsUser", selector: "containers[] .securityContext .runAsUser -gt 10000", reason: "Run as a high-UID user to avoid conflicts with the host's user table", points: 1, test: (p, cs) => cs.length > 0 && cs.every((c) => Number(sc(c).runAsUser ?? sc(p).runAsUser ?? 0) > 10000) },
  { id: "AutomountServiceAccountToken", selector: ".spec .automountServiceAccountToken == false", reason: "Disabling the automatic mounting of the service account token reduces the attack surface of the API server", points: 1, test: (p) => p.automountServiceAccountToken === false },
];

function podOf(doc: Spec): { pod: Spec; meta: Spec } | undefined {
  const kind = String(doc.kind ?? "");
  if (kind === "Pod") return { pod: (doc.spec ?? {}) as Spec, meta: (doc.metadata ?? {}) as Spec };
  if (["Deployment", "DaemonSet", "StatefulSet", "ReplicaSet", "Job"].includes(kind)) {
    const tmpl = ((doc.spec as Spec | undefined)?.template ?? {}) as Spec;
    return { pod: (tmpl.spec ?? {}) as Spec, meta: (tmpl.metadata ?? {}) as Spec };
  }
  if (kind === "CronJob") {
    const tmpl = ((((doc.spec as Spec | undefined)?.jobTemplate as Spec | undefined)?.spec as Spec | undefined)?.template ?? {}) as Spec;
    return { pod: (tmpl.spec ?? {}) as Spec, meta: (tmpl.metadata ?? {}) as Spec };
  }
  return undefined;
}

export interface KubesecResult {
  object: string;
  valid: boolean;
  fileName: string;
  message: string;
  score: number;
  scoring: { critical?: Spec[]; passed?: Spec[]; advise?: Spec[] };
}

export function kubesecScan(text: string, fileName: string): KubesecResult[] {
  const docs = YAML.parseAllDocuments(text).map((d) => d.toJSON() as Spec | null).filter((d): d is Spec => !!d && typeof d === "object");
  return docs.map((doc) => {
    const meta = (doc.metadata ?? {}) as Spec;
    const object = `${doc.kind ?? "Unknown"}/${meta.name ?? ""}.${meta.namespace ?? "default"}`;
    const p = podOf(doc);
    if (!p) return { object, valid: false, fileName, message: `This resource kind is not supported by kubesec`, score: 0, scoring: {} };
    const containers = [...(((p.pod.containers as Spec[] | undefined) ?? [])), ...(((p.pod.initContainers as Spec[] | undefined) ?? []))];
    const view = (r: KubesecRule) => ({ id: r.id, selector: r.selector, reason: r.reason, points: r.points });
    const critical = CRITICAL.filter((r) => r.test(p.pod, containers, p.meta));
    const passed = ADVISE.filter((r) => r.test(p.pod, containers, p.meta));
    const advise = ADVISE.filter((r) => !passed.includes(r));
    const score = critical.length ? critical.reduce((s, r) => s + r.points, 0) : passed.reduce((s, r) => s + r.points, 0);
    const scoring: KubesecResult["scoring"] = {};
    if (critical.length) scoring.critical = critical.map(view);
    if (passed.length) scoring.passed = passed.map(view);
    if (advise.length) scoring.advise = advise.map(view);
    return { object, valid: true, fileName, message: critical.length ? `Failed with a score of ${score} points` : `Passed with a score of ${score} points`, score, scoring };
  });
}

export const kubesec: Command = (ctx: CmdCtx) => {
  const [sub, ...rest] = ctx.argv.slice(1);
  if (!sub || sub === "--help" || sub === "-h" || sub === "help") return ok("Validate Kubernetes resource security policies\n\nUsage:\n  kubesec [command]\n\nAvailable Commands:\n  help        Help about any command\n  http        Starts kubesec HTTP server on the specified port\n  scan        Scans Kubernetes resource YAML or JSON\n  version     Prints the version of kubesec\n");
  if (sub === "version") return ok("version 2.14.1\ngit commit 6b2d7ce\nbuild date 2024-06-03T09:40:10Z\n");
  if (sub !== "scan") return fail(`Error: unknown command "${sub}" for "kubesec"\nRun 'kubesec --help' for usage.`);
  const a = parseArgs(rest, { bool: ["exit-code"], string: ["format", "f", "output", "o", "template"] });
  const target = a.positional[0];
  if (!target) return fail("Error: file path is required");
  let text: string;
  let fileName = target;
  if (target === "-") {
    text = ctx.stdin;
    fileName = "STDIN";
  } else {
    const p = abs(ctx, target);
    if (!ctx.rt.vfs.isFile(p)) return fail(`Error: open ${target}: no such file or directory`);
    text = ctx.rt.vfs.read(p);
  }
  let results: KubesecResult[];
  try {
    results = kubesecScan(text, fileName);
  } catch (e) {
    return fail(`Error: ${(e as Error).message.split("\n")[0]}`);
  }
  const outFile = (a.flags.output ?? a.flags.o) as string | undefined;
  const json = JSON.stringify(results, null, 2) + "\n";
  if (outFile) {
    ctx.rt.vfs.write(abs(ctx, outFile), json);
    return { stdout: "", code: 0 };
  }
  return { stdout: json, code: results.some((r) => r.score < 0) ? 2 : 0 };
};

export const SUPPLY_CHAIN_COMMANDS: Record<string, Command> = { kubesec, jq, cosign, hadolint, "kube-linter": kubeLinter };

