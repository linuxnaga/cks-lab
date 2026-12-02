/** kube-linter: static checks of Kubernetes manifests, with config files and ignore annotations. */
import YAML from "yaml";
import type { Command } from "../shell";
import { abs, fail, ok, parseArgs } from "./util";

type Spec = Record<string, unknown>;

interface Check {
  name: string;
  description: string;
  remediation: string;
  default: boolean;
  run: (pod: Spec, containers: Spec[], obj: Spec) => string[];
}

const SENSITIVE = ["/", "/boot", "/dev", "/etc", "/lib", "/proc", "/sys", "/usr", "/var/run/docker.sock", "/var/run/containerd/containerd.sock", "/run/containerd/containerd.sock"];
const SECRET_ENV = /(SECRET|PASSWORD|PASSWD|TOKEN|API_?KEY|PRIVATE_?KEY|CREDENTIAL)/i;

const sc = (c: Spec) => (c.securityContext ?? {}) as Spec;
const hostVolumes = (pod: Spec) => ((pod.volumes as Spec[] | undefined) ?? []).filter((v) => v.hostPath);
const mountsOf = (c: Spec, vol: Spec) => ((c.volumeMounts as Spec[] | undefined) ?? []).filter((m) => m.name === vol.name);
const hostPath = (v: Spec) => String((v.hostPath as Spec).path ?? "").replace(/\/$/, "") || "/";

const CHECKS: Check[] = [
  {
    name: "default-service-account",
    description: "Indicates when pods use the default service account.",
    remediation: "Create a dedicated service account for your pod. Refer to https://kubernetes.io/docs/tasks/configure-pod-container/configure-service-account/ for details.",
    default: false,
    run: (pod) => (!pod.serviceAccountName || pod.serviceAccountName === "default" ? ['found matching serviceAccount ("default")'] : []),
  },
  {
    name: "docker-sock",
    description: "Alert on deployments with docker.sock mounted in containers.",
    remediation: "Ensure the Docker socket is not mounted inside any containers by removing the associated Volume and VolumeMount in deployment(s).",
    default: true,
    run: (pod, cs) => hostVolumes(pod).filter((v) => /docker\.sock$/.test(hostPath(v))).flatMap((v) => cs.filter((c) => mountsOf(c, v).length).map((c) => `host system directory "${hostPath(v)}" is mounted on container "${c.name}"`)),
  },
  {
    name: "drop-net-raw-capability",
    description: "Indicates when containers do not drop NET_RAW capability",
    remediation: "NET_RAW makes it so that an application within the container is able to craft raw packets, use raw sockets, and bind to any address. Remove this capability in the containers under containers security contexts.",
    default: true,
    run: (_p, cs) =>
      cs.flatMap((c) => {
        const drop = (((sc(c).capabilities as Spec | undefined)?.drop as string[] | undefined) ?? []).map((x) => x.toUpperCase());
        return drop.includes("ALL") || drop.includes("NET_RAW") ? [] : [`container "${c.name}" has DROP capabilities: [${drop.map((d) => `"${d}"`).join(" ")}], but does not drop capability "NET_RAW" which is required`];
      }),
  },
  {
    name: "env-var-secret",
    description: "Indicates when objects use a secret in an environment variable.",
    remediation: "Do not use raw secrets in environment variables. Instead, either mount the secret as a file or use a secretKeyRef. Refer to https://kubernetes.io/docs/concepts/configuration/secret/#using-secrets for details.",
    default: true,
    run: (_p, cs) => cs.flatMap((c) => ((c.env as Spec[] | undefined) ?? []).filter((e) => e.value !== undefined && String(e.value) !== "" && SECRET_ENV.test(String(e.name))).map((e) => `environment variable ${e.name} in container "${c.name}" found`)),
  },
  { name: "host-ipc", description: "Alert on pods/deployment-likes with sharing host's IPC namespace", remediation: "Ensure the host's IPC namespace is not shared.", default: true, run: (pod) => (pod.hostIPC === true ? ["resource shares host's IPC namespace (via hostIPC=true)."] : []) },
  { name: "host-network", description: "Alert on pods/deployment-likes with sharing host's network namespace", remediation: "Ensure the host's network namespace is not shared.", default: true, run: (pod) => (pod.hostNetwork === true ? ["resource shares host's network namespace (via hostNetwork=true)."] : []) },
  { name: "host-pid", description: "Alert on pods/deployment-likes with sharing host's process namespace", remediation: "Ensure the host's process namespace is not shared.", default: true, run: (pod) => (pod.hostPID === true ? ["object shares the host's process namespace (via hostPID=true)."] : []) },
  {
    name: "latest-tag",
    description: "Indicates when a deployment-like object is running a container with an invalid container image",
    remediation: "Use a container image with a specific tag other than latest.",
    default: true,
    run: (_p, cs) =>
      cs.flatMap((c) => {
        const img = String(c.image ?? "");
        const last = img.split("@")[0].split("/").pop() ?? "";
        const bad = !img.includes("@") && (!last.includes(":") || last.endsWith(":latest"));
        return bad ? [`The container "${c.name}" is using an invalid container image, "${img}". Please use images that are not blocked by the \`BlockList\` criteria : [".*:(latest)$" "^[^:]*$" "(.*/[^:]+)$"]`] : [];
      }),
  },
  {
    name: "no-anti-affinity",
    description: "Indicates when deployments with multiple replicas fail to specify inter-pod anti-affinity, to ensure that the orchestrator attempts to schedule replicas on different nodes.",
    remediation: "Specify anti-affinity in your pod specification to ensure that the orchestrator attempts to schedule replicas on different nodes.",
    default: true,
    run: (pod, _c, obj) => {
      const r = Number(((obj.spec as Spec | undefined)?.replicas as number | undefined) ?? 1);
      return obj.kind !== "Pod" && r > 1 && !(pod.affinity as Spec | undefined)?.podAntiAffinity ? [`object has ${r} replicas but does not specify inter pod anti-affinity`] : [];
    },
  },
  { name: "no-liveness-probe", description: "Indicates when containers fail to specify a liveness probe.", remediation: "Specify a liveness probe in your container. Refer to https://kubernetes.io/docs/tasks/configure-pod-container/configure-liveness-readiness-startup-probes/ for details.", default: false, run: (_p, cs) => cs.filter((c) => !c.livenessProbe).map((c) => `container "${c.name}" does not specify a liveness probe`) },
  { name: "no-readiness-probe", description: "Indicates when containers fail to specify a readiness probe.", remediation: "Specify a readiness probe in your container. Refer to https://kubernetes.io/docs/tasks/configure-pod-container/configure-liveness-readiness-startup-probes/ for details.", default: false, run: (_p, cs) => cs.filter((c) => !c.readinessProbe).map((c) => `container "${c.name}" does not specify a readiness probe`) },
  { name: "no-read-only-root-fs", description: "Indicates when containers are running without a read-only root filesystem.", remediation: "Set readOnlyRootFilesystem to true in the container securityContext.", default: true, run: (_p, cs) => cs.filter((c) => sc(c).readOnlyRootFilesystem !== true).map((c) => `container "${c.name}" does not have a read-only root file system`) },
  {
    name: "privilege-escalation-container",
    description: "Alert on containers of allowing privilege escalation that could gain more privileges than its parent process.",
    remediation: "Ensure containers do not allow privilege escalation by setting allowPrivilegeEscalation=false, privileged=false and removing CAP_SYS_ADMIN capability. See https://kubernetes.io/docs/tasks/configure-pod-container/security-context/ for more details.",
    default: true,
    run: (_p, cs) =>
      cs.flatMap((c) => {
        const s = sc(c);
        const adds = (((s.capabilities as Spec | undefined)?.add as string[] | undefined) ?? []).map((x) => x.toUpperCase().replace(/^CAP_/, ""));
        if (s.allowPrivilegeEscalation === true) return [`container "${c.name}" has AllowPrivilegeEscalation set to true.`];
        if (s.privileged === true && s.allowPrivilegeEscalation !== false) return [`container "${c.name}" has AllowPrivilegeEscalation set to true (implied by privileged).`];
        if (adds.includes("SYS_ADMIN")) return [`container "${c.name}" has SYS_ADMIN capability hence allows privilege escalation.`];
        return [];
      }),
  },
  { name: "privileged-container", description: "Indicates when deployments have containers running in privileged mode.", remediation: "Do not run your container as privileged unless it is required.", default: true, run: (_p, cs) => cs.filter((c) => sc(c).privileged === true).map((c) => `container "${c.name}" is privileged`) },
  {
    name: "run-as-non-root",
    description: "Indicates when containers are not set to runAsNonRoot.",
    remediation: "Set runAsUser to a non-zero number and runAsNonRoot to true in your pod or container securityContext. Refer to https://kubernetes.io/docs/tasks/configure-pod-container/security-context/ for details.",
    default: true,
    run: (pod, cs) => {
      const ps = (pod.securityContext ?? {}) as Spec;
      return cs.filter((c) => {
        const nonRoot = sc(c).runAsNonRoot ?? ps.runAsNonRoot;
        const user = sc(c).runAsUser ?? ps.runAsUser;
        return !(nonRoot === true || (user !== undefined && Number(user) > 0));
      }).map((c) => `container "${c.name}" is not set to runAsNonRoot`);
    },
  },
  {
    name: "sensitive-host-mounts",
    description: "Alert on deployments with sensitive host system directories mounted in containers",
    remediation: "Ensure sensitive host system directories are not mounted in containers by removing those Volumes and VolumeMounts.",
    default: true,
    run: (pod, cs) => hostVolumes(pod).filter((v) => SENSITIVE.includes(hostPath(v)) && !/docker\.sock$/.test(hostPath(v))).flatMap((v) => cs.filter((c) => mountsOf(c, v).length).map((c) => `host system directory "${hostPath(v)}" is mounted on container "${c.name}"`)),
  },
  { name: "ssh-port", description: "Indicates when deployment-like objects are exposing port 22, which is commonly reserved for SSH access.", remediation: "Ensure that non-SSH services are not using port 22. Confirm that any actual SSH servers have been vetted.", default: true, run: (_p, cs) => cs.flatMap((c) => ((c.ports as Spec[] | undefined) ?? []).filter((p) => Number(p.containerPort) === 22).map(() => `port 22 and protocol "TCP" in container "${c.name}" found`)) },
  { name: "unset-cpu-requirements", description: "Indicates when containers do not have CPU requests and limits set.", remediation: "Set CPU requests for your container based on its requirements. Refer to https://kubernetes.io/docs/concepts/configuration/manage-resources-containers/#requests-and-limits for details.", default: true, run: (_p, cs) => cs.filter((c) => !((c.resources as Spec | undefined)?.requests as Spec | undefined)?.cpu).map((c) => `container "${c.name}" has cpu request 0`) },
  { name: "unset-memory-requirements", description: "Indicates when containers do not have memory requests and limits set.", remediation: "Set memory limits for your container based on its requirements. Refer to https://kubernetes.io/docs/concepts/configuration/manage-resources-containers/#requests-and-limits for details.", default: true, run: (_p, cs) => cs.filter((c) => !((c.resources as Spec | undefined)?.limits as Spec | undefined)?.memory).map((c) => `container "${c.name}" has memory limit 0`) },
  { name: "writable-host-mount", description: "Indicates when containers mount a host path as writable.", remediation: "Set containers to mount host paths as readOnly, if you need to access files on the host.", default: true, run: (pod, cs) => hostVolumes(pod).flatMap((v) => cs.flatMap((c) => mountsOf(c, v).filter((m) => m.readOnly !== true).map(() => `container "${c.name}" mounts path "${hostPath(v)}" on the host as writable`))) },
];

function podOf(o: Spec): Spec | undefined {
  const spec = o.spec as Spec | undefined;
  if (!spec) return undefined;
  if (o.kind === "Pod") return spec;
  if (o.kind === "CronJob") return ((((spec.jobTemplate as Spec | undefined)?.spec as Spec | undefined)?.template as Spec | undefined)?.spec as Spec | undefined) ?? undefined;
  if (["Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "ReplicationController"].includes(String(o.kind))) return (spec.template as Spec | undefined)?.spec as Spec | undefined;
  return undefined;
}

export interface LintReport {
  file: string;
  check: string;
  message: string;
  remediation: string;
  object: { namespace: string; name: string; apiVersion: string; kind: string };
}

export function lint(files: { path: string; content: string }[], enabled: Set<string>): { reports: LintReport[]; error?: string } {
  const reports: LintReport[] = [];
  for (const f of files) {
    let docs: Spec[];
    try {
      docs = YAML.parseAllDocuments(f.content).map((d) => d.toJSON() as Spec | null).filter((d): d is Spec => !!d && typeof d === "object");
    } catch (e) {
      return { reports, error: `failed to load "${f.path}": ${(e as Error).message.split("\n")[0]}` };
    }
    for (const o of docs) {
      const meta = (o.metadata ?? {}) as Spec;
      const annotations = (meta.annotations ?? {}) as Record<string, string>;
      if ("kube-linter.io/ignore-all" in annotations) continue;
      const pod = podOf(o);
      if (!pod) continue;
      const cs = [...(((pod.initContainers as Spec[] | undefined) ?? [])), ...(((pod.containers as Spec[] | undefined) ?? []))];
      for (const c of CHECKS) {
        if (!enabled.has(c.name) || `ignore-check.kube-linter.io/${c.name}` in annotations) continue;
        for (const message of c.run(pod, cs, o)) reports.push({ file: f.path, check: c.name, message, remediation: c.remediation, object: { namespace: String(meta.namespace ?? ""), name: String(meta.name ?? ""), apiVersion: String(o.apiVersion ?? ""), kind: String(o.kind ?? "") } });
      }
    }
  }
  return { reports };
}

export const kubeLinter: Command = (ctx) => {
  const [sub, ...rest] = ctx.argv.slice(1);
  if (!sub || sub === "--help" || sub === "-h" || sub === "help") return ok("Usage:\n  kube-linter [command]\n\nAvailable Commands:\n  checks      View more information on lint checks\n  lint        Lint Kubernetes YAML files and Helm charts\n  templates   View more information on check templates\n  version     Print version and exit\n");
  if (sub === "version") return ok("0.7.1\n");
  if (sub === "checks") {
    if (rest[0] !== "list") return fail(`Error: unknown command "${rest[0] ?? ""}" for "kube-linter checks"`);
    return ok(CHECKS.map((c) => `Name: ${c.name}\nDescription: ${c.description}\nRemediation: ${c.remediation}\nEnabled by default: ${c.default}\n`).join("\n------------------------------\n\n"));
  }
  if (sub !== "lint") return fail(`Error: unknown command "${sub}" for "kube-linter"\nRun 'kube-linter --help' for usage.`);
  const a = parseArgs(rest, { bool: ["add-all-built-in", "do-not-auto-add-defaults", "fail-if-no-objects-found", "fail-on-invalid-resource", "verbose", "v"], string: ["config", "include", "exclude", "format"] });
  if (!a.positional.length) return fail("Error: requires at least 1 arg(s), only received 0");
  let cfg: { checks?: { addAllBuiltIn?: boolean; doNotAutoAddDefaults?: boolean; include?: string[]; exclude?: string[] } } = {};
  const cfgPath = (a.flags.config as string | undefined) ?? [".kube-linter.yaml", ".kube-linter.yml"].find((f) => ctx.rt.vfs.isFile(abs(ctx, f)));
  if (cfgPath) {
    const p = abs(ctx, cfgPath);
    if (!ctx.rt.vfs.isFile(p)) return fail(`Error: failed to load config: open ${cfgPath}: no such file or directory`);
    try {
      cfg = (YAML.parse(ctx.rt.vfs.read(p)) ?? {}) as typeof cfg;
    } catch (e) {
      return fail(`Error: failed to load config: ${(e as Error).message.split("\n")[0]}`);
    }
  }
  const split = (v: unknown) => (v === undefined ? [] : String(v).split(",").map((s) => s.trim()).filter(Boolean));
  const include = [...(cfg.checks?.include ?? []), ...(a.multi.include ?? []).flatMap(split)];
  const exclude = [...(cfg.checks?.exclude ?? []), ...(a.multi.exclude ?? []).flatMap(split)];
  for (const n of [...include, ...exclude]) if (!CHECKS.some((c) => c.name === n)) return fail(`Error: enabled checks validation error: [check "${n}" not found]`);
  const enabled = new Set<string>();
  const all = a.flags["add-all-built-in"] || cfg.checks?.addAllBuiltIn;
  const noDefaults = a.flags["do-not-auto-add-defaults"] || cfg.checks?.doNotAutoAddDefaults;
  for (const c of CHECKS) if (all || (!noDefaults && c.default)) enabled.add(c.name);
  for (const n of include) enabled.add(n);
  for (const n of exclude) enabled.delete(n);
  const files: { path: string; content: string }[] = [];
  for (const t of a.positional) {
    const p = abs(ctx, t);
    if (!ctx.rt.vfs.exists(p)) return fail(`Error: failed to load from ${t}: lstat ${t}: no such file or directory`);
    if (ctx.rt.vfs.isDir(p)) {
      for (const f of ctx.rt.vfs.walk(p)) if (/\.ya?ml$/.test(f) && ctx.rt.vfs.isFile(f)) files.push({ path: t.replace(/\/$/, "") + f.slice(p.length), content: ctx.rt.vfs.read(f) });
    } else files.push({ path: t, content: ctx.rt.vfs.read(p) });
  }
  const res = lint(files, enabled);
  if (res.error) return fail(`Error: ${res.error}`);
  const reports = res.reports;
  if (a.flags.format === "json") {
    const doc = {
      Checks: CHECKS.filter((c) => enabled.has(c.name)).map((c) => ({ name: c.name, description: c.description, remediation: c.remediation })),
      Reports: reports.map((r) => ({ Diagnostic: { Message: r.message }, Check: r.check, Remediation: r.remediation, Object: { Metadata: { FilePath: r.file }, K8sObject: { Namespace: r.object.namespace, Name: r.object.name, GroupVersionKind: { Group: r.object.apiVersion.includes("/") ? r.object.apiVersion.split("/")[0] : "", Version: r.object.apiVersion.split("/").pop(), Kind: r.object.kind } } } })),
      Summary: { ChecksStatus: reports.length ? "Failed" : "Passed", KubeLinterVersion: "0.7.1" },
    };
    return { stdout: JSON.stringify(doc, null, 2) + "\n", code: reports.length ? 1 : 0 };
  }
  if (!reports.length) return { stdout: "KubeLinter 0.7.1\n\nNo lint errors found!\n", code: 0 };
  const body = reports.map((r) => `${r.file}: (object: ${r.object.namespace || "<no namespace>"}/${r.object.name} ${r.object.apiVersion}, Kind=${r.object.kind}) ${r.message} (check: ${r.check}, remediation: ${r.remediation})`).join("\n\n");
  return { stdout: `KubeLinter 0.7.1\n\n${body}\n\n`, stderr: `Error: found ${reports.length} lint errors\n`, code: 1 };
};
