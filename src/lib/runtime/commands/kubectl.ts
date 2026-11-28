/** kubectl for the mock cluster. */
import YAML from "yaml";
import type { CmdCtx, CmdResult, Command } from "../shell";
import { abs, age, fail, ok, parseArgs, table, type ParsedArgs } from "./util";
import { type K8sObject, KINDS, allKinds, type KindInfo, clone, queryAll, deepMerge, matchesSelector, parseSelectorString, resolveKind, shortHash, toYaml } from "../k8s";
import { ApiError, podContainers } from "../cluster";
import { jsonpath } from "./jsonpath";
import { parseSubject } from "../rbac";
import { kubeconfigPath, loadKubeconfig, resolveIdentity, saveKubeconfig } from "../kubeconfig";
import { K8S_VERSION, NODE_IP } from "../control-plane";
import { decodePem, fromBase64, makeCert, toBase64 } from "../crypto";
import { curl, nc, wget } from "./net";
import { canResolveDns, dnsLookup } from "../network";
import { printerColumns } from "../crd";
import { capHex, confinementOf } from "../confinement";
import { KERNEL_RELEASE } from "../host";
import { lookupImage } from "../images";
import { jobFromCronJob, revisions, validCron } from "../controllers";
import { kubeletTlsOk, metricsAvailable, topNodes, topPods } from "../metrics";
import { nodeAllocatable, nodeRequested, parseTaintArg, podRequests } from "../scheduler";
import { KustomizeError, kustomizeBuild, kustomizeYaml, strategicMerge } from "../kustomize";
import { containerScript, isSidecar, podScriptFiles, scriptFollows, scriptOutput } from "../lifecycle";
import { parseQuantity } from "../admission";
import { downwardFiles, podFieldValue, resourceFieldValue } from "../downward";

/** The OCI runtime handler a pod runs with (runc unless its RuntimeClass names another). */
function runtimeHandler(ctx: CmdCtx, pod: K8sObject): string {
  const rc = (pod.spec as Record<string, unknown> | undefined)?.runtimeClassName as string | undefined;
  if (!rc) return "runc";
  return String((ctx.rt.cluster.get("RuntimeClass", rc) as Record<string, unknown> | undefined)?.handler ?? "runc");
}

type Spec = Record<string, unknown>;

const SPEC = {
  bool: ["A", "all-namespaces", "show-labels", "no-headers", "watch", "w", "all", "force", "i", "t", "stdin", "tty", "overwrite", "list", "recursive", "R", "export", "rm", "wait", "previous", "p", "local", "client", "ignore-not-found", "server-side", "save-config", "now", "ignore-daemonsets", "delete-emptydir-data", "disable-eviction", "embed-certs", "raw", "minify", "current", "containers", "sum", "show-capacity", "global-default", "all-containers", "prefix"],
  string: ["client-certificate", "client-key", "server", "certificate-authority", "token", "cluster", "n", "namespace", "o", "output", "l", "selector", "f", "filename", "dry-run", "image", "labels", "port", "restart", "as", "as-group", "c", "container", "from-literal", "from-file", "from-env-file", "cert", "key", "type", "verb", "resource", "resource-name", "role", "clusterrole", "user", "group", "serviceaccount", "replicas", "class", "rule", "annotation", "env", "grace-period", "field-selector", "target-port", "name", "protocol", "docker-server", "docker-username", "docker-password", "docker-email", "duration", "tcp", "template", "sort-by", "context", "kubeconfig", "subresource", "timeout", "tail", "since", "command", "patch", "s", "serviceaccount-name", "overrides", "to-revision", "min-available", "max-unavailable", "value", "description", "preemption-policy", "hard", "k", "kustomize", "schedule", "from", "min", "max", "cpu-percent", "requests", "limits", "revision", "record", "external-name", "clusterip", "node-port"],
  alias: { "all-namespaces": "A", namespace: "n", output: "o", selector: "l", filename: "f", container: "c", stdin: "i", tty: "t", recursive: "R", "show-label": "show-labels" },
};

const CONN_REFUSED = `The connection to the server ${NODE_IP}:6443 was refused - did you specify the right host or port?\n`;

function apiGroupOf(info: KindInfo): string {
  return info.apiVersion.includes("/") ? info.apiVersion.split("/")[0] : "";
}

function qualified(info: KindInfo): string {
  const g = apiGroupOf(info);
  return g ? `${info.singular}.${g}` : info.singular;
}

function nsOf(a: ParsedArgs): string {
  return (a.flags.n as string) || "default";
}

function allObjects(ctx: CmdCtx, kind: string, ns: string | null): K8sObject[] {
  const base = ctx.rt.cluster.list(kind, ns);
  const mirrors = kind === "Pod" ? ctx.rt.staticPods().filter((p) => ns === null || p.metadata.namespace === ns) : [];
  if (mirrors.length) {
    return [...base, ...mirrors].sort((x, y) => (x.metadata.namespace ?? "").localeCompare(y.metadata.namespace ?? "") || x.metadata.name.localeCompare(y.metadata.name));
  }
  return base;
}

function getObject(ctx: CmdCtx, kind: string, name: string, ns: string): K8sObject | undefined {
  if (kind === "Pod") {
    const sp = ctx.rt.staticPods().find((p) => p.metadata.name === name && p.metadata.namespace === ns);
    if (sp) return sp;
  }
  return ctx.rt.cluster.get(kind, name, ns);
}

function notFound(info: KindInfo, name: string): string {
  const g = apiGroupOf(info);
  return `Error from server (NotFound): ${info.plural}${g ? "." + g : ""} "${name}" not found\n`;
}

function forbidden(user: string, verb: string, info: KindInfo, ns?: string, name?: string): string {
  const g = apiGroupOf(info);
  return `Error from server (Forbidden): ${info.plural}${g ? "." + g : ""}${name ? ` "${name}"` : ""} is forbidden: User "${user}" cannot ${verb} resource "${info.plural}" in API group "${g}"${info.namespaced && ns ? ` in the namespace "${ns}"` : " at the cluster scope"}\n`;
}

function checkAs(ctx: CmdCtx, a: ParsedArgs, verb: string, info: KindInfo, ns: string, name?: string): string | undefined {
  const as = a.flags.as as string | undefined;
  if (!as) return undefined;
  const subject = parseSubject(as, a.multi["as-group"] ?? []);
  const res = ctx.rt.authorize(subject, verb, info.plural + (a.flags.subresource ? `/${a.flags.subresource}` : ""), info.namespaced ? ns : undefined, name);
  return res.allowed ? undefined : forbidden(as, verb, info, ns, name);
}

// ---------------------------------------------------------------------------
// Tables
// ---------------------------------------------------------------------------

function podReady(p: K8sObject): string {
  const st = ((p as Spec).status as Spec | undefined) ?? {};
  const cs = (st.containerStatuses as Spec[]) ?? [];
  const spec = (p.spec ?? {}) as Spec;
  // Native sidecars (restartPolicy: Always init containers) count in READY, as kubectl shows them.
  const sidecars = ((spec.initContainers as Spec[]) ?? []).filter(isSidecar);
  const sidecarReady = ((st.initContainerStatuses as Spec[]) ?? []).filter((c) => sidecars.some((x) => x.name === c.name) && c.ready).length;
  const total = ((spec.containers as Spec[]) ?? []).length + sidecars.length;
  return `${cs.filter((c) => c.ready).length + sidecarReady}/${total}`;
}

function podStatus(p: K8sObject): string {
  const st = (p as Spec).status as Spec | undefined;
  const cs = (st?.containerStatuses as Spec[]) ?? [];
  if (st?.phase === "Failed" && st.reason) return String(st.reason);
  const inits = ((p.spec as Spec | undefined)?.initContainers as Spec[] | undefined) ?? [];
  const ics = (st?.initContainerStatuses as Spec[]) ?? [];
  const initialized = ((st?.conditions as Spec[] | undefined) ?? []).find((c) => c.type === "Initialized");
  if (inits.length && initialized?.status === "False") {
    let done = 0;
    for (const c of inits) {
      const s = ics.find((x) => x.name === c.name);
      const state = (s?.state ?? {}) as Spec;
      if ((state.terminated as Spec | undefined)?.exitCode === 0 || (isSidecar(c) && state.running)) {
        done++;
        continue;
      }
      const w = (state.waiting as Spec | undefined)?.reason;
      if (w && w !== "PodInitializing") return `Init:${w}`;
      if (state.terminated) return `Init:${(state.terminated as Spec).reason ?? "Error"}`;
      break;
    }
    return `Init:${done}/${inits.length}`;
  }
  const waiting = cs.map((c) => ((c.state as Spec | undefined)?.waiting as Spec | undefined)?.reason).find((r) => r && r !== "PodInitializing");
  if (waiting) return String(waiting);
  if (cs.some((c) => ((c.state as Spec | undefined)?.waiting as Spec | undefined)?.reason === "PodInitializing")) return "PodInitializing";
  if (st?.phase === "Succeeded" || st?.phase === "Failed") {
    const term = cs.map((c) => (c.state as Spec | undefined)?.terminated as Spec | undefined).find((t) => t && t.exitCode !== 0) ?? ((cs[0]?.state as Spec | undefined)?.terminated as Spec | undefined);
    return String(term?.reason ?? (st.phase === "Succeeded" ? "Completed" : "Error"));
  }
  return String(st?.phase ?? "Pending");
}

function restarts(p: K8sObject): string {
  const cs = (((p as Spec).status as Spec | undefined)?.containerStatuses as Spec[]) ?? [];
  return String(cs.reduce((n, c) => n + Number(c.restartCount ?? 0), 0));
}

function labelsStr(o: K8sObject): string {
  const l = o.metadata.labels ?? {};
  const s = Object.entries(l).map(([k, v]) => `${k}=${v}`).join(",");
  return s || "<none>";
}

function selectorStr(sel: Spec | undefined): string {
  if (!sel) return "<none>";
  const ml = Object.entries((sel.matchLabels as Record<string, string>) ?? {}).map(([k, v]) => `${k}=${v}`);
  const me = ((sel.matchExpressions as Spec[]) ?? []).map((e) => `${e.key} ${String(e.operator).toLowerCase()} (${((e.values as string[]) ?? []).join(",")})`);
  const all = [...ml, ...me];
  return all.length ? all.join(",") : "<none>";
}

function servicePorts(s: K8sObject): string {
  return (((s.spec as Spec).ports as Spec[]) ?? []).map((p) => `${p.port}${p.nodePort ? `:${p.nodePort}` : ""}/${p.protocol ?? "TCP"}`).join(",") || "<none>";
}

function durationOf(seconds: number): string {
  if (seconds % 86400 === 0) return `${seconds / 86400}d`;
  if (seconds % 3600 === 0) return `${seconds / 3600}h`;
  if (seconds % 60 === 0) return `${seconds / 60}m`;
  return `${seconds}s`;
}

function nodeStatus(ctx: CmdCtx, n: K8sObject): string {
  const base = n.metadata.name === "controlplane" && !ctx.rt.state.services.kubelet?.active ? "NotReady" : "Ready";
  return (n.spec as Spec | undefined)?.unschedulable ? `${base},SchedulingDisabled` : base;
}

function accessModes(m: unknown): string {
  const short: Record<string, string> = { ReadWriteOnce: "RWO", ReadOnlyMany: "ROX", ReadWriteMany: "RWX", ReadWriteOncePod: "RWOP" };
  return ((m as string[] | undefined) ?? []).map((x) => short[x] ?? x).join(",");
}

function hpaTargetsText(o: K8sObject): string {
  const metrics = (((o.spec as Spec).metrics as Spec[]) ?? []);
  const cur = ((((o as Spec).status as Spec | undefined)?.currentMetrics as Spec[]) ?? []);
  if (!metrics.length) return `cpu: ${cur.length ? "" : "<unknown>"}/${(o.spec as Spec).targetCPUUtilizationPercentage ?? 80}%`;
  return metrics
    .map((m, i) => {
      const r = (m.resource ?? {}) as Spec;
      const t = (r.target ?? {}) as Spec;
      const c = ((cur[i]?.resource as Spec | undefined)?.current as Spec | undefined)?.averageUtilization;
      return `${r.name}: ${c !== undefined ? `${c}%` : "<unknown>"}/${t.averageUtilization !== undefined ? `${t.averageUtilization}%` : t.averageValue ?? ""}`;
    })
    .join(", ");
}

function rows(ctx: CmdCtx, info: KindInfo, objs: K8sObject[], wide: boolean, withNs: boolean, showLabels: boolean): string[][] {
  const now = ctx.rt.clock();
  const a = (o: K8sObject) => age(o.metadata.creationTimestamp, now);
  const cond = (o: K8sObject, type: string) => String(((((o as Spec).status as Spec | undefined)?.conditions as Spec[] | undefined) ?? []).find((c) => c.type === type)?.status ?? "Unknown");
  let header: string[];
  let body: string[][];
  switch (info.kind) {
    case "Pod":
      header = ["NAME", "READY", "STATUS", "RESTARTS", "AGE", ...(wide ? ["IP", "NODE", "NOMINATED NODE", "READINESS GATES"] : [])];
      body = objs.map((p) => [p.metadata.name, podReady(p), podStatus(p), restarts(p), a(p), ...(wide ? [String(((p as Spec).status as Spec)?.podIP ?? "<none>"), String((p.spec as Spec).nodeName ?? "<none>"), "<none>", "<none>"] : [])]);
      break;
    case "Namespace":
      header = ["NAME", "STATUS", "AGE"];
      body = objs.map((o) => [o.metadata.name, "Active", a(o)]);
      break;
    case "Node":
      header = ["NAME", "STATUS", "ROLES", "AGE", "VERSION", ...(wide ? ["INTERNAL-IP", "EXTERNAL-IP", "OS-IMAGE", "KERNEL-VERSION", "CONTAINER-RUNTIME"] : [])];
      body = objs.map((o) => {
        const st = (o as Spec).status as Spec;
        const ni = (st?.nodeInfo ?? {}) as Spec;
        const ip = ((st?.addresses as Spec[]) ?? []).find((x) => x.type === "InternalIP")?.address;
        return [o.metadata.name, nodeStatus(ctx, o), o.metadata.labels?.["node-role.kubernetes.io/control-plane"] !== undefined ? "control-plane" : "<none>", a(o), String(ni.kubeletVersion ?? K8S_VERSION), ...(wide ? [String(ip ?? ""), "<none>", String(ni.osImage ?? ""), String(ni.kernelVersion ?? ""), String(ni.containerRuntimeVersion ?? "")] : [])];
      });
      break;
    case "Service":
      header = ["NAME", "TYPE", "CLUSTER-IP", "EXTERNAL-IP", "PORT(S)", "AGE", ...(wide ? ["SELECTOR"] : [])];
      body = objs.map((s) => [s.metadata.name, String((s.spec as Spec).type ?? "ClusterIP"), String((s.spec as Spec).clusterIP ?? "None"), "<none>", servicePorts(s), a(s), ...(wide ? [Object.entries(((s.spec as Spec).selector as Record<string, string>) ?? {}).map(([k, v]) => `${k}=${v}`).join(",") || "<none>"] : [])]);
      break;
    case "Deployment":
      header = ["NAME", "READY", "UP-TO-DATE", "AVAILABLE", "AGE", ...(wide ? ["CONTAINERS", "IMAGES", "SELECTOR"] : [])];
      body = objs.map((d) => {
        const st = ((d as Spec).status ?? {}) as Spec;
        const tmpl = ((d.spec as Spec).template as Spec).spec as Spec;
        const cs = (tmpl.containers as Spec[]) ?? [];
        return [d.metadata.name, `${st.readyReplicas ?? 0}/${(d.spec as Spec).replicas ?? 1}`, String(st.updatedReplicas ?? st.readyReplicas ?? 0), String(st.availableReplicas ?? 0), a(d), ...(wide ? [cs.map((c) => c.name).join(","), cs.map((c) => c.image).join(","), selectorStr((d.spec as Spec).selector as Spec)] : [])];
      });
      break;
    case "DaemonSet":
      header = ["NAME", "DESIRED", "CURRENT", "READY", "UP-TO-DATE", "AVAILABLE", "NODE SELECTOR", "AGE"];
      body = objs.map((d) => {
        const n = String((((d as Spec).status ?? {}) as Spec).readyReplicas ?? 0);
        return [d.metadata.name, n, n, n, n, n, "kubernetes.io/os=linux", a(d)];
      });
      break;
    case "StatefulSet":
      header = ["NAME", "READY", "AGE"];
      body = objs.map((d) => [d.metadata.name, `${(((d as Spec).status ?? {}) as Spec).readyReplicas ?? 0}/${(d.spec as Spec).replicas ?? 1}`, a(d)]);
      break;
    case "NetworkPolicy":
      header = ["NAME", "POD-SELECTOR", "AGE"];
      body = objs.map((o) => [o.metadata.name, selectorStr((o.spec as Spec).podSelector as Spec), a(o)]);
      break;
    case "Secret":
      header = ["NAME", "TYPE", "DATA", "AGE"];
      body = objs.map((o) => [o.metadata.name, String((o as Spec).type ?? "Opaque"), String(Object.keys(((o as Spec).data as object) ?? {}).length), a(o)]);
      break;
    case "ConfigMap":
      header = ["NAME", "DATA", "AGE"];
      body = objs.map((o) => [o.metadata.name, String(Object.keys(((o as Spec).data as object) ?? {}).length), a(o)]);
      break;
    case "ServiceAccount":
      header = ["NAME", "SECRETS", "AGE"];
      body = objs.map((o) => [o.metadata.name, String((((o as Spec).secrets as unknown[]) ?? []).length), a(o)]);
      break;
    case "Role":
    case "ClusterRole":
      header = ["NAME", "CREATED AT"];
      body = objs.map((o) => [o.metadata.name, String(o.metadata.creationTimestamp)]);
      break;
    case "RoleBinding":
    case "ClusterRoleBinding":
      header = ["NAME", "ROLE", "AGE", ...(wide ? ["USERS", "GROUPS", "SERVICEACCOUNTS"] : [])];
      body = objs.map((o) => {
        const rr = (o as Spec).roleRef as Spec;
        const subs = ((o as Spec).subjects as Spec[]) ?? [];
        const by = (k: string) => subs.filter((s) => s.kind === k).map((s) => (k === "ServiceAccount" ? `${s.namespace ?? o.metadata.namespace}/${s.name}` : String(s.name))).join(", ");
        return [o.metadata.name, `${rr.kind}/${rr.name}`, a(o), ...(wide ? [by("User"), by("Group"), by("ServiceAccount")] : [])];
      });
      break;
    case "Ingress":
      header = ["NAME", "CLASS", "HOSTS", "ADDRESS", "PORTS", "AGE"];
      body = objs.map((o) => {
        const spec = o.spec as Spec;
        const hosts = ((spec.rules as Spec[]) ?? []).map((r) => r.host ?? "*").join(",") || "*";
        return [o.metadata.name, String(spec.ingressClassName ?? "<none>"), hosts, NODE_IP, spec.tls ? "80, 443" : "80", a(o)];
      });
      break;
    case "GatewayClass":
      header = ["NAME", "CONTROLLER", "ACCEPTED", "AGE"];
      body = objs.map((o) => [o.metadata.name, String((o.spec as Spec)?.controllerName ?? ""), cond(o, "Accepted"), a(o)]);
      break;
    case "Gateway":
      header = ["NAME", "CLASS", "ADDRESS", "PROGRAMMED", "AGE"];
      body = objs.map((o) => [o.metadata.name, String((o.spec as Spec)?.gatewayClassName ?? ""), String(((((o as Spec).status as Spec | undefined)?.addresses as Spec[] | undefined) ?? [])[0]?.value ?? ""), cond(o, "Programmed"), a(o)]);
      break;
    case "HTTPRoute":
      header = ["NAME", "HOSTNAMES", "AGE"];
      body = objs.map((o) => [o.metadata.name, JSON.stringify(((o.spec as Spec)?.hostnames as string[] | undefined) ?? []).replace(/,/g, ","), a(o)]);
      break;
    case "EndpointSlice":
      header = ["NAME", "ADDRESSTYPE", "PORTS", "ENDPOINTS", "AGE"];
      body = objs.map((o) => {
        const ports = (((o as Spec).ports as Spec[] | undefined) ?? []).map((p) => String(p.port)).join(",") || "<unset>";
        const addrs = (((o as Spec).endpoints as Spec[] | undefined) ?? []).flatMap((e) => (e.addresses as string[] | undefined) ?? []);
        return [o.metadata.name, String((o as Spec).addressType ?? "IPv4"), ports, addrs.length ? addrs.slice(0, 3).join(",") + (addrs.length > 3 ? ` + ${addrs.length - 3} more...` : "") : "<unset>", a(o)];
      });
      break;
    case "CustomResourceDefinition":
      header = ["NAME", "CREATED AT"];
      body = objs.map((o) => [o.metadata.name, String(o.metadata.creationTimestamp)]);
      break;
    case "IngressClass":
      header = ["NAME", "CONTROLLER", "PARAMETERS", "AGE"];
      body = objs.map((o) => [o.metadata.name, String((o.spec as Spec)?.controller ?? ""), "<none>", a(o)]);
      break;
    case "PeerAuthentication":
      header = ["NAME", "MODE", "AGE"];
      body = objs.map((o) => [o.metadata.name, String((((o.spec as Spec | undefined)?.mtls as Spec | undefined)?.mode) ?? ""), a(o)]);
      break;
    case "AuthorizationPolicy":
      header = ["NAME", "ACTION", "AGE"];
      body = objs.map((o) => [o.metadata.name, String(((o.spec as Spec | undefined)?.action as string | undefined) ?? "ALLOW"), a(o)]);
      break;
    case "ValidatingAdmissionPolicy":
      header = ["NAME", "VALIDATIONS", "PARAMKIND", "AGE"];
      body = objs.map((o) => [o.metadata.name, String((((o.spec as Spec | undefined)?.validations as unknown[]) ?? []).length), "<unset>", a(o)]);
      break;
    case "ValidatingAdmissionPolicyBinding":
      header = ["NAME", "POLICYNAME", "PARAMREF", "AGE"];
      body = objs.map((o) => [o.metadata.name, String((o.spec as Spec | undefined)?.policyName ?? ""), "<unset>", a(o)]);
      break;
    case "ResourceQuota":
      header = ["NAME", "REQUEST", "LIMIT", "AGE"];
      body = objs.map((o) => {
        const st = ((o as Spec).status ?? {}) as { hard?: Record<string, string>; used?: Record<string, string> };
        const keys = Object.keys(st.hard ?? {});
        const fmt = (ks: string[]) => ks.map((k) => `${k}: ${st.used?.[k] ?? "0"}/${st.hard?.[k]}`).join(", ");
        return [o.metadata.name, fmt(keys.filter((k) => !k.startsWith("limits."))), fmt(keys.filter((k) => k.startsWith("limits."))), a(o)];
      });
      break;
    case "LimitRange":
      header = ["NAME", "CREATED AT"];
      body = objs.map((o) => [o.metadata.name, String(o.metadata.creationTimestamp)]);
      break;
    case "RuntimeClass":
      header = ["NAME", "HANDLER", "AGE"];
      body = objs.map((o) => [o.metadata.name, String((o as Spec).handler), a(o)]);
      break;
    case "CertificateSigningRequest":
      header = ["NAME", "AGE", "SIGNERNAME", "REQUESTOR", "REQUESTEDDURATION", "CONDITION"];
      body = objs.map((o) => {
        const conds = ((((o as Spec).status as Spec | undefined)?.conditions as Spec[]) ?? []).map((c) => c.type);
        return [o.metadata.name, a(o), String((o.spec as Spec).signerName ?? ""), "kubernetes-admin", (o.spec as Spec).expirationSeconds ? durationOf(Number((o.spec as Spec).expirationSeconds)) : "<none>", conds.length ? conds.join(",") + (conds.includes("Approved") ? ",Issued" : "") : "Pending"];
      });
      break;
    case "Job":
      header = ["NAME", "STATUS", "COMPLETIONS", "DURATION", "AGE", ...(wide ? ["CONTAINERS", "IMAGES", "SELECTOR"] : [])];
      body = objs.map((o) => {
        const st = ((o as Spec).status ?? {}) as Spec;
        const conds = (st.conditions as Spec[] | undefined) ?? [];
        const has = (t: string) => conds.some((c) => c.type === t && c.status === "True");
        const status = has("Complete") ? "Complete" : has("Failed") ? "Failed" : (o.spec as Spec).suspend ? "Suspended" : "Running";
        const comps = Number((o.spec as Spec).completions ?? 1);
        const tmpl = ((((o.spec as Spec).template as Spec | undefined)?.spec as Spec | undefined)?.containers as Spec[] | undefined) ?? [];
        return [o.metadata.name, status, `${st.succeeded ?? 0}/${comps}`, status === "Complete" ? "5s" : a(o), a(o), ...(wide ? [tmpl.map((c) => c.name).join(","), tmpl.map((c) => c.image).join(","), selectorStr((o.spec as Spec).selector as Spec)] : [])];
      });
      break;
    case "CronJob":
      header = ["NAME", "SCHEDULE", "TIMEZONE", "SUSPEND", "ACTIVE", "LAST SCHEDULE", "AGE"];
      body = objs.map((o) => {
        const st = ((o as Spec).status ?? {}) as Spec;
        return [o.metadata.name, String((o.spec as Spec).schedule), String((o.spec as Spec).timeZone ?? "<none>"), (o.spec as Spec).suspend ? "True" : "False", String(((st.active as Spec[]) ?? []).length), st.lastScheduleTime ? age(String(st.lastScheduleTime), now) : "<none>", a(o)];
      });
      break;
    case "PersistentVolume":
      header = ["NAME", "CAPACITY", "ACCESS MODES", "RECLAIM POLICY", "STATUS", "CLAIM", "STORAGECLASS", "VOLUMEATTRIBUTESCLASS", "REASON", "AGE"];
      body = objs.map((o) => {
        const sp = (o.spec ?? {}) as Spec;
        const ref = sp.claimRef as Spec | undefined;
        return [o.metadata.name, String((sp.capacity as Spec | undefined)?.storage ?? ""), accessModes(sp.accessModes), String(sp.persistentVolumeReclaimPolicy ?? "Retain"), String((((o as Spec).status as Spec | undefined)?.phase) ?? "Available"), ref ? `${ref.namespace}/${ref.name}` : "", String(sp.storageClassName ?? ""), "<unset>", "", a(o)];
      });
      break;
    case "PersistentVolumeClaim":
      header = ["NAME", "STATUS", "VOLUME", "CAPACITY", "ACCESS MODES", "STORAGECLASS", "VOLUMEATTRIBUTESCLASS", "AGE"];
      body = objs.map((o) => {
        const sp = (o.spec ?? {}) as Spec;
        const st = ((o as Spec).status ?? {}) as Spec;
        const bound = st.phase === "Bound";
        return [o.metadata.name, String(st.phase ?? "Pending"), String(sp.volumeName ?? ""), bound ? String((st.capacity as Spec | undefined)?.storage ?? "") : "", bound ? accessModes(st.accessModes ?? sp.accessModes) : "", String(sp.storageClassName ?? "<unset>"), "<unset>", a(o)];
      });
      break;
    case "StorageClass":
      header = ["NAME", "PROVISIONER", "RECLAIMPOLICY", "VOLUMEBINDINGMODE", "ALLOWVOLUMEEXPANSION", "AGE"];
      body = objs.map((o) => [o.metadata.name + (o.metadata.annotations?.["storageclass.kubernetes.io/is-default-class"] === "true" ? " (default)" : ""), String((o as Spec).provisioner), String((o as Spec).reclaimPolicy ?? "Delete"), String((o as Spec).volumeBindingMode ?? "Immediate"), String(!!(o as Spec).allowVolumeExpansion), a(o)]);
      break;
    case "HorizontalPodAutoscaler":
      header = ["NAME", "REFERENCE", "TARGETS", "MINPODS", "MAXPODS", "REPLICAS", "AGE"];
      body = objs.map((o) => {
        const sp = (o.spec ?? {}) as Spec;
        const ref = (sp.scaleTargetRef ?? {}) as Spec;
        const st = ((o as Spec).status ?? {}) as Spec;
        return [o.metadata.name, `${ref.kind}/${ref.name}`, String(st.targets ?? hpaTargetsText(o)), String(sp.minReplicas ?? 1), String(sp.maxReplicas), String(st.currentReplicas ?? 0), a(o)];
      });
      break;
    case "Endpoints":
      header = ["NAME", "ENDPOINTS", "AGE"];
      body = objs.map((o) => {
        const eps = (((o as Spec).subsets as Spec[]) ?? []).flatMap((ss) => ((ss.addresses as Spec[]) ?? []).flatMap((ad) => ((ss.ports as Spec[]) ?? [{ port: "" }]).map((pt) => `${ad.ip}:${pt.port}`)));
        return [o.metadata.name, eps.length ? (eps.length > 3 ? eps.slice(0, 3).join(",") + ` + ${eps.length - 3} more...` : eps.join(",")) : "<none>", a(o)];
      });
      break;
    case "PriorityClass":
      header = ["NAME", "VALUE", "GLOBAL-DEFAULT", "AGE", "PREEMPTIONPOLICY"];
      body = objs.map((o) => [o.metadata.name, String((o as Spec).value ?? 0), String(!!(o as Spec).globalDefault), a(o), String((o as Spec).preemptionPolicy ?? "PreemptLowerPriority")]);
      break;
    case "PodDisruptionBudget":
      header = ["NAME", "MIN AVAILABLE", "MAX UNAVAILABLE", "ALLOWED DISRUPTIONS", "AGE"];
      body = objs.map((o) => {
        const sp = (o.spec ?? {}) as Spec;
        const pods = ctx.rt.cluster.podsMatching(o.metadata.namespace!, sp.selector as Spec as never).filter((p) => ((p as Spec).status as Spec | undefined)?.phase === "Running").length;
        const allowed = sp.minAvailable !== undefined ? Math.max(0, pods - Number(sp.minAvailable)) : sp.maxUnavailable !== undefined ? Number(sp.maxUnavailable) : 0;
        return [o.metadata.name, String(sp.minAvailable ?? "N/A"), String(sp.maxUnavailable ?? "N/A"), String(allowed), a(o)];
      });
      break;
    default: {
      const crd = ctx.rt.cluster.crdFor(info.kind);
      const cols = crd ? printerColumns(crd).filter((c) => wide || !c.priority) : [];
      const hasAge = cols.some((c) => c.name.toUpperCase() === "AGE");
      header = ["NAME", ...cols.map((c) => c.name.toUpperCase()), ...(hasAge ? [] : ["AGE"])];
      body = objs.map((o) => [
        o.metadata.name,
        ...cols.map((c) => {
          const v = queryAll(o, c.jsonPath.replace(/^\./, ""))[0];
          if (c.type === "date" && typeof v === "string") return age(v, ctx.rt.clock());
          return v === undefined || v === null ? "" : typeof v === "object" ? JSON.stringify(v) : String(v);
        }),
        ...(hasAge ? [] : [a(o)]),
      ]);
    }
  }
  if (showLabels) {
    header.push("LABELS");
    body.forEach((r, i) => r.push(labelsStr(objs[i])));
  }
  if (withNs) {
    header.unshift("NAMESPACE");
    body.forEach((r, i) => r.unshift(objs[i].metadata.namespace ?? ""));
  }
  return [header, ...body];
}

function hostsFile(pod: K8sObject): string {
  const spec = (pod.spec as Spec) ?? {};
  const ip = String(((pod as Spec).status as Spec | undefined)?.podIP ?? "10.244.1.10");
  const host = String(spec.hostname ?? pod.metadata.name);
  const fqdn = spec.subdomain ? `${host}.${spec.subdomain}.${pod.metadata.namespace}.svc.cluster.local\t` : "";
  let out = `# Kubernetes-managed hosts file.\n127.0.0.1\tlocalhost\n::1\tlocalhost ip6-localhost ip6-loopback\n${ip}\t${fqdn}${host}\n`;
  const aliases = (spec.hostAliases as Spec[] | undefined) ?? [];
  if (aliases.length) out += "\n# Entries added by HostAliases.\n" + aliases.map((h) => `${h.ip}\t${((h.hostnames as string[]) ?? []).join("\t")}\n`).join("");
  return out;
}

function resolvConf(pod: K8sObject): string {
  const spec = (pod.spec as Spec) ?? {};
  const cfg = (spec.dnsConfig as Spec | undefined) ?? {};
  const none = spec.dnsPolicy === "None";
  const search = [...(none ? [] : [`${pod.metadata.namespace}.svc.cluster.local`, "svc.cluster.local", "cluster.local"]), ...(((cfg.searches as string[]) ?? []))];
  const servers = [...(none ? [] : ["10.96.0.10"]), ...((cfg.nameservers as string[]) ?? [])];
  const opts = new Map<string, string | undefined>(none ? [] : [["ndots", "5"]]);
  for (const o of (cfg.options as Spec[]) ?? []) opts.set(String(o.name), o.value === undefined ? undefined : String(o.value));
  const lines: string[] = [];
  if (search.length) lines.push(`search ${search.join(" ")}`);
  for (const n of servers) lines.push(`nameserver ${n}`);
  if (opts.size) lines.push(`options ${[...opts].map(([k, v]) => (v === undefined ? k : `${k}:${v}`)).join(" ")}`);
  return lines.join("\n") + "\n";
}

function printObjects(ctx: CmdCtx, objs: K8sObject[], output: string | undefined, info: KindInfo | undefined, opts: { single?: boolean; withNs?: boolean; showLabels?: boolean; noHeaders?: boolean; dryRun?: boolean }): string {
  const clean = (o: K8sObject) => {
    const c = clone(o);
    if (opts.dryRun) {
      delete c.metadata.uid;
      delete c.metadata.resourceVersion;
      c.metadata.creationTimestamp = null as unknown as string;
      if (c.kind === "Pod" || c.kind === "Deployment") (c as Spec).status = {};
      if (c.kind === "Pod") delete ((c.spec as Spec) ?? {}).nodeName;
    }
    return c;
  };
  if (!output) {
    if (!info) return "";
    const r = rows(ctx, info, objs, false, !!opts.withNs, !!opts.showLabels);
    return table(opts.noHeaders ? r.slice(1) : r);
  }
  if (output === "wide") {
    const r = rows(ctx, info!, objs, true, !!opts.withNs, !!opts.showLabels);
    return table(opts.noHeaders ? r.slice(1) : r);
  }
  const payload = opts.single && objs.length === 1 ? clean(objs[0]) : { apiVersion: "v1", items: objs.map(clean), kind: "List", metadata: { resourceVersion: "" } };
  if (output === "yaml") return toYaml(payload);
  if (output === "json") return JSON.stringify(payload, null, 4) + "\n";
  if (output === "name") return objs.map((o) => `${qualified(kindInfoFor(o))}/${o.metadata.name}`).join("\n") + (objs.length ? "\n" : "");
  const jp = output.match(/^jsonpath(?:-as-json)?=(.*)$/s);
  if (jp) return jsonpath(payload, jp[1]);
  const cc = output.match(/^custom-columns=(.*)$/s);
  if (cc) {
    const cols = cc[1].split(",").map((c) => {
      const [h, ...p] = c.split(":");
      return [h, p.join(":")] as [string, string];
    });
    const rs = [cols.map((c) => c[0]), ...objs.map((o) => cols.map(([, p]) => jsonpath(o, `{${p.startsWith(".") ? p : "." + p}}`) || "<none>"))];
    return table(opts.noHeaders ? rs.slice(1) : rs);
  }
  throw new ApiError(`error: unable to match a printer suitable for the output format "${output}", allowed formats are: custom-columns,go-template,json,jsonpath,name,wide,yaml`, 400);
}

function kindInfoFor(o: K8sObject): KindInfo {
  return allKinds().find((k) => k.kind === o.kind) ?? { kind: o.kind, plural: o.kind.toLowerCase() + "s", singular: o.kind.toLowerCase(), short: [], namespaced: true, apiVersion: o.apiVersion };
}

// ---------------------------------------------------------------------------
// get / describe
// ---------------------------------------------------------------------------

function parseTargets(positional: string[]): { info: KindInfo; names: string[] }[] | string {
  if (!positional.length) return "You must specify the type of resource to get. Use \"kubectl api-resources\" for a complete list of supported resources.";
  const out: { info: KindInfo; names: string[] }[] = [];
  if (positional.every((p) => p.includes("/"))) {
    for (const p of positional) {
      const [t, n] = p.split("/");
      const info = resolveKind(t);
      if (!info) return `error: the server doesn't have a resource type "${t}"`;
      const existing = out.find((x) => x.info.kind === info.kind);
      if (existing) existing.names.push(n);
      else out.push({ info, names: [n] });
    }
    return out;
  }
  const [types, ...names] = positional;
  for (const t of types.split(",")) {
    if (t === "all") {
      for (const k of ["Pod", "Service", "DaemonSet", "Deployment", "StatefulSet"]) out.push({ info: KINDS.find((x) => x.kind === k)!, names: [] });
      continue;
    }
    const info = resolveKind(t);
    if (!info) return `error: the server doesn't have a resource type "${t}"`;
    out.push({ info, names });
  }
  return out;
}

function sortObjects(objs: K8sObject[], path: string): K8sObject[] {
  const expr = path.startsWith("{") ? path : `{${path.startsWith(".") ? path : "." + path}}`;
  const key = (o: K8sObject) => jsonpath(o, expr);
  const num = (v: string) => (/^-?\d+(\.\d+)?([munkKMGTPE]i?)?$/.test(v) ? parseQuantity(v) : NaN);
  return [...objs].sort((x, y) => {
    const a = key(x);
    const b = key(y);
    const na = num(a);
    const nb = num(b);
    if (!Number.isNaN(na) && !Number.isNaN(nb)) return na - nb;
    return a.localeCompare(b);
  });
}

function eventSource(reason: string, kind: string): string {
  if (reason === "FailedScheduling" || reason === "Scheduled") return "default-scheduler";
  if (kind === "Pod") return "kubelet";
  if (kind === "Deployment") return "deployment-controller";
  if (kind === "Job") return "job-controller";
  if (kind === "CronJob") return "cronjob-controller";
  if (kind === "PersistentVolumeClaim") return "persistentvolume-controller";
  return `${kind.toLowerCase()}-controller`;
}

/** `kubectl get events`: the cluster's event log, optionally filtered by reason/type/involved object. */
function kGetEvents(ctx: CmdCtx, a: ParsedArgs): CmdResult {
  const allNs = !!a.flags.A;
  const ns = nsOf(a);
  const now = ctx.rt.clock();
  let events = ctx.rt.cluster.state.events.map((e) => {
    const [kind, ...rest] = e.object.split("/");
    const name = rest.pop() ?? "";
    const evNs = rest[0] ?? "default";
    const at = new Date(e.at).toISOString();
    return { apiVersion: "v1", kind: "Event", metadata: { name: `${name}.${shortHash(e.reason + e.message, 16)}`, namespace: evNs, creationTimestamp: at }, type: e.type, reason: e.reason, message: e.message, count: 1, firstTimestamp: at, lastTimestamp: at, involvedObject: { kind, name, namespace: evNs }, source: { component: eventSource(e.reason, kind) } } as unknown as K8sObject;
  });
  if (!allNs) events = events.filter((e) => e.metadata.namespace === ns);
  const fieldSel = a.flags["field-selector"] as string | undefined;
  if (fieldSel) {
    for (const part of fieldSel.split(",")) {
      const [k, v] = part.split(/!?=/);
      const neg = part.includes("!=");
      events = events.filter((o) => (String(jsonpath(o, `{.${k}}`)) === v) !== neg);
    }
  }
  if (a.flags["sort-by"]) events = sortObjects(events, String(a.flags["sort-by"]));
  const output = a.flags.o as string | undefined;
  if (output && output !== "wide") return ok(printObjects(ctx, events, output, undefined, { withNs: allNs }));
  if (!events.length) return { stderr: allNs ? "No resources found\n" : `No resources found in ${ns} namespace.\n` };
  const rowsOut = [[...(allNs ? ["NAMESPACE"] : []), "LAST SEEN", "TYPE", "REASON", "OBJECT", "MESSAGE"], ...events.map((e) => {
    const ev = e as unknown as Spec;
    const io = ev.involvedObject as Spec;
    return [...(allNs ? [String(e.metadata.namespace)] : []), age(String(ev.lastTimestamp), now), String(ev.type), String(ev.reason), `${String(io.kind).toLowerCase()}/${io.name}`, String(ev.message)];
  })];
  return ok(table(a.flags["no-headers"] ? rowsOut.slice(1) : rowsOut));
}

function kGet(ctx: CmdCtx, a: ParsedArgs): CmdResult {
  if (a.flags.f || a.flags.k) {
    const objs = loadFiles(ctx, a);
    if (typeof objs === "string") return fail(objs);
    const found = objs.map((o) => getObject(ctx, o.kind, o.metadata.name, o.metadata.namespace ?? nsOf(a))).filter(Boolean) as K8sObject[];
    return ok(printObjects(ctx, found, a.flags.o as string | undefined, found[0] ? kindInfoFor(found[0]) : undefined, { single: true }));
  }
  if (/^(events?|ev)$/.test(a.positional[0] ?? "")) return kGetEvents(ctx, a);
  const targets = parseTargets(a.positional);
  if (typeof targets === "string") return fail(targets);
  const allNs = !!a.flags.A;
  const ns = nsOf(a);
  const output = a.flags.o as string | undefined;
  const selector = a.flags.l ? parseSelectorString(String(a.flags.l)) : undefined;
  let out = "";
  let err = "";
  const collected: K8sObject[] = [];
  const multi = targets.length > 1;
  for (const { info, names } of targets) {
    const denied = checkAs(ctx, a, names.length ? "get" : "list", info, ns, names[0]);
    if (denied) return fail(denied);
    let objs: K8sObject[];
    if (names.length) {
      objs = [];
      for (const n of names) {
        const o = info.namespaced ? getObject(ctx, info.kind, n, ns) : ctx.rt.cluster.get(info.kind, n);
        if (o) objs.push(o);
        else if (!a.flags["ignore-not-found"]) err += notFound(info, n);
      }
    } else {
      objs = allObjects(ctx, info.kind, info.namespaced ? (allNs ? null : ns) : null);
    }
    if (selector) objs = objs.filter((o) => matchesSelector(o.metadata.labels, selector));
    if (info.kind === "Secret") {
      const broken = objs.map((o) => ctx.rt.secretReadError(o.metadata.namespace ?? "default", o.metadata.name)).find(Boolean);
      if (broken) return fail(broken);
    }
    const fieldSel = a.flags["field-selector"] as string | undefined;
    if (fieldSel) {
      for (const part of fieldSel.split(",")) {
        const [k, v] = part.split(/!?=/);
        const neg = part.includes("!=");
        objs = objs.filter((o) => (String(jsonpath(o, `{.${k}}`)) === v) !== neg);
      }
    }
    if (a.flags["sort-by"]) objs = sortObjects(objs, String(a.flags["sort-by"]));
    if (output && output !== "wide") {
      collected.push(...objs);
      continue;
    }
    if (!objs.length) continue;
    const prefix = multi || targets.some((t) => t.names.length === 0 && a.positional[0] === "all");
    let text = printObjects(ctx, objs, output, info, { withNs: allNs && info.namespaced, showLabels: !!a.flags["show-labels"], noHeaders: !!a.flags["no-headers"] });
    if (prefix) {
      text = text
        .split("\n")
        .map((l, i) => (i === 0 || !l ? l : l.replace(allNs && info.namespaced ? /^(\S+\s+)(\S+)/ : /^(\S+)/, allNs && info.namespaced ? `$1${qualified(info)}/$2` : `${qualified(info)}/$1`)))
        .join("\n");
      const rows = text.split("\n").filter(Boolean).map((l) => l.split(/ {2,}/));
      const widths = rows[0].map((_, c) => Math.max(...rows.map((r) => (r[c] ?? "").length)));
      text = rows.map((r) => r.map((cell, c) => (c === r.length - 1 ? cell : cell.padEnd(widths[c] + 3))).join("").trimEnd()).join("\n") + "\n";
      out += (out ? "\n" : "") + text;
    } else out += text;
  }
  if (output && output !== "wide") {
    const single = targets.length === 1 && targets[0].names.length === 1;
    if (!collected.length && !single && !err) return { stderr: "", stdout: output === "yaml" || output === "json" ? printObjects(ctx, [], output, undefined, {}) : "" };
    if (!collected.length) return { stderr: err, code: err ? 1 : 0 };
    try {
      out = printObjects(ctx, collected, output, targets[0].info, { single, withNs: allNs, noHeaders: !!a.flags["no-headers"] });
    } catch (e) {
      return fail((e as Error).message);
    }
  }
  if (!out && !err) {
    const info = targets[0].info;
    return { stderr: info.namespaced && !allNs ? `No resources found in ${ns} namespace.\n` : "No resources found\n" };
  }
  return { stdout: out, stderr: err, code: err ? 1 : 0 };
}

function describePeers(peers: Spec[] | undefined, dir: "From" | "To"): string[] {
  if (!peers || !peers.length) return [`    ${dir}: <any> (traffic not restricted by ${dir === "From" ? "source" : "destination"})`];
  const out: string[] = [];
  for (const p of peers) {
    if (p.ipBlock) {
      const ib = p.ipBlock as Spec;
      out.push(`    ${dir}:`, `      IPBlock:`, `        CIDR: ${ib.cidr}`, `        Except: ${((ib.except as string[]) ?? []).join(", ")}`);
    } else if (p.namespaceSelector && p.podSelector) {
      out.push(`    ${dir}:`, `      NamespaceSelector: ${selectorStr(p.namespaceSelector as Spec)}`, `      PodSelector: ${selectorStr(p.podSelector as Spec)}`);
    } else if (p.namespaceSelector) out.push(`    ${dir}:`, `      NamespaceSelector: ${selectorStr(p.namespaceSelector as Spec)}`);
    else if (p.podSelector) out.push(`    ${dir}:`, `      PodSelector: ${selectorStr(p.podSelector as Spec)}`);
  }
  return out;
}

function describePorts(ports: Spec[] | undefined): string {
  if (!ports || !ports.length) return "<any> (traffic allowed to all ports)";
  return ports.map((p) => `${p.port ?? "<any>"}${p.endPort ? `-${p.endPort}` : ""}/${p.protocol ?? "TCP"}`).join(", ");
}

function describeState(label: string, state: Spec): string[] {
  const pad = `    ${(label + ":").padEnd(16)}`;
  if (state.waiting) {
    const w = state.waiting as Spec;
    return [`${pad}Waiting`, `      Reason:       ${w.reason}`, ...(w.message ? [`      Message:      ${w.message}`] : [])];
  }
  if (state.terminated) {
    const t = state.terminated as Spec;
    return [`${pad}Terminated`, `      Reason:       ${t.reason}`, ...(t.message ? [`      Message:      ${t.message}`] : []), `      Exit Code:    ${t.exitCode}`];
  }
  if (state.running) return [`${pad}Running`, `      Started:      ${(state.running as Spec).startedAt ?? ""}`];
  return [`${pad}Waiting`];
}

function describeProbe(p: Spec): string {
  const opts = `delay=${p.initialDelaySeconds ?? 0}s timeout=${p.timeoutSeconds ?? 1}s period=${p.periodSeconds ?? 10}s #success=${p.successThreshold ?? 1} #failure=${p.failureThreshold ?? 3}`;
  if (p.httpGet) {
    const h = p.httpGet as Spec;
    return `http-get ${String(h.scheme ?? "HTTP").toLowerCase()}://:${h.port}${h.path ?? "/"} ${opts}`;
  }
  if (p.tcpSocket) return `tcp-socket :${(p.tcpSocket as Spec).port} ${opts}`;
  if (p.grpc) return `grpc <pod>:${(p.grpc as Spec).port} ${opts}`;
  if (p.exec) return `exec [${(((p.exec as Spec).command as string[]) ?? []).join(" ")}] ${opts}`;
  return opts;
}

function describeEnvSource(v: Spec | undefined): string {
  if (!v) return "";
  const ref = (v.configMapKeyRef ?? v.secretKeyRef) as Spec | undefined;
  if (ref) return `<set to the key '${ref.key}' ${v.secretKeyRef ? "in secret" : "of config map"} '${ref.name}'>${ref.optional ? "  Optional: true" : "  Optional: false"}`;
  if (v.fieldRef) return ` (${(v.fieldRef as Spec).apiVersion ?? "v1"}:${(v.fieldRef as Spec).fieldPath})`;
  return "";
}

function qosClass(spec: Spec): string {
  const cs = [...(((spec.containers as Spec[]) ?? [])), ...(((spec.initContainers as Spec[]) ?? []))];
  const res = cs.map((c) => (c.resources ?? {}) as Spec);
  if (res.every((r) => !Object.keys((r.requests as Spec | undefined) ?? {}).length && !Object.keys((r.limits as Spec | undefined) ?? {}).length)) return "BestEffort";
  const guaranteed = res.every((r) => {
    const l = (r.limits ?? {}) as Record<string, string>;
    const q = { ...l, ...((r.requests ?? {}) as Record<string, string>) };
    return ["cpu", "memory"].every((k) => l[k] !== undefined && parseQuantity(l[k]) === parseQuantity(q[k]));
  });
  return guaranteed ? "Guaranteed" : "Burstable";
}

function describe(ctx: CmdCtx, o: K8sObject): string {
  const lines: string[] = [];
  const kv = (k: string, v: unknown) => lines.push(`${(k + ": ").padEnd(18)}${v === undefined || v === "" ? "<none>" : v}`);
  const mapLines = (k: string, m: Record<string, string> | undefined) => {
    const entries = Object.entries(m ?? {});
    if (!entries.length) return kv(k, "<none>");
    entries.forEach(([kk, vv], i) => lines.push(`${(i === 0 ? k + ":" : "").padEnd(18)}${kk}=${vv}`));
  };
  kv("Name", o.metadata.name);
  if (o.metadata.namespace) kv("Namespace", o.metadata.namespace);
  const spec = (o.spec ?? {}) as Spec;
  switch (o.kind) {
    case "Pod": {
      const st = ((o as Spec).status ?? {}) as Spec;
      kv("Priority", 0);
      kv("Service Account", spec.serviceAccountName ?? "default");
      kv("Node", `${spec.nodeName}/${st.hostIP}`);
      kv("Start Time", st.startTime);
      mapLines("Labels", o.metadata.labels);
      mapLines("Annotations", o.metadata.annotations);
      kv("Status", st.phase);
      kv("IP", st.podIP);
      if (spec.runtimeClassName) kv("Runtime Class Name", spec.runtimeClassName);
      const inits = (spec.initContainers as Spec[] | undefined) ?? [];
      if (inits.length) {
        lines.push("Init Containers:");
        for (const c of inits) {
          const cst = ((st.initContainerStatuses as Spec[]) ?? []).find((x) => x.name === c.name) ?? {};
          lines.push(`  ${c.name}:`, `    Image:          ${c.image}`);
          if (c.restartPolicy) lines.push(`    Restart Policy: ${c.restartPolicy}`);
          if (c.command) lines.push(`    Command:`, ...((c.command as string[]).map((x) => `      ${x}`)));
          lines.push(...describeState("State", (cst.state ?? {}) as Spec), `    Ready:          ${cst.ready ? "True" : "False"}`, `    Restart Count:  ${cst.restartCount ?? 0}`);
        }
      }
      lines.push("Containers:");
      for (const c of (spec.containers as Spec[]) ?? []) {
        const cst = ((st.containerStatuses as Spec[]) ?? []).find((x) => x.name === c.name) ?? {};
        const state = (cst.state ?? {}) as Spec;
        lines.push(`  ${c.name}:`, `    Image:          ${c.image}`, `    Port:           ${((c.ports as Spec[]) ?? []).map((p) => `${p.containerPort}/${p.protocol ?? "TCP"}`).join(", ") || "<none>"}`);
        if (c.command) lines.push(`    Command:`, ...((c.command as string[]).map((x) => `      ${x}`)));
        if (c.args) lines.push(`    Args:`, ...((c.args as string[]).map((x) => `      ${x}`)));
        lines.push(...describeState("State", state));
        if (cst.lastState && Object.keys(cst.lastState as Spec).length) lines.push(...describeState("Last State", cst.lastState as Spec));
        lines.push(`    Ready:          ${cst.ready ? "True" : "False"}`, `    Restart Count:  ${cst.restartCount ?? 0}`);
        const res = (c.resources ?? {}) as Spec;
        for (const [label, key] of [["Limits", "limits"], ["Requests", "requests"]] as const) {
          const m = res[key] as Record<string, string> | undefined;
          if (m && Object.keys(m).length) lines.push(`    ${label}:`, ...Object.entries(m).map(([k, v]) => `      ${k}:  ${v}`));
        }
        for (const [label, key] of [["Liveness", "livenessProbe"], ["Readiness", "readinessProbe"], ["Startup", "startupProbe"]] as const) {
          const pr = c[key] as Spec | undefined;
          if (pr) lines.push(`    ${(label + ":").padEnd(16)}${describeProbe(pr)}`);
        }
        const env = (c.env as Spec[] | undefined) ?? [];
        lines.push(`    Environment:${env.length ? "" : "    <none>"}`, ...env.map((e) => `      ${e.name}:  ${e.value ?? describeEnvSource(e.valueFrom as Spec | undefined)}`));
        if (c.securityContext) lines.push(`    Security Context:`, ...toYaml(c.securityContext).trimEnd().split("\n").map((l) => `      ${l}`));
        lines.push(`    Mounts:`, ...(((c.volumeMounts as Spec[]) ?? []).map((m) => `      ${m.mountPath} from ${m.name} (${m.readOnly ? "ro" : "rw"})`)), ...(spec.automountServiceAccountToken === false ? [] : ["      /var/run/secrets/kubernetes.io/serviceaccount from kube-api-access (ro)"]));
      }
      const conds = (st.conditions as Spec[] | undefined) ?? [];
      if (conds.length) lines.push("Conditions:", "  Type                        Status", ...conds.map((c) => `  ${String(c.type).padEnd(28)}${c.status}`));
      lines.push("Volumes:", ...(((spec.volumes as Spec[]) ?? []).map((v) => `  ${v.name}:  ${Object.keys(v).filter((k) => k !== "name").map((k) => (k === "persistentVolumeClaim" ? `persistentVolumeClaim (ClaimName: ${(v[k] as Spec).claimName})` : k)).join(",")}`)));
      kv("QoS Class", qosClass(spec));
      mapLines("Node-Selectors", spec.nodeSelector as Record<string, string> | undefined);
      const tol = ((spec.tolerations as Spec[]) ?? []).map((t) => `${t.key ?? ""}${t.operator === "Exists" ? "" : t.value !== undefined ? "=" + t.value : ""}${t.effect ? ":" + t.effect : ""}${t.operator === "Exists" && !t.key ? " op=Exists" : t.operator === "Exists" ? " op=Exists" : ""}`);
      lines.push(`${"Tolerations:".padEnd(18)}${tol.length ? tol.join("\n" + " ".repeat(18)) : "<none>"}`);
      break;
    }
    case "Deployment": {
      const st = ((o as Spec).status ?? {}) as Spec;
      kv("CreationTimestamp", o.metadata.creationTimestamp);
      mapLines("Labels", o.metadata.labels);
      mapLines("Annotations", o.metadata.annotations);
      kv("Selector", selectorStr(spec.selector as Spec));
      kv("Replicas", `${spec.replicas ?? 1} desired | ${st.updatedReplicas ?? 0} updated | ${st.replicas ?? 0} total | ${st.availableReplicas ?? 0} available | ${st.unavailableReplicas ?? 0} unavailable`);
      const strat = (spec.strategy ?? {}) as Spec;
      kv("StrategyType", strat.type ?? "RollingUpdate");
      kv("MinReadySeconds", spec.minReadySeconds ?? 0);
      if ((strat.type ?? "RollingUpdate") === "RollingUpdate") {
        const ru = (strat.rollingUpdate ?? {}) as Spec;
        kv("RollingUpdateStrategy", `${ru.maxUnavailable ?? "25%"} max unavailable, ${ru.maxSurge ?? "25%"} max surge`);
      }
      const tmpl = (spec.template ?? {}) as Spec;
      lines.push("Pod Template:", `  Labels:  ${Object.entries((((tmpl.metadata as Spec | undefined)?.labels) as Record<string, string> | undefined) ?? {}).map(([k, v]) => `${k}=${v}`).join(",")}`, "  Containers:");
      for (const c of (((tmpl.spec as Spec | undefined)?.containers as Spec[]) ?? [])) lines.push(`   ${c.name}:`, `    Image:      ${c.image}`, `    Port:       ${((c.ports as Spec[]) ?? []).map((p) => `${p.containerPort}/${p.protocol ?? "TCP"}`).join(", ") || "<none>"}`);
      lines.push("Conditions:", "  Type           Status  Reason", "  ----           ------  ------", ...(((st.conditions as Spec[]) ?? []).map((c) => `  ${String(c.type).padEnd(15)}${String(c.status).padEnd(8)}${c.reason ?? ""}`)));
      break;
    }
    case "NetworkPolicy": {
      kv("Created on", o.metadata.creationTimestamp);
      mapLines("Labels", o.metadata.labels);
      mapLines("Annotations", o.metadata.annotations);
      lines.push("Spec:");
      const ps = selectorStr(spec.podSelector as Spec);
      lines.push(`  PodSelector:     ${ps === "<none>" ? "<none> (Allowing the specific traffic to all pods in this namespace)" : ps}`);
      const types = (spec.policyTypes as string[]) ?? ["Ingress", ...(spec.egress ? ["Egress"] : [])];
      if (types.includes("Ingress")) {
        lines.push("  Allowing ingress traffic:");
        const ing = (spec.ingress as Spec[]) ?? [];
        if (!ing.length) lines.push("    <none> (Selected pods are isolated for ingress connectivity)");
        ing.forEach((r, i) => {
          if (i) lines.push("    ----------");
          lines.push(`    To Port: ${describePorts(r.ports as Spec[])}`, ...describePeers(r.from as Spec[], "From"));
        });
      } else lines.push("  Not affecting ingress traffic");
      if (types.includes("Egress")) {
        lines.push("  Allowing egress traffic:");
        const eg = (spec.egress as Spec[]) ?? [];
        if (!eg.length) lines.push("    <none> (Selected pods are isolated for egress connectivity)");
        eg.forEach((r, i) => {
          if (i) lines.push("    ----------");
          lines.push(`    To Port: ${describePorts(r.ports as Spec[])}`, ...describePeers(r.to as Spec[], "To"));
        });
      } else lines.push("  Not affecting egress traffic");
      lines.push(`  Policy Types: ${types.join(", ")}`);
      break;
    }
    case "ResourceQuota": {
      const st = ((o as Spec).status ?? {}) as { hard?: Record<string, string>; used?: Record<string, string> };
      const keys = Object.keys(st.hard ?? {}).sort();
      const w = Math.max(8, ...keys.map((k) => k.length));
      lines.push(`${"Resource".padEnd(w)}  Used  Hard`, `${"--------".padEnd(w)}  ----  ----`, ...keys.map((k) => `${k.padEnd(w)}  ${(st.used?.[k] ?? "0").padEnd(4)}  ${st.hard?.[k]}`));
      break;
    }
    case "LimitRange": {
      lines.push("Type        Resource  Min  Max  Default Request  Default Limit  Max Limit/Request Ratio", "----        --------  ---  ---  ---------------  -------------  -----------------------");
      for (const l of (spec.limits as Spec[]) ?? []) {
        const pick = (f: string, r: string) => String(((l[f] as Record<string, string> | undefined) ?? {})[r] ?? "-");
        const res = [...new Set(["min", "max", "default", "defaultRequest"].flatMap((f) => Object.keys((l[f] as object | undefined) ?? {})))];
        for (const r of res) lines.push(`${String(l.type ?? "Container").padEnd(12)}${r.padEnd(10)}${pick("min", r).padEnd(5)}${pick("max", r).padEnd(5)}${pick("defaultRequest", r).padEnd(17)}${pick("default", r).padEnd(15)}-`);
      }
      break;
    }
    case "Secret": {
      mapLines("Labels", o.metadata.labels);
      mapLines("Annotations", o.metadata.annotations);
      lines.push("", `Type:  ${(o as Spec).type ?? "Opaque"}`, "", "Data", "====");
      for (const [k, v] of Object.entries(((o as Spec).data as Record<string, string>) ?? {})) {
        let len = 0;
        try {
          len = new TextEncoder().encode(fromBase64(v)).length;
        } catch {
          len = v.length;
        }
        lines.push(`${k}:  ${len} bytes`);
      }
      break;
    }
    case "Ingress": {
      mapLines("Labels", o.metadata.labels);
      kv("Namespace", o.metadata.namespace);
      kv("Address", NODE_IP);
      kv("Ingress Class", spec.ingressClassName ?? "<none>");
      kv("Default backend", "<default>");
      const tls = (spec.tls as Spec[]) ?? [];
      if (tls.length) {
        lines.push("TLS:");
        for (const t of tls) lines.push(`  ${t.secretName ?? "SNI routes"} terminates ${((t.hosts as string[]) ?? []).join(",")}`);
      }
      lines.push("Rules:", "  Host        Path  Backends", "  ----        ----  --------");
      for (const r of (spec.rules as Spec[]) ?? []) {
        lines.push(`  ${r.host ?? "*"}`);
        for (const p of (((r.http as Spec | undefined)?.paths as Spec[]) ?? [])) {
          const svc = ((p.backend as Spec).service ?? {}) as Spec;
          lines.push(`              ${p.path ?? "/"}   ${svc.name}:${(svc.port as Spec | undefined)?.number ?? (svc.port as Spec | undefined)?.name}`);
        }
      }
      mapLines("Annotations", o.metadata.annotations);
      break;
    }
    case "Role":
    case "ClusterRole": {
      mapLines("Labels", o.metadata.labels);
      mapLines("Annotations", o.metadata.annotations);
      lines.push("PolicyRule:", "  Resources  Non-Resource URLs  Resource Names  Verbs", "  ---------  -----------------  --------------  -----");
      for (const r of ((o as Spec).rules as Spec[]) ?? []) {
        const groups = (r.apiGroups as string[]) ?? [""];
        const res = ((r.resources as string[]) ?? []).flatMap((x) => groups.map((g) => (g ? `${x}.${g}` : x)));
        lines.push(`  ${res.join(", ") || ""}  ${((r.nonResourceURLs as string[]) ?? []).join(", ") || "[]"}  [${((r.resourceNames as string[]) ?? []).join(" ")}]  [${((r.verbs as string[]) ?? []).join(" ")}]`);
      }
      break;
    }
    case "RoleBinding":
    case "ClusterRoleBinding": {
      mapLines("Labels", o.metadata.labels);
      const rr = (o as Spec).roleRef as Spec;
      lines.push("Role:", `  Kind:  ${rr.kind}`, `  Name:  ${rr.name}`, "Subjects:", "  Kind            Name     Namespace", "  ----            ----     ---------");
      for (const s of ((o as Spec).subjects as Spec[]) ?? []) lines.push(`  ${String(s.kind).padEnd(16)}${String(s.name).padEnd(9)}${s.namespace ?? ""}`);
      break;
    }
    case "Namespace": {
      mapLines("Labels", { ...(o.metadata.labels ?? {}), "kubernetes.io/metadata.name": o.metadata.name });
      mapLines("Annotations", o.metadata.annotations);
      kv("Status", "Active");
      lines.push("", "No resource quota.", "", "No LimitRange resource.");
      break;
    }
    case "Node": {
      mapLines("Labels", o.metadata.labels);
      const taints = ((spec.taints as Spec[]) ?? []).map((t) => `${t.key}:${t.effect}`).join(", ");
      kv("Taints", taints || "<none>");
      kv("Ready", nodeStatus(ctx, o) === "Ready" ? "True" : "False (KubeletNotReady)");
      const ni = ((((o as Spec).status as Spec) ?? {}).nodeInfo ?? {}) as Spec;
      const alloc = nodeAllocatable(o);
      const used = nodeRequested(ctx.rt.cluster, o.metadata.name);
      lines.push("Allocatable:", `  cpu:                ${alloc.cpu}`, `  memory:             ${Math.round(alloc.memory / 1024 ** 2)}Mi`, `  pods:               ${alloc.pods}`);
      lines.push("System Info:", `  Kernel Version:             ${ni.kernelVersion}`, `  OS Image:                   ${ni.osImage}`, `  Container Runtime Version:  ${ni.containerRuntimeVersion}`, `  Kubelet Version:            ${ni.kubeletVersion}`);
      const podsHere = ctx.rt.cluster.list("Pod", null).filter((p) => (p.spec as Spec | undefined)?.nodeName === o.metadata.name);
      lines.push(`Non-terminated Pods:          (${podsHere.length} in total)`, "  Namespace                   Name                                CPU Requests  Memory Requests", "  ---------                   ----                                ------------  ---------------");
      for (const p of podsHere) {
        const r = podRequests((p.spec ?? {}) as Spec);
        lines.push(`  ${String(p.metadata.namespace).padEnd(28)}${p.metadata.name.padEnd(36)}${(r.cpu ? Math.round(r.cpu * 1000) + "m" : "0").padEnd(14)}${r.memory ? Math.round(r.memory / 1024 ** 2) + "Mi" : "0"}`);
      }
      const pct = (x: number, y: number) => (y ? Math.round((x / y) * 100) : 0);
      lines.push("Allocated resources:", "  Resource           Requests", "  --------           --------", `  cpu                ${Math.round(used.cpu * 1000)}m (${pct(used.cpu, alloc.cpu)}%)`, `  memory             ${Math.round(used.memory / 1024 ** 2)}Mi (${pct(used.memory, alloc.memory)}%)`);
      break;
    }
    default: {
      mapLines("Labels", o.metadata.labels);
      mapLines("Annotations", o.metadata.annotations);
      const rest = clone(o) as Spec;
      delete rest.metadata;
      delete rest.apiVersion;
      delete rest.kind;
      if (Object.keys(rest).length) lines.push(...toYaml(rest).trimEnd().split("\n"));
    }
  }
  const events = ctx.rt.cluster.eventsFor(o);
  lines.push("Events:");
  if (!events.length) lines.push("  <none>");
  else {
    const w = Math.max(11, ...events.map((e) => e.reason.length + 2));
    lines.push(`  Type     ${"Reason".padEnd(w)}Age   From               Message`, `  ----     ${"------".padEnd(w)}----  ----               -------`);
    for (const e of events) lines.push(`  ${e.type.padEnd(9)}${e.reason.padEnd(w)}${age(new Date(e.at).toISOString(), ctx.rt.clock()).padEnd(6)}${eventSource(e.reason, o.kind).padEnd(19)}${e.message}`);
  }
  return lines.join("\n") + "\n";
}

function kDescribe(ctx: CmdCtx, a: ParsedArgs): CmdResult {
  const targets = parseTargets(a.positional);
  if (typeof targets === "string") return fail(targets);
  const ns = nsOf(a);
  let out = "";
  let err = "";
  for (const { info, names } of targets) {
    const denied = checkAs(ctx, a, "get", info, ns, names[0]);
    if (denied) return fail(denied);
    let objs: K8sObject[];
    if (names.length) {
      objs = [];
      for (const n of names) {
        const o = getObject(ctx, info.kind, n, ns) ?? allObjects(ctx, info.kind, info.namespaced ? (a.flags.A ? null : ns) : null).find((x) => x.metadata.name.startsWith(n));
        if (o) objs.push(o);
        else err += notFound(info, n);
      }
    } else objs = allObjects(ctx, info.kind, info.namespaced ? (a.flags.A ? null : ns) : null);
    if (a.flags.l) objs = objs.filter((o) => matchesSelector(o.metadata.labels, parseSelectorString(String(a.flags.l))));
    out += objs.map((o) => describe(ctx, o)).join("\n\n");
  }
  if (!out && !err) return { stderr: `No resources found in ${ns} namespace.\n` };
  return { stdout: out, stderr: err, code: err ? 1 : 0 };
}

// ---------------------------------------------------------------------------
// apply / create / replace / delete from files
// ---------------------------------------------------------------------------

function loadFiles(ctx: CmdCtx, a: ParsedArgs): K8sObject[] | string {
  const files = a.multi.f ?? [];
  const objs: K8sObject[] = [];
  if (a.flags.k) {
    if (files.length) return "error: only one of -f or -k can be specified";
    try {
      return kustomizeBuild(ctx.rt.vfs, abs(ctx, String(a.flags.k)));
    } catch (e) {
      if (e instanceof KustomizeError) return `error: ${e.message}`;
      throw e;
    }
  }
  for (const f of files) {
    let text: string;
    if (f === "-") text = ctx.stdin;
    else if (/^https?:\/\//.test(f)) return `error: unable to read URL "${f}", server reported 404 Not Found, status code=404`;
    else {
      const p = abs(ctx, f);
      if (!ctx.rt.vfs.exists(p)) return `error: the path "${f}" does not exist`;
      if (ctx.rt.vfs.isDir(p)) {
        text = ctx.rt.vfs
          .walk(p)
          .filter((x) => ctx.rt.vfs.isFile(x) && /\.(ya?ml|json)$/.test(x) && (a.flags.R || x.slice(p.length + 1).indexOf("/") < 0))
          .map((x) => ctx.rt.vfs.read(x))
          .join("\n---\n");
      } else text = ctx.rt.vfs.read(p);
    }
    try {
      const parsed = ctx.rt.cluster.parseManifests(text);
      if (!parsed.length && f !== "-") return `error: no objects passed to apply`;
      objs.push(...parsed);
    } catch (e) {
      return `error: error parsing ${f}: ${(e as Error).message.replace(/^error converting YAML to JSON: /, "error converting YAML to JSON: ")}`;
    }
  }
  return objs;
}

function applyObjects(ctx: CmdCtx, a: ParsedArgs, mode: "apply" | "create" | "replace"): CmdResult {
  const objs = loadFiles(ctx, a);
  if (typeof objs === "string") return fail(objs);
  if (!objs.length) return fail("error: no objects passed to " + mode);
  let out = "";
  let err = "";
  const dry = a.flags["dry-run"] as string | undefined;
  const nsFlag = a.flags.n as string | undefined;
  for (const raw of objs) {
    const o = clone(raw);
    if (!o.metadata) o.metadata = { name: "" };
    const info = o.kind ? resolveKind(o.kind) : undefined;
    if (info?.namespaced) {
      if (nsFlag && o.metadata.namespace && o.metadata.namespace !== nsFlag) {
        err += `error: the namespace from the provided object "${o.metadata.namespace}" does not match the namespace "${nsFlag}". You must pass '--namespace=${o.metadata.namespace}' to perform this operation.\n`;
        continue;
      }
      o.metadata.namespace ??= nsFlag ?? "default";
    }
    if (info) {
      const denied = checkAs(ctx, a, mode === "apply" ? "create" : mode === "replace" ? "update" : "create", info, o.metadata.namespace ?? "default", o.metadata.name);
      if (denied) {
        err += denied;
        continue;
      }
    }
    try {
      if (dry === "server") {
        const res = serverDryRun(ctx, () => ctx.rt.cluster.apply(o, mode === "replace" ? "replace" : mode === "create" ? "create" : "apply"));
        if (a.flags.o) out += printObjects(ctx, [res.object], a.flags.o as string, info, { single: true, dryRun: true });
        else out += `${qualified(info!)}/${o.metadata.name} ${res.action === "unchanged" ? "unchanged" : mode === "replace" ? "replaced" : res.action === "configured" ? "configured" : "created"} (server dry run)\n`;
        continue;
      }
      if (dry) {
        ctx.rt.cluster.validate(o);
        if (a.flags.o) out += printObjects(ctx, [o], a.flags.o as string, info, { single: true, dryRun: true });
        else out += `${qualified(info!)}/${o.metadata.name} ${mode === "apply" ? "created" : mode === "replace" ? "replaced" : "created"} (dry run)\n`;
        continue;
      }
      if (mode === "replace" && a.flags.force) {
        if (ctx.rt.cluster.get(o.kind, o.metadata.name, o.metadata.namespace)) {
          ctx.rt.cluster.delete(o.kind, o.metadata.name, o.metadata.namespace);
          out += `${qualified(info!)} "${o.metadata.name}" deleted\n`;
        }
        const res = ctx.rt.cluster.apply(o, "create");
        out += res.warnings.map((w) => w + "\n").join("") + `${qualified(info!)}/${o.metadata.name} replaced\n`;
        continue;
      }
      const res = ctx.rt.cluster.apply(o, mode);
      for (const w of res.warnings) err += w + "\n";
      if (a.flags.o === "yaml" || a.flags.o === "json") out += printObjects(ctx, [res.object], a.flags.o as string, info, { single: true });
      else out += `${qualified(info!)}/${o.metadata.name} ${res.action}\n`;
    } catch (e) {
      const msg = (e as Error).message;
      err += (e instanceof ApiError && !msg.startsWith("error") && !msg.startsWith("Error") ? `Error from server (${e.code === 403 ? "Forbidden" : e.code === 404 ? "NotFound" : e.code === 409 ? "AlreadyExists" : "Invalid"}): error when ${mode === "apply" ? "creating" : mode === "replace" ? "replacing" : "creating"} "${a.multi.f?.[0] ?? "STDIN"}": ` : "") + msg + "\n";
    }
  }
  return { stdout: out, stderr: err, code: err && !out ? 1 : err ? 1 : 0 };
}

function deleteObjects(ctx: CmdCtx, a: ParsedArgs): CmdResult {
  let out = "";
  let err = "";
  const del = (info: KindInfo, name: string, ns: string) => {
    const denied = checkAs(ctx, a, "delete", info, ns, name);
    if (denied) {
      err += denied;
      return;
    }
    try {
      ctx.rt.cluster.delete(info.kind, name, info.namespaced ? ns : undefined);
      if (a.flags.force) err += "Warning: Immediate deletion does not wait for confirmation that the running resource has been terminated. The resource may continue to run on the cluster indefinitely.\n";
      out += `${qualified(info)} "${name}" ${a.flags.force ? "force deleted" : "deleted"}${info.namespaced && ns !== "default" ? ` from ${ns} namespace` : ""}\n`;
    } catch (e) {
      if (!a.flags["ignore-not-found"]) err += (e as Error).message + "\n";
    }
  };
  if (a.flags.f || a.flags.k) {
    const objs = loadFiles(ctx, a);
    if (typeof objs === "string") return fail(objs);
    for (const o of objs) {
      const info = resolveKind(o.kind);
      if (info) del(info, o.metadata.name, o.metadata.namespace ?? nsOf(a));
    }
    return { stdout: out, stderr: err, code: err && !out ? 1 : 0 };
  }
  const targets = parseTargets(a.positional);
  if (typeof targets === "string") return fail(targets);
  const ns = nsOf(a);
  for (const { info, names } of targets) {
    let list = names;
    if (!names.length) {
      const fieldSel = a.flags["field-selector"] as string | undefined;
      if (!a.flags.all && !a.flags.l && !fieldSel) return fail('error: resource(s) were provided, but no name was specified');
      let objs = ctx.rt.cluster.list(info.kind, info.namespaced ? ns : null);
      if (a.flags.l) objs = objs.filter((o) => matchesSelector(o.metadata.labels, parseSelectorString(String(a.flags.l))));
      for (const part of fieldSel ? fieldSel.split(",") : []) {
        const [k, v] = part.split(/!?=/);
        const neg = part.includes("!=");
        objs = objs.filter((o) => (String(jsonpath(o, `{.${k}}`)) === v) !== neg);
      }
      list = objs.map((o) => o.metadata.name);
      if (!list.length) return { stderr: `No resources found\n` };
    }
    for (const n of list) {
      if (info.kind === "Pod" && ctx.rt.staticPods().some((p) => p.metadata.name === n && p.metadata.namespace === ns)) {
        out += `pod "${n}" deleted from ${ns} namespace\n`;
        continue;
      }
      del(info, n, ns);
    }
  }
  return { stdout: out, stderr: err, code: err && !out ? 1 : 0 };
}

// ---------------------------------------------------------------------------
// Imperative generators
// ---------------------------------------------------------------------------

/** Runs a write against the live cluster and throws the result away (admission, defaulting and validation all apply). */
function serverDryRun<T>(ctx: CmdCtx, fn: () => T): T {
  const saved = clone(ctx.rt.cluster.state);
  try {
    return fn();
  } finally {
    ctx.rt.cluster.state = saved;
  }
}

function emit(ctx: CmdCtx, a: ParsedArgs, obj: K8sObject): CmdResult {
  const info = resolveKind(obj.kind)!;
  const dry = a.flags["dry-run"] as string | undefined;
  if (dry !== undefined && dry !== "none") {
    if (dry !== "client" && dry !== "server") return fail(`error: Invalid dry-run value (${dry}). Must be "none", "server", or "client".`);
    try {
      if (dry === "server") {
        const res = serverDryRun(ctx, () => ctx.rt.cluster.apply(obj, "create"));
        if (a.flags.o) return ok(printObjects(ctx, [res.object], a.flags.o as string, info, { single: true, dryRun: true }));
        return { stdout: `${qualified(info)}/${obj.metadata.name} created (server dry run)\n`, stderr: res.warnings.map((w) => w + "\n").join("") };
      }
      ctx.rt.cluster.validate(obj);
    } catch (e) {
      const msg = (e as Error).message;
      return fail(/^(Error from server|The )/.test(msg) ? msg : `Error from server (Forbidden): ${msg}`);
    }
    if (a.flags.o) return ok(printObjects(ctx, [obj], a.flags.o as string, info, { single: true, dryRun: true }));
    return ok(`${qualified(info)}/${obj.metadata.name} created (${dry} dry run)\n`);
  }
  const denied = checkAs(ctx, a, "create", info, obj.metadata.namespace ?? "default", obj.metadata.name);
  if (denied) return fail(denied);
  try {
    const res = ctx.rt.cluster.apply(obj, "create");
    const warn = res.warnings.map((w) => w + "\n").join("");
    if (a.flags.o === "yaml" || a.flags.o === "json") return { stdout: printObjects(ctx, [res.object], a.flags.o as string, info, { single: true }), stderr: warn };
    return { stdout: `${qualified(info)}/${obj.metadata.name} created\n`, stderr: warn };
  } catch (e) {
    const msg = (e as Error).message;
    if (e instanceof ApiError && e.code === 409) return fail(`Error from server (AlreadyExists): ${msg}`);
    if (e instanceof ApiError && e.code === 403) return fail(`Error from server (Forbidden): ${msg}`);
    if (e instanceof ApiError && e.code === 404) return fail(`Error from server (NotFound): ${msg}`);
    return fail(msg.startsWith("error") || msg.startsWith("Error") ? msg : `error: ${msg}`);
  }
}

function parseLabels(s: string | undefined): Record<string, string> | undefined {
  if (!s) return undefined;
  return Object.fromEntries(s.split(",").filter(Boolean).map((kv) => kv.split("=") as [string, string]));
}

function fromLiterals(ctx: CmdCtx, a: ParsedArgs, encode: boolean): Record<string, string> | string {
  const data: Record<string, string> = {};
  for (const lit of a.multi["from-literal"] ?? []) {
    const i = lit.indexOf("=");
    if (i < 0) return `error: invalid literal source ${lit}, expected key=value`;
    data[lit.slice(0, i)] = encode ? toBase64(lit.slice(i + 1)) : lit.slice(i + 1);
  }
  for (const f of a.multi["from-file"] ?? []) {
    const [key, path] = f.includes("=") ? f.split("=") : [f.split("/").pop()!, f];
    const p = abs(ctx, path);
    // A directory adds one key per regular file directly inside it.
    if (!f.includes("=") && ctx.rt.vfs.isDir(p)) {
      for (const name of ctx.rt.vfs.list(p)) {
        const fp = `${p.replace(/\/$/, "")}/${name}`;
        if (!ctx.rt.vfs.isFile(fp) || !/^[-._a-zA-Z0-9]+$/.test(name)) continue;
        const content = ctx.rt.vfs.read(fp);
        data[name] = encode ? toBase64(content) : content;
      }
      continue;
    }
    if (!ctx.rt.vfs.isFile(p)) return `error: error reading ${path}: no such file or directory`;
    const content = ctx.rt.vfs.read(p);
    data[key] = encode ? toBase64(content) : content;
  }
  for (const f of a.multi["from-env-file"] ?? []) {
    const p = abs(ctx, f);
    if (!ctx.rt.vfs.isFile(p)) return `error: error reading ${f}: no such file or directory`;
    for (const line of ctx.rt.vfs.read(p).split("\n")) {
      const m = line.match(/^\s*([^#=\s]+)=(.*)$/);
      if (m) data[m[1]] = encode ? toBase64(m[2]) : m[2];
    }
  }
  return data;
}

function parseSubjects(a: ParsedArgs, ns: string): Spec[] {
  const subs: Spec[] = [];
  for (const u of a.multi.user ?? []) subs.push({ apiGroup: "rbac.authorization.k8s.io", kind: "User", name: u });
  for (const g of a.multi.group ?? []) subs.push({ apiGroup: "rbac.authorization.k8s.io", kind: "Group", name: g });
  for (const s of a.multi.serviceaccount ?? []) {
    const [sns, name] = s.includes(":") ? s.split(":") : [ns, s];
    subs.push({ kind: "ServiceAccount", name, namespace: sns });
  }
  return subs;
}

function roleRules(a: ParsedArgs): Spec[] | string {
  const verbs = (a.multi.verb ?? []).flatMap((v) => v.split(","));
  const resources = (a.multi.resource ?? []).flatMap((r) => r.split(","));
  if (!verbs.length) return "error: at least one verb must be specified";
  if (!resources.length) return "error: at least one resource must be specified";
  const byGroup = new Map<string, string[]>();
  for (const r of resources) {
    const [base, sub] = r.split("/");
    const info = resolveKind(base);
    let group = "";
    let name = base;
    if (info) {
      group = apiGroupOf(info);
      name = info.plural;
    } else if (base.includes(".")) {
      const [n, ...g] = base.split(".");
      name = n;
      group = g.join(".");
    } else if (base !== "*") return `error: resource "${base}" not found`;
    const list = byGroup.get(group) ?? [];
    list.push(sub ? `${name}/${sub}` : name);
    byGroup.set(group, list);
  }
  const names = (a.multi["resource-name"] ?? []).flatMap((r) => r.split(","));
  return [...byGroup.entries()].map(([g, rs]) => ({ apiGroups: [g], resources: rs, ...(names.length ? { resourceNames: names } : {}), verbs }));
}

function kCreate(ctx: CmdCtx, a: ParsedArgs): CmdResult {
  if (a.flags.f || a.flags.k) return applyObjects(ctx, a, "create");
  const [what, ...rest] = a.positional;
  const ns = nsOf(a);
  const meta = (name: string, namespaced = true) => (namespaced ? { name, namespace: ns } : { name });
  switch (what) {
    case "namespace":
    case "ns":
      if (!rest[0]) return fail("error: exactly one NAME is required, got 0");
      return emit(ctx, a, { apiVersion: "v1", kind: "Namespace", metadata: { name: rest[0] } });
    case "serviceaccount":
    case "sa":
      if (!rest[0]) return fail("error: exactly one NAME is required, got 0");
      return emit(ctx, a, { apiVersion: "v1", kind: "ServiceAccount", metadata: meta(rest[0]) });
    case "secret": {
      const [type, name] = rest;
      if (!name) return fail("error: exactly one NAME is required, got 0");
      if (type === "generic") {
        const data = fromLiterals(ctx, a, true);
        if (typeof data === "string") return fail(data);
        return emit(ctx, a, { apiVersion: "v1", kind: "Secret", metadata: meta(name), type: (a.flags.type as string) || "Opaque", data });
      }
      if (type === "tls") {
        const cert = a.flags.cert as string | undefined;
        const key = a.flags.key as string | undefined;
        if (!cert || !key) return fail("error: key and cert must be specified");
        const cp = abs(ctx, cert);
        const kp = abs(ctx, key);
        if (!ctx.rt.vfs.isFile(cp)) return fail(`error: open ${cert}: no such file or directory`);
        if (!ctx.rt.vfs.isFile(kp)) return fail(`error: open ${key}: no such file or directory`);
        const certPem = ctx.rt.vfs.read(cp);
        const keyPem = ctx.rt.vfs.read(kp);
        const cm = decodePem(certPem);
        const km = decodePem(keyPem);
        if (cm?.kind !== "cert") return fail("error: failed to load key pair tls: failed to find any PEM data in certificate input");
        if (km?.kind !== "key") return fail("error: failed to load key pair tls: failed to find any PEM data in key input");
        if (cm.keyId !== km.keyId) return fail("error: failed to load key pair tls: private key does not match public key");
        return emit(ctx, a, { apiVersion: "v1", kind: "Secret", metadata: meta(name), type: "kubernetes.io/tls", data: { "tls.crt": toBase64(certPem), "tls.key": toBase64(keyPem) } });
      }
      if (type === "docker-registry") {
        const server = (a.flags["docker-server"] as string) || "https://index.docker.io/v1/";
        const auth = { auths: { [server]: { username: a.flags["docker-username"], password: a.flags["docker-password"], email: a.flags["docker-email"], auth: toBase64(`${a.flags["docker-username"]}:${a.flags["docker-password"]}`) } } };
        return emit(ctx, a, { apiVersion: "v1", kind: "Secret", metadata: meta(name), type: "kubernetes.io/dockerconfigjson", data: { ".dockerconfigjson": toBase64(JSON.stringify(auth)) } });
      }
      return fail(`error: unknown secret type "${type}". Available: docker-registry, generic, tls`);
    }
    case "configmap":
    case "cm": {
      if (!rest[0]) return fail("error: exactly one NAME is required, got 0");
      const data = fromLiterals(ctx, a, false);
      if (typeof data === "string") return fail(data);
      return emit(ctx, a, { apiVersion: "v1", kind: "ConfigMap", metadata: meta(rest[0]), data });
    }
    case "role":
    case "clusterrole": {
      if (!rest[0]) return fail("error: exactly one NAME is required, got 0");
      const rules = roleRules(a);
      if (typeof rules === "string") return fail(rules);
      return emit(ctx, a, { apiVersion: "rbac.authorization.k8s.io/v1", kind: what === "role" ? "Role" : "ClusterRole", metadata: meta(rest[0], what === "role"), rules });
    }
    case "rolebinding":
    case "clusterrolebinding": {
      if (!rest[0]) return fail("error: exactly one NAME is required, got 0");
      const role = a.flags.role as string | undefined;
      const crole = a.flags.clusterrole as string | undefined;
      if (!role && !crole) return fail("error: exactly one of clusterrole or role must be specified");
      if (what === "clusterrolebinding" && role) return fail("error: unknown flag: --role");
      return emit(ctx, a, {
        apiVersion: "rbac.authorization.k8s.io/v1",
        kind: what === "rolebinding" ? "RoleBinding" : "ClusterRoleBinding",
        metadata: meta(rest[0], what === "rolebinding"),
        roleRef: { apiGroup: "rbac.authorization.k8s.io", kind: role ? "Role" : "ClusterRole", name: role ?? crole },
        subjects: parseSubjects(a, ns),
      });
    }
    case "deployment":
    case "deploy": {
      const name = rest[0];
      const image = a.flags.image as string | undefined;
      if (!name) return fail("error: exactly one NAME is required, got 0");
      if (!image) return fail("error: required flag(s) \"image\" not set");
      const port = a.flags.port ? [{ containerPort: Number(a.flags.port) }] : undefined;
      return emit(ctx, a, {
        apiVersion: "apps/v1",
        kind: "Deployment",
        metadata: { ...meta(name), labels: { app: name } },
        spec: {
          replicas: Number(a.flags.replicas ?? 1),
          selector: { matchLabels: { app: name } },
          strategy: {},
          template: { metadata: { labels: { app: name } }, spec: { containers: [{ image, name: image.split("/").pop()!.split(":")[0], ...(port ? { ports: port } : {}), resources: {} }] } },
        },
      });
    }
    case "ingress":
    case "ing": {
      const name = rest[0];
      if (!name) return fail("error: exactly one NAME is required, got 0");
      const rules: Spec[] = [];
      const tls: Spec[] = [];
      for (const r of a.multi.rule ?? []) {
        const m = r.match(/^([^/]*)(\/[^=]*)=([^:]+):([^,]+)(?:,tls(?:=(.+))?)?$/);
        if (!m) return fail(`error: rule ${r} is invalid and should be in format host/path=svcname:svcport[,tls[=secret]]`);
        const [, host, path, svc, port, secret] = m;
        const exact = !path.endsWith("*");
        const entry = { path: path.replace(/\*$/, ""), pathType: exact ? "Exact" : "Prefix", backend: { service: { name: svc, port: /^\d+$/.test(port) ? { number: Number(port) } : { name: port } } } };
        const existing = rules.find((x) => x.host === (host || undefined));
        if (existing) ((existing.http as Spec).paths as Spec[]).push(entry);
        else rules.push({ ...(host ? { host } : {}), http: { paths: [entry] } });
        if (r.includes(",tls")) tls.push({ hosts: [host], ...(secret ? { secretName: secret } : {}) });
      }
      return emit(ctx, a, { apiVersion: "networking.k8s.io/v1", kind: "Ingress", metadata: meta(name), spec: { ...(a.flags.class ? { ingressClassName: a.flags.class } : {}), rules, ...(tls.length ? { tls } : {}) } });
    }
    case "service":
    case "svc": {
      const [type, name] = rest;
      if (!name) return fail("error: exactly one NAME is required, got 0");
      const typeMap: Record<string, string> = { clusterip: "ClusterIP", nodeport: "NodePort", loadbalancer: "LoadBalancer", externalname: "ExternalName" };
      if (!typeMap[type]) return fail(`error: unknown command "${type ?? ""}" for "kubectl create service"`);
      if (type === "externalname") {
        if (!a.flags["external-name"]) return fail("error: --external-name must be specified");
        return emit(ctx, a, { apiVersion: "v1", kind: "Service", metadata: { ...meta(name), labels: { app: name } }, spec: { type: "ExternalName", externalName: String(a.flags["external-name"]) } });
      }
      const ports = (a.multi.tcp ?? []).flatMap((x) => x.split(",")).filter(Boolean).map((pt) => {
        const [port, target] = pt.split(":");
        const out: Spec = { name: `${port}-${target ?? port}`, port: Number(port), protocol: "TCP", targetPort: Number(target ?? port) };
        if (type === "nodeport" && a.flags["node-port"]) out.nodePort = Number(a.flags["node-port"]);
        return out;
      });
      const headless = String(a.flags.clusterip ?? "") === "None";
      if (!ports.length && !headless) return fail("error: at least one tcp port specifier must be provided");
      if (!ports.length) ports.push({ name: "headless", port: 5678, protocol: "TCP", targetPort: 5678 });
      return emit(ctx, a, { apiVersion: "v1", kind: "Service", metadata: { ...meta(name), labels: { app: name } }, spec: { type: typeMap[type], selector: { app: name }, ...(a.flags.clusterip ? { clusterIP: String(a.flags.clusterip) } : {}), ports } });
    }
    case "job": {
      const name = rest[0];
      if (!name) return fail("error: exactly one NAME is required, got 0");
      const from = a.flags.from as string | undefined;
      if (from) {
        const [t, n] = from.split("/");
        if (!/^(cronjob|cronjobs|cj)$/.test(t ?? "") || !n) return fail(`error: from must be an existing cronjob: ${from}`);
        const cj = ctx.rt.cluster.get("CronJob", n, ns);
        if (!cj) return fail(`error: failed to retrieve cronjob: cronjobs.batch "${n}" not found`);
        return emit(ctx, a, jobFromCronJob(cj, name, true));
      }
      const image = a.flags.image as string | undefined;
      if (!image) return fail("error: required flag(s) \"image\" not set");
      const container: Spec = { image, name, resources: {}, ...(a.rest.length ? { command: a.rest } : {}) };
      return emit(ctx, a, { apiVersion: "batch/v1", kind: "Job", metadata: meta(name), spec: { template: { metadata: {}, spec: { containers: [container], restartPolicy: "Never" } } } });
    }
    case "cronjob":
    case "cj": {
      const name = rest[0];
      if (!name) return fail("error: exactly one NAME is required, got 0");
      const image = a.flags.image as string | undefined;
      const schedule = a.flags.schedule as string | undefined;
      if (!image) return fail("error: required flag(s) \"image\" not set");
      if (!schedule) return fail("error: required flag(s) \"schedule\" not set");
      if (!validCron(schedule)) return fail(`The CronJob "${name}" is invalid: spec.schedule: Invalid value: "${schedule}": unparseable cron expression`);
      const container: Spec = { image, name, resources: {}, ...(a.rest.length ? { command: a.rest } : {}) };
      return emit(ctx, a, { apiVersion: "batch/v1", kind: "CronJob", metadata: meta(name), spec: { schedule, jobTemplate: { metadata: { name }, spec: { template: { metadata: {}, spec: { containers: [container], restartPolicy: (a.flags.restart as string) || "OnFailure" } } } } } });
    }
    case "poddisruptionbudget":
    case "pdb": {
      const name = rest[0];
      if (!name) return fail("error: exactly one NAME is required, got 0");
      const sel = a.flags.l as string | undefined;
      if (!sel) return fail("error: a selector must be specified");
      const min = (a.flags["min-available"] as string | undefined);
      const max = (a.flags["max-unavailable"] as string | undefined);
      const num = (v: string) => (/^\d+$/.test(v) ? Number(v) : v);
      return emit(ctx, a, { apiVersion: "policy/v1", kind: "PodDisruptionBudget", metadata: meta(name), spec: { selector: { matchLabels: parseLabels(sel) }, ...(min !== undefined ? { minAvailable: num(min) } : {}), ...(max !== undefined ? { maxUnavailable: num(max) } : {}) } });
    }
    case "priorityclass":
    case "pc": {
      const name = rest[0];
      if (!name) return fail("error: exactly one NAME is required, got 0");
      return emit(ctx, a, { apiVersion: "scheduling.k8s.io/v1", kind: "PriorityClass", metadata: { name }, value: Number(a.flags.value ?? 0), globalDefault: !!a.flags["global-default"], description: String(a.flags.description ?? ""), preemptionPolicy: String(a.flags["preemption-policy"] ?? "PreemptLowerPriority") });
    }
    case "quota":
    case "resourcequota": {
      const name = rest[0];
      if (!name) return fail("error: exactly one NAME is required, got 0");
      const hard: Record<string, string> = {};
      for (const kv of String(a.flags.hard ?? "").split(",").filter(Boolean)) {
        const [k, v] = kv.split("=");
        hard[k] = v;
      }
      return emit(ctx, a, { apiVersion: "v1", kind: "ResourceQuota", metadata: meta(name), spec: { hard } });
    }
    case "token": {
      const sa = rest[0];
      if (!sa) return fail("error: exactly one NAME is required, got 0");
      if (!ctx.rt.cluster.get("ServiceAccount", sa, ns)) return fail(`error: failed to create token: serviceaccounts "${sa}" not found`);
      const b64u = (s: string) => toBase64(s).replace(/=+$/, "").replace(/\+/g, "-").replace(/\//g, "_");
      const header = b64u(JSON.stringify({ alg: "RS256", kid: shortHash("kid", 20) }));
      const now = Math.floor(ctx.rt.clock() / 1000);
      const dur = String(a.flags.duration ?? "1h");
      const seconds = Number(dur.replace(/[a-z]+$/, "")) * (dur.endsWith("h") ? 3600 : dur.endsWith("m") ? 60 : 1);
      const payload = b64u(JSON.stringify({ aud: ["https://kubernetes.default.svc.cluster.local"], exp: now + seconds, iat: now, iss: "https://kubernetes.default.svc.cluster.local", "kubernetes.io": { namespace: ns, serviceaccount: { name: sa } }, sub: `system:serviceaccount:${ns}:${sa}` }));
      return ok(`${header}.${payload}.${shortHash(header + payload, 43)}\n`);
    }
    default:
      return fail(`error: Unexpected args: [${what ?? ""}]\nSee 'kubectl create -h' for help and examples`);
  }
}

function kRun(ctx: CmdCtx, a: ParsedArgs): CmdResult {
  const name = a.positional[0];
  const image = a.flags.image as string | undefined;
  if (!name) return fail("error: NAME is required for run");
  if (!image) return fail("error: required flag(s) \"image\" not set");
  const labels = parseLabels((a.flags.labels as string) ?? (a.flags.l as string)) ?? { run: name };
  const container: Spec = { image, name, resources: {} };
  if (a.flags.port) container.ports = [{ containerPort: Number(a.flags.port) }];
  if (a.multi.env) container.env = a.multi.env.map((e) => ({ name: e.split("=")[0], value: e.split("=").slice(1).join("=") }));
  const tail = a.rest;
  if (tail.length) {
    if (a.flags.command) container.command = tail;
    else container.args = tail;
  }
  let pod: K8sObject = { apiVersion: "v1", kind: "Pod", metadata: { name, namespace: nsOf(a), labels }, spec: { containers: [container], dnsPolicy: "ClusterFirst", restartPolicy: (a.flags.restart as string) || "Always" } };
  if (typeof a.flags.overrides === "string") {
    let patch: unknown;
    try {
      patch = JSON.parse(a.flags.overrides);
    } catch (e) {
      return fail(`error: unable to parse "${a.flags.overrides}": ${(e as Error).message}`);
    }
    pod = deepMerge(pod, patch);
  }
  const res = emit(ctx, a, pod);
  if (res.code === 0 && !a.flags["dry-run"] && res.stdout) res.stdout = res.stdout.replace(/^pod\/(\S+) created/, "pod/$1 created");
  return res;
}

function kExpose(ctx: CmdCtx, a: ParsedArgs): CmdResult {
  const targets = parseTargets(a.positional);
  if (typeof targets === "string") return fail(targets);
  const { info, names } = targets[0];
  const ns = nsOf(a);
  const src = ctx.rt.cluster.get(info.kind, names[0], ns);
  if (!src) return fail(notFound(info, names[0]));
  let selector: Record<string, string> | undefined;
  if (info.kind === "Pod") selector = src.metadata.labels;
  else selector = ((src.spec as Spec).selector as Spec | undefined)?.matchLabels as Record<string, string> | undefined;
  const port = Number(a.flags.port ?? ((((src.spec as Spec).containers as Spec[]) ?? (((src.spec as Spec).template as Spec)?.spec as Spec)?.containers as Spec[])?.[0]?.ports as Spec[] | undefined)?.[0]?.containerPort ?? 80);
  const svcName = (a.flags.name as string) || names[0];
  const svc: K8sObject = {
    apiVersion: "v1",
    kind: "Service",
    metadata: { name: svcName, namespace: ns, labels: src.metadata.labels },
    spec: { type: (a.flags.type as string) || "ClusterIP", clusterIP: `10.96.${(shortHash(svcName, 3).charCodeAt(0) % 200) + 10}.${(shortHash(svcName, 3).charCodeAt(1) % 200) + 10}`, selector, ports: [{ port, protocol: (a.flags.protocol as string) || "TCP", targetPort: Number(a.flags["target-port"] ?? port) }] },
  };
  const res = emit(ctx, a, svc);
  if (res.stdout) res.stdout = res.stdout.replace(" created", " exposed");
  return res;
}

function mutate(ctx: CmdCtx, a: ParsedArgs, verb: "label" | "annotate"): CmdResult {
  const pos = [...a.positional];
  let info: KindInfo | undefined;
  let names: string[] = [];
  if (pos[0]?.includes("/")) {
    const [t, n] = pos.shift()!.split("/");
    info = resolveKind(t);
    names = [n];
  } else {
    info = resolveKind(pos.shift() ?? "");
    while (pos.length && !pos[0].includes("=") && !pos[0].endsWith("-")) names.push(pos.shift()!);
  }
  if (!info) return fail("error: the server doesn't have a resource type");
  const ns = nsOf(a);
  if (!names.length && a.flags.all) names = ctx.rt.cluster.list(info.kind, info.namespaced ? ns : null).map((o) => o.metadata.name);
  if (!names.length) return fail("error: one or more resources must be specified as <resource> <name> or <resource>/<name>");
  const changes = pos;
  if (!changes.length) return fail(`error: at least one ${verb === "label" ? "label" : "annotation"} update is required`);
  let out = "";
  let warn = "";
  for (const n of names) {
    const o = ctx.rt.cluster.get(info.kind, n, ns);
    if (!o) return fail(notFound(info, n));
    const denied = checkAs(ctx, a, "patch", info, ns, n);
    if (denied) return fail(denied);
    const c = clone(o);
    const field = verb === "label" ? "labels" : "annotations";
    const map = { ...((c.metadata[field] as Record<string, string>) ?? {}) };
    for (const ch of changes) {
      if (ch.endsWith("-") && !ch.includes("=")) {
        delete map[ch.slice(0, -1)];
        continue;
      }
      const i = ch.indexOf("=");
      const k = ch.slice(0, i);
      const v = ch.slice(i + 1);
      if (map[k] !== undefined && map[k] !== v && !a.flags.overwrite) return fail(`error: '${k}' already has a value (${map[k]}), and --overwrite is false`);
      map[k] = v;
    }
    c.metadata[field] = map;
    const dry = a.flags["dry-run"] as string | undefined;
    try {
      if (dry === "server" || dry === "client") {
        if (dry === "server" && info.kind === "Namespace") warn += ctx.rt.cluster.namespaceLabelWarnings(c, o).map((w) => w + "\n").join("");
      } else warn += ctx.rt.cluster.update(c).warnings.map((w) => w + "\n").join("");
    } catch (e) {
      return { stdout: out, stderr: warn + (e as Error).message + "\n", code: 1 };
    }
    out += `${qualified(info)}/${n} ${verb === "label" ? "labeled" : "annotated"}${dry === "server" ? " (server dry run)" : dry === "client" ? " (dry run)" : ""}\n`;
  }
  return { stdout: out, stderr: warn, code: 0 };
}

function kPatch(ctx: CmdCtx, a: ParsedArgs): CmdResult {
  const targets = parseTargets(a.positional);
  if (typeof targets === "string") return fail(targets);
  const { info, names } = targets[0];
  const ns = nsOf(a);
  const o = ctx.rt.cluster.get(info.kind, names[0], ns);
  if (!o) return fail(notFound(info, names[0]));
  const raw = (a.flags.p ?? a.flags.patch) as string | undefined;
  if (!raw) return fail("error: must specify -p to patch");
  let patch: unknown;
  try {
    patch = raw.trim().startsWith("{") || raw.trim().startsWith("[") ? JSON.parse(raw) : YAML.parse(raw);
  } catch (e) {
    return fail(`error: unable to parse "${raw}": ${(e as Error).message}`);
  }
  let next: K8sObject;
  if (a.flags.type === "json" && Array.isArray(patch)) {
    next = clone(o);
    for (const op of patch as Spec[]) {
      const path = String(op.path).split("/").slice(1).map((s) => s.replace(/~1/g, "/").replace(/~0/g, "~"));
      let cur: Record<string, unknown> | unknown[] = next as unknown as Record<string, unknown>;
      for (let i = 0; i < path.length - 1; i++) cur = (cur as Record<string, unknown>)[path[i]] as Record<string, unknown>;
      const last = path[path.length - 1];
      if (op.op === "remove") {
        if (Array.isArray(cur)) cur.splice(Number(last), 1);
        else delete (cur as Record<string, unknown>)[last];
      } else if (op.op === "add" && Array.isArray(cur)) {
        if (last === "-") cur.push(op.value);
        else cur.splice(Number(last), 0, op.value);
      } else (cur as Record<string, unknown>)[last] = op.value;
    }
  } else if (a.flags.type === "merge") next = deepMerge(o, patch);
  // The default `strategic` type merges named lists (containers, env, volumes...) by name.
  else next = strategicMerge(o, patch) as K8sObject;
  try {
    const res = ctx.rt.cluster.update(next);
    return ok(`${qualified(info)}/${names[0]} ${res.action === "unchanged" ? "patched (no change)" : "patched"}\n`);
  } catch (e) {
    const msg = (e as Error).message;
    if ((e as { code?: number }).code === 403 || / is forbidden: /.test(msg)) return fail(`Error from server (Forbidden): ${msg}`);
    return fail(`The request is invalid: ${msg}`);
  }
}

function kAuth(ctx: CmdCtx, a: ParsedArgs): CmdResult {
  const [sub, verb, resource] = a.positional;
  if (sub === "whoami") {
    const as = a.flags.as as string | undefined;
    const who = parseSubject(as ?? "kubernetes-admin", a.multi["as-group"] ?? []);
    return ok(table([["ATTRIBUTE", "VALUE"], ["Username", who.user], ["Groups", `[${[...new Set(who.groups)].join(" ")}]`]]));
  }
  if (sub !== "can-i") return fail(`error: unknown command "${sub}" for "kubectl auth"`);
  const as = (a.flags.as as string) || "kubernetes-admin";
  const subject = parseSubject(as, a.multi["as-group"] ?? []);
  if (a.flags.list) {
    const ns = nsOf(a);
    const rowsOut: string[][] = [["Resources", "Non-Resource URLs", "Resource Names", "Verbs"]];
    for (const b of [...ctx.rt.cluster.list("ClusterRoleBinding"), ...ctx.rt.cluster.list("RoleBinding", ns)]) {
      const subs = ((b as Spec).subjects as Spec[]) ?? [];
      const match = subs.some((s) => (s.kind === "User" && s.name === subject.user) || (s.kind === "Group" && subject.groups.includes(String(s.name))) || (s.kind === "ServiceAccount" && subject.serviceAccount && s.name === subject.serviceAccount.name && (s.namespace ?? b.metadata.namespace) === subject.serviceAccount.namespace));
      if (!match) continue;
      const rr = (b as Spec).roleRef as Spec;
      const role = rr.kind === "ClusterRole" ? ctx.rt.cluster.get("ClusterRole", String(rr.name)) : ctx.rt.cluster.get("Role", String(rr.name), b.metadata.namespace);
      for (const r of ((role as Spec | undefined)?.rules as Spec[]) ?? []) {
        const groups = (r.apiGroups as string[]) ?? [""];
        const res = ((r.resources as string[]) ?? []).flatMap((x) => groups.map((g) => (g ? `${x}.${g}` : x)));
        for (const x of res) rowsOut.push([x, "[]", `[${((r.resourceNames as string[]) ?? []).join(" ")}]`, `[${((r.verbs as string[]) ?? []).join(" ")}]`]);
      }
    }
    rowsOut.push(["selfsubjectreviews.authentication.k8s.io", "[]", "[]", "[create]"], ["selfsubjectaccessreviews.authorization.k8s.io", "[]", "[]", "[create]"]);
    return ok(table(rowsOut));
  }
  if (!verb || !resource) return fail("error: you must specify two arguments: verb resource or a resourceURL");
  let res = resource;
  let name: string | undefined;
  if (res.includes("/") && !/^(pods|deployments)\/(log|exec|status|scale|attach|portforward|proxy)$/.test(res)) {
    const [r, n] = res.split("/");
    if (resolveKind(r)) {
      res = r;
      name = n;
    }
  }
  const info = resolveKind(res.split("/")[0]);
  const ns = a.flags.A ? undefined : nsOf(a);
  const result = ctx.rt.authorize(subject, verb, res, info?.namespaced === false ? undefined : ns, name);
  if (!info && !res.includes(".") && res !== "*") return { stdout: "no\n", stderr: `Warning: the server doesn't have a resource type '${res}'\n`, code: 1 };
  return { stdout: result.allowed ? "yes\n" : "no\n", code: result.allowed ? 0 : 1 };
}

// ---------------------------------------------------------------------------
// exec / logs / edit / misc
// ---------------------------------------------------------------------------

function findPod(ctx: CmdCtx, token: string, ns: string): K8sObject | undefined {
  if (token.includes("/")) {
    const [t, n] = token.split("/");
    const info = resolveKind(t);
    if (info?.kind === "Pod") return getObject(ctx, "Pod", n, ns);
    const owner = ctx.rt.cluster.get(info?.kind ?? "", n, ns);
    if (!owner) return undefined;
    return ctx.rt.cluster.list("Pod", ns).find((p) => p.metadata.ownerReferences?.some((r) => r.name === n));
  }
  return getObject(ctx, "Pod", token, ns);
}

function podReadOnly(pod: K8sObject, container: Spec): boolean {
  return ((container.securityContext as Spec | undefined)?.readOnlyRootFilesystem ?? false) === true;
}

const READERS = new Set(["cat", "tar", "head", "tail", "less", "more", "grep", "md5sum", "sha256sum", "strings", "base64", "od", "xxd"]);
const WRITERS = new Set(["touch", "tee"]);

/** Syscall events Falco would see for `kubectl exec`: the execve, and files opened for reading or writing. */
function execEvents(ctx: CmdCtx, pod: K8sObject, container: Spec, cmd: string[], interactive: boolean, uid: number): Record<string, string | number | boolean>[] {
  const status = ((pod as Spec).status as Spec | undefined)?.containerStatuses as Spec[] | undefined;
  const cid = String(status?.find((x) => x.name === container.name)?.containerID ?? "").replace("containerd://", "").slice(0, 12) || shortHash(pod.metadata.name + String(container.name), 12);
  const image = String(container.image ?? "");
  const [repo, tag] = image.includes("@") ? [image.split("@")[0].replace(/:[^/:]+$/, ""), image.split("@")[0].match(/:([^/:]+)$/)?.[1] ?? ""] : [image.replace(/:[^/:]+$/, ""), image.match(/:([^/:]+)$/)?.[1] ?? "latest"];
  const n = (ctx.rt.state.falcoEvents ?? []).length;
  const d = new Date(ctx.rt.clock());
  const pad = (x: number, w = 2) => String(x).padStart(w, "0");
  const base = {
    "user.name": uid === 0 ? "root" : "<NA>",
    "user.uid": uid,
    "user.loginuid": -1,
    "container.id": cid,
    "container.name": String(container.name),
    "container.image.repository": repo,
    "container.image.tag": tag,
    "k8s.ns.name": String(pod.metadata.namespace),
    "k8s.pod.name": pod.metadata.name,
  };
  const at = (i: number) => {
    const ns = (n + i + 1) * 1_000_217;
    return { "evt.time": `${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())}.${pad(ns % 1_000_000_000, 9)}`, "evt.datetime": `${d.toISOString().slice(0, 19)}.${pad(ns % 1_000_000_000, 9)}Z` };
  };
  const events: Record<string, string | number | boolean>[] = [];
  const name = (cmd[0] ?? "").split("/").pop() ?? "";
  const exe = cmd[0]?.startsWith("/") ? cmd[0] : `/${["sh", "bash", "dash", "ash"].includes(name) ? "bin" : "usr/bin"}/${name}`;
  events.push({ ...base, ...at(0), "evt.type": "execve", "evt.dir": "<", "proc.name": name, "proc.exepath": exe, "proc.cmdline": [name, ...cmd.slice(1)].join(" "), "proc.pname": "runc", "proc.tty": interactive ? 34816 : 0 });
  const open = (path: string, write: boolean, i: number) => ({ ...base, ...at(i), "evt.type": "openat", "evt.dir": "<", "evt.is_open_read": !write, "evt.is_open_write": write, "fd.typechar": "f", "fd.num": 3, "fd.name": path, "proc.name": name, "proc.exepath": exe, "proc.cmdline": [name, ...cmd.slice(1)].join(" "), "proc.pname": "runc", "proc.tty": interactive ? 34816 : 0 });
  const args = cmd.slice(1);
  const redirect = args.findIndex((x) => x === ">" || x === ">>");
  const files = (redirect >= 0 ? args.slice(0, redirect) : args).filter((x) => x.startsWith("/") && !x.startsWith("/proc/") && !x.startsWith("/dev/"));
  let i = 1;
  if (READERS.has(name)) for (const f of name === "grep" ? files.slice(-1) : files) events.push(open(f, false, i++));
  if (WRITERS.has(name)) for (const f of files) events.push(open(f, true, i++));
  if ((name === "cp" || name === "mv") && files.length >= 2) {
    events.push(open(files[0], false, i++));
    events.push(open(files[files.length - 1], true, i++));
  }
  if (redirect >= 0 && args[redirect + 1]?.startsWith("/") && !args[redirect + 1].startsWith("/dev/")) events.push(open(args[redirect + 1], true, i++));
  return events;
}

function execInPod(ctx: CmdCtx, pod: K8sObject, containerName: string | undefined, cmd: string[], interactive: boolean): CmdResult {
  const containers = ((pod.spec as Spec).containers as Spec[]) ?? [];
  const container = containerName ? containers.find((c) => c.name === containerName) : containers[0];
  if (!container) return fail(`error: container ${containerName} not found in pod ${pod.metadata.name}`);
  if (podStatus(pod) !== "Running") return fail(`error: unable to upgrade connection: container not found ("${container.name}")`);
  const [bin, ...args] = cmd;
  if (!bin) return fail("error: you must specify at least one command for the container");
  // Distroless and static images ship no shell or userland at all.
  if (/(^|\/)distroless\/|cgr\.dev\/chainguard\/static|(^|\/)scratch(:|$)/.test(String(container.image ?? "")) || lookupImage(String(container.image ?? ""))?.os === "distroless") {
    return fail(`error: Internal error occurred: Internal error occurred: error executing command in container: failed to exec in container: failed to start exec "${shortHash(bin, 8)}": OCI runtime exec failed: exec failed: unable to start container process: exec: "${bin}": executable file not found in $PATH: unknown`, 126);
  }
  const spec = pod.spec as Spec;
  const sa = String(spec.serviceAccountName ?? "default");
  const saObj = ctx.rt.cluster.get("ServiceAccount", sa, pod.metadata.namespace);
  const automount = spec.automountServiceAccountToken ?? (saObj as Spec | undefined)?.automountServiceAccountToken ?? true;
  const sc = (container.securityContext ?? {}) as Spec;
  const podSc = (spec.securityContext ?? {}) as Spec;
  const conf = confinementOf(ctx.rt, pod, container);
  const uid = conf.uid;
  const gid = Number(sc.runAsGroup ?? podSc.runAsGroup ?? uid);
  const extraGroups = [...(podSc.fsGroup !== undefined ? [Number(podSc.fsGroup)] : []), ...(((podSc.supplementalGroups as number[] | undefined) ?? []).map(Number))];
  const aaLabel = conf.apparmor.profile === "unconfined" || !conf.apparmor.mode ? "unconfined\n" : `${conf.apparmor.profile} (${conf.apparmor.mode})\n`;
  const procStatus = [
    `Name:\t${(container.command as string[] | undefined)?.[0]?.split("/").pop() ?? (String(container.image).includes("nginx") ? "nginx" : "sleep")}`,
    "Umask:\t0022",
    "State:\tS (sleeping)",
    "Tgid:\t1",
    "Pid:\t1",
    "PPid:\t0",
    `Uid:\t${uid}\t${uid}\t${uid}\t${uid}`,
    `Gid:\t${gid}\t${gid}\t${gid}\t${gid}`,
    `Groups:\t${[...new Set(extraGroups)].join(" ")}`,
    `CapInh:\t0000000000000000`,
    `CapPrm:\t${capHex(conf.caps.effective)}`,
    `CapEff:\t${capHex(conf.caps.effective)}`,
    `CapBnd:\t${capHex(conf.caps.bounding)}`,
    `CapAmb:\t0000000000000000`,
    `NoNewPrivs:\t${conf.noNewPrivs ? 1 : 0}`,
    `Seccomp:\t${conf.seccomp.type === "Unconfined" ? 0 : 2}`,
    `Seccomp_filters:\t${conf.seccomp.type === "Unconfined" ? 0 : 1}`,
    "Speculation_Store_Bypass:\tthread vulnerable",
    "",
  ].join("\n");
  const files: Record<string, string> = {
    "/proc/1/status": procStatus,
    "/proc/self/status": procStatus,
    "/proc/1/attr/current": aaLabel,
    "/proc/self/attr/current": aaLabel,
    "/proc/1/attr/apparmor/current": aaLabel,
    "/proc/self/attr/apparmor/current": aaLabel,
    "/etc/hostname": `${pod.metadata.name}\n`,
    "/etc/os-release": 'NAME="Debian GNU/Linux"\nVERSION_ID="12"\n',
    "/etc/passwd": "root:x:0:0:root:/root:/bin/sh\nnginx:x:101:101:nginx user:/nonexistent:/bin/false\n",
    "/etc/resolv.conf": resolvConf(pod),
    "/etc/hosts": hostsFile(pod),
  };
  if (automount !== false) {
    files["/var/run/secrets/kubernetes.io/serviceaccount/token"] = `eyJhbGciOiJSUzI1NiIsImtpZCI6Ik${shortHash(sa, 20)}.eyJzdWIiOiJzeXN0ZW06c2VydmljZWFjY291bnQ6${toBase64(`${pod.metadata.namespace}:${sa}`).replace(/=+$/, "")}.${shortHash(pod.metadata.name, 40)}`;
    files["/var/run/secrets/kubernetes.io/serviceaccount/namespace"] = String(pod.metadata.namespace);
    files["/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"] = ctx.rt.vfs.read("/etc/kubernetes/pki/ca.crt");
  }
  if (/(^|\/)nginx(:|@|$)|nginx-unprivileged|nginxinc\//.test(String(container.image ?? ""))) {
    files["/etc/nginx/nginx.conf"] ??= "user  nginx;\nworker_processes  auto;\n\nerror_log  /var/log/nginx/error.log notice;\npid        /var/run/nginx.pid;\n\nevents {\n    worker_connections  1024;\n}\n\nhttp {\n    include       /etc/nginx/mime.types;\n    default_type  application/octet-stream;\n    sendfile        on;\n    keepalive_timeout  65;\n    include /etc/nginx/conf.d/*.conf;\n}\n";
    files["/etc/nginx/conf.d/default.conf"] ??= "server {\n    listen       80;\n    listen  [::]:80;\n    server_name  localhost;\n\n    location / {\n        root   /usr/share/nginx/html;\n        index  index.html index.htm;\n    }\n}\n";
    files["/usr/share/nginx/html/index.html"] ??= "<!DOCTYPE html>\n<html>\n<head>\n<title>Welcome to nginx!</title>\n</head>\n<body>\n<h1>Welcome to nginx!</h1>\n</body>\n</html>\n";
  }
  for (const vm of (container.volumeMounts as Spec[]) ?? []) {
    // A volume mounted on a directory hides what the image had there.
    if (vm.subPath === undefined) {
      const dir = String(vm.mountPath).replace(/\/$/, "");
      for (const k of Object.keys(files)) if (k.startsWith(`${dir}/`) && !k.startsWith("/var/run/secrets/kubernetes.io/")) delete files[k];
    }
    const vol = ((spec.volumes as Spec[]) ?? []).find((v) => v.name === vm.name);
    const sec = vol?.secret as Spec | undefined;
    const cmv = vol?.configMap as Spec | undefined;
    const dw = [vol?.downwardAPI as Spec | undefined, ...((((vol?.projected as Spec | undefined)?.sources as Spec[] | undefined) ?? []).map((x) => x.downwardAPI as Spec | undefined))].filter(Boolean) as Spec[];
    for (const d of dw) for (const [p, v] of Object.entries(downwardFiles(pod, d.items as Spec[] | undefined, container))) files[`${vm.mountPath}/${p}`] = v;
    for (const src of (((vol?.projected as Spec | undefined)?.sources as Spec[] | undefined) ?? [])) {
      const ref = (src.configMap ?? src.secret) as Spec | undefined;
      if (ref) {
        const kind = src.configMap ? "ConfigMap" : "Secret";
        const o = ctx.rt.cluster.get(kind, String(ref.name), pod.metadata.namespace) as Spec | undefined;
        const items = ref.items as { key: string; path: string }[] | undefined;
        for (const [k, v] of Object.entries((o?.data as Record<string, string>) ?? {})) {
          const item = items?.find((i) => i.key === k);
          if (items && !item) continue;
          files[`${vm.mountPath}/${item?.path ?? k}`] = kind === "Secret" ? fromBase64(v) : v;
        }
      }
      const sat = src.serviceAccountToken as Spec | undefined;
      if (sat) {
        const aud = String(sat.audience ?? "https://kubernetes.default.svc.cluster.local");
        const exp = Number(sat.expirationSeconds ?? 3607);
        const iat = Math.floor(ctx.rt.clock() / 1000);
        const claims = { aud: [aud], exp: iat + exp, iat, iss: "https://kubernetes.default.svc.cluster.local", "kubernetes.io": { namespace: pod.metadata.namespace, pod: { name: pod.metadata.name }, serviceaccount: { name: sa } }, sub: `system:serviceaccount:${pod.metadata.namespace}:${sa}` };
        const b64 = (x: string) => toBase64(x).replace(/=+$/, "").replace(/\+/g, "-").replace(/\//g, "_");
        files[`${vm.mountPath}/${String(sat.path ?? "token")}`] = `${b64('{"alg":"RS256","kid":"lab"}')}.${b64(JSON.stringify(claims))}.${shortHash(pod.metadata.name + aud, 43)}`;
      }
    }
    if (sec) {
      const s = ctx.rt.cluster.get("Secret", String(sec.secretName), pod.metadata.namespace) as Spec | undefined;
      const items = sec.items as { key: string; path: string }[] | undefined;
      for (const [k, v] of Object.entries((s?.data as Record<string, string>) ?? {})) {
        const item = items?.find((i) => i.key === k);
        if (items && !item) continue;
        const rel = item?.path ?? k;
        if (vm.subPath !== undefined) {
          if (rel === vm.subPath) files[String(vm.mountPath)] = fromBase64(v);
        } else files[`${vm.mountPath}/${rel}`] = fromBase64(v);
      }
    }
    if (cmv) {
      const c = ctx.rt.cluster.get("ConfigMap", String(cmv.name), pod.metadata.namespace) as Spec | undefined;
      const items = cmv.items as { key: string; path: string }[] | undefined;
      for (const [k, v] of Object.entries((c?.data as Record<string, string>) ?? {})) {
        const item = items?.find((i) => i.key === k);
        if (items && !item) continue;
        const rel = item?.path ?? k;
        if (vm.subPath !== undefined) {
          if (rel === vm.subPath) files[String(vm.mountPath)] = v;
        } else files[`${vm.mountPath}/${rel}`] = v;
      }
    }
  }
  const env: Record<string, string> = { PATH: "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", HOSTNAME: pod.metadata.name, KUBERNETES_SERVICE_HOST: "10.96.0.1", KUBERNETES_SERVICE_PORT: "443" };
  if (pod.metadata.labels?.["batch.kubernetes.io/job-completion-index"] !== undefined) env.JOB_COMPLETION_INDEX = pod.metadata.labels["batch.kubernetes.io/job-completion-index"];
  const started = ctx.rt.cluster.containerRuntime(pod).envSources;
  const dataOf = (kind: "Secret" | "ConfigMap", name: unknown): Record<string, string> => {
    const o = ctx.rt.cluster.get(kind, String(name), pod.metadata.namespace) as Spec | undefined;
    const data = started?.[`${kind}/${String(name)}`] ?? (o?.data as Record<string, string> | undefined) ?? {};
    return kind === "Secret" ? Object.fromEntries(Object.entries(data).map(([k, v]) => [k, fromBase64(v)])) : data;
  };
  for (const f of (container.envFrom as Spec[]) ?? []) {
    const cm = f.configMapRef as Spec | undefined;
    const sr = f.secretRef as Spec | undefined;
    const data = cm ? dataOf("ConfigMap", cm.name) : sr ? dataOf("Secret", sr.name) : {};
    for (const [k, v] of Object.entries(data)) env[`${f.prefix ?? ""}${k}`] = v;
  }
  for (const e of (container.env as Spec[]) ?? []) {
    if (e.value !== undefined) env[String(e.name)] = String(e.value);
    const vf = e.valueFrom as Spec | undefined;
    const ref = (vf?.secretKeyRef ?? vf?.configMapKeyRef) as Spec | undefined;
    if (ref) {
      const v = dataOf(vf?.secretKeyRef ? "Secret" : "ConfigMap", ref.name)[String(ref.key)];
      if (v !== undefined) env[String(e.name)] = v;
    }
    const fv = vf?.fieldRef ? podFieldValue(pod, String((vf.fieldRef as Spec).fieldPath)) : vf?.resourceFieldRef ? resourceFieldValue(pod, vf.resourceFieldRef as Spec, container) : undefined;
    if (fv !== undefined) env[String(e.name)] = fv;
    // $(VAR) references to earlier variables are expanded, as the kubelet does.
    if (e.value !== undefined) env[String(e.name)] = String(e.value).replace(/\$\(([A-Za-z_][A-Za-z0-9_]*)\)/g, (m, n: string) => env[n] ?? m);
  }
  const src = { pod };
  ctx.rt.recordFalcoEvents(execEvents(ctx, pod, container, cmd, interactive, uid));
  const store = ctx.rt.cluster.containerRuntime(pod).files;
  Object.assign(files, podScriptFiles(pod, container), store);
  const sys = conf.syscall(bin.split("/").pop()!);
  if (sys === "kill") return { stderr: "command terminated with exit code 159\n", code: 159 };
  const target = args.filter((x) => !x.startsWith("-"))[0] ?? "";
  const eperm = (msg: string) => fail(`${msg}: Operation not permitted`);
  const writable = ((spec.volumes as Spec[]) ?? []).filter((v) => v.emptyDir).map((v) => ((container.volumeMounts as Spec[]) ?? []).find((m) => m.name === v.name)?.mountPath).filter(Boolean) as string[];
  const under = (path: string, dir: string) => path === dir || path.startsWith(dir.replace(/\/$/, "") + "/");
  const roMounts = ((container.volumeMounts as Spec[]) ?? []).filter((m) => m.readOnly === true || ((spec.volumes as Spec[]) ?? []).some((v) => v.name === m.name && (v.secret || v.configMap || v.projected || v.downwardAPI))).map((m) => String(m.mountPath));
  const readOnly = (path: string) => roMounts.some((d) => under(path, d)) || (podReadOnly(pod, container) && !writable.some((w) => under(path, w)));
  const procSys = (path: string) => (path.startsWith("/proc/sys/") ? path.slice(10).replace(/\//g, ".") : undefined);
  /** Shared checks for a write to `path`; returns the error to print, if any. */
  const writeError = (path: string, denied: (reason: string) => string): string | undefined => {
    if (sys === "errno") return denied("Operation not permitted");
    if (readOnly(path) || (procSys(path) && !conf.privileged)) return denied("Read-only file system");
    if (!conf.file(path, "w")) return denied("Permission denied");
    if (uid !== 0 && !path.startsWith("/tmp/") && !writable.some((w) => path.startsWith(w.replace(/\/$/, "") + "/"))) return denied("Permission denied");
    return undefined;
  };
  if ((bin === "curl" || bin === "wget" || bin === "nc") && (!conf.network() || sys === "errno")) {
    return bin === "curl" ? fail("curl: (7) Couldn't connect to server", 7) : bin === "wget" ? fail("wget: can't connect to remote host: Permission denied") : fail("nc: socket: Permission denied");
  }
  switch (bin) {
    case "sh":
    case "bash":
    case "/bin/sh":
    case "/bin/bash":
      if (args[0] === "-c" && args[1]) {
        const inner = args[1].trim().split(/\s+/);
        return execInPod(ctx, pod, containerName, inner.map((x) => x.replace(/^['"]|['"]$/g, "")), false);
      }
      if (interactive) return ok(`${C_NOTE}Interactive shells are simulated one command at a time. Run: kubectl exec ${pod.metadata.name}${pod.metadata.namespace !== "default" ? ` -n ${pod.metadata.namespace}` : ""} -- <command>\n`);
      return ok();
    case "curl":
      return curl(ctx.rt, cmd, src);
    case "wget":
      return wget(ctx.rt, cmd, src);
    case "nc":
      return nc(ctx.rt, cmd, src);
    case "nslookup":
    case "dig":
    case "host": {
      const host = args.filter((x) => !x.startsWith("-"))[0] ?? "";
      if (!canResolveDns(ctx.rt.cluster, pod)) return fail(";; connection timed out; no servers could be reached");
      const answer = dnsLookup(ctx.rt.cluster, host, pod.metadata.namespace!);
      if (!answer || (!answer.addresses.length && !answer.cname)) return fail(`** server can't find ${host}: NXDOMAIN`);
      const head = "Server:\t\t10.96.0.10\nAddress:\t10.96.0.10#53\n\n";
      if (answer.cname) return ok(`${head}${answer.name}\tcanonical name = ${answer.cname}.\n${answer.addresses.length ? `Name:\t${answer.cname}\n${answer.addresses.map((a) => `Address: ${a}`).join("\n")}\n` : `** server can't find ${answer.cname}: NXDOMAIN\n`}`);
      const internal = answer.name.endsWith(".cluster.local");
      return ok(`${head}${internal ? "" : "Non-authoritative answer:\n"}${answer.addresses.map((a) => `Name:\t${answer.name}\nAddress: ${a}`).join("\n")}\n`);
    }
    case "cat": {
      let out = "";
      for (const f of args) {
        const key = procSys(f);
        if (key && conf.sysctl(key) !== undefined) {
          out += conf.sysctl(key) + "\n";
          continue;
        }
        if (sys === "errno") return eperm(`cat: ${f}`);
        if (!conf.file(f, "r")) return fail(`cat: ${f}: Permission denied`);
        if (files[f] === undefined) return fail(`cat: can't open '${f}': No such file or directory`);
        out += files[f];
      }
      return ok(out);
    }
    case "ls": {
      const dir = (args.filter((x) => !x.startsWith("-"))[0] ?? "/").replace(/\/$/, "");
      const kids = new Set(Object.keys(files).filter((f) => f.startsWith(dir + "/")).map((f) => f.slice(dir.length + 1).split("/")[0]));
      if (dir === "" || dir === "/") return ok("bin   dev   etc   home  lib   proc  root  run   sys   tmp   usr   var\n");
      if (!kids.size) return fail(`ls: cannot access '${dir}': No such file or directory`, 2);
      return ok([...kids].sort().join("\n") + "\n");
    }
    case "printenv":
      if (args.length) {
        const vals = args.filter((k) => k in env).map((k) => env[k]);
        return vals.length === args.length ? ok(vals.join("\n") + "\n") : { stdout: vals.length ? vals.join("\n") + "\n" : "", code: 1 };
      }
      return ok(Object.entries(env).map(([k, v]) => `${k}=${v}`).join("\n") + "\n");
    case "env":
      return ok(Object.entries(env).map(([k, v]) => `${k}=${v}`).join("\n") + "\n");
    case "id": {
      const name = (n: number) => (n === 0 ? "0(root)" : n === 101 && String(container.image).includes("nginx") ? "101(nginx)" : String(n));
      const groups = extraGroups.length ? [...new Set(extraGroups)] : [gid];
      if (args.includes("-u")) return ok(`${uid}\n`);
      if (args.includes("-g")) return ok(`${gid}\n`);
      if (args.includes("-G")) return ok(`${groups.join(" ")}\n`);
      return ok(`uid=${name(uid)} gid=${name(gid)} groups=${groups.map(name).join(",")}\n`);
    }
    case "ping": {
      const host = args.filter((x) => !x.startsWith("-") && !/^\d+$/.test(x) || /^\d+\.\d+\.\d+\.\d+$/.test(x))[0] ?? "";
      if (!host) return fail("ping: usage error: Destination address required", 2);
      if (!conf.caps.effective.includes("NET_RAW") && uid === 0) return fail("ping: permission denied (are you root?)", 2);
      if (uid !== 0) {
        const [lo, hi] = (conf.sysctl("net.ipv4.ping_group_range") ?? "1\t0").split(/\s+/).map(Number);
        if (!(gid >= lo && gid <= hi)) return fail("ping: socket: Operation not permitted", 2);
      }
      return ok(`PING ${host} (${host}): 56 data bytes\n64 bytes from ${host}: seq=0 ttl=64 time=0.081 ms\n\n--- ${host} ping statistics ---\n1 packets transmitted, 1 packets received, 0% packet loss\nround-trip min/avg/max = 0.081/0.081/0.081 ms\n`);
    }
    case "chown": {
      const path = args.filter((x) => !x.startsWith("-"))[1] ?? "";
      if (!path) return fail("chown: missing operand");
      if (readOnly(path)) return fail(`chown: changing ownership of '${path}': Read-only file system`);
      if (!conf.caps.effective.includes("CHOWN") || sys === "errno") return fail(`chown: changing ownership of '${path}': Operation not permitted`);
      if (files[path] === undefined && !["/tmp", "/etc", "/usr", "/bin"].includes(path)) return fail(`chown: cannot access '${path}': No such file or directory`);
      return ok();
    }
    case "uname": {
      const handler = runtimeHandler(ctx, pod);
      const release = handler === "runsc" ? "4.4.0" : handler.startsWith("kata") ? "6.1.62" : KERNEL_RELEASE;
      if (args.includes("-r")) return ok(release + "\n");
      return ok(args.includes("-a") ? `Linux ${pod.metadata.name} ${release} #1 SMP Sun Jan 10 15:06:54 PST 2016 x86_64 GNU/Linux\n` : "Linux\n");
    }
    case "dmesg": {
      if (runtimeHandler(ctx, pod) === "runsc") return ok("[    0.000000] Starting gVisor...\n[    0.512379] Checking naughty and nice process list...\n[    0.972146] Waiting for children...\n[    1.205543] Creating bureaucratic processes...\n[    1.642110] Setting up VFS...\n[    2.011385] Ready!\n");
      if (runtimeHandler(ctx, pod).startsWith("kata")) return ok("[    0.000000] Linux version 6.1.62 (kata@kata-containers) (gcc (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0) #1 SMP\n[    0.000000] Command line: tsc=reliable no_timer_check rcupdate.rcu_expedited=1 console=hvc0 agent.log=debug\n[    0.000000] Hypervisor detected: KVM\n[    0.312004] virtio-fs: tag </kataShared> mounted\n");
      const restrict = ctx.rt.state.sysctls?.["kernel.dmesg_restrict"] ?? "0";
      if (!conf.privileged && (conf.seccomp.type !== "Unconfined" || restrict === "1" || !conf.caps.effective.length)) return fail("dmesg: klogctl: Operation not permitted");
      return ok(`[    0.000000] Linux version ${KERNEL_RELEASE} (buildd@lcy02-amd64-051) (gcc (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0) #132-Ubuntu SMP\n[    0.000000] Command line: BOOT_IMAGE=/boot/vmlinuz-${KERNEL_RELEASE} root=/dev/sda1 ro console=ttyS0\n[    2.481920] EXT4-fs (sda1): mounted filesystem with ordered data mode\n[   14.120004] IPv6: ADDRCONF(NETDEV_CHANGE): cni0: link becomes ready\n`);
    }
    case "whoami":
      return uid === 0 ? ok("root\n") : fail(`whoami: unknown uid ${uid}`);
    case "hostname":
      return ok(`${pod.metadata.name}\n`);
    case "echo": {
      const r = args.findIndex((x) => x === ">" || x === ">>" || /^>>?\S/.test(x));
      if (r < 0) return ok(args.join(" ") + "\n");
      const op = args[r];
      const append = op.startsWith(">>");
      const path = op.replace(/^>>?/, "") || args[r + 1] || "";
      const text = args.slice(0, r).join(" ") + "\n";
      const err = writeError(path, (why) => `sh: 1: cannot create ${path}: ${why}`);
      if (err) return fail(err, 2);
      const key = procSys(path);
      if (key) return ok();
      store[path] = append ? (store[path] ?? files[path] ?? "") + text : text;
      return ok();
    }
    case "touch":
    case "mkdir":
    case "tee": {
      const err = writeError(target, (why) => (bin === "touch" ? `touch: cannot touch '${target}': ${why}` : bin === "mkdir" ? `mkdir: cannot create directory '${target}': ${why}` : `tee: ${target}: ${why}`));
      if (err) return fail(err);
      if (bin === "touch" || bin === "tee") store[target] = store[target] ?? files[target] ?? "";
      if (bin === "tee") store[target] = ctx.stdin;
      return ok(bin === "tee" ? ctx.stdin : "");
    }
    case "rm": {
      if (sys === "errno") return eperm(`rm: cannot remove '${target}'`);
      if (readOnly(target)) return fail(`rm: cannot remove '${target}': Read-only file system`);
      if (!conf.file(target, "w")) return fail(`rm: cannot remove '${target}': Permission denied`);
      if (files[target] === undefined) return fail(`rm: cannot remove '${target}': No such file or directory`);
      delete store[target];
      return ok();
    }
    case "chmod": {
      const path = args.filter((x) => !x.startsWith("-"))[1] ?? "";
      if (!path) return fail("chmod: missing operand");
      if (sys === "errno") return eperm(`chmod: changing permissions of '${path}'`);
      if (readOnly(path)) return fail(`chmod: changing permissions of '${path}': Read-only file system`);
      if (!conf.file(path, "w")) return fail(`chmod: changing permissions of '${path}': Permission denied`);
      if (files[path] === undefined && !["/tmp", "/etc", "/usr", "/bin"].includes(path)) return fail(`chmod: cannot access '${path}': No such file or directory`);
      return ok();
    }
    case "unshare": {
      if (sys === "errno") return fail("unshare: unshare failed: Operation not permitted");
      const userNs = args.some((x) => x === "-r" || x === "-U" || x === "--user" || x === "--map-root-user");
      if (!userNs && !conf.privileged) return fail("unshare: unshare failed: Operation not permitted");
      if (userNs && ctx.rt.state.sysctls?.["user.max_user_namespaces"] === "0") return fail("unshare: unshare failed: No space left on device");
      if (userNs && !conf.privileged && ctx.rt.state.sysctls?.["kernel.unprivileged_userns_clone"] === "0") return fail("unshare: unshare failed: Operation not permitted");
      const inner = args.filter((x) => !x.startsWith("-"));
      if (!inner.length) return ok();
      if (inner[0] === "whoami") return ok("root\n");
      if (inner[0] === "id") return ok("uid=0(root) gid=0(root) groups=0(root),65534(nogroup)\n");
      return execInPod(ctx, pod, containerName, inner, false);
    }
    case "mount":
      if (sys === "errno" || !conf.privileged) return fail(`mount: ${target || "/mnt"}: permission denied.`, 32);
      return ok();
    case "sysctl": {
      const names = args.filter((x) => !x.startsWith("-"));
      if (args.includes("-w") || names.some((n) => n.includes("="))) {
        const n = names[0]?.split("=")[0] ?? "";
        return fail(`sysctl: setting key "${n}": Read-only file system`);
      }
      let out = "";
      for (const n of names) {
        const v = conf.sysctl(n);
        if (v === undefined) return { stdout: out, stderr: `sysctl: cannot stat /proc/sys/${n.replace(/\./g, "/")}: No such file or directory\n`, code: 255 };
        out += args.includes("-n") ? `${v}\n` : `${n} = ${v}\n`;
      }
      return ok(out);
    }
    case "ps": {
      const main = String(container.image).includes("nginx") ? "nginx: master process nginx -g daemon off;" : (container.command as string[] | undefined)?.join(" ") ?? "sleep 3600";
      if (spec.hostPID === true) {
        const host = ["/sbin/init", "/usr/lib/systemd/systemd-journald", "/usr/sbin/sshd -D", "/usr/bin/containerd", "/usr/bin/kubelet --bootstrap-kubeconfig=/etc/kubernetes/bootstrap-kubelet.conf --kubeconfig=/etc/kubernetes/kubelet.conf --config=/var/lib/kubelet/config.yaml", "etcd --data-dir=/var/lib/etcd", "kube-apiserver --advertise-address=172.30.1.2", "/usr/bin/containerd-shim-runc-v2 -namespace k8s.io"];
        const rows = host.map((c, i) => `${String([1, 312, 702, 815, 1023, 1544, 1590, 2201][i]).padStart(5)} root      0:0${i % 3} ${c}`);
        rows.push(`${String(4120).padStart(5)} ${uid === 0 ? "root    " : String(uid).padEnd(8)}  0:00 ${main}`);
        return ok(`PID   USER     TIME  COMMAND\n${rows.join("\n")}\n`);
      }
      return ok(`PID   USER     TIME  COMMAND\n    1 ${uid === 0 ? "root    " : String(uid).padEnd(8)}  0:00 ${main}\n`);
    }
    case "date":
      return ok(new Date(ctx.rt.clock()).toUTCString() + "\n");
    case "sleep":
    case "true":
      return ok();
    case "apt":
    case "apt-get":
    case "apk":
      return fail(`${bin}: permission denied or network unavailable in this container`);
    default:
      return fail(`error: Internal error occurred: Internal error occurred: error executing command in container: failed to exec in container: failed to start exec "${shortHash(bin, 8)}": OCI runtime exec failed: exec failed: unable to start container process: exec: "${bin}": executable file not found in $PATH: unknown`, 126);
  }
}

const C_NOTE = "\x1b[33mnote:\x1b[0m ";

function kLogs(ctx: CmdCtx, a: ParsedArgs): CmdResult {
  const ns = nsOf(a);
  let token = a.positional[0] ?? "";
  let pod: K8sObject | undefined;
  const slash = token.match(/^(deployment|deploy|deployments|job|jobs|daemonset|ds|statefulset|sts)\/(.+)$/);
  if (slash) {
    const info = resolveKind(slash[1])!;
    const owner = ctx.rt.cluster.get(info.kind, slash[2], ns);
    if (!owner) return fail(notFound(info, slash[2]));
    pod = ctx.rt.cluster.list("Pod", ns).find((p) => p.metadata.ownerReferences?.some((r) => r.kind === info.kind && r.name === slash[2]));
    if (!pod) return fail(`error: timed out waiting for the condition`);
    token = pod.metadata.name;
  } else if (a.flags.l) {
    const pods = ctx.rt.cluster.list("Pod", ns).filter((p) => matchesSelector(p.metadata.labels, parseSelectorString(String(a.flags.l))));
    if (!pods.length) return { stderr: `No resources found in ${ns} namespace.\n` };
    return ok(pods.map((p) => {
      const text = kLogs(ctx, { ...a, flags: { ...a.flags, l: false }, positional: [p.metadata.name] }).stdout ?? "";
      if (!a.flags.prefix) return text;
      const cs = ((p.spec as Spec).containers as Spec[]) ?? [];
      const cn = (a.flags.c as string | undefined) ?? String(cs.find((c) => c.name === p.metadata.annotations?.["kubectl.kubernetes.io/default-container"])?.name ?? cs[0]?.name ?? "");
      return text.split("\n").filter((l, i, all) => l || i < all.length - 1).map((l) => `[pod/${p.metadata.name}/${cn}] ${l}\n`).join("");
    }).join(""));
  } else pod = findPod(ctx, token, ns);
  if (!pod) return fail(`error: pods "${token}" not found`);
  const custom = pod.metadata.annotations?.["cks.lab/logs"];
  if (custom) return ok(custom.endsWith("\n") ? custom : custom + "\n");
  if (/metrics-server/.test(String((((pod.spec as Spec).containers as Spec[] | undefined) ?? [])[0]?.image ?? "")) && !kubeletTlsOk({ apiVersion: "apps/v1", kind: "Deployment", metadata: pod.metadata, spec: { template: { spec: pod.spec } } } as K8sObject)) {
    return ok(["controlplane", "node01"].map((n) => `E0115 10:00:12.311522       1 scraper.go:149] "Failed to scrape node" err="Get \"https://${n === "controlplane" ? "172.30.1.2" : "172.30.2.2"}:10250/metrics/resource\": tls: failed to verify certificate: x509: cannot validate certificate for ${n === "controlplane" ? "172.30.1.2" : "172.30.2.2"} because it doesn't contain any IP SANs" node="${n}"\n`).join("") + `I0115 10:00:19.802114       1 server.go:191] "Failed probe" probe="metric-storage-ready" err="no metrics to serve"\n`);
  }
  const spec = pod.spec as Spec;
  const containers = (spec.containers as Spec[]) ?? [];
  const inits = (spec.initContainers as Spec[]) ?? [];
  const cname = a.flags.c as string | undefined;
  const container = cname ? [...containers, ...inits].find((c) => c.name === cname) : containers.find((c) => c.name === pod!.metadata.annotations?.["kubectl.kubernetes.io/default-container"]) ?? containers[0];
  if (!container) return fail(`error: container ${cname} is not valid for pod ${pod.metadata.name}`);
  const st = ((pod as Spec).status ?? {}) as Spec;
  const statuses = [...(((st.containerStatuses as Spec[]) ?? [])), ...(((st.initContainerStatuses as Spec[]) ?? []))];
  const cs = statuses.find((x) => x.name === container.name) ?? {};
  const state = (cs.state ?? {}) as Spec;
  const last = (cs.lastState ?? {}) as Spec;
  const env: Record<string, string> = { HOSTNAME: pod.metadata.name };
  const idx = pod.metadata.labels?.["batch.kubernetes.io/job-completion-index"];
  if (idx !== undefined) env.JOB_COMPLETION_INDEX = idx;
  for (const e of (container.env as Spec[]) ?? []) {
    const vf = e.valueFrom as Spec | undefined;
    const fv = vf?.fieldRef ? podFieldValue(pod, String((vf.fieldRef as Spec).fieldPath)) : vf?.resourceFieldRef ? resourceFieldValue(pod, vf.resourceFieldRef as Spec, container) : undefined;
    if (fv !== undefined) env[String(e.name)] = fv;
    if (e.value !== undefined) env[String(e.name)] = String(e.value).replace(/\$\(([A-Za-z_][A-Za-z0-9_]*)\)/g, (m, n: string) => env[n] ?? m);
  }
  const image = String(container.image ?? "");
  const scripted = containerScript(container);
  const followed = scripted ? scriptFollows(container) : undefined;
  const scriptLogs = (scripted ? scriptOutput(container, env) : "") + (followed ? (podScriptFiles(pod, container)[followed] ?? "") : "");
  const waiting = (state.waiting as Spec | undefined)?.reason as string | undefined;
  if (a.flags.previous || a.flags.p) {
    if (!last.terminated) return fail(`Error from server (BadRequest): previous terminated container "${container.name}" in pod "${pod.metadata.name}" not found`);
    return ok(scriptLogs + (((last.terminated as Spec).message as string | undefined) ? `${(last.terminated as Spec).message}\n` : ""));
  }
  if (waiting === "CrashLoopBackOff") {
    const msg = String(((state.waiting as Spec).message as string | undefined) ?? "");
    if (msg.startsWith("nginx:")) return ok(`/docker-entrypoint.sh: Configuration complete; ready for start up\n2026/01/15 09:00:01 ${msg.replace(/^nginx: \[emerg\] /, "[emerg] 1#1: ")}\n${msg}\n`);
    const lt = last.terminated as Spec | undefined;
    if (lt?.reason === "StartError") return ok("");
    return ok(scriptLogs + (lt?.message ? `${lt.message}\n` : ""));
  }
  if (state.terminated) {
    const t = state.terminated as Spec;
    if (t.reason === "StartError") return ok("");
    return ok(scriptLogs + (t.message ? `${t.message}\n` : ""));
  }
  if (waiting) return fail(`Error from server (BadRequest): container "${container.name}" in pod "${pod.metadata.name}" is waiting to start: ${waiting === "PodInitializing" ? "PodInitializing" : waiting === "ContainerCreating" ? "ContainerCreating" : `trying and failing to pull image`}`);
  if (!state.running && podStatus(pod) !== "Running") return fail(`Error from server (BadRequest): container "${container.name}" in pod "${pod.metadata.name}" is waiting to start: ${podStatus(pod)}`);
  let out: string;
  if (scripted) out = scriptLogs;
  else if (/nginx/.test(image)) out = "/docker-entrypoint.sh: Configuration complete; ready for start up\n2026/01/15 09:00:01 [notice] 1#1: nginx/1.27.2\n2026/01/15 09:00:01 [notice] 1#1: start worker processes\n";
  else if (/coredns/.test(image)) out = ".:53\n[INFO] plugin/reload: Running configuration SHA512 = 591cf328cccc12bc490481273e738df59329c62c0b729d94e8b61db9961c2fa5\nCoreDNS-1.11.3\nlinux/amd64, go1.21.11, a6338e9\n";
  else out = `Started ${pod.metadata.name}\n`;
  const tail = a.flags.tail !== undefined ? Number(a.flags.tail) : -1;
  if (tail >= 0) {
    const ls = out.split("\n").filter((l, i, arr) => !(i === arr.length - 1 && l === ""));
    out = ls.slice(Math.max(0, ls.length - tail)).join("\n") + (tail > 0 && ls.length ? "\n" : "");
  }
  return ok(out);
}

function kEdit(ctx: CmdCtx, a: ParsedArgs): CmdResult {
  const targets = parseTargets(a.positional);
  if (typeof targets === "string") return fail(targets);
  const { info, names } = targets[0];
  const ns = nsOf(a);
  if (!names.length) return fail("error: specify a name to edit");
  const o = ctx.rt.cluster.get(info.kind, names[0], info.namespaced ? ns : undefined);
  if (!o) return fail(notFound(info, names[0]));
  const content = `# Please edit the object below. Lines beginning with a '#' will be ignored,\n# and an empty file will abort the edit. If an error occurs while saving this file will be\n# reopened with the relevant failures.\n#\n${toYaml(o)}`;
  return { editor: { path: `/tmp/kubectl-edit-${shortHash(o.metadata.name, 6)}.yaml`, kubectlEdit: { kind: info.kind, name: o.metadata.name, namespace: o.metadata.namespace }, mode: "vi", content, isNew: false } };
}

function kScale(ctx: CmdCtx, a: ParsedArgs): CmdResult {
  const targets = parseTargets(a.positional);
  if (typeof targets === "string") return fail(targets);
  let out = "";
  for (const { info, names } of targets) {
    for (const name of names) {
      const o = ctx.rt.cluster.get(info.kind, name, nsOf(a));
      if (!o) return { stdout: out, stderr: notFound(info, name) + "\n", code: 1 };
      const c = clone(o);
      (c.spec as Spec).replicas = Number(a.flags.replicas ?? 1);
      ctx.rt.cluster.update(c);
      out += `${qualified(info)}/${name} scaled\n`;
    }
  }
  return ok(out);
}

function kSet(ctx: CmdCtx, a: ParsedArgs): CmdResult {
  const [what, target, ...rest] = a.positional;
  if (what === "serviceaccount" || what === "sa") return kSetServiceAccount(ctx, a);
  if (what === "resources" || what === "env") return kSetContainers(ctx, a, what);
  if (what !== "image") return fail(`error: unknown command "${what}" for "kubectl set"`);
  const typeName = !(target ?? "").includes("/") && rest.length && !rest[0].includes("=");
  const [t, n] = typeName ? [target, rest[0]] : (target ?? "").split("/");
  const pairs = typeName ? rest.slice(1) : rest;
  const info = resolveKind(t);
  if (!info) return fail(`error: the server doesn't have a resource type "${t}"`);
  const o = ctx.rt.cluster.get(info.kind, n, nsOf(a));
  if (!o) return fail(notFound(info, n));
  const c = clone(o);
  const containers = (info.kind === "Pod" ? (c.spec as Spec).containers : (((c.spec as Spec).template as Spec).spec as Spec).containers) as Spec[];
  for (const p of pairs) {
    const [cn, img] = p.split("=");
    const ct = containers.find((x) => x.name === cn || cn === "*");
    if (!ct) return fail(`error: unable to find container named "${cn}"`);
    ct.image = img;
  }
  ctx.rt.cluster.update(c);
  return ok(`${qualified(info)}/${n} image updated\n`);
}

function podTemplateContainers(o: K8sObject): Spec[] | undefined {
  if (o.kind === "Pod") return (o.spec as Spec).containers as Spec[];
  if (o.kind === "CronJob") return ((((((o.spec as Spec).jobTemplate as Spec)?.spec as Spec)?.template as Spec)?.spec as Spec)?.containers as Spec[]);
  return ((((o.spec as Spec)?.template as Spec | undefined)?.spec as Spec | undefined)?.containers as Spec[] | undefined);
}

/** `kubectl set resources` and `kubectl set env` on a workload's containers. */
function kSetContainers(ctx: CmdCtx, a: ParsedArgs, what: "resources" | "env"): CmdResult {
  const args = a.positional.slice(1);
  let kindTok: string;
  let name: string;
  let pairs: string[];
  if (args[0]?.includes("/")) [kindTok, name] = args[0].split("/"), (pairs = args.slice(1));
  else [kindTok, name] = args, (pairs = args.slice(2));
  const info = resolveKind(kindTok ?? "");
  if (!info || !name) return fail(`error: you must specify the type of resource to update and a name, e.g. kubectl set ${what} deployment/web`);
  const o = ctx.rt.cluster.get(info.kind, name, nsOf(a));
  if (!o) return fail(notFound(info, name));
  const c = clone(o);
  const containers = podTemplateContainers(c);
  if (!containers) return fail(`error: ${info.plural} "${name}" has no pod template`);
  const which = (a.flags.c as string | undefined) ?? "*";
  const targets = containers.filter((x) => which === "*" || x.name === which);
  if (!targets.length) return fail(`error: unable to find container named ${which}`);
  const parse = (v: string | undefined) => Object.fromEntries((v ?? "").split(",").filter(Boolean).map((kv) => kv.split("=") as [string, string]));
  if (what === "resources") {
    const limits = parse(a.flags.limits as string | undefined);
    const requests = parse(a.flags.requests as string | undefined);
    if (!Object.keys(limits).length && !Object.keys(requests).length) return fail("error: you must specify an update to requests or limits (in the form of --requests/--limits)");
    for (const t of targets) {
      const r = ((t.resources ??= {}) as Spec);
      if (Object.keys(limits).length) r.limits = { ...((r.limits as Spec | undefined) ?? {}), ...limits };
      if (Object.keys(requests).length) r.requests = { ...((r.requests as Spec | undefined) ?? {}), ...requests };
    }
  } else {
    const fromRef = a.flags.from as string | undefined;
    const sets: Spec[] = [];
    const removes: string[] = [];
    for (const p of [...pairs, ...(a.multi.env ?? [])]) {
      if (p.endsWith("-") && !p.includes("=")) removes.push(p.slice(0, -1));
      else if (p.includes("=")) sets.push({ name: p.split("=")[0], value: p.split("=").slice(1).join("=") });
    }
    let envFrom: Spec | undefined;
    if (fromRef) {
      const [t, n] = fromRef.split("/");
      const kind = /^(secret|secrets)$/.test(t) ? "Secret" : /^(configmap|configmaps|cm)$/.test(t) ? "ConfigMap" : undefined;
      if (!kind || !n) return fail(`error: from must be a configmap or secret: ${fromRef}`);
      if (!ctx.rt.cluster.get(kind, n, nsOf(a))) return fail(`Error from server (NotFound): ${kind === "Secret" ? "secrets" : "configmaps"} "${n}" not found`);
      envFrom = kind === "Secret" ? { secretRef: { name: n } } : { configMapRef: { name: n } };
    }
    if (!sets.length && !removes.length && !envFrom) return fail("error: at least one environment variable must be provided");
    for (const t of targets) {
      let env = ((t.env as Spec[] | undefined) ?? []).filter((e) => !removes.includes(String(e.name)));
      for (const e of sets) env = [...env.filter((x) => x.name !== e.name), e];
      if (env.length) t.env = env;
      else delete t.env;
      if (envFrom) t.envFrom = [...((t.envFrom as Spec[] | undefined) ?? []), envFrom];
    }
  }
  if (info.kind === "Pod" && what === "env") return fail(`The Pod "${name}" is invalid: spec: Forbidden: pod updates may not change fields other than \`spec.containers[*].image\``);
  ctx.rt.cluster.update(c);
  return ok(`${qualified(info)}/${name} ${what === "resources" ? "resource requirements updated" : "env updated"}\n`);
}

function kSetServiceAccount(ctx: CmdCtx, a: ParsedArgs): CmdResult {
  const args = a.positional.slice(1);
  let kindTok: string;
  let name: string;
  let sa: string | undefined;
  if (args[0]?.includes("/")) [kindTok, name] = args[0].split("/"), (sa = args[1]);
  else [kindTok, name, sa] = args;
  const info = resolveKind(kindTok ?? "");
  if (!info || !name || !sa) return fail("error: serviceaccount is required\nUsage: kubectl set serviceaccount (-f FILENAME | TYPE NAME) SERVICE_ACCOUNT");
  const o = ctx.rt.cluster.get(info.kind, name, nsOf(a));
  if (!o) return fail(notFound(info, name));
  if (info.kind === "Pod") return fail(`The Pod "${name}" is invalid: spec: Forbidden: pod updates may not change fields other than \`spec.containers[*].image\`, \`spec.initContainers[*].image\`, \`spec.activeDeadlineSeconds\`, \`spec.tolerations\` (only additions to existing tolerations) or \`spec.terminationGracePeriodSeconds\` (allow it to be set to 1 if it was previously negative)`);
  const c = clone(o);
  const podSpec = (((c.spec as Spec).template as Spec | undefined)?.spec as Spec | undefined);
  if (!podSpec) return fail(`error: ${info.plural} "${name}" has no pod template`);
  podSpec.serviceAccountName = sa;
  delete podSpec.serviceAccount;
  ctx.rt.cluster.update(c);
  return ok(`${qualified(info)}/${name} serviceaccount updated\n`);
}

function kRollout(ctx: CmdCtx, a: ParsedArgs): CmdResult {
  const [sub, target, second] = a.positional;
  const [t, n] = (target ?? "").includes("/") ? (target ?? "").split("/") : [target ?? "", second];
  if (!n) return fail(`error: you must provide a resource and a name, e.g. kubectl rollout ${sub ?? "restart"} deployment/<name>`);
  const info = resolveKind(t);
  if (!info) return fail(`error: the server doesn't have a resource type "${t}"`);
  const o = ctx.rt.cluster.get(info.kind, n, nsOf(a));
  if (!o) return fail(notFound(info, n));
  if (sub === "restart") {
    const c = clone(o);
    const tmpl = (c.spec as Spec).template as Spec;
    const md = ((tmpl.metadata ??= {}) as Spec);
    md.annotations = { ...((md.annotations as Record<string, string>) ?? {}), "kubectl.kubernetes.io/restartedAt": new Date(ctx.rt.clock()).toISOString() };
    ctx.rt.cluster.update(c);
    return ok(`${qualified(info)}/${n} restarted\n`);
  }
  if (sub === "status") {
    if (info.kind !== "Deployment") return ok(`${info.kind === "DaemonSet" ? "daemon set" : "partitioned roll out complete"} "${n}" successfully rolled out\n`);
    const spec = o.spec as Spec;
    const st = ((o as Spec).status ?? {}) as Spec;
    const want = Number(spec.replicas ?? 1);
    if (spec.paused) return fail(`Waiting for deployment "${n}" rollout to finish: 0 out of ${want} new replicas have been updated...\nerror: deployment "${n}" is paused; resume it to continue the rollout`);
    const stuck = ((st.conditions as Spec[]) ?? []).some((c) => c.reason === "ProgressDeadlineExceeded");
    const updated = Number(st.updatedReplicas ?? 0);
    const avail = Number(st.availableReplicas ?? 0);
    if (updated >= want && avail >= want && Number(st.replicas ?? 0) <= want) return ok(`deployment "${n}" successfully rolled out\n`);
    const wait = updated < want ? `Waiting for deployment "${n}" rollout to finish: ${updated} out of ${want} new replicas have been updated...` : Number(st.replicas ?? 0) > want ? `Waiting for deployment "${n}" rollout to finish: ${Number(st.replicas) - updated} old replicas are pending termination...` : `Waiting for deployment "${n}" rollout to finish: ${avail} of ${want} updated replicas are available...`;
    return fail(`${wait}\n${stuck ? `error: deployment "${n}" exceeded its progress deadline` : `error: timed out waiting for the condition`}`);
  }
  if (info.kind !== "Deployment") {
    if (sub === "history") return ok(`${qualified(info)}/${n} \nREVISION  CHANGE-CAUSE\n1         <none>\n`);
    return fail(`error: ${sub} is not supported for ${info.plural} in the simulator`);
  }
  const revs = revisions(ctx.rt.cluster, o);
  if (!revs.length) revs.push({ revision: Number(o.metadata.annotations?.["deployment.kubernetes.io/revision"] ?? 1), template: clone((o.spec as Spec).template as Spec), changeCause: o.metadata.annotations?.["kubernetes.io/change-cause"] });
  if (sub === "history") {
    const want = a.flags.revision as string | undefined;
    if (want) {
      const r = revs.find((x) => String(x.revision) === want);
      if (!r) return fail(`error: unable to find the specified revision`);
      return ok(`${qualified(info)}/${n} with revision #${want}\nPod Template:\n${toYaml(r.template).trimEnd().split("\n").map((l) => "  " + l).join("\n")}\n`);
    }
    return ok(`${qualified(info)}/${n} \n${table([["REVISION", "CHANGE-CAUSE"], ...[...revs].sort((x, y) => x.revision - y.revision).map((r) => [String(r.revision), r.changeCause ?? "<none>"])])}\n`);
  }
  if (sub === "undo") {
    const to = a.flags["to-revision"] as string | undefined;
    const current = revs[revs.length - 1];
    let target;
    if (to && to !== "0") {
      target = revs.find((r) => String(r.revision) === to);
      if (!target) return fail(`error: unable to find specified revision ${to} in history`);
    } else {
      const sorted = [...revs].sort((x, y) => y.revision - x.revision);
      target = sorted.find((r) => r !== current);
      if (!target) return fail(`error: no rollout history found for deployment "${n}"`);
    }
    if (target === current) return ok(`${qualified(info)}/${n} skipped rollback (current template already matches revision ${target.revision})\n`);
    const c = clone(o);
    (c.spec as Spec).template = clone(target.template);
    const ann = { ...(c.metadata.annotations ?? {}) };
    if (target.changeCause !== undefined) ann["kubernetes.io/change-cause"] = target.changeCause;
    else delete ann["kubernetes.io/change-cause"];
    c.metadata.annotations = ann;
    ctx.rt.cluster.update(c);
    return ok(`${qualified(info)}/${n} rolled back\n`);
  }
  if (sub === "pause" || sub === "resume") {
    const paused = !!(o.spec as Spec).paused;
    if ((sub === "pause") === paused) return fail(`error: deployments.apps "${n}" is ${paused ? "already paused" : "not paused"}`);
    const c = clone(o);
    if (sub === "pause") (c.spec as Spec).paused = true;
    else delete (c.spec as Spec).paused;
    ctx.rt.cluster.update(c);
    return ok(`${qualified(info)}/${n} ${sub === "pause" ? "paused" : "resumed"}\n`);
  }
  return fail(`error: unknown command "${sub}" for "kubectl rollout"`);
}

function kAutoscale(ctx: CmdCtx, a: ParsedArgs): CmdResult {
  const targets = parseTargets(a.positional);
  if (typeof targets === "string") return fail(targets);
  const { info, names } = targets[0];
  const name = names[0];
  if (!name) return fail("error: you must specify a resource and a name");
  if (!["Deployment", "StatefulSet", "ReplicaSet"].includes(info.kind)) return fail(`error: cannot autoscale a ${info.kind}: ${info.plural} "${name}" not scalable`);
  const ns = nsOf(a);
  const target = ctx.rt.cluster.get(info.kind, name, ns);
  if (!target) return fail(notFound(info, name));
  if (!a.flags.max) return fail("error: --max=MAXPODS is required and must be at least 1, max: 0");
  const min = a.flags.min !== undefined ? Number(a.flags.min) : undefined;
  const max = Number(a.flags.max);
  if (min !== undefined && min > max) return fail(`error: --max=MAXPODS must be larger or equal to --min=MINPODS, max: ${max}, min: ${min}`);
  const hpa: K8sObject = {
    apiVersion: "autoscaling/v2",
    kind: "HorizontalPodAutoscaler",
    metadata: { name: (a.flags.name as string) || name, namespace: ns },
    spec: {
      scaleTargetRef: { apiVersion: "apps/v1", kind: info.kind, name },
      ...(min !== undefined ? { minReplicas: min } : {}),
      maxReplicas: max,
      ...(a.flags["cpu-percent"] !== undefined ? { metrics: [{ type: "Resource", resource: { name: "cpu", target: { type: "Utilization", averageUtilization: Number(a.flags["cpu-percent"]) } } }] } : {}),
    },
  };
  const res = emit(ctx, a, hpa);
  if (res.stdout) res.stdout = res.stdout.replace(/^horizontalpodautoscaler\.autoscaling\/\S+ created/, `${qualified(info)}/${name} autoscaled`);
  return res;
}

function fmtCpu(cores: number): string {
  return `${Math.max(1, Math.round(cores * 1000))}m`;
}

function fmtMem(bytes: number): string {
  return `${Math.max(1, Math.round(bytes / 1024 ** 2))}Mi`;
}

function kTop(ctx: CmdCtx, a: ParsedArgs): CmdResult {
  const what = a.positional[0];
  if (!metricsAvailable(ctx.rt.cluster)) return fail("error: Metrics API not available");
  if (what === "node" || what === "nodes" || what === "no") {
    let list = topNodes(ctx.rt.cluster);
    if (a.positional[1]) list = list.filter((x) => x.node.metadata.name === a.positional[1]);
    if (a.flags["sort-by"] === "cpu") list.sort((x, y) => y.cpu - x.cpu);
    if (a.flags["sort-by"] === "memory") list.sort((x, y) => y.memory - x.memory);
    const r = [["NAME", "CPU(cores)", "CPU(%)", "MEMORY(bytes)", "MEMORY(%)"], ...list.map((x) => {
      const al = nodeAllocatable(x.node);
      return [x.node.metadata.name, fmtCpu(x.cpu), `${Math.round((x.cpu / al.cpu) * 100)}%`, fmtMem(x.memory), `${Math.round((x.memory / al.memory) * 100)}%`];
    })];
    return ok(table(a.flags["no-headers"] ? r.slice(1) : r));
  }
  if (what === "pod" || what === "pods" || what === "po") {
    const allNs = !!a.flags.A;
    const ns = nsOf(a);
    let list = topPods(ctx.rt.cluster, allNs ? null : ns);
    if (a.positional[1]) {
      list = list.filter((x) => x.pod.metadata.name === a.positional[1]);
      if (!list.length) return fail(`Error from server (NotFound): podmetrics.metrics.k8s.io "${ns}/${a.positional[1]}" not found`);
    }
    if (a.flags.l) list = list.filter((x) => matchesSelector(x.pod.metadata.labels, parseSelectorString(String(a.flags.l))));
    if (a.flags["sort-by"] === "cpu") list.sort((x, y) => y.cpu - x.cpu);
    else if (a.flags["sort-by"] === "memory") list.sort((x, y) => y.memory - x.memory);
    else list.sort((x, y) => x.pod.metadata.name.localeCompare(y.pod.metadata.name));
    if (!list.length) return { stderr: `No resources found in ${ns} namespace.\n` };
    let r: string[][];
    if (a.flags.containers) {
      r = [[...(allNs ? ["NAMESPACE"] : []), "POD", "NAME", "CPU(cores)", "MEMORY(bytes)"], ...list.flatMap((x) => {
        const cs = ((x.pod.spec as Spec).containers as Spec[]) ?? [];
        return cs.map((c, i) => [...(allNs ? [String(x.pod.metadata.namespace)] : []), x.pod.metadata.name, String(c.name), fmtCpu(i === 0 ? x.cpu : 0.001), fmtMem(i === 0 ? x.memory : 1024 ** 2)]);
      })];
    } else r = [[...(allNs ? ["NAMESPACE"] : []), "NAME", "CPU(cores)", "MEMORY(bytes)"], ...list.map((x) => [...(allNs ? [String(x.pod.metadata.namespace)] : []), x.pod.metadata.name, fmtCpu(x.cpu), fmtMem(x.memory)])];
    let out = table(a.flags["no-headers"] ? r.slice(1) : r);
    if (a.flags.sum) out += `${" ".repeat(10)}________\n${fmtCpu(list.reduce((n, x) => n + x.cpu, 0))} ${fmtMem(list.reduce((n, x) => n + x.memory, 0))}\n`;
    return ok(out);
  }
  return fail(`error: unknown command "${what ?? ""}" for "kubectl top"\nAvailable Commands:\n  node\n  pod`);
}

function kTaint(ctx: CmdCtx, a: ParsedArgs): CmdResult {
  const [kindTok, ...rest] = a.positional;
  if (!kindTok) return fail("error: at least one taint update is required");
  let nodeName: string | undefined;
  let specs: string[];
  if (kindTok.includes("/")) [, nodeName] = kindTok.split("/"), (specs = rest);
  else if (/^(node|nodes|no)$/.test(kindTok)) [nodeName, ...specs] = rest;
  else return fail(`error: invalid resource type ${kindTok}, only node types are supported`);
  const nodes = nodeName === undefined && a.flags.l ? ctx.rt.cluster.list("Node").filter((n) => matchesSelector(n.metadata.labels, parseSelectorString(String(a.flags.l)))) : [ctx.rt.cluster.get("Node", nodeName ?? "")].filter(Boolean) as K8sObject[];
  if (a.flags.all) nodes.splice(0, nodes.length, ...ctx.rt.cluster.list("Node"));
  if (!nodes.length) return fail(`Error from server (NotFound): nodes "${nodeName ?? ""}" not found`);
  if (!specs.length) return fail("error: at least one taint update is required");
  const parsed = specs.map(parseTaintArg);
  const bad = parsed.find((x) => x.error);
  if (bad) return fail(bad.error!);
  let out = "";
  for (const node of nodes) {
    const c = clone(node);
    const spec = ((c.spec ??= {}) as Spec);
    let taints = ((spec.taints as Spec[]) ?? []).map((t) => ({ ...t }));
    let changed = false;
    for (const p of parsed) {
      if (p.remove) {
        const before = taints.length;
        taints = taints.filter((t) => !(t.key === p.remove!.key && (!p.remove!.effect || t.effect === p.remove!.effect)));
        if (taints.length === before) return fail(`error: taint "${p.remove.key}${p.remove.effect ? ":" + p.remove.effect : ""}" not found`);
        changed = true;
      } else if (p.taint) {
        const existing = taints.find((t) => t.key === p.taint!.key && t.effect === p.taint!.effect);
        if (existing && existing.value === p.taint.value) {
          if (!a.flags.overwrite) return fail(`error: node ${node.metadata.name} already has ${p.taint.key} taint(s) with same effect(s) and --overwrite is false`);
        }
        if (existing && !a.flags.overwrite) return fail(`error: node ${node.metadata.name} already has ${p.taint.key} taint(s) with same effect(s) and --overwrite is false`);
        taints = taints.filter((t) => t !== existing);
        taints.push({ key: p.taint.key, ...(p.taint.value !== undefined && p.taint.value !== "" ? { value: p.taint.value } : {}), effect: p.taint.effect });
        changed = true;
      }
    }
    if (taints.length) spec.taints = taints;
    else delete spec.taints;
    ctx.rt.cluster.update(c);
    out += `node/${node.metadata.name} ${changed ? (parsed.every((x) => x.remove) ? "untainted" : "tainted") : "modified"}\n`;
  }
  return ok(out);
}

function kKustomize(ctx: CmdCtx, a: ParsedArgs): CmdResult {
  const dir = a.positional[0] ?? ".";
  try {
    return ok(kustomizeYaml(kustomizeBuild(ctx.rt.vfs, abs(ctx, dir))));
  } catch (e) {
    if (e instanceof KustomizeError) return fail(`error: ${e.message}`);
    throw e;
  }
}

/** The kube-controller-manager signer: issues a client certificate from the CSR's PKCS#10 request. */
function signCsr(ctx: CmdCtx, csr: Spec): { cert?: string; error?: string } {
  const spec = (csr.spec as Spec | undefined) ?? {};
  let meta: ReturnType<typeof decodePem> = null;
  try {
    meta = decodePem(fromBase64(String(spec.request ?? "")));
  } catch {
    meta = null;
  }
  if (!meta || meta.kind !== "csr") return { error: `error: certificatesigningrequests.certificates.k8s.io "${(csr.metadata as Spec).name}": spec.request: Invalid value: []byte{...}: PEM block type must be CERTIFICATE REQUEST` };
  const ca = ctx.rt.vfs.isFile("/etc/kubernetes/pki/ca.crt") ? decodePem(ctx.rt.vfs.read("/etc/kubernetes/pki/ca.crt")) : null;
  const seconds = Number(spec.expirationSeconds ?? 365 * 86400);
  const days = Math.max(1, Math.round(seconds / 86400));
  return { cert: toBase64(makeCert({ subject: meta.subject, issuer: ca?.kind === "cert" ? ca.subject : "/CN=kubernetes", days, keyId: meta.keyId, now: ctx.rt.clock() })) };
}

function kConfig(ctx: CmdCtx, a: ParsedArgs): CmdResult {
  const [cmd, name] = a.positional;
  const path = kubeconfigPath(ctx.rt, a.flags.kubeconfig as string | undefined);
  const cfg = loadKubeconfig(ctx.rt, path);
  const save = () => saveKubeconfig(ctx.rt, path, cfg);
  const file = (f: unknown) => abs(ctx, String(f));
  switch (cmd) {
    case "view": {
      let view = cfg;
      if (a.flags.minify) {
        const c = cfg.contexts.find((x) => x.name === cfg["current-context"]);
        view = { ...cfg, contexts: c ? [c] : [], clusters: cfg.clusters.filter((x) => x.name === c?.context.cluster), users: cfg.users.filter((x) => x.name === c?.context.user) };
      }
      const text = toYaml(view);
      if (a.flags.o === "jsonpath" || String(a.flags.o ?? "").startsWith("jsonpath")) return ok(jsonpath(view, String(a.flags.o).replace(/^jsonpath=/, "")));
      return ok(a.flags.raw ? text : text.replace(/(client-key-data|client-certificate-data|certificate-authority-data): .+/g, "$1: DATA+OMITTED"));
    }
    case "current-context":
      return cfg["current-context"] ? ok(cfg["current-context"] + "\n") : fail("error: current-context is not set");
    case "get-contexts": {
      const list = cfg.contexts.filter((c) => !name || c.name === name);
      if (name && !list.length) return fail(`error: context ${name} not found`);
      if (a.flags.o === "name") return ok(list.map((c) => c.name).join("\n") + "\n");
      return ok(table([["CURRENT", "NAME", "CLUSTER", "AUTHINFO", "NAMESPACE"], ...list.map((c) => [c.name === cfg["current-context"] ? "*" : "", c.name, c.context.cluster ?? "", c.context.user ?? "", c.context.namespace ?? ""])]));
    }
    case "get-users":
      return ok(["NAME", ...cfg.users.map((u) => u.name)].join("\n") + "\n");
    case "get-clusters":
      return ok(["NAME", ...cfg.clusters.map((c) => c.name)].join("\n") + "\n");
    case "use-context":
      if (!name) return fail("error: Unexpected args: []");
      if (!cfg.contexts.some((c) => c.name === name)) return fail(`error: no context exists with the name: "${name}"`);
      cfg["current-context"] = name;
      save();
      return ok(`Switched to context "${name}".\n`);
    case "set-context": {
      const target = a.flags.current ? cfg["current-context"] : name;
      if (!target) return fail("error: you must specify a non-empty context name or --current");
      let c = cfg.contexts.find((x) => x.name === target);
      const created = !c;
      if (!c) cfg.contexts.push((c = { name: target, context: {} }));
      if (a.flags.cluster) c.context.cluster = String(a.flags.cluster);
      if (a.flags.user) c.context.user = String(a.flags.user);
      if (a.flags.namespace ?? a.flags.n) c.context.namespace = String(a.flags.namespace ?? a.flags.n);
      save();
      return ok(`Context "${target}" ${created ? "created" : "modified"}.\n`);
    }
    case "set-credentials": {
      if (!name) return fail("error: you must specify a non-empty user name");
      let u = cfg.users.find((x) => x.name === name);
      const created = !u;
      if (!u) cfg.users.push((u = { name, user: {} }));
      for (const [flag, key] of [["client-certificate", "client-certificate"], ["client-key", "client-key"]] as const) {
        const f = a.flags[flag];
        if (!f) continue;
        if (!ctx.rt.vfs.isFile(file(f))) return fail(`error: error reading ${f}: open ${f}: no such file or directory`);
        if (a.flags["embed-certs"]) {
          u.user[`${key}-data`] = toBase64(ctx.rt.vfs.read(file(f)));
          delete u.user[key];
        } else {
          u.user[key] = file(f);
          delete u.user[`${key}-data`];
        }
      }
      if (a.flags.token) u.user.token = String(a.flags.token);
      save();
      return ok(`User "${name}" ${created ? "set" : "set"}.\n`);
    }
    case "set-cluster": {
      if (!name) return fail("error: you must specify a non-empty cluster name");
      let c = cfg.clusters.find((x) => x.name === name);
      const created = !c;
      if (!c) cfg.clusters.push((c = { name, cluster: {} }));
      if (a.flags.server) c.cluster.server = String(a.flags.server);
      if (a.flags["certificate-authority"]) {
        const f = a.flags["certificate-authority"];
        if (!ctx.rt.vfs.isFile(file(f))) return fail(`error: could not stat certificate-authority file ${f}: stat ${f}: no such file or directory`);
        if (a.flags["embed-certs"]) c.cluster["certificate-authority-data"] = toBase64(ctx.rt.vfs.read(file(f)));
        else c.cluster["certificate-authority"] = file(f);
      }
      save();
      return ok(`Cluster "${name}" ${created ? "set" : "set"}.\n`);
    }
    case "delete-context":
    case "delete-user":
    case "delete-cluster": {
      const key = cmd === "delete-context" ? "contexts" : cmd === "delete-user" ? "users" : "clusters";
      const list = cfg[key] as { name: string }[];
      if (!list.some((x) => x.name === name)) return fail(`error: cannot delete ${key.slice(0, -1)} ${name}, not in ${path}`);
      (cfg[key] as { name: string }[]) = list.filter((x) => x.name !== name);
      save();
      return ok(`deleted ${key.slice(0, -1)} ${name} from ${path}\n`);
    }
    default:
      return fail(`error: unknown command "${cmd ?? ""}"\nAvailable Commands: current-context, delete-cluster, delete-context, delete-user, get-clusters, get-contexts, get-users, set-cluster, set-context, set-credentials, use-context, view`);
  }
}

function kCordon(ctx: CmdCtx, a: ParsedArgs, sub: "cordon" | "uncordon" | "drain"): CmdResult {
  const name = a.positional[0];
  if (!name) return fail(`error: USAGE: ${sub} NODE [flags]`);
  const node = ctx.rt.cluster.get("Node", name);
  if (!node) return fail(`Error from server (NotFound): nodes "${name}" not found`);
  const denied = checkAs(ctx, a, "patch", resolveKind("nodes")!, "", name);
  if (denied) return fail(denied);
  const spec = ((node as Spec).spec ??= {}) as Spec;
  const was = !!spec.unschedulable;
  if (sub === "uncordon") {
    delete spec.unschedulable;
    ctx.rt.cluster.reconcile();
    return ok(`node/${name} ${was ? "uncordoned" : "already uncordoned"}\n`);
  }
  const pods = ctx.rt.cluster.list("Pod", null).filter((p) => (p.spec as Spec).nodeName === name && !p.metadata.annotations?.["kubernetes.io/config.mirror"]);
  const dsPods = pods.filter((p) => p.metadata.ownerReferences?.some((o) => o.kind === "DaemonSet"));
  if (sub === "drain" && dsPods.length && !a.flags["ignore-daemonsets"]) {
    spec.unschedulable = true;
    return { stdout: `node/${name} ${was ? "already cordoned" : "cordoned"}\n`, stderr: `error: unable to drain node "${name}" due to error: cannot delete DaemonSet-managed Pods (use --ignore-daemonsets to ignore): ${dsPods.map((p) => `${p.metadata.namespace}/${p.metadata.name}`).join(", ")}, continuing command...\nThere are pending nodes to be drained:\n ${name}\n`, code: 1 };
  }
  spec.unschedulable = true;
  let out = `node/${name} ${was ? "already cordoned" : "cordoned"}\n`;
  if (sub === "drain") {
    if (dsPods.length) out += `Warning: ignoring DaemonSet-managed Pods: ${dsPods.map((p) => `${p.metadata.namespace}/${p.metadata.name}`).join(", ")}\n`;
    const evict = pods.filter((p) => !dsPods.includes(p) && !(p.metadata.namespace === "kube-system" && !p.metadata.ownerReferences?.length && !(p.spec as Spec).nodeSelector));
    const bare = evict.filter((p) => !p.metadata.ownerReferences?.length);
    if (bare.length && !a.flags.force) {
      return { stdout: out, stderr: `error: unable to drain node "${name}" due to error: cannot delete Pods that declare no controller (use --force to override): ${bare.map((p) => `${p.metadata.namespace}/${p.metadata.name}`).join(", ")}, continuing command...\nThere are pending nodes to be drained:\n ${name}\n`, code: 1 };
    }
    const emptyDir = evict.filter((p) => (((p.spec as Spec).volumes as Spec[]) ?? []).some((v) => v.emptyDir));
    if (emptyDir.length && !a.flags["delete-emptydir-data"]) {
      return { stdout: out, stderr: `error: unable to drain node "${name}" due to error: cannot delete Pods with local storage (use --delete-emptydir-data to override): ${emptyDir.map((p) => `${p.metadata.namespace}/${p.metadata.name}`).join(", ")}, continuing command...\nThere are pending nodes to be drained:\n ${name}\n`, code: 1 };
    }
    if (bare.length) out += `Warning: deleting Pods that declare no controller: ${bare.map((p) => `${p.metadata.namespace}/${p.metadata.name}`).join(", ")}\n`;
    const cluster = ctx.rt.cluster;
    const ready = (p: K8sObject) => ((((p as Spec).status as Spec | undefined)?.conditions as Spec[] | undefined) ?? []).some((c) => c.type === "Ready" && c.status === "True");
    // Evictions go through the PodDisruptionBudgets that select the pod.
    const allowed = (p: K8sObject) =>
      cluster.list("PodDisruptionBudget", p.metadata.namespace!).every((pdb) => {
        const sp = (pdb.spec ?? {}) as Spec;
        const sel = cluster.podsMatching(p.metadata.namespace!, sp.selector as never);
        if (!sel.includes(p)) return true;
        const healthy = sel.filter(ready).length;
        const pct = (v: unknown) => (String(v).endsWith("%") ? Math.ceil((parseInt(String(v), 10) / 100) * sel.length) : Number(v));
        const left = sp.minAvailable !== undefined ? healthy - pct(sp.minAvailable) : sp.maxUnavailable !== undefined ? pct(sp.maxUnavailable) - (sel.length - healthy) : 1;
        return left > 0;
      });
    for (const p of evict) out += `evicting pod ${p.metadata.namespace}/${p.metadata.name}\n`;
    const done: K8sObject[] = [];
    for (const p of evict) {
      if (!allowed(p)) {
        cluster.reconcile();
        if (!allowed(p)) {
          for (const d of done) out += `pod/${d.metadata.name} evicted\n`;
          const msg = `error when evicting pods/"${p.metadata.name}" -n "${p.metadata.namespace}" (will retry after 5s): Cannot evict pod as it would violate the pod's disruption budget.`;
          return { stdout: out, stderr: `${msg}\n${msg}\nerror: unable to drain node "${name}" due to error: [error when evicting pods/"${p.metadata.name}" -n "${p.metadata.namespace}": global timeout reached: 2m0s], continuing command...\nThere are pending nodes to be drained:\n ${name}\n`, code: 1 };
        }
      }
      cluster.state.objects = cluster.state.objects.filter((x) => x !== p);
      done.push(p);
      cluster.reconcile();
    }
    for (const p of done) out += `pod/${p.metadata.name} evicted\n`;
    out += `node/${name} drained\n`;
  }
  return ok(out);
}

function kCertificate(ctx: CmdCtx, a: ParsedArgs): CmdResult {
  const [sub, ...names] = a.positional;
  let out = "";
  for (const n of names) {
    const o = ctx.rt.cluster.get("CertificateSigningRequest", n);
    if (!o) return fail(`Error from server (NotFound): certificatesigningrequests.certificates.k8s.io "${n}" not found`);
    const c = clone(o) as Spec;
    c.status = { conditions: [{ type: sub === "approve" ? "Approved" : "Denied", status: "True", reason: sub === "approve" ? "KubectlApprove" : "KubectlDeny", message: `This CSR was ${sub === "approve" ? "approved" : "denied"} by kubectl certificate ${sub}.`, lastUpdateTime: new Date(ctx.rt.clock()).toISOString().replace(/\.\d+Z$/, "Z") }] };
    if (sub === "approve") {
      const issued = signCsr(ctx, c);
      if (issued.error) return fail(issued.error);
      (c.status as Spec).certificate = issued.cert;
    }
    ctx.rt.cluster.state.objects = ctx.rt.cluster.state.objects.map((x) => (x === o ? (c as K8sObject) : x));
    out += `certificatesigningrequest.certificates.k8s.io/${n} ${sub === "approve" ? "approved" : "denied"}\n`;
  }
  return ok(out);
}

const EXPLAIN: Record<string, string> = {
  "networkpolicy.spec": "FIELDS:\n  egress\t<[]NetworkPolicyEgressRule>\n  ingress\t<[]NetworkPolicyIngressRule>\n  podSelector\t<LabelSelector> -required-\n  policyTypes\t<[]string>\n",
  "pod.spec.securitycontext": "FIELDS:\n  appArmorProfile\t<AppArmorProfile>\n  fsGroup\t<integer>\n  runAsGroup\t<integer>\n  runAsNonRoot\t<boolean>\n  runAsUser\t<integer>\n  seccompProfile\t<SeccompProfile>\n  supplementalGroups\t<[]integer>\n  sysctls\t<[]Sysctl>\n",
  "pod.spec.containers.securitycontext": "FIELDS:\n  allowPrivilegeEscalation\t<boolean>\n  appArmorProfile\t<AppArmorProfile>\n  capabilities\t<Capabilities>\n  privileged\t<boolean>\n  readOnlyRootFilesystem\t<boolean>\n  runAsGroup\t<integer>\n  runAsNonRoot\t<boolean>\n  runAsUser\t<integer>\n  seccompProfile\t<SeccompProfile>\n",
  "ingress.spec.tls": "FIELDS:\n  hosts\t<[]string>\n  secretName\t<string>\n",
  "pod.spec": "FIELDS:\n  automountServiceAccountToken\t<boolean>\n  containers\t<[]Container> -required-\n  hostIPC\t<boolean>\n  hostNetwork\t<boolean>\n  hostPID\t<boolean>\n  nodeName\t<string>\n  runtimeClassName\t<string>\n  securityContext\t<PodSecurityContext>\n  serviceAccountName\t<string>\n  volumes\t<[]Volume>\n",
};

function kExplain(a: ParsedArgs): CmdResult {
  const path = (a.positional[0] ?? "").toLowerCase();
  const [kind, ...rest] = path.split(".");
  const info = resolveKind(kind);
  if (!info) return fail(`error: couldn't find resource for "${kind}"`);
  const key = [info.singular, ...rest].join(".");
  const body = EXPLAIN[key];
  return ok(`GROUP:      ${apiGroupOf(info)}\nKIND:       ${info.kind}\nVERSION:    ${info.apiVersion.split("/").pop()}\n\n${body ?? "DESCRIPTION:\n    See https://kubernetes.io/docs/reference/kubernetes-api/ for the full schema.\n"}`);
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

/** Moves global flags given before the subcommand (`kubectl --context x get pods`) behind it. */
function hoistGlobalFlags(args: string[]): string[] {
  const valued = new Set(["--context", "--kubeconfig", "--namespace", "-n", "--as", "--as-group", "--user", "--cluster", "-s", "--server", "--token", "--request-timeout", "-v", "--v"]);
  const lead: string[] = [];
  let i = 0;
  while (i < args.length && args[i].startsWith("-") && args[i] !== "--help" && args[i] !== "-h") {
    lead.push(args[i]);
    if (valued.has(args[i]) && i + 1 < args.length) lead.push(args[++i]);
    i++;
  }
  if (!lead.length || i >= args.length) return args;
  return [args[i], ...lead, ...args.slice(i + 1)];
}

export const kubectl: Command = (ctx) => {
  const argv = hoistGlobalFlags(ctx.argv.slice(1));
  const sub = argv[0];
  if (!sub || sub === "--help" || sub === "-h" || sub === "help") {
    return ok("kubectl controls the Kubernetes cluster manager.\n\nBasic Commands:\n  create, expose, run, set, explain, get, edit, delete\n\nTroubleshooting and Debugging Commands:\n  describe, logs, exec, auth\n\nAdvanced Commands:\n  apply, patch, replace\n\nSettings Commands:\n  label, annotate\n\nOther Commands:\n  api-resources, config, version, cluster-info\n");
  }
  // `-p` means --patch for `kubectl patch` but --previous for `kubectl logs`.
  const spec = sub === "patch" ? { ...SPEC, bool: SPEC.bool.filter((b) => b !== "p"), string: [...SPEC.string, "p"] } : SPEC;
  const a = parseArgs(argv.slice(1), spec);
  if (sub === "version") {
    const client = `Client Version: ${ctx.rt.packageVersion("kubectl") ?? K8S_VERSION}\nKustomize Version: v5.4.2\n`;
    if (a.flags.client) return ok(client);
    const h = ctx.rt.apiServerHealth();
    if (!h.running) return { stdout: client, stderr: CONN_REFUSED, code: 1 };
    return ok(`${client}Server Version: ${ctx.rt.apiServerVersion()}\n`);
  }
  if (sub === "config") return kConfig(ctx, a);
  if (sub === "completion") return ok("# kubectl bash completion loaded\n");
  if (sub === "api-resources") return ok(table([["NAME", "SHORTNAMES", "APIVERSION", "NAMESPACED", "KIND"], ...allKinds().map((k) => [k.plural, k.short.join(","), k.apiVersion, String(k.namespaced), k.kind])]));
  const health = ctx.rt.apiServerHealth();
  if (!health.running) return { stderr: CONN_REFUSED, code: 1 };
  const id = resolveIdentity(ctx.rt, { kubeconfig: a.flags.kubeconfig as string | undefined, context: a.flags.context as string | undefined, user: sub === "create" ? undefined : (a.flags.user as string | undefined) });
  if ("error" in id) return fail(id.error);
  if (!a.flags.n && !a.flags.namespace && id.namespace) a.flags.n = id.namespace;
  if (!id.admin) {
    if (a.flags.as) {
      const target = String(a.flags.as);
      const sa = target.match(/^system:serviceaccount:([^:]+):(.+)$/);
      const allowed = sa ? ctx.rt.authorize(parseSubject(id.user, id.groups), "impersonate", "serviceaccounts", sa[1], sa[2]) : ctx.rt.authorize(parseSubject(id.user, id.groups), "impersonate", "users", undefined, target);
      if (!allowed.allowed) return fail(`Error from server (Forbidden): ${sa ? "serviceaccounts" : "users"} "${sa ? sa[2] : target}" is forbidden: User "${id.user}" cannot impersonate resource "${sa ? "serviceaccounts" : "users"}" in API group ""${sa ? ` in the namespace "${sa[1]}"` : " at the cluster scope"}`);
      for (const g of a.multi["as-group"] ?? []) {
        if (!ctx.rt.authorize(parseSubject(id.user, id.groups), "impersonate", "groups", undefined, g).allowed) return fail(`Error from server (Forbidden): groups "${g}" is forbidden: User "${id.user}" cannot impersonate resource "groups" in API group "" at the cluster scope`);
      }
    } else {
      a.flags.as = id.user;
      a.multi["as-group"] = [...id.groups, ...(a.multi["as-group"] ?? [])];
    }
  }
  try {
    switch (sub) {
      case "get":
        return kGet(ctx, a);
      case "describe":
        return kDescribe(ctx, a);
      case "apply":
        if (!a.flags.f && !a.flags.k) return fail("error: must specify one of -f and -k");
        return applyObjects(ctx, a, "apply");
      case "create":
        return kCreate(ctx, a);
      case "replace":
        if (!a.flags.f) return fail("error: must specify -f");
        return applyObjects(ctx, a, "replace");
      case "delete":
        return deleteObjects(ctx, a);
      case "run":
        return kRun(ctx, a);
      case "expose":
        return kExpose(ctx, a);
      case "label":
        return mutate(ctx, a, "label");
      case "annotate":
        return mutate(ctx, a, "annotate");
      case "patch":
        return kPatch(ctx, a);
      case "auth":
        return kAuth(ctx, a);
      case "exec": {
        const ns = nsOf(a);
        const target = a.positional[0];
        if (!target) return fail("error: expected 'exec POD_NAME COMMAND [ARG1] [ARG2] ... [ARGN]'.\nPOD_NAME and COMMAND are required arguments for the exec command");
        const pod = findPod(ctx, target, ns);
        if (!pod) return fail(`Error from server (NotFound): pods "${target}" not found`);
        const denied = checkAs(ctx, { ...a, flags: { ...a.flags, subresource: "exec" } }, "create", resolveKind("pods")!, ns, pod.metadata.name);
        if (denied) return fail(denied);
        const cmd = a.rest.length ? a.rest : a.positional.slice(1);
        return execInPod(ctx, pod, a.flags.c as string | undefined, cmd, !!(a.flags.i || a.flags.t));
      }
      case "logs":
        return kLogs(ctx, a);
      case "edit":
        return kEdit(ctx, a);
      case "scale":
        return kScale(ctx, a);
      case "set":
        return kSet(ctx, a);
      case "rollout":
        return kRollout(ctx, a);
      case "certificate":
        return kCertificate(ctx, a);
      case "explain":
        return kExplain(a);
      case "cluster-info":
        return ok(`\x1b[32mKubernetes control plane\x1b[0m is running at \x1b[33mhttps://${NODE_IP}:6443\x1b[0m\n\x1b[32mCoreDNS\x1b[0m is running at \x1b[33mhttps://${NODE_IP}:6443/api/v1/namespaces/kube-system/services/kube-dns:dns/proxy\x1b[0m\n\nTo further debug and diagnose cluster problems, use 'kubectl cluster-info dump'.\n`);
      case "top":
        return kTop(ctx, a);
      case "autoscale":
        return kAutoscale(ctx, a);
      case "kustomize":
        return kKustomize(ctx, a);
      case "debug":
        return fail("error: kubectl debug is not available in the simulator; use kubectl exec or crictl instead");
      case "port-forward":
      case "proxy":
        return ok(`Forwarding is simulated: use curl from the node or kubectl exec to test connectivity.\n`);
      case "taint":
        return kTaint(ctx, a);
      case "cordon":
      case "uncordon":
      case "drain":
        return kCordon(ctx, a, sub);
      default:
        return fail(`error: unknown command "${sub}" for "kubectl"\n\nDid you mean this?\n\tget\n\tapply`);
    }
  } catch (e) {
    return fail((e as Error).message);
  }
};

export { podContainers };
