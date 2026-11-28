/**
 * kube-scheduler for the two-node lab cluster: node selectors, required node affinity,
 * taints and tolerations, cordoned nodes, resource requests against node allocatable,
 * PersistentVolumeClaim readiness and pod anti-affinity by hostname.
 *
 * Pods without scheduling constraints keep the placement the CKS labs were written for:
 * kube-system pods on controlplane, everything else on node01.
 */
import type { Cluster } from "./cluster";
import { type K8sObject, matchesSelector, type LabelSelector } from "./k8s";
import { parseQuantity } from "./admission";
import { claimBlocksScheduling, provisionOnSchedule, volumeNodes } from "./storage";

type Spec = Record<string, unknown>;

export interface Taint {
  key: string;
  value?: string;
  effect: "NoSchedule" | "PreferNoSchedule" | "NoExecute";
}

export interface Toleration {
  key?: string;
  operator?: "Exists" | "Equal";
  value?: string;
  effect?: string;
  tolerationSeconds?: number;
}

/** Allocatable capacity of the lab nodes when the Node object does not say otherwise. */
export const DEFAULT_ALLOCATABLE = { cpu: "2", memory: "3880Mi", pods: "110", "ephemeral-storage": "18Gi" };

export function nodeTaints(node: K8sObject): Taint[] {
  return (((node.spec as Spec | undefined)?.taints as Taint[] | undefined) ?? []).filter((t) => t && t.key);
}

export function tolerates(tolerations: Toleration[] | undefined, taint: Taint): boolean {
  return (tolerations ?? []).some((t) => {
    if (t.effect && t.effect !== taint.effect) return false;
    // An empty key with operator Exists tolerates everything.
    if (!t.key) return t.operator === "Exists";
    if (t.key !== taint.key) return false;
    if (t.operator === "Exists") return true;
    return String(t.value ?? "") === String(taint.value ?? "");
  });
}

function nodeTermMatches(term: Spec, node: K8sObject): boolean {
  const labels = { ...(node.metadata.labels ?? {}) };
  const exprs = (term.matchExpressions as Spec[] | undefined) ?? [];
  for (const e of exprs) {
    const key = String(e.key);
    const has = Object.prototype.hasOwnProperty.call(labels, key);
    const v = labels[key];
    const vals = ((e.values as unknown[]) ?? []).map(String);
    switch (e.operator) {
      case "In":
        if (!has || !vals.includes(v)) return false;
        break;
      case "NotIn":
        if (has && vals.includes(v)) return false;
        break;
      case "Exists":
        if (!has) return false;
        break;
      case "DoesNotExist":
        if (has) return false;
        break;
      case "Gt":
        if (!has || !(Number(v) > Number(vals[0]))) return false;
        break;
      case "Lt":
        if (!has || !(Number(v) < Number(vals[0]))) return false;
        break;
      default:
        return false;
    }
  }
  for (const f of (term.matchFields as Spec[] | undefined) ?? []) {
    if (f.key !== "metadata.name") return false;
    const vals = ((f.values as unknown[]) ?? []).map(String);
    if (f.operator === "In" && !vals.includes(node.metadata.name)) return false;
    if (f.operator === "NotIn" && vals.includes(node.metadata.name)) return false;
  }
  return exprs.length > 0 || ((term.matchFields as unknown[] | undefined) ?? []).length > 0;
}

/** nodeSelector plus requiredDuringSchedulingIgnoredDuringExecution node affinity. */
export function matchesNodeSelection(spec: Spec, node: K8sObject): boolean {
  const labels = node.metadata.labels ?? {};
  for (const [k, v] of Object.entries((spec.nodeSelector as Record<string, string> | undefined) ?? {})) if (labels[k] !== String(v)) return false;
  const required = ((((spec.affinity as Spec | undefined)?.nodeAffinity as Spec | undefined)?.requiredDuringSchedulingIgnoredDuringExecution as Spec | undefined)?.nodeSelectorTerms as Spec[] | undefined) ?? [];
  if (required.length && !required.some((t) => nodeTermMatches(t, node))) return false;
  return true;
}

function preferredScore(spec: Spec, node: K8sObject): number {
  const prefs = ((((spec.affinity as Spec | undefined)?.nodeAffinity as Spec | undefined)?.preferredDuringSchedulingIgnoredDuringExecution as Spec[] | undefined) ?? []);
  return prefs.reduce((n, p) => n + (nodeTermMatches((p.preference ?? {}) as Spec, node) ? Number(p.weight ?? 1) : 0), 0);
}

/** Summed container requests of a pod (init containers count by their maximum, as the scheduler does). */
export function podRequests(spec: Spec): { cpu: number; memory: number } {
  const req = (c: Spec, r: "cpu" | "memory") => {
    const res = (c.resources ?? {}) as Spec;
    // A container that sets only a limit gets a request equal to that limit.
    const v = ((res.requests as Spec | undefined)?.[r] ?? (res.limits as Spec | undefined)?.[r]) as string | undefined;
    const n = v === undefined ? 0 : parseQuantity(v);
    return Number.isNaN(n) ? 0 : n;
  };
  const containers = (spec.containers as Spec[] | undefined) ?? [];
  const sidecars = ((spec.initContainers as Spec[] | undefined) ?? []).filter((c) => c.restartPolicy === "Always");
  const inits = ((spec.initContainers as Spec[] | undefined) ?? []).filter((c) => c.restartPolicy !== "Always");
  const sum = (r: "cpu" | "memory") => [...containers, ...sidecars].reduce((n, c) => n + req(c, r), 0);
  const init = (r: "cpu" | "memory") => inits.reduce((m, c) => Math.max(m, req(c, r)), 0);
  return { cpu: Math.max(sum("cpu"), init("cpu")), memory: Math.max(sum("memory"), init("memory")) };
}

export function nodeAllocatable(node: K8sObject): { cpu: number; memory: number; pods: number } {
  const a = { ...DEFAULT_ALLOCATABLE, ...((((node as Spec).status as Spec | undefined)?.allocatable as Record<string, string> | undefined) ?? {}) };
  return { cpu: parseQuantity(a.cpu), memory: parseQuantity(a.memory), pods: Number(a.pods) };
}

/** Pods that count against a node: bound to it and not finished. */
export function podsOnNode(cluster: Cluster, node: string, except?: K8sObject): K8sObject[] {
  return cluster.list("Pod", null).filter((p) => p !== except && (p.spec as Spec | undefined)?.nodeName === node && !["Succeeded", "Failed"].includes(String(((p as Spec).status as Spec | undefined)?.phase ?? "")));
}

export function nodeRequested(cluster: Cluster, node: string, except?: K8sObject): { cpu: number; memory: number; pods: number } {
  const pods = podsOnNode(cluster, node, except);
  return pods.reduce((acc, p) => {
    const r = podRequests((p.spec ?? {}) as Spec);
    return { cpu: acc.cpu + r.cpu, memory: acc.memory + r.memory, pods: acc.pods + 1 };
  }, { cpu: 0, memory: 0, pods: 0 });
}

/** Static control plane pods also reserve resources on controlplane. */
const CONTROL_PLANE_REQUESTS = { cpu: 0.65, memory: 270 * 1024 ** 2 };

function antiAffinityViolated(cluster: Cluster, pod: K8sObject, node: string): boolean {
  const terms = ((((pod.spec as Spec).affinity as Spec | undefined)?.podAntiAffinity as Spec | undefined)?.requiredDuringSchedulingIgnoredDuringExecution as Spec[] | undefined) ?? [];
  for (const t of terms) {
    if (t.topologyKey !== "kubernetes.io/hostname") continue;
    const sel = t.labelSelector as LabelSelector | undefined;
    const namespaces = (t.namespaces as string[] | undefined) ?? [pod.metadata.namespace!];
    if (podsOnNode(cluster, node, pod).some((p) => namespaces.includes(p.metadata.namespace!) && matchesSelector(p.metadata.labels, sel ?? {}))) return true;
  }
  return false;
}

function affinityRequired(cluster: Cluster, pod: K8sObject, node: string): boolean {
  const terms = ((((pod.spec as Spec).affinity as Spec | undefined)?.podAffinity as Spec | undefined)?.requiredDuringSchedulingIgnoredDuringExecution as Spec[] | undefined) ?? [];
  for (const t of terms) {
    if (t.topologyKey !== "kubernetes.io/hostname") continue;
    const sel = t.labelSelector as LabelSelector | undefined;
    const namespaces = (t.namespaces as string[] | undefined) ?? [pod.metadata.namespace!];
    if (!podsOnNode(cluster, node, pod).some((p) => namespaces.includes(p.metadata.namespace!) && matchesSelector(p.metadata.labels, sel ?? {}))) return false;
  }
  return true;
}

interface SpreadConstraint {
  maxSkew?: number;
  topologyKey?: string;
  whenUnsatisfiable?: string;
  labelSelector?: LabelSelector;
  nodeTaintsPolicy?: string;
  nodeAffinityPolicy?: string;
}

/**
 * topologySpreadConstraints: for each constraint, the number of matching pods per topology domain.
 * Domains come from nodes that match the pod's node selection (taints are ignored by default, as in
 * the scheduler's nodeTaintsPolicy: Ignore).
 */
function spreadCounts(cluster: Cluster, pod: K8sObject, c: SpreadConstraint): Map<string, number> {
  const key = String(c.topologyKey ?? "");
  const counts = new Map<string, number>();
  const spec = (pod.spec ?? {}) as Spec;
  for (const node of cluster.list("Node")) {
    const domain = node.metadata.labels?.[key];
    if (domain === undefined) continue;
    if (c.nodeAffinityPolicy !== "Ignore" && !matchesNodeSelection(spec, node)) continue;
    if (c.nodeTaintsPolicy === "Honor" && nodeTaints(node).some((t) => t.effect !== "PreferNoSchedule" && !tolerates(spec.tolerations as Toleration[] | undefined, t))) continue;
    const n = podsOnNode(cluster, node.metadata.name, pod).filter((p) => p.metadata.namespace === pod.metadata.namespace && matchesSelector(p.metadata.labels, c.labelSelector ?? {})).length;
    counts.set(domain, (counts.get(domain) ?? 0) + n);
  }
  return counts;
}

function spreadConstraints(pod: K8sObject): SpreadConstraint[] {
  return (((pod.spec as Spec | undefined)?.topologySpreadConstraints as SpreadConstraint[] | undefined) ?? []);
}

function spreadViolated(cluster: Cluster, pod: K8sObject, node: K8sObject): boolean {
  for (const c of spreadConstraints(pod).filter((x) => (x.whenUnsatisfiable ?? "DoNotSchedule") === "DoNotSchedule")) {
    const domain = node.metadata.labels?.[String(c.topologyKey)];
    if (domain === undefined) return true;
    const counts = spreadCounts(cluster, pod, c);
    const min = Math.min(...counts.values());
    if ((counts.get(domain) ?? 0) + 1 - min > Number(c.maxSkew ?? 1)) return true;
  }
  return false;
}

function spreadScore(cluster: Cluster, pod: K8sObject, node: K8sObject): number {
  let score = 0;
  for (const c of spreadConstraints(pod)) {
    const domain = node.metadata.labels?.[String(c.topologyKey)];
    if (domain !== undefined) score -= spreadCounts(cluster, pod, c).get(domain) ?? 0;
  }
  return score;
}

function describeTaint(t: Taint): string {
  return `{${t.key}: ${t.value ?? ""}}`;
}

export interface ScheduleResult {
  node?: string;
  /** FailedScheduling message when no node fits. */
  message?: string;
}

/** Whether a pod sets anything that the default placement would ignore. */
function constrained(spec: Spec): boolean {
  return !!(spec.nodeSelector || spec.affinity || spec.tolerations || spec.topologySpreadConstraints || ((spec.volumes as Spec[] | undefined) ?? []).some((v) => v.persistentVolumeClaim));
}

export function schedulePod(cluster: Cluster, pod: K8sObject): ScheduleResult {
  const spec = (pod.spec ?? {}) as Spec;
  const ns = pod.metadata.namespace ?? "default";
  const claim = claimBlocksScheduling(cluster, pod);
  if (claim) return { message: claim };
  const nodes = cluster.list("Node");
  if (!nodes.length) return { message: "no nodes available to schedule pods" };
  const reasons: Record<string, number> = {};
  const why = (r: string) => (reasons[r] = (reasons[r] ?? 0) + 1);
  const feasible: K8sObject[] = [];
  const req = podRequests(spec);
  // The CKS-era placement: system pods on the control plane (they tolerate its taint), the rest on node01.
  const legacySystem = ns === "kube-system" && !constrained(spec);
  const volumeAllowed = volumeNodes(cluster, pod);
  for (const node of nodes) {
    const name = node.metadata.name;
    if (volumeAllowed && !volumeAllowed.includes(name)) {
      why("1 node(s) had volume node affinity conflict");
      continue;
    }
    if ((node.spec as Spec | undefined)?.unschedulable && !legacySystem) {
      why("1 node(s) were unschedulable");
      continue;
    }
    // Filter order of the default profile: TaintToleration runs before NodeAffinity.
    const untolerated = nodeTaints(node).filter((t) => t.effect !== "PreferNoSchedule").find((t) => !tolerates(spec.tolerations as Toleration[] | undefined, t));
    if (untolerated && !legacySystem) {
      why(`1 node(s) had untolerated taint ${describeTaint(untolerated)}`);
      continue;
    }
    if (!matchesNodeSelection(spec, node)) {
      why("1 node(s) didn't match Pod's node affinity/selector");
      continue;
    }
    const alloc = nodeAllocatable(node);
    const used = nodeRequested(cluster, name, pod);
    if (name === "controlplane") {
      used.cpu += CONTROL_PLANE_REQUESTS.cpu;
      used.memory += CONTROL_PLANE_REQUESTS.memory;
    }
    if (req.cpu > 0 && used.cpu + req.cpu > alloc.cpu + 1e-9) {
      why("1 Insufficient cpu");
      continue;
    }
    if (req.memory > 0 && used.memory + req.memory > alloc.memory) {
      why("1 Insufficient memory");
      continue;
    }
    if (used.pods + 1 > alloc.pods) {
      why("1 Too many pods");
      continue;
    }
    if (antiAffinityViolated(cluster, pod, name)) {
      why("1 node(s) didn't match pod anti-affinity rules");
      continue;
    }
    if (!affinityRequired(cluster, pod, name)) {
      why("1 node(s) didn't match pod affinity rules");
      continue;
    }
    if (spreadViolated(cluster, pod, node)) {
      why("1 node(s) didn't match pod topology spread constraints");
      continue;
    }
    feasible.push(node);
  }
  if (!feasible.length) {
    const parts = Object.entries(reasons)
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([r, n]) => (n > 1 ? r.replace(/^1 /, `${n} `) : r));
    return { message: `0/${nodes.length} nodes are available: ${parts.join(", ")}. preemption: 0/${nodes.length} nodes are available: ${nodes.length} Preemption is not helpful for scheduling.` };
  }
  const preferredDefault = ns === "kube-system" ? "controlplane" : "node01";
  const softTaint = (n: K8sObject) => nodeTaints(n).some((t) => t.effect === "PreferNoSchedule" && !tolerates(spec.tolerations as Toleration[] | undefined, t));
  const ranked = [...feasible].sort((a, b) => {
    const score = (n: K8sObject) => preferredScore(spec, n) * 10 - (softTaint(n) ? 5 : 0) + spreadScore(cluster, pod, n) * 3 + (n.metadata.name === preferredDefault ? 1 : 0);
    return score(b) - score(a);
  });
  const node = ranked[0].metadata.name;
  provisionOnSchedule(cluster, pod, node);
  return { node };
}

/** Pods on a node with a NoExecute taint they do not tolerate are evicted by the taint manager. */
export function evictNoExecute(cluster: Cluster): void {
  for (const node of cluster.list("Node")) {
    const taints = nodeTaints(node).filter((t) => t.effect === "NoExecute");
    if (!taints.length) continue;
    for (const pod of podsOnNode(cluster, node.metadata.name)) {
      if (pod.metadata.namespace === "kube-system" && !constrained((pod.spec ?? {}) as Spec)) continue;
      const t = taints.find((x) => !tolerates((pod.spec as Spec).tolerations as Toleration[] | undefined, x));
      if (!t) continue;
      cluster.state.objects = cluster.state.objects.filter((o) => o !== pod);
      cluster.event(pod, "Normal", "TaintManagerEviction", `Marking for deletion Pod ${pod.metadata.namespace}/${pod.metadata.name}`);
    }
  }
}

/** Parses `key[=value]:Effect` (add) or `key[:Effect]-` (remove) as accepted by kubectl taint. */
export function parseTaintArg(arg: string): { taint?: Taint; remove?: { key: string; effect?: string }; error?: string } {
  if (arg.endsWith("-")) {
    const body = arg.slice(0, -1);
    const [kv, effect] = body.split(":");
    return { remove: { key: kv.split("=")[0], effect } };
  }
  const m = arg.match(/^([^=:]+)(?:=([^:]*))?:(NoSchedule|PreferNoSchedule|NoExecute)$/);
  if (!m) {
    const eff = arg.split(":")[1];
    if (eff !== undefined) return { error: `error: invalid taint effect: ${eff}, unsupported taint effect` };
    return { error: `error: at least one taint update is required` };
  }
  return { taint: { key: m[1], ...(m[2] !== undefined ? { value: m[2] } : {}), effect: m[3] as Taint["effect"] } };
}
