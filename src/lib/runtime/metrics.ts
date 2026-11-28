/**
 * metrics-server: per-pod and per-node usage for `kubectl top` and the HPA. Usage comes from
 * the `cks.lab/cpu-usage` / `cks.lab/memory-usage` pod annotations, else a small stable value.
 */
import type { Cluster } from "./cluster";
import { type K8sObject, shortHash } from "./k8s";
import { parseQuantity } from "./admission";
import { podRequests } from "./scheduler";

type Spec = Record<string, unknown>;

export function metricsAvailable(cluster: Cluster): boolean {
  const ms = cluster.get("Deployment", "metrics-server", "kube-system");
  if (!ms || Number((((ms as Spec).status as Spec | undefined)?.readyReplicas) ?? 0) === 0) return false;
  return kubeletTlsOk(ms);
}

/** The kubelets serve self-signed certificates: metrics-server must skip verification (or trust a CA) to scrape them. */
export function kubeletTlsOk(ms: K8sObject): boolean {
  const c = ((((((ms.spec as Spec | undefined)?.template as Spec | undefined)?.spec as Spec | undefined)?.containers as Spec[] | undefined) ?? [])[0] ?? {}) as Spec;
  const args = [...(((c.args as string[] | undefined) ?? [])), ...(((c.command as string[] | undefined) ?? []))].map(String);
  return args.some((a) => a === "--kubelet-insecure-tls" || a === "--kubelet-insecure-tls=true" || a.startsWith("--kubelet-certificate-authority="));
}

function running(p: K8sObject): boolean {
  return String((((p as Spec).status as Spec | undefined)?.phase) ?? "") === "Running";
}

/** CPU in cores and memory in bytes. */
export function podUsage(pod: K8sObject): { cpu: number; memory: number } {
  const ann = pod.metadata.annotations ?? {};
  const h = parseInt(shortHash(`${pod.metadata.namespace}/${pod.metadata.name}`, 6), 36);
  const cpu = ann["cks.lab/cpu-usage"] !== undefined ? parseQuantity(ann["cks.lab/cpu-usage"]) : (1 + (h % 9)) / 1000;
  const memory = ann["cks.lab/memory-usage"] !== undefined ? parseQuantity(ann["cks.lab/memory-usage"]) : (6 + (h % 40)) * 1024 ** 2;
  return { cpu, memory };
}

export function topPods(cluster: Cluster, ns: string | null): { pod: K8sObject; cpu: number; memory: number }[] {
  return cluster
    .list("Pod", ns)
    .filter(running)
    .map((pod) => ({ pod, ...podUsage(pod) }));
}

const NODE_BASE: Record<string, { cpu: number; memory: number }> = { controlplane: { cpu: 0.18, memory: 1100 * 1024 ** 2 }, node01: { cpu: 0.04, memory: 420 * 1024 ** 2 } };

export function topNodes(cluster: Cluster): { node: K8sObject; cpu: number; memory: number }[] {
  return cluster.list("Node").map((node) => {
    const pods = cluster.list("Pod", null).filter((p) => running(p) && (p.spec as Spec | undefined)?.nodeName === node.metadata.name);
    const base = NODE_BASE[node.metadata.name] ?? { cpu: 0.05, memory: 400 * 1024 ** 2 };
    return pods.reduce((acc, p) => {
      const u = podUsage(p);
      return { node, cpu: acc.cpu + u.cpu, memory: acc.memory + u.memory };
    }, { node, cpu: base.cpu, memory: base.memory });
  });
}

/** Average utilization (percent of requests) of a workload's pods, as the HPA computes it. */
export function workloadUtilization(cluster: Cluster, target: K8sObject, resource: string): number | undefined {
  if (!metricsAvailable(cluster)) return undefined;
  const sel = ((target.spec as Spec).selector as Spec | undefined)?.matchLabels as Record<string, string> | undefined;
  const pods = cluster.podsMatching(target.metadata.namespace!, sel).filter(running);
  if (!pods.length) return undefined;
  let used = 0;
  let req = 0;
  for (const p of pods) {
    const r = podRequests((p.spec ?? {}) as Spec);
    const want = resource === "memory" ? r.memory : r.cpu;
    if (!want) return undefined;
    used += resource === "memory" ? podUsage(p).memory : podUsage(p).cpu;
    req += want;
  }
  return Math.round((used / req) * 100);
}
