/** The downward API: pod fields and container resources exposed as env vars and files. */
import type { K8sObject } from "./k8s";
import { parseQuantity } from "./admission";

type Spec = Record<string, unknown>;

/** Value of a `fieldRef.fieldPath` for a pod. */
export function podFieldValue(pod: K8sObject, path: string): string | undefined {
  const status = ((pod as Spec).status ?? {}) as Spec;
  const spec = (pod.spec ?? {}) as Spec;
  const label = path.match(/^metadata\.(labels|annotations)\['(.+)'\]$/);
  if (label) return (label[1] === "labels" ? pod.metadata.labels : pod.metadata.annotations)?.[label[2]];
  const kv = (m?: Record<string, string>) => Object.entries(m ?? {}).map(([k, v]) => `${k}="${v}"`).join("\n");
  switch (path) {
    case "metadata.name":
      return pod.metadata.name;
    case "metadata.namespace":
      return pod.metadata.namespace ?? "default";
    case "metadata.uid":
      return pod.metadata.uid;
    case "metadata.labels":
      return kv(pod.metadata.labels);
    case "metadata.annotations":
      return kv(pod.metadata.annotations);
    case "spec.nodeName":
      return spec.nodeName as string | undefined;
    case "spec.serviceAccountName":
      return String(spec.serviceAccountName ?? "default");
    case "status.podIP":
      return status.podIP as string | undefined;
    case "status.hostIP":
      return status.hostIP as string | undefined;
    default:
      return undefined;
  }
}

/** Value of a `resourceFieldRef` (limits fall back to the node's allocatable, like the kubelet does). */
export function resourceFieldValue(pod: K8sObject, ref: Spec, fallbackContainer?: Spec): string | undefined {
  const containers = ((pod.spec as Spec | undefined)?.containers as Spec[] | undefined) ?? [];
  const c = (ref.containerName ? containers.find((x) => x.name === ref.containerName) : fallbackContainer) ?? containers[0];
  if (!c) return undefined;
  const [section, res] = String(ref.resource ?? "").split(".");
  if (!["limits", "requests"].includes(section) || !["cpu", "memory", "ephemeral-storage"].includes(res)) return undefined;
  const resources = (c.resources ?? {}) as Record<string, Record<string, string> | undefined>;
  const raw = resources[section]?.[res] ?? (section === "requests" ? resources.limits?.[res] : undefined);
  const allocatable: Record<string, string> = { cpu: "2", memory: "4Gi", "ephemeral-storage": "20Gi" };
  const value = parseQuantity(raw ?? (section === "limits" ? allocatable[res] : "0"));
  const divisor = parseQuantity(String(ref.divisor ?? "1"));
  return String(Math.ceil(value / (divisor || 1)));
}

/** Files of a downwardAPI volume (or projected downwardAPI source). */
export function downwardFiles(pod: K8sObject, items: Spec[] | undefined, container?: Spec): Record<string, string> {
  const out: Record<string, string> = {};
  for (const it of items ?? []) {
    const v = it.fieldRef ? podFieldValue(pod, String((it.fieldRef as Spec).fieldPath)) : it.resourceFieldRef ? resourceFieldValue(pod, it.resourceFieldRef as Spec, container) : undefined;
    if (v !== undefined) out[String(it.path)] = v;
  }
  return out;
}
