/**
 * A minimal Istio service mesh: sidecar injection on pod creation and
 * PeerAuthentication (mTLS mode) evaluation for pod-to-pod traffic.
 */
import type { K8sObject, LabelSelector } from "./k8s";
import { matchesSelector } from "./k8s";

type Spec = Record<string, unknown>;

export const ISTIO_VERSION = "1.23.2";
export const ISTIO_NAMESPACE = "istio-system";
export const PROXY_IMAGE = `docker.io/istio/proxyv2:${ISTIO_VERSION}`;

export type MtlsMode = "STRICT" | "PERMISSIVE" | "DISABLE";

interface MeshCluster {
  get(kind: string, name: string, namespace?: string): K8sObject | undefined;
  list(kind: string, namespace?: string | null): K8sObject[];
  namespaceLabels(ns: string): Record<string, string>;
}

export function meshInstalled(c: MeshCluster): boolean {
  return !!c.get("Namespace", ISTIO_NAMESPACE);
}

/** Whether a new pod in `ns` gets a sidecar (namespace label, opt-out label or annotation). */
export function wantsSidecar(c: MeshCluster, ns: string, meta: K8sObject["metadata"] | undefined): boolean {
  if (!meshInstalled(c)) return false;
  const labels = c.namespaceLabels(ns);
  const enabled = labels["istio-injection"] === "enabled" || (labels["istio.io/rev"] !== undefined && labels["istio-injection"] !== "disabled");
  if (!enabled) return false;
  const opt = meta?.labels?.["sidecar.istio.io/inject"] ?? meta?.annotations?.["sidecar.istio.io/inject"];
  return opt !== "false";
}

/** Adds the istio-proxy container (Istio CNI mode: no privileged init container). */
export function injectSidecar(spec: Spec): void {
  const containers = (spec.containers as Spec[] | undefined) ?? [];
  if (containers.some((c) => c.name === "istio-proxy")) return;
  containers.push({
    name: "istio-proxy",
    image: PROXY_IMAGE,
    args: ["proxy", "sidecar", "--domain", "$(POD_NAMESPACE).svc.cluster.local", "--proxyLogLevel=warning"],
    ports: [{ containerPort: 15090, name: "http-envoy-prom", protocol: "TCP" }],
    securityContext: { allowPrivilegeEscalation: false, capabilities: { drop: ["ALL"] }, privileged: false, readOnlyRootFilesystem: true, runAsGroup: 1337, runAsNonRoot: true, runAsUser: 1337 },
  });
  spec.containers = containers;
}

export function hasSidecar(pod: K8sObject | undefined): boolean {
  return !!pod && (((pod.spec as Spec | undefined)?.containers as Spec[] | undefined) ?? []).some((c) => c.name === "istio-proxy");
}

function modeOf(pa: K8sObject, port?: number): MtlsMode | undefined {
  const spec = (pa.spec ?? {}) as Spec;
  const portLevel = spec.portLevelMtls as Record<string, { mode?: string }> | undefined;
  if (port !== undefined && portLevel?.[String(port)]?.mode && portLevel[String(port)].mode !== "UNSET") return portLevel[String(port)].mode as MtlsMode;
  const m = (spec.mtls as { mode?: string } | undefined)?.mode;
  return m && m !== "UNSET" ? (m as MtlsMode) : undefined;
}

/**
 * The mTLS mode a sidecar enforces for inbound traffic on `port`:
 * workload policy (selector) > namespace policy > mesh-wide policy in istio-system > PERMISSIVE.
 */
export function inboundMtls(c: MeshCluster, pod: K8sObject, port: number): MtlsMode {
  const ns = pod.metadata.namespace ?? "default";
  const policies = c.list("PeerAuthentication", ns);
  const workload = policies.filter((p) => (p.spec as Spec | undefined)?.selector && matchesSelector(pod.metadata.labels, (p.spec as Spec).selector as LabelSelector));
  for (const p of workload) {
    const m = modeOf(p, port);
    if (m) return m;
  }
  const nsWide = policies.find((p) => !(p.spec as Spec | undefined)?.selector);
  const nsMode = nsWide && modeOf(nsWide);
  if (nsMode) return nsMode;
  const mesh = c.list("PeerAuthentication", ISTIO_NAMESPACE).find((p) => !(p.spec as Spec | undefined)?.selector);
  return (mesh && modeOf(mesh)) || "PERMISSIVE";
}

/** Whether a plaintext client is refused by the destination's sidecar. */
export function mtlsRejects(c: MeshCluster, src: K8sObject | undefined, dst: K8sObject | undefined, port: number): boolean {
  if (!dst || !hasSidecar(dst)) return false;
  if (hasSidecar(src)) return false;
  return inboundMtls(c, dst, port) === "STRICT";
}
