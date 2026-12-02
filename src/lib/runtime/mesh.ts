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

// ---------------------------------------------------------------------------
// AuthorizationPolicy
// ---------------------------------------------------------------------------

interface ApSource {
  principals?: string[];
  notPrincipals?: string[];
  namespaces?: string[];
  notNamespaces?: string[];
}
interface ApOperation {
  ports?: string[];
  notPorts?: string[];
  methods?: string[];
  notMethods?: string[];
  paths?: string[];
  notPaths?: string[];
}
interface ApRule {
  from?: { source?: ApSource }[];
  to?: { operation?: ApOperation }[];
}

export interface HttpRequest {
  method: string;
  path: string;
  port: number;
}

/** Problems the istiod validation webhook reports for an AuthorizationPolicy. */
export function validateAuthorizationPolicy(o: K8sObject): string | undefined {
  const spec = (o.spec ?? {}) as Spec;
  const action = (spec.action as string | undefined) ?? "ALLOW";
  if (!["ALLOW", "DENY", "AUDIT", "CUSTOM"].includes(action)) return `unknown action "${action}"`;
  if (action === "DENY" && !(spec.rules as unknown[] | undefined)?.length) return "DENY action requires at least one rule";
  for (const [i, r] of (((spec.rules as ApRule[] | undefined) ?? []).entries())) {
    for (const t of r.to ?? []) {
      for (const p of [...(t.operation?.ports ?? []), ...(t.operation?.notPorts ?? [])]) {
        if (!/^\d+$/.test(String(p)) || Number(p) > 65535) return `rules[${i}]: invalid port "${p}"`;
      }
      for (const p of [...(t.operation?.paths ?? []), ...(t.operation?.notPaths ?? [])]) {
        if (!String(p).startsWith("/") && !String(p).startsWith("*")) return `rules[${i}]: invalid path "${p}": must start with "/" or "*"`;
      }
    }
    for (const f of r.from ?? []) {
      for (const p of [...(f.source?.principals ?? []), ...(f.source?.notPrincipals ?? [])]) {
        if (String(p).startsWith("spiffe://")) return `rules[${i}]: principal "${p}" must not include the "spiffe://" prefix`;
      }
    }
  }
  return undefined;
}

/** Istio string matching: exact, prefix `abc*`, suffix `*abc`, or `*` for any non-empty value. */
function strMatch(pattern: string, value: string | undefined): boolean {
  if (value === undefined || value === "") return false;
  if (pattern === "*") return true;
  if (pattern.endsWith("*")) return value.startsWith(pattern.slice(0, -1));
  if (pattern.startsWith("*")) return value.endsWith(pattern.slice(1));
  return pattern === value;
}

function fieldOk(values: string[] | undefined, not: string[] | undefined, actual: string | undefined): boolean {
  if (values && !values.some((v) => strMatch(String(v), actual))) return false;
  if (not && not.some((v) => strMatch(String(v), actual))) return false;
  return true;
}

/** The SPIFFE identity a source presents: only with a sidecar (mTLS). */
export function principalOf(pod: K8sObject | undefined): string | undefined {
  if (!pod || !hasSidecar(pod)) return undefined;
  const sa = ((pod.spec as Spec | undefined)?.serviceAccountName as string | undefined) ?? "default";
  return `cluster.local/ns/${pod.metadata.namespace ?? "default"}/sa/${sa}`;
}

function ruleMatches(rule: ApRule, src: K8sObject | undefined, dst: K8sObject, req: HttpRequest, mtls: boolean): boolean {
  const principal = mtls ? principalOf(src) : undefined;
  const srcNs = principal ? src?.metadata.namespace : undefined;
  const fromOk = !rule.from?.length || rule.from.some((f) => {
    const s = f.source ?? {};
    return fieldOk(s.principals, s.notPrincipals, principal) && fieldOk(s.namespaces, s.notNamespaces, srcNs);
  });
  if (!fromOk) return false;
  return !rule.to?.length || rule.to.some((t) => {
    const o = t.operation ?? {};
    return fieldOk(o.ports, o.notPorts, String(req.port)) && fieldOk(o.methods, o.notMethods, req.method) && fieldOk(o.paths, o.notPaths, req.path);
  });
}

/** Whether the destination sidecar rejects an HTTP request with 403 "RBAC: access denied". */
export function authorizationDenies(c: MeshCluster, src: K8sObject | undefined, dst: K8sObject | undefined, req: HttpRequest): boolean {
  if (!dst || !hasSidecar(dst) || !meshInstalled(c)) return false;
  const ns = dst.metadata.namespace ?? "default";
  const applies = (p: K8sObject) => {
    const sel = (p.spec as Spec | undefined)?.selector as LabelSelector | undefined;
    return !sel || matchesSelector(dst.metadata.labels, sel);
  };
  const policies = [...c.list("AuthorizationPolicy", ns), ...(ns === ISTIO_NAMESPACE ? [] : c.list("AuthorizationPolicy", ISTIO_NAMESPACE))].filter(applies);
  if (!policies.length) return false;
  const mtls = hasSidecar(src);
  const rulesOf = (p: K8sObject) => ((p.spec as Spec | undefined)?.rules as ApRule[] | undefined) ?? [];
  const actionOf = (p: K8sObject) => ((p.spec as Spec | undefined)?.action as string | undefined) ?? "ALLOW";
  if (policies.filter((p) => actionOf(p) === "DENY").some((p) => rulesOf(p).some((r) => ruleMatches(r, src, dst, req, mtls)))) return true;
  const allows = policies.filter((p) => actionOf(p) === "ALLOW");
  if (!allows.length) return false;
  return !allows.some((p) => rulesOf(p).some((r) => ruleMatches(r, src, dst, req, mtls)));
}
