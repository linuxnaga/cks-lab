import YAML from "yaml";

/** Kubernetes object helpers: kind registry, selectors, deep get/merge. */

export interface K8sObject {
  apiVersion: string;
  kind: string;
  metadata: {
    name: string;
    namespace?: string;
    labels?: Record<string, string>;
    annotations?: Record<string, string>;
    uid?: string;
    creationTimestamp?: string;
    resourceVersion?: string;
    ownerReferences?: { kind: string; name: string }[];
    [k: string]: unknown;
  };
  [k: string]: unknown;
}

export interface KindInfo {
  kind: string;
  plural: string;
  singular: string;
  short: string[];
  namespaced: boolean;
  apiVersion: string;
  /** Other API versions the server still serves for this kind. */
  altVersions?: string[];
  /** API group of a kind registered by a CustomResourceDefinition. */
  group?: string;
}

export const KINDS: KindInfo[] = [
  { kind: "Namespace", plural: "namespaces", singular: "namespace", short: ["ns"], namespaced: false, apiVersion: "v1" },
  { kind: "Node", plural: "nodes", singular: "node", short: ["no"], namespaced: false, apiVersion: "v1" },
  { kind: "Pod", plural: "pods", singular: "pod", short: ["po"], namespaced: true, apiVersion: "v1" },
  { kind: "Service", plural: "services", singular: "service", short: ["svc"], namespaced: true, apiVersion: "v1" },
  { kind: "ServiceAccount", plural: "serviceaccounts", singular: "serviceaccount", short: ["sa"], namespaced: true, apiVersion: "v1" },
  { kind: "Secret", plural: "secrets", singular: "secret", short: [], namespaced: true, apiVersion: "v1" },
  { kind: "ConfigMap", plural: "configmaps", singular: "configmap", short: ["cm"], namespaced: true, apiVersion: "v1" },
  { kind: "Deployment", plural: "deployments", singular: "deployment", short: ["deploy"], namespaced: true, apiVersion: "apps/v1" },
  { kind: "DaemonSet", plural: "daemonsets", singular: "daemonset", short: ["ds"], namespaced: true, apiVersion: "apps/v1" },
  { kind: "StatefulSet", plural: "statefulsets", singular: "statefulset", short: ["sts"], namespaced: true, apiVersion: "apps/v1" },
  { kind: "NetworkPolicy", plural: "networkpolicies", singular: "networkpolicy", short: ["netpol"], namespaced: true, apiVersion: "networking.k8s.io/v1" },
  { kind: "Ingress", plural: "ingresses", singular: "ingress", short: ["ing"], namespaced: true, apiVersion: "networking.k8s.io/v1" },
  { kind: "IngressClass", plural: "ingressclasses", singular: "ingressclass", short: [], namespaced: false, apiVersion: "networking.k8s.io/v1" },
  { kind: "Role", plural: "roles", singular: "role", short: [], namespaced: true, apiVersion: "rbac.authorization.k8s.io/v1" },
  { kind: "ClusterRole", plural: "clusterroles", singular: "clusterrole", short: [], namespaced: false, apiVersion: "rbac.authorization.k8s.io/v1" },
  { kind: "RoleBinding", plural: "rolebindings", singular: "rolebinding", short: [], namespaced: true, apiVersion: "rbac.authorization.k8s.io/v1" },
  { kind: "ClusterRoleBinding", plural: "clusterrolebindings", singular: "clusterrolebinding", short: [], namespaced: false, apiVersion: "rbac.authorization.k8s.io/v1" },
  { kind: "PeerAuthentication", plural: "peerauthentications", singular: "peerauthentication", short: ["pa"], namespaced: true, apiVersion: "security.istio.io/v1" },
  { kind: "AuthorizationPolicy", plural: "authorizationpolicies", singular: "authorizationpolicy", short: ["ap"], namespaced: true, apiVersion: "security.istio.io/v1" },
  { kind: "ValidatingAdmissionPolicy", plural: "validatingadmissionpolicies", singular: "validatingadmissionpolicy", short: [], namespaced: false, apiVersion: "admissionregistration.k8s.io/v1" },
  { kind: "ValidatingAdmissionPolicyBinding", plural: "validatingadmissionpolicybindings", singular: "validatingadmissionpolicybinding", short: [], namespaced: false, apiVersion: "admissionregistration.k8s.io/v1" },
  { kind: "ResourceQuota", plural: "resourcequotas", singular: "resourcequota", short: ["quota"], namespaced: true, apiVersion: "v1" },
  { kind: "LimitRange", plural: "limitranges", singular: "limitrange", short: ["limits"], namespaced: true, apiVersion: "v1" },
  { kind: "RuntimeClass", plural: "runtimeclasses", singular: "runtimeclass", short: [], namespaced: false, apiVersion: "node.k8s.io/v1" },
  { kind: "ValidatingWebhookConfiguration", plural: "validatingwebhookconfigurations", singular: "validatingwebhookconfiguration", short: [], namespaced: false, apiVersion: "admissionregistration.k8s.io/v1" },
  { kind: "CertificateSigningRequest", plural: "certificatesigningrequests", singular: "certificatesigningrequest", short: ["csr"], namespaced: false, apiVersion: "certificates.k8s.io/v1" },
  { kind: "Job", plural: "jobs", singular: "job", short: [], namespaced: true, apiVersion: "batch/v1" },
  { kind: "CronJob", plural: "cronjobs", singular: "cronjob", short: ["cj"], namespaced: true, apiVersion: "batch/v1" },
  { kind: "PersistentVolume", plural: "persistentvolumes", singular: "persistentvolume", short: ["pv"], namespaced: false, apiVersion: "v1" },
  { kind: "PersistentVolumeClaim", plural: "persistentvolumeclaims", singular: "persistentvolumeclaim", short: ["pvc"], namespaced: true, apiVersion: "v1" },
  { kind: "StorageClass", plural: "storageclasses", singular: "storageclass", short: ["sc"], namespaced: false, apiVersion: "storage.k8s.io/v1" },
  { kind: "HorizontalPodAutoscaler", plural: "horizontalpodautoscalers", singular: "horizontalpodautoscaler", short: ["hpa"], namespaced: true, apiVersion: "autoscaling/v2", altVersions: ["autoscaling/v1"] },
  { kind: "Endpoints", plural: "endpoints", singular: "endpoints", short: ["ep"], namespaced: true, apiVersion: "v1" },
  { kind: "EndpointSlice", plural: "endpointslices", singular: "endpointslice", short: [], namespaced: true, apiVersion: "discovery.k8s.io/v1" },
  { kind: "PriorityClass", plural: "priorityclasses", singular: "priorityclass", short: ["pc"], namespaced: false, apiVersion: "scheduling.k8s.io/v1" },
  { kind: "PodDisruptionBudget", plural: "poddisruptionbudgets", singular: "poddisruptionbudget", short: ["pdb"], namespaced: true, apiVersion: "policy/v1" },
  { kind: "CustomResourceDefinition", plural: "customresourcedefinitions", singular: "customresourcedefinition", short: ["crd", "crds"], namespaced: false, apiVersion: "apiextensions.k8s.io/v1" },
  { kind: "GatewayClass", plural: "gatewayclasses", singular: "gatewayclass", short: ["gc"], namespaced: false, apiVersion: "gateway.networking.k8s.io/v1", altVersions: ["gateway.networking.k8s.io/v1beta1"] },
  { kind: "Gateway", plural: "gateways", singular: "gateway", short: ["gtw"], namespaced: true, apiVersion: "gateway.networking.k8s.io/v1", altVersions: ["gateway.networking.k8s.io/v1beta1"] },
  { kind: "HTTPRoute", plural: "httproutes", singular: "httproute", short: [], namespaced: true, apiVersion: "gateway.networking.k8s.io/v1", altVersions: ["gateway.networking.k8s.io/v1beta1"] },
  { kind: "ReferenceGrant", plural: "referencegrants", singular: "referencegrant", short: ["refgrant"], namespaced: true, apiVersion: "gateway.networking.k8s.io/v1beta1" },
];

/** Kinds registered by the CustomResourceDefinitions of the cluster currently in use (see Cluster.syncCustomKinds). */
let customKinds: KindInfo[] = [];

export function setCustomKinds(kinds: KindInfo[]): void {
  customKinds = kinds;
}

export function allKinds(): KindInfo[] {
  return customKinds.length ? [...KINDS, ...customKinds] : KINDS;
}

export function resolveKind(token: string): KindInfo | undefined {
  const parts = token.toLowerCase().split(".");
  const t = parts[0];
  const group = parts.slice(1).join(".");
  const match = (k: KindInfo) => k.plural === t || k.singular === t || k.short.includes(t) || k.kind.toLowerCase() === t;
  if (group) {
    const g = allKinds().find((k) => match(k) && (k.group ?? k.apiVersion.split("/")[0]) === group);
    if (g) return g;
  }
  return KINDS.find(match) ?? customKinds.find(match);
}

export function kindInfo(kind: string): KindInfo | undefined {
  return KINDS.find((k) => k.kind === kind) ?? customKinds.find((k) => k.kind === kind);
}

// ---------------------------------------------------------------------------
// Label selectors
// ---------------------------------------------------------------------------

export interface LabelSelector {
  matchLabels?: Record<string, string>;
  matchExpressions?: { key: string; operator: "In" | "NotIn" | "Exists" | "DoesNotExist"; values?: string[] }[];
}

export function matchesSelector(labels: Record<string, string> | undefined, selector: LabelSelector | undefined | null): boolean {
  if (!selector) return true;
  const l = labels ?? {};
  for (const [k, v] of Object.entries(selector.matchLabels ?? {})) if (l[k] !== String(v)) return false;
  for (const e of selector.matchExpressions ?? []) {
    const has = Object.prototype.hasOwnProperty.call(l, e.key);
    const vals = (e.values ?? []).map(String);
    switch (e.operator) {
      case "In":
        if (!has || !vals.includes(l[e.key])) return false;
        break;
      case "NotIn":
        if (has && vals.includes(l[e.key])) return false;
        break;
      case "Exists":
        if (!has) return false;
        break;
      case "DoesNotExist":
        if (has) return false;
        break;
      default:
        return false;
    }
  }
  return true;
}

/** Parses kubectl `-l` syntax: `a=b,c!=d,e,!f,g in (x,y)`. */
export function parseSelectorString(s: string): LabelSelector {
  const sel: LabelSelector = { matchLabels: {}, matchExpressions: [] };
  const parts = s.match(/[^,(]+(\([^)]*\))?/g) ?? [];
  for (const raw of parts) {
    const p = raw.trim();
    if (!p) continue;
    let m: RegExpMatchArray | null;
    if ((m = p.match(/^(\S+)\s+(in|notin)\s+\(([^)]*)\)$/i))) {
      sel.matchExpressions!.push({ key: m[1], operator: m[2].toLowerCase() === "in" ? "In" : "NotIn", values: m[3].split(",").map((x) => x.trim()) });
    } else if ((m = p.match(/^([^!=]+)!=(.*)$/))) {
      sel.matchExpressions!.push({ key: m[1].trim(), operator: "NotIn", values: [m[2].trim()] });
    } else if ((m = p.match(/^([^=]+)==?(.*)$/))) {
      sel.matchLabels![m[1].trim()] = m[2].trim();
    } else if (p.startsWith("!")) {
      sel.matchExpressions!.push({ key: p.slice(1), operator: "DoesNotExist" });
    } else {
      sel.matchExpressions!.push({ key: p, operator: "Exists" });
    }
  }
  return sel;
}

// ---------------------------------------------------------------------------
// Object paths. Query syntax: `spec.containers[0].image`, `spec.containers[name=web].image`,
// `metadata.labels["app.kubernetes.io/name"]`, `spec.tls[*].hosts`
// ---------------------------------------------------------------------------

type Seg = { key: string } | { index: number } | { where: [string, string] } | { all: true };

export function parseQuery(q: string): Seg[] {
  const segs: Seg[] = [];
  let i = 0;
  const src = q.startsWith(".") ? q.slice(1) : q;
  while (i < src.length) {
    const ch = src[i];
    if (ch === ".") {
      i++;
      continue;
    }
    if (ch === "[") {
      const end = src.indexOf("]", i);
      if (end < 0) throw new Error(`Bad query ${q}`);
      const inner = src.slice(i + 1, end).trim();
      i = end + 1;
      if (inner === "*") segs.push({ all: true });
      else if (/^-?\d+$/.test(inner)) segs.push({ index: Number(inner) });
      else if (/^["'].*["']$/.test(inner)) segs.push({ key: inner.slice(1, -1) });
      else if (/^\?\(@\.[\w.-]+\s*==\s*(["'][^"']*["']|[\w.-]+)\s*\)$/.test(inner)) {
        // JSONPath filter: [?(@.name=='x')]
        const m = inner.match(/^\?\(@\.([\w.-]+)\s*==\s*["']?([^"')]*)["']?\s*\)$/)!;
        segs.push({ where: [m[1], m[2]] });
      } else if (inner.includes("=")) {
        const [k, ...v] = inner.split("=");
        segs.push({ where: [k.trim(), v.join("=").trim().replace(/^["']|["']$/g, "")] });
      } else segs.push({ key: inner });
      continue;
    }
    let j = i;
    while (j < src.length && src[j] !== "." && src[j] !== "[") j++;
    segs.push({ key: src.slice(i, j) });
    i = j;
  }
  return segs;
}

/** Returns all values reached by the query (wildcards fan out). */
export function queryAll(obj: unknown, q: string): unknown[] {
  let current: unknown[] = [obj];
  for (const seg of parseQuery(q)) {
    const next: unknown[] = [];
    for (const v of current) {
      if (v === null || v === undefined) continue;
      if ("key" in seg) {
        if (typeof v === "object" && !Array.isArray(v) && seg.key in (v as Record<string, unknown>)) next.push((v as Record<string, unknown>)[seg.key]);
      } else if ("index" in seg) {
        if (Array.isArray(v)) {
          const idx = seg.index < 0 ? v.length + seg.index : seg.index;
          if (idx >= 0 && idx < v.length) next.push(v[idx]);
        }
      } else if ("where" in seg) {
        if (Array.isArray(v)) for (const item of v) if (item && typeof item === "object" && String((item as Record<string, unknown>)[seg.where[0]]) === seg.where[1]) next.push(item);
      } else if ("all" in seg) {
        if (Array.isArray(v)) next.push(...v);
        else if (typeof v === "object") next.push(...Object.values(v as object));
      }
    }
    current = next;
  }
  return current;
}

export function queryOne(obj: unknown, q: string): unknown {
  return queryAll(obj, q)[0];
}

export function deepEqual(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  if (typeof a !== typeof b) {
    // Allow "1" == 1 and "true" == true comparisons from YAML authors.
    if ((typeof a === "number" || typeof a === "boolean") && typeof b === "string") return String(a) === b;
    if ((typeof b === "number" || typeof b === "boolean") && typeof a === "string") return String(b) === a;
    return false;
  }
  if (a && b && typeof a === "object") {
    if (Array.isArray(a) !== Array.isArray(b)) return false;
    const ka = Object.keys(a as object);
    const kb = Object.keys(b as object);
    if (ka.length !== kb.length) return false;
    return ka.every((k) => deepEqual((a as Record<string, unknown>)[k], (b as Record<string, unknown>)[k]));
  }
  return false;
}

export function deepMerge<T>(target: T, patch: unknown): T {
  if (patch === null) return patch as T;
  if (typeof patch !== "object" || Array.isArray(patch) || typeof target !== "object" || target === null || Array.isArray(target)) return clone(patch) as T;
  const out: Record<string, unknown> = { ...(target as Record<string, unknown>) };
  for (const [k, v] of Object.entries(patch as Record<string, unknown>)) {
    if (v === null) delete out[k];
    else out[k] = k in out ? deepMerge(out[k], v) : clone(v);
  }
  return out as T;
}

export function clone<T>(v: T): T {
  return v === undefined ? v : JSON.parse(JSON.stringify(v));
}

// ---------------------------------------------------------------------------
// Networking helpers
// ---------------------------------------------------------------------------

export function ipToInt(ip: string): number | null {
  const m = ip.match(/^(\d+)\.(\d+)\.(\d+)\.(\d+)$/);
  if (!m) return null;
  const parts = m.slice(1).map(Number);
  if (parts.some((p) => p > 255)) return null;
  return ((parts[0] << 24) >>> 0) + (parts[1] << 16) + (parts[2] << 8) + parts[3];
}

export function cidrContains(cidr: string, ip: string): boolean {
  const [base, bitsStr] = cidr.split("/");
  const bits = bitsStr === undefined ? 32 : Number(bitsStr);
  const b = ipToInt(base);
  const i = ipToInt(ip);
  if (b === null || i === null || Number.isNaN(bits)) return false;
  if (bits === 0) return true;
  const mask = (~0 << (32 - bits)) >>> 0;
  return ((b & mask) >>> 0) === ((i & mask) >>> 0);
}

export function isValidCidr(cidr: string): boolean {
  const [base, bits] = cidr.split("/");
  return ipToInt(base) !== null && bits !== undefined && /^\d+$/.test(bits) && Number(bits) <= 32;
}

/** Deterministic short hash (used for pod-template hashes and fake IDs). */
export function shortHash(input: string, len = 10): string {
  let h1 = 0xdeadbeef ^ input.length;
  let h2 = 0x41c6ce57 ^ input.length;
  for (let i = 0; i < input.length; i++) {
    const ch = input.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 2654435761);
    h2 = Math.imul(h2 ^ ch, 1597334677);
  }
  h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909);
  h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909);
  const alphabet = "bcdfghjklmnpqrstvwxz2456789";
  let n = (h2 >>> 0) * 4294967296 + (h1 >>> 0);
  let out = "";
  for (let i = 0; i < len; i++) {
    out += alphabet[n % alphabet.length];
    n = Math.floor(n / alphabet.length);
    if (n === 0) n = (h1 >>> 0) + i * 7919 + 1;
  }
  return out;
}

/** YAML in kubectl/kubeadm style (block sequences not indented under their key). */
export function toYaml(v: unknown): string {
  return YAML.stringify(v, { lineWidth: 0, indentSeq: false });
}
