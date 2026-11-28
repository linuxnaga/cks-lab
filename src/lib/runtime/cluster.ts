/**
 * In-memory Kubernetes API: object store, validation, admission (Pod Security,
 * RuntimeClass) and lightweight controllers (Deployments, DaemonSets, ServiceAccounts).
 */
import YAML from "yaml";
import { type K8sObject, KINDS, clone, deepEqual, kindInfo, matchesSelector, shortHash, isValidCidr, type LabelSelector } from "./k8s";
import { NODE_IP, WORKER_IP } from "./control-plane";
import { sha256, toBase64 } from "./crypto";
import { SAFE_POD_SYSCTLS, sysctlAllowed } from "./host";
import { parseSeccompProfile, seccompAction } from "./seccomp";
import { imageRegistry, imageRepoDigest, imageUser, lookupImage, PRIVATE_REGISTRIES } from "./images";
import { fromBase64 } from "./crypto";
import { injectSidecar, meshInstalled, wantsSidecar, validateAuthorizationPolicy } from "./mesh";
import { AdmissionDenied, applyLimitRanges, checkCountQuota, checkLimitRanges, checkQuota, formatQuantity, quotaUsage, runAdmissionPolicies, validateBinding, validatePolicy } from "./admission";

function queryBool(obj: Record<string, unknown> | undefined, key: string): boolean {
  return obj?.[key] === true || obj?.[key] === "true";
}


/** kubectl reads manifests as YAML 1.1, where a plain `0400` is octal (defaultMode: 0400 = 256). */
const YAML11_OCTAL = {
  identify: () => false,
  default: true,
  tag: "tag:yaml.org,2002:int",
  format: "OCT",
  test: /^0[0-7]+$/,
  resolve: (s: string) => parseInt(s, 8),
};

export class ApiError extends Error {
  constructor(message: string, public code = 422) {
    super(message);
  }
}

/** The ImagePolicyWebhook backend the API server calls for every new pod. */
export interface ImagePolicy {
  server: string;
  defaultAllow: boolean;
  reachable: boolean;
}

/** Image policy servers that answer in the lab network. */
export const IMAGE_POLICY_BACKENDS = ["https://image-bouncer-webhook:30080/image_policy"];

/** The bouncer's verdict: images need an explicit tag other than latest. */
export function imagePolicyDenial(c: { get?: unknown }, pod: K8sObject, policy: ImagePolicy | undefined): string | undefined {
  if (!policy) return undefined;
  const name = pod.metadata.name;
  if (!policy.reachable) {
    if (policy.defaultAllow) return undefined;
    const host = policy.server.replace(/^https?:\/\//, "").split(/[/:]/)[0];
    return `pods "${name}" is forbidden: Post "${policy.server}?timeout=30s": dial tcp: lookup ${host} on 127.0.0.53:53: no such host`;
  }
  const images = [...(((pod.spec as Spec | undefined)?.containers as Spec[] | undefined) ?? []), ...(((pod.spec as Spec | undefined)?.initContainers as Spec[] | undefined) ?? [])].map((x) => String(x.image ?? ""));
  const untagged = images.filter((i) => {
    const last = i.split("/").pop() ?? "";
    return !i.includes("@") && (!last.includes(":") || last.endsWith(":latest"));
  });
  if (untagged.length) return `pods "${name}" is forbidden: image policy webhook backend denied one or more images: Images using latest tag are not allowed`;
  return undefined;
}

export interface ClusterEnv {
  now(): number;
  apparmorLoaded(profile: string): boolean;
  fileExists(path: string): boolean;
  readFile(path: string): string | undefined;
  /** Configuration the running kubelet loaded. */
  kubeletConfig?(): Record<string, unknown>;
  encryptionProvider?(): string;
  /** Cluster-wide Pod Security defaults and exemptions from the API server's AdmissionConfiguration. */
  podSecurityDefaults?(): PodSecurityDefaults | undefined;
  imagePolicy?(): ImagePolicy | undefined;
  /** Admission plugins enabled with --enable-admission-plugins. */
  admissionPlugins?(): string[];
  /** containerd configuration as the running containerd loaded it. */
  containerdConfig?(): string;
}

export interface PodSecurityDefaults {
  enforce?: string;
  warn?: string;
  audit?: string;
  exemptNamespaces: string[];
  exemptRuntimeClasses: string[];
  exemptUsernames: string[];
}

const PSA_LEVELS = ["privileged", "baseline", "restricted"];

export interface ClusterEvent {
  object: string; // Kind/ns/name
  type: "Normal" | "Warning";
  reason: string;
  message: string;
  at: number;
}

export interface ClusterState {
  objects: K8sObject[];
  events: ClusterEvent[];
  nextIp: number;
  rv: number;
  /** How each Secret is stored in etcd ("identity" or e.g. "aescbc:v1:key1"). */
  storage?: Record<string, string>;
  /** Runtime state of running pods, by pod uid: settings fixed at container creation and files written inside. */
  containers?: Record<string, ContainerRuntime>;
}

export interface ContainerRuntime {
  /** kubelet seccompDefault at the time the containers were created. */
  seccompDefault: boolean;
  files: Record<string, string>;
}

export interface ApplyResult {
  action: "created" | "configured" | "unchanged" | "replaced";
  object: K8sObject;
  warnings: string[];
}

const DNS1123 = /^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$/;

/** API validation of container security contexts that the API server rejects outright. */
function validateContainerSecurity(spec: Record<string, unknown>, path: string, invalid: (field: string, msg: string) => Error): void {
  for (const list of ["initContainers", "containers"]) {
    ((spec[list] as { securityContext?: Record<string, unknown> }[] | undefined) ?? []).forEach((c, i) => {
      const sc = c.securityContext ?? {};
      if (sc.allowPrivilegeEscalation === false && sc.privileged === true) throw invalid(`${path}.${list}[${i}].securityContext`, "Invalid value: \"privileged\": cannot set `allowPrivilegeEscalation` to false and `privileged` to true");
      const caps = ((sc.capabilities as { add?: string[] } | undefined)?.add ?? []).map((x) => x.replace(/^CAP_/, ""));
      if (sc.allowPrivilegeEscalation === false && caps.includes("SYS_ADMIN")) throw invalid(`${path}.${list}[${i}].securityContext`, "Invalid value: \"CAP_SYS_ADMIN\": cannot set `allowPrivilegeEscalation` to false and `capabilities.Add` CAP_SYS_ADMIN");
    });
  }
}

export function objKey(kind: string, name: string, namespace?: string): string {
  const info = kindInfo(kind);
  return info?.namespaced ? `${kind}/${namespace ?? "default"}/${name}` : `${kind}//${name}`;
}

export function refOf(o: K8sObject): string {
  return objKey(o.kind, o.metadata.name, o.metadata.namespace);
}

type Spec = Record<string, unknown>;
type Container = {
  name: string;
  image?: string;
  securityContext?: Record<string, unknown>;
  ports?: { containerPort: number; name?: string; protocol?: string }[];
  [k: string]: unknown;
};

export function podContainers(pod: K8sObject): Container[] {
  const spec = (pod.spec ?? {}) as Spec;
  return [...((spec.initContainers as Container[]) ?? []), ...((spec.containers as Container[]) ?? [])];
}

export class Cluster {
  state: ClusterState;
  env: ClusterEnv;

  constructor(env: ClusterEnv, state?: ClusterState) {
    this.env = env;
    this.state = state ?? { objects: [], events: [], nextIp: 10, rv: 1000 };
  }

  // -------------------------------------------------------------------------
  // Reads
  // -------------------------------------------------------------------------

  get(kind: string, name: string, namespace?: string): K8sObject | undefined {
    const key = objKey(kind, name, namespace);
    return this.state.objects.find((o) => refOf(o) === key);
  }

  list(kind: string, namespace?: string | null): K8sObject[] {
    const info = kindInfo(kind);
    return this.state.objects
      .filter((o) => o.kind === kind && (!info?.namespaced || namespace === null || namespace === undefined || o.metadata.namespace === namespace))
      .sort((a, b) => (a.metadata.namespace ?? "").localeCompare(b.metadata.namespace ?? "") || a.metadata.name.localeCompare(b.metadata.name));
  }

  namespaceLabels(ns: string): Record<string, string> {
    const obj = this.get("Namespace", ns);
    return { ...(obj?.metadata.labels ?? {}), "kubernetes.io/metadata.name": ns };
  }

  eventsFor(o: K8sObject): ClusterEvent[] {
    const key = refOf(o);
    return this.state.events.filter((e) => e.object === key);
  }

  private event(o: K8sObject, type: ClusterEvent["type"], reason: string, message: string) {
    this.state.events.push({ object: refOf(o), type, reason, message, at: this.env.now() });
    if (this.state.events.length > 300) this.state.events.splice(0, this.state.events.length - 300);
  }

  // -------------------------------------------------------------------------
  // Writes
  // -------------------------------------------------------------------------

  parseManifests(text: string): K8sObject[] {
    let docs: unknown[];
    try {
      docs = YAML.parseAllDocuments(text, { customTags: (tags) => [YAML11_OCTAL, ...tags] }).map((d) => {
        if (d.errors.length) throw new ApiError(`error converting YAML to JSON: yaml: ${d.errors[0].message.split("\n")[0]}`, 400);
        return d.toJSON();
      });
    } catch (e) {
      if (e instanceof ApiError) throw e;
      throw new ApiError(`error converting YAML to JSON: yaml: ${(e as Error).message.split("\n")[0]}`, 400);
    }
    const out: K8sObject[] = [];
    for (const d of docs) {
      if (d === null || d === undefined) continue;
      if (typeof d !== "object" || Array.isArray(d)) throw new ApiError("error: unable to decode: Object 'Kind' is missing", 400);
      const o = d as K8sObject;
      if (o.kind === "List" && Array.isArray((o as Record<string, unknown>).items)) {
        out.push(...((o as Record<string, unknown>).items as K8sObject[]));
        continue;
      }
      out.push(o);
    }
    return out;
  }

  /** Seeds objects without admission (lab setup). */
  seed(text: string): void {
    for (const o of this.parseManifests(text)) {
      this.normalize(o);
      const existing = this.get(o.kind, o.metadata.name, o.metadata.namespace);
      if (existing) this.state.objects = this.state.objects.filter((x) => x !== existing);
      this.state.objects.push(o);
    }
    this.reconcile();
  }

  private normalize(o: K8sObject): void {
    if (!o.metadata) throw new ApiError("error: error validating data: metadata is required", 422);
    const info = kindInfo(o.kind);
    if (info?.namespaced && !o.metadata.namespace) o.metadata.namespace = "default";
    if (!info?.namespaced) delete o.metadata.namespace;
    this.state.rv++;
    o.metadata.uid ??= `${shortHash(`${o.kind}/${o.metadata.namespace}/${o.metadata.name}`, 8)}-${shortHash(String(this.state.rv), 4)}-4${shortHash(o.metadata.name, 3)}-8${shortHash(o.kind, 3)}-${shortHash(String(this.env.now()) + o.metadata.name, 12)}`;
    o.metadata.creationTimestamp ??= new Date(this.env.now()).toISOString().replace(/\.\d+Z$/, "Z");
    o.metadata.resourceVersion = String(this.state.rv);
    if (o.kind === "Secret") {
      this.normalizeSecret(o);
      (this.state.storage ??= {})[`Secret/${o.metadata.namespace}/${o.metadata.name}`] = this.env.encryptionProvider?.() ?? "identity";
    }
  }

  private normalizeSecret(o: K8sObject): void {
    const s = o as K8sObject & { stringData?: Record<string, string>; data?: Record<string, string>; type?: string };
    if (s.stringData) {
      s.data = { ...(s.data ?? {}) };
      for (const [k, v] of Object.entries(s.stringData)) s.data[k] = toBase64(String(v));
      delete s.stringData;
    }
    s.type ??= "Opaque";
  }

  validate(o: K8sObject): void {
    const info = kindInfo(o.kind);
    const source = o.metadata?.name ?? "";
    if (!o.kind) throw new ApiError("error: error validating data: kind not set", 400);
    if (!info) throw new ApiError(`error: resource mapping not found for name: "${source}" namespace: "${o.metadata?.namespace ?? ""}" from "STDIN": no matches for kind "${o.kind}" in version "${o.apiVersion}"\nensure CRDs are installed first`, 404);
    if (o.apiVersion !== info.apiVersion && !(o.kind === "Deployment" && o.apiVersion === "apps/v1")) {
      throw new ApiError(`error: resource mapping not found for name: "${source}" namespace: "${o.metadata?.namespace ?? ""}" from "STDIN": no matches for kind "${o.kind}" in version "${o.apiVersion}"\nensure CRDs are installed first`, 404);
    }
    if (!o.metadata?.name) throw new ApiError(`The ${o.kind} "" is invalid: metadata.name: Required value: name or generateName is required`);
    if (!DNS1123.test(o.metadata.name) && !["ClusterRole", "ClusterRoleBinding", "Role", "RoleBinding"].includes(o.kind)) {
      throw new ApiError(`The ${o.kind} "${o.metadata.name}" is invalid: metadata.name: Invalid value: "${o.metadata.name}": a lowercase RFC 1123 subdomain must consist of lower case alphanumeric characters, '-' or '.'`);
    }
    if (info.namespaced) {
      const ns = o.metadata.namespace ?? "default";
      if (!this.get("Namespace", ns)) throw new ApiError(`namespaces "${ns}" not found`, 404);
    }
    const spec = (o.spec ?? {}) as Spec;
    const invalid = (field: string, msg: string) => new ApiError(`The ${o.kind} "${o.metadata.name}" is invalid: ${field}: ${msg}`);
    switch (o.kind) {
      case "Pod": {
        const cs = (spec.containers as Container[] | undefined) ?? [];
        if (!cs.length) throw invalid("spec.containers", "Required value");
        cs.forEach((c, i) => {
          if (!c.name) throw invalid(`spec.containers[${i}].name`, "Required value");
          if (!c.image) throw invalid(`spec.containers[${i}].image`, "Required value");
        });
        validateContainerSecurity(spec, "spec", invalid);
        break;
      }
      case "Deployment":
      case "DaemonSet":
      case "StatefulSet": {
        const sel = spec.selector as LabelSelector | undefined;
        const tmpl = spec.template as { metadata?: { labels?: Record<string, string> }; spec?: Spec } | undefined;
        if (!sel) throw invalid("spec.selector", "Required value");
        if (!tmpl?.spec?.containers) throw invalid("spec.template.spec.containers", "Required value");
        if (!matchesSelector(tmpl.metadata?.labels, sel)) throw invalid("spec.template.metadata.labels", `Invalid value: ${JSON.stringify(tmpl.metadata?.labels ?? {})}: \`selector\` does not match template \`labels\``);
        validateContainerSecurity(tmpl.spec, "spec.template.spec", invalid);
        break;
      }
      case "NetworkPolicy": {
        if (!("podSelector" in spec)) throw invalid("spec.podSelector", "Required value");
        for (const t of (spec.policyTypes as string[]) ?? []) if (t !== "Ingress" && t !== "Egress") throw invalid("spec.policyTypes", `Unsupported value: "${t}": supported values: "Ingress", "Egress"`);
        const rules = [...(((spec.ingress as Spec[]) ?? []).flatMap((r) => (r.from as Spec[]) ?? [])), ...(((spec.egress as Spec[]) ?? []).flatMap((r) => (r.to as Spec[]) ?? []))];
        for (const peer of rules) {
          const ip = peer.ipBlock as { cidr?: string; except?: string[] } | undefined;
          if (ip) {
            if (!ip.cidr || !isValidCidr(ip.cidr)) throw invalid("spec.ipBlock.cidr", `Invalid value: "${ip.cidr ?? ""}": must be a valid CIDR`);
            for (const ex of ip.except ?? []) if (!isValidCidr(ex)) throw invalid("spec.ipBlock.except", `Invalid value: "${ex}": must be a valid CIDR`);
            if (peer.podSelector || peer.namespaceSelector) throw invalid("spec.ipBlock", "Forbidden: may not specify both ipBlock and another peer");
          }
        }
        break;
      }
      case "Ingress": {
        for (const [ri, rule] of (((spec.rules as Spec[]) ?? []).entries())) {
          const paths = ((rule.http as Spec | undefined)?.paths as Spec[]) ?? [];
          paths.forEach((p, pi) => {
            if (!p.pathType) throw invalid(`spec.rules[${ri}].http.paths[${pi}].pathType`, "Required value: pathType must be specified");
            const svc = (p.backend as Spec | undefined)?.service as Spec | undefined;
            if (!svc?.name) throw invalid(`spec.rules[${ri}].http.paths[${pi}].backend`, "Invalid value: must specify a service backend");
          });
        }
        for (const t of (spec.tls as Spec[]) ?? []) if (t.secretName !== undefined && typeof t.secretName !== "string") throw invalid("spec.tls.secretName", "Invalid value");
        break;
      }
      case "Secret": {
        const s = o as K8sObject & { type?: string; data?: Record<string, string> };
        if (s.type === "kubernetes.io/tls" && (!s.data?.["tls.crt"] || !s.data?.["tls.key"])) throw invalid("data[tls.crt]", "Required value");
        break;
      }
      case "RoleBinding":
      case "ClusterRoleBinding": {
        const roleRef = (o as Record<string, unknown>).roleRef as Spec | undefined;
        if (!roleRef?.kind || !roleRef?.name) throw invalid("roleRef", "Required value");
        if (o.kind === "ClusterRoleBinding" && roleRef.kind !== "ClusterRole") throw invalid("roleRef.kind", `Unsupported value: "${roleRef.kind}": supported values: "ClusterRole"`);
        break;
      }
      case "Service": {
        const type = (spec.type as string | undefined) ?? "ClusterIP";
        ((spec.ports as Spec[]) ?? []).forEach((p, i) => {
          if (p.nodePort !== undefined && type === "ClusterIP") throw invalid(`spec.ports[${i}].nodePort`, "Forbidden: may not be used when `type` is 'ClusterIP'");
        });
        break;
      }
      case "RuntimeClass": {
        if (!(o as Record<string, unknown>).handler) throw invalid("handler", "Required value");
        break;
      }
      case "PeerAuthentication": {
        if (!meshInstalled(this)) throw new ApiError(`error: resource mapping not found for name: "${source}" namespace: "${o.metadata?.namespace ?? ""}" from "STDIN": no matches for kind "PeerAuthentication" in version "security.istio.io/v1"\nensure CRDs are installed first`, 404);
        const modes = [(spec.mtls as Spec | undefined)?.mode, ...Object.values((spec.portLevelMtls as Record<string, Spec> | undefined) ?? {}).map((x) => x?.mode)].filter((m) => m !== undefined);
        const bad = modes.find((m) => !["UNSET", "DISABLE", "PERMISSIVE", "STRICT"].includes(String(m)));
        if (bad !== undefined) throw new ApiError(`Error from server (BadRequest): error when creating "STDIN": PeerAuthentication in version "v1" cannot be handled as a PeerAuthentication: unknown value "${bad}" for enum istio.security.v1beta1.PeerAuthentication_MutualTLS_Mode`, 400);
        if (spec.portLevelMtls && !spec.selector) throw new ApiError(`admission webhook "validation.istio.io" denied the request: configuration is invalid: portLevelMtls requires selector`, 400);
        break;
      }
      case "AuthorizationPolicy": {
        if (!meshInstalled(this)) throw new ApiError(`error: resource mapping not found for name: "${source}" namespace: "${o.metadata?.namespace ?? ""}" from "STDIN": no matches for kind "AuthorizationPolicy" in version "security.istio.io/v1"\nensure CRDs are installed first`, 404);
        const problem = validateAuthorizationPolicy(o);
        if (problem) throw new ApiError(`admission webhook "validation.istio.io" denied the request: configuration is invalid: ${problem}`, 400);
        break;
      }
      case "ValidatingAdmissionPolicy":
      case "ValidatingAdmissionPolicyBinding":
        try {
          if (o.kind === "ValidatingAdmissionPolicy") validatePolicy(o);
          else validateBinding(o);
        } catch (e) {
          if (e instanceof AdmissionDenied) throw new ApiError(e.message, e.code);
          throw e;
        }
        break;
    }
  }

  /** Effective Pod Security levels for pods in a namespace: its labels, else the AdmissionConfiguration defaults. */
  podSecurityLevels(ns: string, runtimeClass?: string): { enforce?: string; warn?: string; audit?: string; version: Record<string, string> } {
    const labels = this.namespaceLabels(ns);
    const d = this.env.podSecurityDefaults?.();
    if (d && (d.exemptNamespaces.includes(ns) || (runtimeClass && d.exemptRuntimeClasses.includes(runtimeClass)))) return { version: {} };
    const pick = (m: "enforce" | "warn" | "audit") => labels[`pod-security.kubernetes.io/${m}`] ?? d?.[m];
    const ver = (m: string) => labels[`pod-security.kubernetes.io/${m}-version`] ?? "latest";
    return { enforce: pick("enforce"), warn: pick("warn"), audit: pick("audit"), version: { enforce: ver("enforce"), warn: ver("warn"), audit: ver("audit") } };
  }

  /** Validates Pod Security labels on a namespace and warns about existing pods that violate a new enforce level. */
  namespaceLabelWarnings(o: K8sObject, existing: K8sObject | undefined): string[] {
    const labels = o.metadata.labels ?? {};
    for (const m of ["enforce", "warn", "audit"]) {
      const key = `pod-security.kubernetes.io/${m}`;
      const v = labels[key];
      if (v !== undefined && !PSA_LEVELS.includes(v)) throw new ApiError(`The Namespace "${o.metadata.name}" is invalid: metadata.labels[${key}]: Invalid value: "${v}": must be one of privileged, baseline, restricted`);
      const ver = labels[`${key}-version`];
      if (ver !== undefined && !/^(latest|v1\.\d+)$/.test(ver)) throw new ApiError(`The Namespace "${o.metadata.name}" is invalid: metadata.labels[${key}-version]: Invalid value: "${ver}": must be "latest" or "v1.x"`);
    }
    const level = labels["pod-security.kubernetes.io/enforce"];
    const old = existing?.metadata.labels?.["pod-security.kubernetes.io/enforce"];
    if (!existing || !level || level === old) return [];
    const d = this.env.podSecurityDefaults?.();
    if (d?.exemptNamespaces.includes(o.metadata.name)) return [];
    const bad = this.list("Pod", o.metadata.name)
      .filter((p) => !(d && d.exemptRuntimeClasses.includes(String((p.spec as Spec | undefined)?.runtimeClassName ?? ""))))
      .map((p) => ({ name: p.metadata.name, v: this.podSecurityViolations((p.spec ?? {}) as Spec, level) }))
      .filter((x) => x.v.length);
    if (!bad.length) return [];
    const version = labels["pod-security.kubernetes.io/enforce-version"] ?? "latest";
    return [`Warning: existing pods in namespace "${o.metadata.name}" violate the new PodSecurity enforce level "${level}:${version}"`, ...bad.map((b) => `Warning: ${b.name}: ${b.v.map((x) => x.replace(/ \(.*\)$/, "")).join(", ")}`)];
  }

  /** Pod Security Admission. Returns violations for the namespace level (enforce/warn/audit). */
  podSecurityViolations(podSpec: Spec, level: string): string[] {
    const v: string[] = [];
    if (level !== "baseline" && level !== "restricted") return v;
    const containers = [...((podSpec.initContainers as Container[]) ?? []), ...((podSpec.containers as Container[]) ?? [])];
    const podSc = (podSpec.securityContext ?? {}) as Spec;
    if (podSpec.hostNetwork || podSpec.hostPID || podSpec.hostIPC) v.push("host namespaces (hostNetwork=true, hostPID=true or hostIPC=true)");
    const priv = containers.filter((c) => (c.securityContext as Spec | undefined)?.privileged === true).map((c) => c.name);
    if (priv.length) v.push(`privileged (container${priv.length > 1 ? "s" : ""} ${priv.map((n) => `"${n}"`).join(", ")} must not set securityContext.privileged=true)`);
    const hostPaths = ((podSpec.volumes as Spec[]) ?? []).filter((vol) => vol.hostPath).map((vol) => String(vol.name));
    if (hostPaths.length) v.push(`hostPath volumes (volume${hostPaths.length > 1 ? "s" : ""} ${hostPaths.map((n) => `"${n}"`).join(", ")})`);
    const baselineCaps = new Set(["AUDIT_WRITE", "CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID", "KILL", "MKNOD", "NET_BIND_SERVICE", "SETFCAP", "SETGID", "SETPCAP", "SETUID", "SYS_CHROOT"]);
    const badCaps = containers.flatMap((c) => (((c.securityContext as Spec | undefined)?.capabilities as Spec | undefined)?.add as string[] | undefined) ?? []).filter((cap) => !baselineCaps.has(cap));
    if (badCaps.length) v.push(`non-default capabilities (capabilities ${badCaps.map((c) => `"${c}"`).join(", ")} must not be added)`);
    const hostPorts = containers.flatMap((c) => (c.ports ?? []).filter((p) => (p as Spec).hostPort)).length;
    if (hostPorts) v.push("hostPort (containers must not set hostPort)");
    const aaUnconfined = [(podSc.appArmorProfile as Spec | undefined)?.type, ...containers.map((c) => ((c.securityContext as Spec | undefined)?.appArmorProfile as Spec | undefined)?.type)].includes("Unconfined");
    if (aaUnconfined) v.push('forbidden AppArmor profile (appArmorProfile.type must not be "Unconfined")');
    const unsafe = ((podSc.sysctls as { name?: string }[] | undefined) ?? []).map((x) => String(x.name ?? "")).filter((n) => !SAFE_POD_SYSCTLS.includes(n));
    if (unsafe.length) v.push(`forbidden sysctls (${unsafe.join(", ")})`);
    const scUnconfined = [(podSc.seccompProfile as Spec | undefined)?.type, ...containers.map((c) => ((c.securityContext as Spec | undefined)?.seccompProfile as Spec | undefined)?.type)].includes("Unconfined");
    if (scUnconfined && level === "baseline") v.push('seccompProfile (pod or container must not set securityContext.seccompProfile.type to "Unconfined")');
    if (level === "restricted") {
      const noEsc = containers.filter((c) => (c.securityContext as Spec | undefined)?.allowPrivilegeEscalation !== false).map((c) => c.name);
      if (noEsc.length) v.push(`allowPrivilegeEscalation != false (container${noEsc.length > 1 ? "s" : ""} ${noEsc.map((n) => `"${n}"`).join(", ")} must set securityContext.allowPrivilegeEscalation=false)`);
      const caps = (c: Container) => ((c.securityContext as Spec | undefined)?.capabilities ?? {}) as { add?: string[]; drop?: string[] };
      const capIssues = containers.flatMap((c) => [
        ...(!(caps(c).drop ?? []).includes("ALL") ? [`container "${c.name}" must set securityContext.capabilities.drop=["ALL"]`] : []),
        ...(caps(c).add ?? []).filter((x) => x.replace(/^CAP_/, "") !== "NET_BIND_SERVICE").map((x) => `container "${c.name}" must not include "${x}" in securityContext.capabilities.add`),
      ]);
      if (capIssues.length) v.push(`unrestricted capabilities (${capIssues.join("; ")})`);
      const nonRoot = containers.filter((c) => ((c.securityContext as Spec | undefined)?.runAsNonRoot ?? podSc.runAsNonRoot) !== true).map((c) => c.name);
      if (nonRoot.length) v.push(`runAsNonRoot != true (pod or container${nonRoot.length > 1 ? "s" : ""} ${nonRoot.map((n) => `"${n}"`).join(", ")} must set securityContext.runAsNonRoot=true)`);
      const rootUser = [...(podSc.runAsUser === 0 ? ["pod"] : []), ...containers.filter((c) => (c.securityContext as Spec | undefined)?.runAsUser === 0).map((c) => `container "${c.name}"`)];
      if (rootUser.length) v.push(`runAsUser=0 (${rootUser.join(", ")} must not set runAsUser=0)`);
      const seccompOk = (c: Container) => {
        const t = (((c.securityContext as Spec | undefined)?.seccompProfile as Spec | undefined)?.type ?? (podSc.seccompProfile as Spec | undefined)?.type) as string | undefined;
        return t === "RuntimeDefault" || t === "Localhost";
      };
      const noSeccomp = containers.filter((c) => !seccompOk(c)).map((c) => c.name);
      if (noSeccomp.length) v.push(`seccompProfile (pod or container${noSeccomp.length > 1 ? "s" : ""} ${noSeccomp.map((n) => `"${n}"`).join(", ")} must set securityContext.seccompProfile.type to "RuntimeDefault" or "Localhost")`);
    }
    return v;
  }

  /** The AlwaysPullImages admission plugin forces every new container to pull (and so authenticate). */
  private alwaysPullImages(spec: Spec): void {
    if (!(this.env.admissionPlugins?.() ?? []).includes("AlwaysPullImages")) return;
    for (const c of [...(((spec.initContainers as Container[] | undefined) ?? [])), ...(((spec.containers as Container[] | undefined) ?? []))]) (c as Spec).imagePullPolicy = "Always";
  }

  /** Whether the node already has an image, because a running container uses it. */
  private imageCached(image: string): boolean {
    return this.list("Pod", null).some((p) => (((p as Spec).status as Spec | undefined)?.containerStatuses as Spec[] | undefined)?.some((cs) => cs.image === image && cs.imageID && (cs.state as Spec | undefined)?.running));
  }

  private admitPod(pod: K8sObject, warnings: string[]): void {
    const ns = pod.metadata.namespace ?? "default";
    const spec = (pod.spec ?? {}) as Spec;
    const { enforce, warn, version } = this.podSecurityLevels(ns, spec.runtimeClassName as string | undefined);
    if (enforce) {
      const v = this.podSecurityViolations(spec, enforce);
      if (v.length) throw new ApiError(`pods "${pod.metadata.name}" is forbidden: violates PodSecurity "${enforce}:${version.enforce}": ${v.join(", ")}`, 403);
    }
    if (warn) {
      const v = this.podSecurityViolations(spec, warn);
      if (v.length) warnings.push(`Warning: would violate PodSecurity "${warn}:${version.warn}": ${v.join(", ")}`);
    }
    const rc = spec.runtimeClassName as string | undefined;
    if (rc && !this.get("RuntimeClass", rc)) throw new ApiError(`pods "${pod.metadata.name}" is forbidden: pod rejected: RuntimeClass "${rc}" not found`, 403);
    const denied = imagePolicyDenial(this, pod, this.env.imagePolicy?.());
    if (denied) throw new ApiError(denied, 403);
    const sa = (spec.serviceAccountName as string | undefined) ?? "default";
    if (sa !== "default" && !this.get("ServiceAccount", sa, ns)) throw new ApiError(`pods "${pod.metadata.name}" is forbidden: error looking up service account ${ns}/${sa}: serviceaccount "${sa}" not found`, 403);
  }

  apply(input: K8sObject, mode: "apply" | "create" | "replace" = "apply"): ApplyResult {
    const o = clone(input);
    this.validate(o);
    const info = kindInfo(o.kind)!;
    if (info.namespaced) o.metadata.namespace ??= "default";
    const warnings: string[] = [];
    const tmplMeta = o.kind === "Pod" ? o.metadata : ((o.spec as Spec | undefined)?.template as { metadata?: K8sObject["metadata"] } | undefined)?.metadata;
    const prefix = o.kind === "Pod" ? "metadata" : "spec.template.metadata";
    for (const key of Object.keys(tmplMeta?.annotations ?? {})) {
      if (key.startsWith("container.apparmor.security.beta.kubernetes.io/")) warnings.push(`Warning: ${prefix}.annotations[${key}]: deprecated since v1.30; use the "appArmorProfile" field instead`);
      if (key === "seccomp.security.alpha.kubernetes.io/pod" || key.startsWith("container.seccomp.security.alpha.kubernetes.io/")) warnings.push(`Warning: ${prefix}.annotations[${key}]: non-functional in v1.27+; use the "seccompProfile" field instead`);
    }
    const existing = this.get(o.kind, o.metadata.name, o.metadata.namespace);
    if (existing && mode === "create") throw new ApiError(`${info.plural}${info.apiVersion.includes("/") ? "." + info.apiVersion.split("/")[0] : ""} "${o.metadata.name}" already exists`, 409);
    if (!existing && mode === "replace") throw new ApiError(`${info.plural} "${o.metadata.name}" not found`, 404);
    // The API server ignores status on create: it belongs to the controllers and the kubelet.
    if (!existing && o.kind === "Pod") delete (o as Record<string, unknown>).status;
    if (o.kind === "Pod" && !existing && wantsSidecar(this, o.metadata.namespace!, o.metadata)) injectSidecar((o.spec ??= {}) as Spec);
    if (o.kind === "Pod" && !existing) applyLimitRanges(this, o.metadata.namespace!, (o.spec ??= {}) as Spec);
    if (o.kind === "Pod" && !existing) this.alwaysPullImages(o.spec as Spec);
    if (o.kind === "Pod") {
      if (existing && mode !== "replace") {
        const strip = (p: K8sObject) => {
          const s = clone((p.spec ?? {}) as Spec);
          s.containers = ((s.containers as Container[]) ?? []).filter((c) => c.name !== "istio-proxy");
          for (const c of (s.containers as Container[]) ?? []) delete c.image;
          delete s.nodeName;
          if ((s.serviceAccountName ?? "default") === "default") delete s.serviceAccountName;
          return s;
        };
        if (!deepEqual(strip(existing), strip(o))) {
          throw new ApiError(`The Pod "${o.metadata.name}" is invalid: spec: Forbidden: pod updates may not change fields other than \`spec.containers[*].image\`,\`spec.initContainers[*].image\`,\`spec.activeDeadlineSeconds\`,\`spec.tolerations\` (only additions to existing tolerations),\`spec.terminationGracePeriodSeconds\` (allow it to be set to 1 if it was previously negative)`);
        }
      }
      this.admitPod(o, warnings);
    }
    try {
      const policy = runAdmissionPolicies(this, o, existing, existing ? "UPDATE" : "CREATE");
      warnings.push(...policy.warnings);
      if (!existing && o.kind === "Pod") {
        checkLimitRanges(this, o);
        checkQuota(this, o);
      }
      if (!existing) checkCountQuota(this, o);
    } catch (e) {
      if (e instanceof AdmissionDenied) throw new ApiError(e.message, e.code);
      throw e;
    }
    if (o.kind === "Namespace") warnings.push(...this.namespaceLabelWarnings(o, existing));
    if (o.kind === "Deployment" || o.kind === "DaemonSet" || o.kind === "StatefulSet") {
      const ns = o.metadata.namespace!;
      const tmplSpec = ((o.spec as Spec).template as Spec).spec as Spec;
      const levels = this.podSecurityLevels(ns, tmplSpec.runtimeClassName as string | undefined);
      for (const lvl of ["enforce", "warn"] as const) {
        const level = levels[lvl];
        if (!level) continue;
        const v = this.podSecurityViolations(tmplSpec, level);
        if (v.length) warnings.push(`Warning: would violate PodSecurity "${level}:${levels.version[lvl]}": ${v.join(", ")}`);
      }
    }
    if (existing && (existing.kind === "Secret" || existing.kind === "ConfigMap") && (existing as Spec).immutable === true) {
      const next = clone(o);
      if (next.kind === "Secret") this.normalizeSecret(next);
      const bad = (field: string) => new ApiError(`The ${o.kind} "${o.metadata.name}" is invalid: ${field}: Forbidden: field is immutable when \`immutable\` is set`);
      if ((next as Spec).immutable !== true) throw bad("immutable");
      if (!deepEqual((next as Spec).data ?? {}, (existing as Spec).data ?? {}) || !deepEqual((next as Spec).binaryData ?? {}, (existing as Spec).binaryData ?? {})) throw bad("data");
    }
    if (existing) {
      const comparable = (x: K8sObject) => {
        const c = clone(x);
        delete c.metadata.uid;
        delete c.metadata.creationTimestamp;
        delete c.metadata.resourceVersion;
        delete (c as Record<string, unknown>).status;
        if (c.kind === "Secret") this.normalizeSecret(c);
        return c;
      };
      if (deepEqual(comparable(existing), comparable(o))) {
        // A replace is always a write, even with identical content: storage is re-encoded
        // with the current encryption provider (this is how Secrets get re-encrypted).
        if (mode === "replace" && existing.kind === "Secret") {
          (this.state.storage ??= {})[`Secret/${existing.metadata.namespace}/${existing.metadata.name}`] = this.env.encryptionProvider?.() ?? "identity";
          return { action: "replaced", object: existing, warnings };
        }
        return { action: "unchanged", object: existing, warnings };
      }
      o.metadata.uid = existing.metadata.uid;
      o.metadata.creationTimestamp = existing.metadata.creationTimestamp;
      if (o.kind === "Pod" && (existing as Record<string, unknown>).status) (o as Record<string, unknown>).status = (existing as Record<string, unknown>).status;
      this.normalize(o);
      this.state.objects = this.state.objects.map((x) => (x === existing ? o : x));
      this.reconcile();
      return { action: mode === "replace" ? "replaced" : "configured", object: o, warnings };
    }
    this.normalize(o);
    this.state.objects.push(o);
    if (o.kind === "Namespace") this.ensureDefaultSa(o.metadata.name);
    this.reconcile();
    return { action: "created", object: o, warnings };
  }

  delete(kind: string, name: string, namespace?: string): K8sObject {
    const info = kindInfo(kind)!;
    const o = this.get(kind, name, namespace);
    if (!o) throw new ApiError(`Error from server (NotFound): ${info.plural}${info.apiVersion.includes("/") ? "." + info.apiVersion.split("/")[0] : ""} "${name}" not found`, 404);
    if (kind === "Namespace" && ["default", "kube-system", "kube-public", "kube-node-lease"].includes(name)) throw new ApiError(`Error from server (Forbidden): namespaces "${name}" is forbidden: this namespace may not be deleted`, 403);
    this.state.objects = this.state.objects.filter((x) => x !== o);
    if (kind === "Namespace") this.state.objects = this.state.objects.filter((x) => x.metadata.namespace !== name);
    // Cascade owned pods
    if (["Deployment", "DaemonSet", "StatefulSet"].includes(kind)) {
      this.state.objects = this.state.objects.filter((x) => !(x.kind === "Pod" && x.metadata.namespace === namespace && x.metadata.ownerReferences?.some((r) => r.kind === kind && r.name === name)));
    }
    this.reconcile();
    return o;
  }

  /** Replace an object in-place (used by kubectl label/annotate/patch/edit). */
  update(o: K8sObject): ApplyResult {
    return this.apply(o, "apply");
  }

  // -------------------------------------------------------------------------
  // Controllers
  // -------------------------------------------------------------------------

  private ensureDefaultSa(ns: string) {
    if (!this.get("ServiceAccount", "default", ns)) {
      const sa: K8sObject = { apiVersion: "v1", kind: "ServiceAccount", metadata: { name: "default", namespace: ns } };
      this.normalize(sa);
      this.state.objects.push(sa);
    }
  }

  private allocateIp(onControlPlane: boolean): string {
    const n = this.state.nextIp++;
    return onControlPlane ? `10.244.0.${n % 250 + 2}` : `10.244.1.${n % 250 + 2}`;
  }

  /** Runtime state of a pod's containers (created on first use). */
  containerRuntime(pod: K8sObject): ContainerRuntime {
    const map = (this.state.containers ??= {});
    const uid = String(pod.metadata.uid ?? `${pod.metadata.namespace}/${pod.metadata.name}`);
    return (map[uid] ??= { seccompDefault: queryBool(this.env.kubeletConfig?.(), "seccompDefault"), files: {} });
  }

  /** Every container is recreated (node reboot): settings fixed at creation are picked up again. */
  restartContainers(): void {
    this.state.containers = {};
    for (const pod of this.list("Pod", null)) {
      const st = (pod as Record<string, unknown>).status as Spec | undefined;
      if (st?.reason === "SysctlForbidden") continue;
      this.containerRuntime(pod);
    }
    this.reconcile();
  }

  reconcile(): void {
    if (this.state.containers) {
      const live = new Set(this.list("Pod", null).map((p) => String(p.metadata.uid ?? `${p.metadata.namespace}/${p.metadata.name}`)));
      for (const uid of Object.keys(this.state.containers)) if (!live.has(uid)) delete this.state.containers[uid];
    }
    for (const ns of this.list("Namespace")) this.ensureDefaultSa(ns.metadata.name);
    for (const kind of ["Deployment", "DaemonSet", "StatefulSet"]) {
      for (const w of this.list(kind, null)) this.reconcileWorkload(w);
    }
    for (const pod of this.list("Pod", null)) this.reconcilePod(pod);
    for (const q of this.list("ResourceQuota", null)) {
      const hard = (((q.spec as Spec | undefined)?.hard ?? {}) as Record<string, string>);
      const used = quotaUsage(this, q);
      (q as Record<string, unknown>).status = { hard: { ...hard }, used: Object.fromEntries(Object.entries(used).map(([k, v]) => [k, formatQuantity(v, hard[k], k)])) };
    }
  }

  private reconcileWorkload(w: K8sObject) {
    const spec = w.spec as Spec;
    const tmpl = clone(spec.template as { metadata?: K8sObject["metadata"]; spec: Spec });
    const ns = w.metadata.namespace!;
    const hash = shortHash(JSON.stringify(tmpl), 10);
    const replicas = w.kind === "DaemonSet" ? (w.metadata.namespace === "kube-system" ? 2 : 1) : Number(spec.replicas ?? 1);
    const owned = this.state.objects.filter((p) => p.kind === "Pod" && p.metadata.namespace === ns && p.metadata.ownerReferences?.some((r) => r.kind === w.kind && r.name === w.metadata.name));
    const current = owned.filter((p) => p.metadata.labels?.["pod-template-hash"] === hash);
    const stale = owned.filter((p) => p.metadata.labels?.["pod-template-hash"] !== hash);
    // Pod Security enforce blocks pod creation by the ReplicaSet controller.
    const psa = this.podSecurityLevels(ns, tmpl.spec.runtimeClassName as string | undefined);
    const enforce = psa.enforce;
    const violations = enforce ? this.podSecurityViolations(tmpl.spec, enforce) : [];
    if (violations.length) {
      this.state.objects = this.state.objects.filter((p) => !stale.includes(p));
      if (!current.length) {
        const already = this.eventsFor(w).some((e) => e.reason === "FailedCreate");
        if (!already) this.event(w, "Warning", "FailedCreate", `Error creating: pods "${w.metadata.name}-${hash}-xxxxx" is forbidden: violates PodSecurity "${enforce}:${psa.version.enforce}": ${violations.join(", ")}`);
      }
      (w as Record<string, unknown>).status = { replicas: current.length, readyReplicas: current.length, availableReplicas: current.length };
      return;
    }
    this.state.objects = this.state.objects.filter((p) => !stale.includes(p));
    for (let i = current.length; i < replicas; i++) {
      const suffix = w.kind === "StatefulSet" ? String(i) : w.kind === "DaemonSet" ? shortHash(`${w.metadata.name}-${i}`, 5) : `${hash}-${shortHash(`${w.metadata.name}-${hash}-${i}`, 5)}`;
      const pod: K8sObject = {
        apiVersion: "v1",
        kind: "Pod",
        metadata: {
          name: `${w.metadata.name}-${suffix}`,
          namespace: ns,
          labels: { ...(tmpl.metadata?.labels ?? {}), "pod-template-hash": hash },
          annotations: { ...(tmpl.metadata?.annotations ?? {}) },
          ownerReferences: [{ kind: w.kind, name: w.metadata.name }],
        },
        spec: clone(tmpl.spec),
      };
      if (!Object.keys(pod.metadata.annotations ?? {}).length) delete pod.metadata.annotations;
      if (wantsSidecar(this, ns, pod.metadata)) injectSidecar(pod.spec as Spec);
      applyLimitRanges(this, ns, pod.spec as Spec);
      this.alwaysPullImages(pod.spec as Spec);
      try {
        const ipw = imagePolicyDenial(this, pod, this.env.imagePolicy?.());
        if (ipw) throw new AdmissionDenied(ipw);
        runAdmissionPolicies(this, pod, undefined, "CREATE", `system:serviceaccount:kube-system:${w.kind === "DaemonSet" ? "daemon-set" : w.kind === "StatefulSet" ? "statefulset" : "replicaset"}-controller`);
        checkLimitRanges(this, pod);
        checkQuota(this, pod);
      } catch (e) {
        if (!(e instanceof AdmissionDenied)) throw e;
        const message = `Error creating: ${e.message}`;
        if (!this.eventsFor(w).some((ev) => ev.reason === "FailedCreate" && ev.message === message)) this.event(w, "Warning", "FailedCreate", message);
        break;
      }
      if (w.kind === "DaemonSet") (pod.spec as Spec).nodeName = i === 0 ? "controlplane" : "node01";
      this.normalize(pod);
      this.state.objects.push(pod);
    }
    const extra = this.state.objects.filter((p) => p.kind === "Pod" && p.metadata.namespace === ns && p.metadata.ownerReferences?.some((r) => r.kind === w.kind && r.name === w.metadata.name));
    if (extra.length > replicas) {
      const remove = extra.slice(replicas);
      this.state.objects = this.state.objects.filter((p) => !remove.includes(p));
    }
    const ready = Math.min(replicas, extra.length);
    (w as Record<string, unknown>).status = { replicas: ready, readyReplicas: ready, availableReplicas: ready, updatedReplicas: ready, observedGeneration: 1 };
  }

  private reconcilePod(pod: K8sObject) {
    const spec = (pod.spec ?? {}) as Spec;
    const ns = pod.metadata.namespace!;
    const status = ((pod as Record<string, unknown>).status ?? {}) as Spec;
    const onCp = ns === "kube-system" || spec.nodeName === "controlplane";
    if (!spec.nodeName) spec.nodeName = onCp ? "controlplane" : "node01";
    if (spec.serviceAccountName === undefined) spec.serviceAccountName = "default";
    if (!status.podIP) status.podIP = spec.hostNetwork ? (spec.nodeName === "controlplane" ? NODE_IP : WORKER_IP) : this.allocateIp(onCp);
    status.hostIP = spec.nodeName === "controlplane" ? NODE_IP : WORKER_IP;
    status.startTime ??= pod.metadata.creationTimestamp;
    const problems: { reason: string; message: string; phase: string }[] = [];
    const podSc = (spec.securityContext ?? {}) as Spec;
    if (status.reason === "SysctlForbidden") return;
    const allowedUnsafe = ((this.env.kubeletConfig?.() as Spec | undefined)?.allowedUnsafeSysctls as string[] | undefined) ?? [];
    const forbidden = ((podSc.sysctls as { name?: string }[] | undefined) ?? []).map((x) => String(x.name ?? "")).find((n) => !SAFE_POD_SYSCTLS.includes(n) && !sysctlAllowed(n, allowedUnsafe));
    if (forbidden) {
      status.phase = "Failed";
      status.reason = "SysctlForbidden";
      status.message = `Pod was rejected: forbidden sysctl: "${forbidden}" not allowlisted`;
      status.containerStatuses = undefined;
      status.conditions = [{ type: "Ready", status: "False" }];
      (pod as Record<string, unknown>).status = status;
      this.event(pod, "Warning", "SysctlForbidden", `forbidden sysctl: "${forbidden}" not allowlisted`);
      return;
    }
    for (const c of (spec.containers as Container[]) ?? []) {
      const sc = (c.securityContext ?? {}) as Spec;
      // AppArmor (field and legacy annotation)
      const aaField = (sc.appArmorProfile ?? podSc.appArmorProfile) as { type?: string; localhostProfile?: string } | undefined;
      const aaAnn = pod.metadata.annotations?.[`container.apparmor.security.beta.kubernetes.io/${c.name}`];
      let aaProfile: string | undefined;
      if (aaField?.type === "Localhost") aaProfile = aaField.localhostProfile;
      else if (aaAnn?.startsWith("localhost/")) aaProfile = aaAnn.slice("localhost/".length);
      if (aaProfile && !this.env.apparmorLoaded(aaProfile)) {
        problems.push({ phase: "Pending", reason: "CreateContainerError", message: `failed to generate apparmor spec opts: apparmor profile not found ${aaProfile}` });
      }
      // Seccomp
      const sp = (sc.seccompProfile ?? podSc.seccompProfile) as { type?: string; localhostProfile?: string } | undefined;
      if (sp?.type === "Localhost") {
        const path = `/var/lib/kubelet/seccomp/${sp.localhostProfile ?? ""}`;
        if (!sp.localhostProfile || !this.env.fileExists(path)) {
          problems.push({ phase: "Pending", reason: "CreateContainerError", message: `failed to generate seccomp spec opts: cannot load seccomp profile "${path}": open ${path}: no such file or directory` });
        } else {
          const prof = parseSeccompProfile(this.env.readFile(path) ?? "");
          if (prof.error) problems.push({ phase: "Pending", reason: "CreateContainerError", message: `failed to generate seccomp spec opts: decoding seccomp profile failed: ${prof.error}` });
          else if (seccompAction(prof.profile!, "execve") !== "allow") {
            problems.push({ phase: "Running", reason: "CrashLoopBackOff", message: `failed to create containerd task: failed to create shim task: OCI runtime create failed: runc create failed: unable to start container process: error during container init: error starting container process: exec /docker-entrypoint.sh: operation not permitted: unknown` });
          }
        }
      }
      // runAsNonRoot is verified by the kubelet against the user the container will run as.
      if ((sc.runAsNonRoot ?? podSc.runAsNonRoot) === true) {
        const explicit = (sc.runAsUser ?? podSc.runAsUser) as number | undefined;
        const podRef = `pod: "${pod.metadata.name}_${ns}(${pod.metadata.uid ?? ""})", container: ${c.name}`;
        if (explicit === 0) problems.push({ phase: "Pending", reason: "CreateContainerConfigError", message: `Error: container's runAsUser breaks non-root policy (${podRef})` });
        else if (explicit === undefined) {
          const u = imageUser(c.image ?? "");
          if (u === "0" || u === "root") problems.push({ phase: "Pending", reason: "CreateContainerConfigError", message: `Error: container has runAsNonRoot and image will run as root (${podRef})` });
          else if (!/^\d+$/.test(u)) problems.push({ phase: "Pending", reason: "CreateContainerConfigError", message: `Error: container has runAsNonRoot and image has non-numeric user (${u}), cannot verify user is non-root (${podRef})` });
        }
      }
      const registry = imageRegistry(c.image ?? "");
      const want = PRIVATE_REGISTRIES[registry];
      const pullPolicy = String((c as Spec).imagePullPolicy ?? (/:latest$/.test(c.image ?? "") || !/[:@]/.test((c.image ?? "").split("/").pop() ?? "") ? "Always" : "IfNotPresent"));
      const alreadyRunning = ((status.containerStatuses as Spec[] | undefined) ?? []).some((cs) => cs.name === c.name && cs.image === c.image && (cs.state as Spec | undefined)?.running);
      if (want && c.image && !alreadyRunning && !(pullPolicy !== "Always" && this.imageCached(c.image))) {
        const sa = this.get("ServiceAccount", String(spec.serviceAccountName ?? "default"), ns) as Spec | undefined;
        const refs = [...((spec.imagePullSecrets as { name?: string }[] | undefined) ?? []), ...((sa?.imagePullSecrets as { name?: string }[] | undefined) ?? [])].map((r) => String(r.name ?? ""));
        let found = false;
        let valid = false;
        for (const name of refs) {
          const sec = this.get("Secret", name, ns) as Spec | undefined;
          const raw = (sec?.data as Record<string, string> | undefined)?.[".dockerconfigjson"];
          if (!sec || sec.type !== "kubernetes.io/dockerconfigjson" || !raw) continue;
          try {
            const auths = (JSON.parse(fromBase64(raw)).auths ?? {}) as Record<string, { username?: string; password?: string; auth?: string }>;
            const entry = Object.entries(auths).find(([k]) => k.replace(/^https?:\/\//, "").replace(/\/.*$/, "") === registry)?.[1];
            if (!entry) continue;
            found = true;
            const [u, ...p] = entry.auth ? fromBase64(entry.auth).split(":") : [entry.username ?? "", entry.password ?? ""];
            if (u === want.username && p.join(":") === want.password) valid = true;
          } catch {
            continue;
          }
        }
        if (!valid) {
          const why = found ? `failed to authorize: failed to fetch oauth token: unexpected status from GET request to https://${registry}/service/token: 401 Unauthorized` : "pull access denied, repository does not exist or may require authorization: authorization failed: no basic auth credentials";
          problems.push({ phase: "Pending", reason: "ImagePullBackOff", message: `Failed to pull image "${c.image}": failed to pull and unpack image "${c.image}": failed to resolve reference "${c.image}": ${why}` });
        }
      }
      if (c.image && c.image.includes("@sha256:") && !lookupImage(c.image)) {
        const digest = c.image.split("@")[1];
        problems.push({ phase: "Pending", reason: "ErrImagePull", message: `Failed to pull image "${c.image}": rpc error: code = NotFound desc = failed to pull and unpack image "${c.image}": failed to resolve reference "${c.image}": ${c.image}: not found${/^sha256:[0-9a-f]{64}$/.test(digest) ? "" : ` (invalid digest "${digest}")`}` });
      }
      if (!c.image || /:(does-not-exist|invalid)$/.test(c.image)) {
        problems.push({ phase: "Pending", reason: "ImagePullBackOff", message: `Back-off pulling image "${c.image}"` });
      }
      if (sc.readOnlyRootFilesystem === true && /nginx/.test(c.image ?? "")) {
        // nginx writes its cache and pid file at startup; those paths need a writable volume.
        const vols = (spec.volumes as Spec[]) ?? [];
        const mounts = ((c.volumeMounts as Spec[]) ?? []).filter((m) => m.readOnly !== true && vols.some((v) => v.name === m.name && (v.emptyDir || v.persistentVolumeClaim)));
        const writable = (path: string) => mounts.some((m) => path === m.mountPath || path.startsWith(String(m.mountPath).replace(/\/$/, "") + "/"));
        const need = /unprivileged/.test(c.image ?? "") ? [["/tmp/client_temp", 'nginx: [emerg] mkdir() "/tmp/client_temp" failed (30: Read-only file system)']] : [["/var/cache/nginx/client_temp", 'nginx: [emerg] mkdir() "/var/cache/nginx/client_temp" failed (30: Read-only file system)'], ["/var/run/nginx.pid", 'nginx: [emerg] open() "/var/run/nginx.pid" failed (30: Read-only file system)']];
        const missing = need.find(([path]) => !writable(path) && !(path === "/var/run/nginx.pid" && writable("/run/nginx.pid")));
        if (missing) problems.push({ phase: "Running", reason: "CrashLoopBackOff", message: missing[1] });
      }
    }
    const rc = spec.runtimeClassName as string | undefined;
    if (rc) {
      const rco = this.get("RuntimeClass", rc);
      const handler = (rco as Record<string, unknown> | undefined)?.handler as string | undefined;
      const toml = this.env.containerdConfig?.() ?? this.env.readFile("/etc/containerd/config.toml") ?? "";
      if (rco && handler && !toml.includes(`runtimes.${handler}]`)) {
        problems.push({ phase: "Pending", reason: "ContainerCreating", message: `Failed to create pod sandbox: rpc error: code = Unknown desc = failed to get sandbox runtime: no runtime for "${handler}" is configured` });
      }
    }
    const p = problems[0];
    if (!p) this.containerRuntime(pod);
    const containers = ((spec.containers as Container[]) ?? []).map((c) => ({
      name: c.name,
      image: c.image,
      ready: !p,
      restartCount: p?.reason === "CrashLoopBackOff" ? 4 : 0,
      state: p ? { waiting: { reason: p.reason, message: p.message } } : { running: { startedAt: pod.metadata.creationTimestamp } },
      containerID: `containerd://${shortHash(pod.metadata.name + c.name, 12)}${shortHash(c.name, 12)}`,
      ...(p ? {} : { imageID: imageRepoDigest(c.image ?? "") ?? `${String(c.image).split("@")[0]}@sha256:${sha256(`image:${c.image}`)}` }),
    }));
    const prev = status.phase as string | undefined;
    status.phase = p ? p.phase : "Running";
    status.containerStatuses = containers;
    status.conditions = [{ type: "Ready", status: p ? "False" : "True" }];
    (pod as Record<string, unknown>).status = status;
    if (p && prev !== status.phase) this.event(pod, "Warning", p.reason === "ContainerCreating" ? "FailedCreatePodSandBox" : "Failed", p.message);
    if (!p && !this.eventsFor(pod).length) {
      this.event(pod, "Normal", "Scheduled", `Successfully assigned ${ns}/${pod.metadata.name} to ${spec.nodeName}`);
      this.event(pod, "Normal", "Started", `Started container ${((spec.containers as Container[]) ?? [])[0]?.name ?? ""}`);
    }
  }

  /** Pods with labels matching a selector in a namespace. */
  podsMatching(ns: string, selector: LabelSelector | Record<string, string> | undefined): K8sObject[] {
    const sel: LabelSelector | undefined = selector && ("matchLabels" in selector || "matchExpressions" in selector) ? (selector as LabelSelector) : selector ? { matchLabels: selector as Record<string, string> } : undefined;
    return this.list("Pod", ns).filter((p) => matchesSelector(p.metadata.labels, sel));
  }

  knownKinds(): string[] {
    return KINDS.map((k) => k.kind);
  }
}
