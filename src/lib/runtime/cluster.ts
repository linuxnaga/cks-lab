/**
 * In-memory Kubernetes API: object store, validation, admission (Pod Security,
 * RuntimeClass) and lightweight controllers (Deployments, DaemonSets, ServiceAccounts).
 */
import YAML from "yaml";
import { type K8sObject, KINDS, allKinds, setCustomKinds, clone, deepEqual, kindInfo, matchesSelector, shortHash, isValidCidr, type LabelSelector } from "./k8s";
import { NODE_IP, WORKER_IP } from "./control-plane";
import { sha256, toBase64 } from "./crypto";
import { SAFE_POD_SYSCTLS, sysctlAllowed } from "./host";
import { parseSeccompProfile, seccompAction } from "./seccomp";
import { imageRegistry, imageRepoDigest, imageUser, lookupImage, PRIVATE_REGISTRIES } from "./images";
import { fromBase64 } from "./crypto";
import { injectSidecar, meshInstalled, wantsSidecar, validateAuthorizationPolicy } from "./mesh";
import { AdmissionDenied, parseQuantity, applyLimitRanges, checkCountQuota, checkLimitRanges, checkQuota, formatQuantity, quotaUsage, runAdmissionPolicies, validateBinding, validatePolicy } from "./admission";
import { evictNoExecute, matchesNodeSelection, nodeTaints, schedulePod, tolerates, type Toleration } from "./scheduler";
import { admitClaim, checkStorageClassUpdate, deleteClaim, reconcileStorage, StorageError, validateStorageClass, validateVolume } from "./storage";
import { ControllerError, defaultJob, jobLabels, reconcileCronJob, reconcileEndpoints, reconcileHpa, reconcileJob, recordRevision, type Revision, validateCronJob, validateHpa, validateJob } from "./controllers";
import { containerOutcome, envReferenceProblem, initState, isSidecar, runProbe, scriptOutput, undefinedMount, volumeProblem } from "./lifecycle";
import { workloadUtilization } from "./metrics";
import { reconcileGateways } from "./gateway";
import { aggregatedRules } from "./rbac";
import { admitCustomResource, CrdError, crdKindInfo, validateCrd } from "./crd";
import { LOCAL_REGISTRY, registryHas, registryImage } from "./commands/containers";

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
  /** The API server's --service-node-port-range. */
  nodePortRange?(): [number, number];
  /** containerd configuration as the running containerd loaded it. */
  containerdConfig?(): string;
  /** Whether the kube-scheduler static pod is running (pods stay Pending otherwise). */
  schedulerRunning?(): boolean;
  /** Whether kube-controller-manager is running (no controller acts otherwise). */
  controllerManagerRunning?(): boolean;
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
  /** Deployment rollout history by namespace/name (the ReplicaSets a real cluster keeps). */
  revisions?: Record<string, Revision[]>;
}

export interface ContainerRuntime {
  /** kubelet seccompDefault at the time the containers were created. */
  seccompDefault: boolean;
  files: Record<string, string>;
  /** ConfigMap/Secret data referenced by env and envFrom, as it was when the containers started (keyed "ConfigMap/name"). */
  envSources?: Record<string, Record<string, string>>;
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

/** Containers may only mount volumes their pod defines. */
function validateMounts(spec: Record<string, unknown>, path: string, invalid: (field: string, msg: string) => Error): void {
  const bad = undefinedMount(spec);
  if (!bad) return;
  const lists: [string, { name?: string; volumeMounts?: { name?: string }[] }[]][] = [["initContainers", (spec.initContainers as never[]) ?? []], ["containers", (spec.containers as never[]) ?? []]];
  for (const [list, cs] of lists) {
    const ci = cs.findIndex((c) => c.name === bad.container);
    if (ci < 0) continue;
    const mi = (cs[ci].volumeMounts ?? []).findIndex((m) => m.name === bad.volume);
    throw invalid(`${path}.${list}[${ci}].volumeMounts[${mi}].name`, `Not found: "${bad.volume}"`);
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
    this.syncCustomKinds();
  }

  /** Registers the kinds this cluster's CRDs define (kind lookups are global, so call this before using a cluster). */
  syncCustomKinds(): void {
    setCustomKinds(this.state.objects.filter((o) => o.kind === "CustomResourceDefinition").map(crdKindInfo).filter((k): k is NonNullable<typeof k> => !!k));
  }

  /** The CRD that defines a custom kind, if `kind` is one. */
  crdFor(kind: string): K8sObject | undefined {
    return this.state.objects.find((o) => o.kind === "CustomResourceDefinition" && ((o.spec as Spec | undefined)?.names as Spec | undefined)?.kind === kind);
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

  event(o: K8sObject, type: ClusterEvent["type"], reason: string, message: string) {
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
      if ((o as Spec).spec !== undefined) (o.metadata as Spec).generation ??= 1;
      if (o.kind === "Pod") this.admitPriority(o);
      const existing = this.get(o.kind, o.metadata.name, o.metadata.namespace);
      if (existing) this.state.objects = this.state.objects.filter((x) => x !== existing);
      if (o.kind === "Service") this.allocateServicePorts(o, existing);
      // Seeding a Deployment twice leaves a rollout history, as two applies would.
      if (o.kind === "Deployment") recordRevision(this, o, existing);
      this.state.objects.push(o);
    }
    this.reconcile();
  }

  normalize(o: K8sObject): void {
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
    if (o.apiVersion !== info.apiVersion && !(info.altVersions ?? []).includes(o.apiVersion)) {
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
        validateMounts(spec, "spec", invalid);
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
        const vct = o.kind === "StatefulSet" ? (((spec.volumeClaimTemplates as Spec[] | undefined) ?? []).map((t) => ({ name: String(((t.metadata as Spec | undefined)?.name) ?? ""), persistentVolumeClaim: { claimName: "" } }))) : [];
        validateMounts(vct.length ? { ...tmpl.spec, volumes: [...(((tmpl.spec.volumes as Spec[] | undefined) ?? [])), ...vct] } : tmpl.spec, "spec.template.spec", invalid);
        if (o.kind === "Deployment") {
          const strat = (spec.strategy ?? {}) as Spec;
          if (strat.type !== undefined && !["RollingUpdate", "Recreate"].includes(String(strat.type))) throw invalid("spec.strategy.type", `Unsupported value: "${strat.type}": supported values: "Recreate", "RollingUpdate"`);
          const ru = (strat.rollingUpdate ?? {}) as Spec;
          if (strat.type === "Recreate" && strat.rollingUpdate) throw invalid("spec.strategy.rollingUpdate", "Forbidden: may not be specified when strategy `type` is 'Recreate'");
          const zero = (v: unknown) => v === 0 || v === "0%" || v === "0";
          if (ru.maxSurge !== undefined && ru.maxUnavailable !== undefined && zero(ru.maxSurge) && zero(ru.maxUnavailable)) throw invalid("spec.strategy.rollingUpdate.maxUnavailable", "Invalid value: intstr.IntOrString{Type:0, IntVal:0, StrVal:\"\"}: may not be 0 when `maxSurge` is 0");
        }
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
          const [lo, hi] = this.nodePortRange();
          if (p.nodePort !== undefined && (Number(p.nodePort) < lo || Number(p.nodePort) > hi)) throw invalid(`spec.ports[${i}].nodePort`, `Invalid value: ${p.nodePort}: provided port is not in the valid range. The range of valid ports is ${lo}-${hi}`);
          if (p.port === undefined) throw invalid(`spec.ports[${i}].port`, "Required value");
          if (!["ClusterIP", "NodePort", "LoadBalancer", "ExternalName"].includes(type)) throw invalid("spec.type", `Unsupported value: "${type}": supported values: "ClusterIP", "ExternalName", "LoadBalancer", "NodePort"`);
          if (p.nodePort !== undefined) {
            const taken = this.list("Service", null).find((s) => !(s.metadata.name === o.metadata.name && s.metadata.namespace === o.metadata.namespace) && (((s.spec as Spec | undefined)?.ports as Spec[] | undefined) ?? []).some((x) => Number(x.nodePort) === Number(p.nodePort)));
            if (taken) throw invalid(`spec.ports[${i}].nodePort`, `Invalid value: ${p.nodePort}: provided port is already allocated`);
          }
        });
        break;
      }
      case "RuntimeClass": {
        if (!(o as Record<string, unknown>).handler) throw invalid("handler", "Required value");
        break;
      }
      case "Job":
      case "CronJob":
      case "HorizontalPodAutoscaler":
      case "PersistentVolume":
      case "StorageClass":
        try {
          if (o.kind === "Job") validateJob(o, this.get("Job", o.metadata.name, o.metadata.namespace ?? "default"));
          else if (o.kind === "CronJob") validateCronJob(o);
          else if (o.kind === "HorizontalPodAutoscaler") validateHpa(o);
          else if (o.kind === "PersistentVolume") validateVolume(o);
          else validateStorageClass(o);
        } catch (e) {
          if (e instanceof ControllerError || e instanceof StorageError) throw new ApiError(e.message, e.code);
          throw e;
        }
        break;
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
    this.syncCustomKinds();
    const o = clone(input);
    this.validate(o);
    const info = kindInfo(o.kind)!;
    if (info.namespaced) o.metadata.namespace ??= "default";
    const warnings: string[] = [];
    const crd = this.crdFor(o.kind);
    if (crd) {
      try {
        warnings.push(...admitCustomResource(o, crd));
      } catch (e) {
        if (e instanceof CrdError) throw new ApiError(e.message, e.code);
        throw e;
      }
    }
    if (o.kind === "CustomResourceDefinition") {
      try {
        validateCrd(o);
      } catch (e) {
        if (e instanceof CrdError) throw new ApiError(e.message, e.code);
        throw e;
      }
      const names = ((o.spec as Spec).names ?? {}) as Spec;
      (o as Spec).status = { acceptedNames: { kind: names.kind, plural: names.plural, singular: names.singular ?? String(names.kind).toLowerCase(), ...(names.shortNames ? { shortNames: names.shortNames } : {}) }, conditions: [{ type: "NamesAccepted", status: "True", reason: "NoConflicts", message: "no conflicts found" }, { type: "Established", status: "True", reason: "InitialNamesAccepted", message: "the initial names have been accepted" }], storedVersions: (((o.spec as Spec).versions as Spec[]) ?? []).filter((v) => v.storage).map((v) => v.name) };
    }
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
    if (o.kind === "Pod" && !existing) {
      const denied = this.admitPriority(o);
      if (denied) throw new ApiError(denied, 403);
    }
    if (o.kind === "Pod") {
      if (existing && mode !== "replace") {
        const strip = (p: K8sObject) => {
          const s = clone((p.spec ?? {}) as Spec);
          s.containers = ((s.containers as Container[]) ?? []).filter((c) => c.name !== "istio-proxy");
          for (const c of (s.containers as Container[]) ?? []) delete c.image;
          delete s.nodeName;
          delete s.priority;
          delete s.preemptionPolicy;
          if ((s.serviceAccountName ?? "default") === "default") delete s.serviceAccountName;
          return s;
        };
        if (!deepEqual(strip(existing), strip(o))) {
          throw new ApiError(`The Pod "${o.metadata.name}" is invalid: spec: Forbidden: pod updates may not change fields other than \`spec.containers[*].image\`,\`spec.initContainers[*].image\`,\`spec.activeDeadlineSeconds\`,\`spec.tolerations\` (only additions to existing tolerations),\`spec.terminationGracePeriodSeconds\` (allow it to be set to 1 if it was previously negative)`);
        }
      }
      if (existing) {
        const es = (existing.spec ?? {}) as Spec;
        const os = (o.spec ??= {}) as Spec;
        for (const k of ["priority", "preemptionPolicy", "priorityClassName"]) if (os[k] === undefined && es[k] !== undefined) os[k] = es[k];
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
    this.admitServerFields(o, existing);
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
      const gen = Number((existing.metadata as Spec).generation ?? 1);
      (o.metadata as Spec).generation = deepEqual((existing as Spec).spec ?? null, (o as Spec).spec ?? null) ? gen : gen + 1;
      if (o.kind === "Pod" && (existing as Record<string, unknown>).status) (o as Record<string, unknown>).status = (existing as Record<string, unknown>).status;
      this.normalize(o);
      this.state.objects = this.state.objects.map((x) => (x === existing ? o : x));
      this.reconcile();
      return { action: mode === "replace" ? "replaced" : "configured", object: o, warnings };
    }
    this.normalize(o);
    if ((o as Spec).spec !== undefined) (o.metadata as Spec).generation = 1;
    if (o.kind === "Job") this.labelJob(o);
    this.state.objects.push(o);
    if (o.kind === "Namespace") this.ensureDefaultSa(o.metadata.name);
    this.reconcile();
    return { action: "created", object: o, warnings };
  }

  /** The Priority admission plugin: resolves priorityClassName (or the global default) into spec.priority. */
  private admitPriority(o: K8sObject): string | undefined {
    const spec = ((o.spec ??= {}) as Spec);
    const name = spec.priorityClassName as string | undefined;
    const builtin: Record<string, number> = { "system-cluster-critical": 2000000000, "system-node-critical": 2000001000 };
    if (name) {
      const pc = this.get("PriorityClass", name) as Spec | undefined;
      if (!pc && builtin[name] === undefined) return `pods "${o.metadata.name}" is forbidden: no PriorityClass with name ${name} was found`;
      spec.priority = pc ? Number(pc.value ?? 0) : builtin[name];
      if (pc?.preemptionPolicy) spec.preemptionPolicy = pc.preemptionPolicy;
      return undefined;
    }
    const def = this.list("PriorityClass").find((p) => (p as Spec).globalDefault === true) as Spec | undefined;
    if (def) {
      spec.priorityClassName = (def as unknown as K8sObject).metadata.name;
      spec.priority = Number(def.value ?? 0);
    } else spec.priority = 0;
    return undefined;
  }

  /**
   * Fields the API server and controllers own: defaults, bindings, revisions and status survive
   * a re-applied manifest that does not mention them.
   */
  private admitServerFields(o: K8sObject, existing: K8sObject | undefined): void {
    try {
      if (o.kind === "PersistentVolumeClaim") admitClaim(this, o, existing);
      if (o.kind === "StorageClass" && existing) checkStorageClassUpdate(o, existing);
    } catch (e) {
      if (e instanceof StorageError) throw new ApiError(e.message, e.code);
      throw e;
    }
    if (o.kind === "Job" && !existing) defaultJob(o);
    if (o.kind === "Service") this.allocateServicePorts(o, existing);
    if (!existing) {
      if (o.kind === "Deployment") recordRevision(this, o, undefined);
      return;
    }
    const st = (existing as Spec).status;
    if (st !== undefined && (o as Spec).status === undefined) (o as Spec).status = clone(st);
    if (o.kind === "PersistentVolume" && !this.fullUpdate && !(o.spec as Spec | undefined)?.claimRef && (existing.spec as Spec | undefined)?.claimRef) ((o.spec ??= {}) as Spec).claimRef = clone((existing.spec as Spec).claimRef);
    if (o.kind === "Job") {
      const spec = ((o.spec ??= {}) as Spec);
      const old = existing.spec as Spec;
      spec.selector ??= clone(old.selector);
      const tm = ((((spec.template ??= {}) as Spec).metadata ??= {}) as Spec);
      tm.labels = { ...((((old.template as Spec | undefined)?.metadata as Spec | undefined)?.labels as Record<string, string> | undefined) ?? {}), ...((tm.labels as Record<string, string> | undefined) ?? {}) };
      for (const k of ["parallelism", "backoffLimit", "completionMode", "suspend", "completions"]) if (spec[k] === undefined && old[k] !== undefined) spec[k] = old[k];
    }
    if (o.kind === "Deployment") {
      const rev = existing.metadata.annotations?.["deployment.kubernetes.io/revision"];
      if (rev && !o.metadata.annotations?.["deployment.kubernetes.io/revision"]) o.metadata.annotations = { ...(o.metadata.annotations ?? {}), "deployment.kubernetes.io/revision": rev };
      recordRevision(this, o, existing);
    }
  }

  /** ClusterIP and NodePort allocation (kept across updates, released when the type changes back). */
  private nodePortRange(): [number, number] {
    const m = (this.env.nodePortRange?.() ?? [30000, 32767]) as [number, number];
    return m[0] > 0 && m[1] >= m[0] ? m : [30000, 32767];
  }

  private allocateServicePorts(o: K8sObject, existing: K8sObject | undefined): void {
    const spec = ((o.spec ??= {}) as Spec);
    const old = (existing?.spec ?? {}) as Spec;
    spec.type ??= "ClusterIP";
    const type = spec.type as string;
    if (type !== "ExternalName" && spec.clusterIP === undefined) {
      if (old.clusterIP) spec.clusterIP = old.clusterIP;
      else {
        const h = parseInt(shortHash(`${o.metadata.namespace}/${o.metadata.name}`, 4), 36);
        spec.clusterIP = `10.${96 + (h % 4)}.${(h >> 3) % 250}.${(h % 240) + 10}`;
      }
    }
    if (type !== "NodePort" && type !== "LoadBalancer") return;
    const used = new Set(this.list("Service", null).filter((s) => s !== existing).flatMap((s) => (((s.spec as Spec | undefined)?.ports as Spec[] | undefined) ?? []).map((x) => Number(x.nodePort)).filter(Boolean)));
    ((spec.ports as Spec[]) ?? []).forEach((p, i) => {
      if (p.nodePort !== undefined) return;
      const prev = ((old.ports as Spec[] | undefined) ?? []).find((x) => x.port === p.port && x.nodePort)?.nodePort ?? ((old.ports as Spec[] | undefined) ?? [])[i]?.nodePort;
      if (prev && !used.has(Number(prev))) {
        p.nodePort = prev;
      } else {
        const [lo, hi] = this.nodePortRange();
        let n = lo + (parseInt(shortHash(`${o.metadata.namespace}/${o.metadata.name}/${i}`, 4), 36) % (hi - lo + 1));
        while (used.has(n)) n = n >= hi ? lo : n + 1;
        p.nodePort = n;
      }
      used.add(Number(p.nodePort));
    });
  }

  /** The Job controller's selector and pod template labels (they carry the Job's uid). */
  private labelJob(job: K8sObject): void {
    const spec = job.spec as Spec;
    const labels = jobLabels(job);
    spec.selector ??= { matchLabels: { "batch.kubernetes.io/controller-uid": labels["batch.kubernetes.io/controller-uid"] } };
    const tm = ((((spec.template ??= {}) as Spec).metadata ??= {}) as Spec);
    tm.labels = { ...((tm.labels as Record<string, string> | undefined) ?? {}), ...labels };
  }

  delete(kind: string, name: string, namespace?: string): K8sObject {
    this.syncCustomKinds();
    const info = kindInfo(kind)!;
    const o = this.get(kind, name, namespace);
    if (!o) throw new ApiError(`Error from server (NotFound): ${info.plural}${info.apiVersion.includes("/") ? "." + info.apiVersion.split("/")[0] : ""} "${name}" not found`, 404);
    if (kind === "Namespace" && ["default", "kube-system", "kube-public", "kube-node-lease"].includes(name)) throw new ApiError(`Error from server (Forbidden): namespaces "${name}" is forbidden: this namespace may not be deleted`, 403);
    if (kind === "PersistentVolumeClaim") {
      deleteClaim(this, o);
      this.reconcile();
      return o;
    }
    this.state.objects = this.state.objects.filter((x) => x !== o);
    if (kind === "Namespace") this.state.objects = this.state.objects.filter((x) => x.metadata.namespace !== name);
    if (kind === "CustomResourceDefinition") {
      // Deleting a CRD deletes every custom resource of its kind.
      const k = String(((o.spec as Spec | undefined)?.names as Spec | undefined)?.kind ?? "");
      this.state.objects = this.state.objects.filter((x) => x.kind !== k);
      this.syncCustomKinds();
    }
    if (kind === "Deployment") delete this.state.revisions?.[`${namespace ?? "default"}/${name}`];
    if (kind === "CronJob") {
      const jobs = this.state.objects.filter((x) => x.kind === "Job" && x.metadata.namespace === namespace && x.metadata.ownerReferences?.some((r) => r.kind === "CronJob" && r.name === name)).map((j) => j.metadata.name);
      this.state.objects = this.state.objects.filter((x) => !(x.kind === "Job" && jobs.includes(x.metadata.name) && x.metadata.namespace === namespace) && !(x.kind === "Pod" && x.metadata.namespace === namespace && x.metadata.ownerReferences?.some((r) => r.kind === "Job" && jobs.includes(r.name))));
    }
    // Cascade owned pods
    if (["Deployment", "DaemonSet", "StatefulSet", "Job"].includes(kind)) {
      this.state.objects = this.state.objects.filter((x) => !(x.kind === "Pod" && x.metadata.namespace === namespace && x.metadata.ownerReferences?.some((r) => r.kind === kind && r.name === name)));
    }
    this.reconcile();
    return o;
  }

  /** Replace an object in-place (used by kubectl label/annotate/patch/edit). */
  /** A full-object write (patch, edit): fields the client removed are removed, unlike a re-applied manifest. */
  update(o: K8sObject): ApplyResult {
    this.fullUpdate = true;
    try {
      return this.apply(o, "apply");
    } finally {
      this.fullUpdate = false;
    }
  }

  private fullUpdate = false;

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
    return (map[uid] ??= { seccompDefault: queryBool(this.env.kubeletConfig?.(), "seccompDefault"), files: {}, envSources: this.envSources(pod) });
  }

  /** Environment variables are resolved once, when a container starts: later ConfigMap/Secret edits need a new pod. */
  private envSources(pod: K8sObject): Record<string, Record<string, string>> {
    const out: Record<string, Record<string, string>> = {};
    const spec = (pod.spec ?? {}) as Spec;
    const add = (kind: "ConfigMap" | "Secret", name: unknown) => {
      const o = this.get(kind, String(name), pod.metadata.namespace) as Spec | undefined;
      if (o) out[`${kind}/${String(name)}`] = { ...((o.data as Record<string, string> | undefined) ?? {}) };
    };
    for (const c of [...((spec.initContainers as Spec[]) ?? []), ...((spec.containers as Spec[]) ?? [])]) {
      for (const f of (c.envFrom as Spec[]) ?? []) {
        if (f.configMapRef) add("ConfigMap", (f.configMapRef as Spec).name);
        if (f.secretRef) add("Secret", (f.secretRef as Spec).name);
      }
      for (const e of (c.env as Spec[]) ?? []) {
        const vf = e.valueFrom as Spec | undefined;
        if (vf?.configMapKeyRef) add("ConfigMap", (vf.configMapKeyRef as Spec).name);
        if (vf?.secretKeyRef) add("Secret", (vf.secretKeyRef as Spec).name);
      }
    }
    return out;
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

  /** Set per reconcile: whether kube-scheduler and kube-controller-manager are running. */
  private schedulerUp = true;
  private controllersUp = true;

  reconcile(): void {
    this.syncCustomKinds();
    this.schedulerUp = this.env.schedulerRunning?.() ?? true;
    this.controllersUp = this.env.controllerManagerRunning?.() ?? true;
    if (this.state.containers) {
      const live = new Set(this.list("Pod", null).map((p) => String(p.metadata.uid ?? `${p.metadata.namespace}/${p.metadata.name}`)));
      for (const uid of Object.keys(this.state.containers)) if (!live.has(uid)) delete this.state.containers[uid];
    }
    for (const ns of this.list("Namespace")) this.ensureDefaultSa(ns.metadata.name);
    if (this.controllersUp) {
      reconcileStorage(this);
      for (const cj of this.list("CronJob", null)) reconcileCronJob(this, cj);
    }
    for (const job of this.list("Job", null)) reconcileJob(this, job, this.controllersUp);
    if (this.controllersUp) evictNoExecute(this);
    // Rolling updates progress as new pods become ready: iterate until the workloads settle.
    for (let pass = 0; pass < 12; pass++) {
      let changed = false;
      for (const kind of ["Deployment", "DaemonSet", "StatefulSet"]) {
        for (const w of this.list(kind, null)) if (this.reconcileWorkload(w)) changed = true;
      }
      for (const pod of this.list("Pod", null)) this.reconcilePod(pod);
      if (!changed) break;
    }
    for (const pod of this.list("Pod", null)) ((((pod as Spec).status ??= {}) as Spec).qosClass = qosClass((pod.spec ?? {}) as Spec));
    if (this.controllersUp) {
      for (const hpa of this.list("HorizontalPodAutoscaler", null)) reconcileHpa(this, hpa, (t, r) => workloadUtilization(this, t, r));
      reconcileEndpoints(this);
    }
    reconcileGateways(this);
    for (const cr of this.list("ClusterRole")) if ((cr as Spec).aggregationRule) (cr as Spec).rules = aggregatedRules(this, cr);
    for (const q of this.list("ResourceQuota", null)) {
      const hard = (((q.spec as Spec | undefined)?.hard ?? {}) as Record<string, string>);
      const used = quotaUsage(this, q);
      (q as Record<string, unknown>).status = { hard: { ...hard }, used: Object.fromEntries(Object.entries(used).map(([k, v]) => [k, formatQuantity(v, hard[k], k)])) };
    }
  }

  /** Runs the scheduler and kubelet for one pod (used by controllers right after creating it). */
  reconcilePodStatus(pod: K8sObject): void {
    this.reconcilePod(pod);
  }

  /** Returns true when it created or removed pods. */
  private reconcileWorkload(w: K8sObject): boolean {
    const spec = w.spec as Spec;
    const tmpl = clone(spec.template as { metadata?: K8sObject["metadata"]; spec: Spec });
    const ns = w.metadata.namespace!;
    const hash = shortHash(JSON.stringify(tmpl), 10);
    // A DaemonSet runs one pod on every node whose taints it tolerates and whose labels match its node selection.
    const dsNodes = w.kind === "DaemonSet" ? this.daemonSetNodes(tmpl.spec) : [];
    const replicas = w.kind === "DaemonSet" ? dsNodes.length : Number(spec.replicas ?? 1);
    const ownedAll = this.state.objects.filter((p) => p.kind === "Pod" && p.metadata.namespace === ns && p.metadata.ownerReferences?.some((r) => r.kind === w.kind && r.name === w.metadata.name));
    // A pod relabelled out of the selector is orphaned (released, not deleted), and a replacement is created.
    const selector = spec.selector as LabelSelector | undefined;
    const owned = selector ? ownedAll.filter((p) => {
      if (matchesSelector(p.metadata.labels ?? {}, selector)) return true;
      p.metadata.ownerReferences = p.metadata.ownerReferences?.filter((r) => !(r.kind === w.kind && r.name === w.metadata.name));
      if (!p.metadata.ownerReferences?.length) delete p.metadata.ownerReferences;
      return false;
    }) : ownedAll;
    const current = owned.filter((p) => p.metadata.labels?.["pod-template-hash"] === hash);
    let stale = owned.filter((p) => p.metadata.labels?.["pod-template-hash"] !== hash);
    const sig = () => this.state.objects.filter((p) => p.kind === "Pod" && p.metadata.namespace === ns && p.metadata.ownerReferences?.some((r) => r.kind === w.kind && r.name === w.metadata.name)).map((p) => p.metadata.name).sort().join(",");
    const before = sig();
    let holdOld = false;
    const isReady = (p: K8sObject) => ((((p as Spec).status as Spec | undefined)?.conditions as Spec[] | undefined) ?? []).some((c) => c.type === "Ready" && c.status === "True");
    const setStatus = () => {
      const pods = this.state.objects.filter((p) => p.kind === "Pod" && p.metadata.namespace === ns && p.metadata.ownerReferences?.some((r) => r.kind === w.kind && r.name === w.metadata.name));
      const updated = pods.filter((p) => p.metadata.labels?.["pod-template-hash"] === hash);
      const ready = pods.filter(isReady).length;
      const stuck = updated.some((p) => /ImagePull|ErrImage|CrashLoopBackOff|CreateContainer/.test(JSON.stringify((((p as Spec).status as Spec | undefined)?.containerStatuses) ?? "")));
      (w as Record<string, unknown>).status = {
        observedGeneration: 1,
        replicas: pods.length,
        updatedReplicas: updated.length,
        readyReplicas: ready,
        availableReplicas: ready,
        ...(replicas - ready > 0 ? { unavailableReplicas: replicas - ready } : {}),
        conditions: [
          { type: "Available", status: ready >= replicas - this.maxUnavailable(w, replicas) ? "True" : "False", reason: ready >= replicas - this.maxUnavailable(w, replicas) ? "MinimumReplicasAvailable" : "MinimumReplicasUnavailable" },
          stuck ? { type: "Progressing", status: "False", reason: "ProgressDeadlineExceeded", message: `ReplicaSet "${w.metadata.name}-${hash}" has timed out progressing.` } : { type: "Progressing", status: "True", reason: updated.length >= replicas && ready >= replicas ? "NewReplicaSetAvailable" : "ReplicaSetUpdated", message: `ReplicaSet "${w.metadata.name}-${hash}" ${updated.length >= replicas && ready >= replicas ? "has successfully progressed" : "is progressing"}.` },
        ],
      };
    };
    if (!this.controllersUp) {
      setStatus();
      return false;
    }
    // A paused Deployment keeps its pods until it is resumed.
    if (w.kind === "Deployment" && (spec.paused === true) && stale.length) {
      setStatus();
      return false;
    }
    let target = replicas;
    if (w.kind === "Deployment" && stale.length) {
      const strategy = (spec.strategy ?? {}) as Spec;
      if (strategy.type !== "Recreate") {
        const readyNew = current.filter(isReady).length;
        if (readyNew < replicas) {
          const unavailable = this.maxUnavailable(w, replicas);
          const surge = this.maxSurge(w, replicas);
          const keepOld = Math.max(0, Math.min(stale.length, replicas - unavailable - readyNew));
          // Old pods go first when they are not ready anyway.
          const ordered = [...stale].sort((a, b) => Number(isReady(b)) - Number(isReady(a)));
          const drop = ordered.slice(keepOld);
          this.state.objects = this.state.objects.filter((p) => !drop.includes(p));
          stale = ordered.slice(0, keepOld);
          holdOld = true;
          target = Math.max(0, Math.min(replicas, replicas + surge - keepOld));
        }
      }
    }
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
      setStatus();
      return before !== sig();
    }
    if (!holdOld) this.state.objects = this.state.objects.filter((p) => !stale.includes(p));
    if (w.kind === "DaemonSet") {
      const off = current.filter((p) => !dsNodes.includes(String((p.spec as Spec).nodeName)));
      if (off.length) {
        this.state.objects = this.state.objects.filter((p) => !off.includes(p));
        current.splice(0, current.length, ...current.filter((p) => !off.includes(p)));
      }
    }
    for (let i = 0, made = current.length; made < target && i < target + 50; i++) {
      const suffixFor = (n: number) => (w.kind === "StatefulSet" ? String(n) : w.kind === "DaemonSet" ? shortHash(`${w.metadata.name}-${dsNodes[n] ?? n}`, 5) : `${hash}-${shortHash(`${w.metadata.name}-${hash}-${n}`, 5)}`);
      if (current.some((p) => p.metadata.name === `${w.metadata.name}-${suffixFor(i)}`)) continue;
      made++;
      const suffix = suffixFor(i);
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
        const prio = this.admitPriority(pod);
        if (prio) throw new AdmissionDenied(prio);
        runAdmissionPolicies(this, pod, undefined, "CREATE", `system:serviceaccount:kube-system:${w.kind === "DaemonSet" ? "daemon-set" : w.kind === "StatefulSet" ? "statefulset" : "replicaset"}-controller`);
        checkLimitRanges(this, pod);
        checkQuota(this, pod);
      } catch (e) {
        if (!(e instanceof AdmissionDenied)) throw e;
        const message = `Error creating: ${e.message}`;
        if (!this.eventsFor(w).some((ev) => ev.reason === "FailedCreate" && ev.message === message)) this.event(w, "Warning", "FailedCreate", message);
        break;
      }
      if (w.kind === "DaemonSet") (pod.spec as Spec).nodeName = dsNodes[i];
      if (w.kind === "StatefulSet") this.statefulSetIdentity(w, pod);
      this.normalize(pod);
      this.state.objects.push(pod);
    }
    const newPods = this.state.objects.filter((p) => p.kind === "Pod" && p.metadata.namespace === ns && p.metadata.ownerReferences?.some((r) => r.kind === w.kind && r.name === w.metadata.name) && (w.kind !== "Deployment" || p.metadata.labels?.["pod-template-hash"] === hash));
    if (newPods.length > target) {
      // Scale down: unscheduled and not-ready pods go first.
      const order = [...newPods].sort((a, b) => Number(isReady(b)) - Number(isReady(a)));
      const remove = order.slice(target);
      this.state.objects = this.state.objects.filter((p) => !remove.includes(p));
    }
    setStatus();
    return before !== sig();
  }

  /** Nodes a DaemonSet pod may run on: DaemonSet pods tolerate unschedulable (cordoned) nodes but not other NoSchedule/NoExecute taints. */
  private daemonSetNodes(podSpec: Spec): string[] {
    const tolerations = (podSpec.tolerations as Toleration[] | undefined) ?? [];
    return this.list("Node")
      .filter((n) => matchesNodeSelection(podSpec, n))
      .filter((n) => nodeTaints(n).every((t) => t.effect === "PreferNoSchedule" || t.key === "node.kubernetes.io/unschedulable" || tolerates(tolerations, t)))
      .map((n) => n.metadata.name);
  }

  /** StatefulSet pods get a stable hostname under the governing Service and their own PVCs from the claim templates. */
  private statefulSetIdentity(sts: K8sObject, pod: K8sObject): void {
    const spec = sts.spec as Spec;
    const ps = pod.spec as Spec;
    ps.hostname = pod.metadata.name;
    if (spec.serviceName) ps.subdomain = String(spec.serviceName);
    pod.metadata.labels = { ...(pod.metadata.labels ?? {}), "statefulset.kubernetes.io/pod-name": pod.metadata.name, "apps.kubernetes.io/pod-index": pod.metadata.name.slice(sts.metadata.name.length + 1) };
    const ns = pod.metadata.namespace!;
    for (const t of (spec.volumeClaimTemplates as K8sObject[] | undefined) ?? []) {
      const claim = `${t.metadata.name}-${pod.metadata.name}`;
      if (!this.get("PersistentVolumeClaim", claim, ns)) {
        const pvc: K8sObject = { apiVersion: "v1", kind: "PersistentVolumeClaim", metadata: { name: claim, namespace: ns, labels: { ...((sts.spec as Spec).selector as LabelSelector | undefined)?.matchLabels } }, spec: clone((t.spec ?? {}) as Spec) };
        admitClaim(this, pvc, undefined);
        this.normalize(pvc);
        this.state.objects.push(pvc);
      }
      const vols = ((ps.volumes ??= []) as Spec[]);
      if (!vols.some((v) => v.name === t.metadata.name)) vols.push({ name: t.metadata.name, persistentVolumeClaim: { claimName: claim } });
    }
  }

  private intOrPercent(v: unknown, replicas: number, round: "up" | "down", fallback: string): number {
    const raw = v === undefined ? fallback : String(v);
    if (raw.endsWith("%")) {
      const n = (Number(raw.slice(0, -1)) / 100) * replicas;
      return round === "up" ? Math.ceil(n) : Math.floor(n);
    }
    return Number(raw);
  }

  private maxSurge(w: K8sObject, replicas: number): number {
    const ru = ((((w.spec as Spec).strategy as Spec | undefined)?.rollingUpdate as Spec | undefined) ?? {});
    return this.intOrPercent(ru.maxSurge, replicas, "up", "25%");
  }

  private maxUnavailable(w: K8sObject, replicas: number): number {
    const ru = ((((w.spec as Spec).strategy as Spec | undefined)?.rollingUpdate as Spec | undefined) ?? {});
    if (((w.spec as Spec).strategy as Spec | undefined)?.type === "Recreate") return replicas;
    const n = this.intOrPercent(ru.maxUnavailable, replicas, "down", "25%");
    return n === 0 && this.maxSurge(w, replicas) === 0 ? 1 : n;
  }

  private reconcilePod(pod: K8sObject) {
    const spec = (pod.spec ?? {}) as Spec;
    const ns = pod.metadata.namespace!;
    const status = ((pod as Record<string, unknown>).status ?? {}) as Spec;
    if (spec.serviceAccountName === undefined) spec.serviceAccountName = "default";
    // Finished pods keep their final status.
    if ((status.phase === "Succeeded" || status.phase === "Failed") && status.reason !== "SysctlForbidden" && spec.nodeName) return;
    if (!spec.nodeName) {
      if (!this.schedulerUp) {
        (pod as Record<string, unknown>).status = { phase: "Pending", qosClass: status.qosClass ?? "BestEffort" };
        return;
      }
      const placed = schedulePod(this, pod);
      if (!placed.node) {
        (pod as Record<string, unknown>).status = { phase: "Pending", conditions: [{ type: "PodScheduled", status: "False", reason: "Unschedulable", message: placed.message }] };
        const last = this.eventsFor(pod).filter((e) => e.reason === "FailedScheduling").pop();
        if (last?.message !== placed.message) this.event(pod, "Warning", "FailedScheduling", placed.message ?? "");
        return;
      }
      spec.nodeName = placed.node;
      delete status.conditions;
    }
    const onCp = spec.nodeName === "controlplane";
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
          const u = registryImage((p) => this.env.readFile(p), c.image ?? "")?.user || imageUser(c.image ?? "");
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
      if (c.image && imageRegistry(c.image) === LOCAL_REGISTRY && !registryHas((p) => this.env.readFile(p), c.image)) {
        problems.push({ phase: "Pending", reason: "ImagePullBackOff", message: `Back-off pulling image "${c.image}": ErrImagePull: rpc error: code = NotFound desc = failed to pull and unpack image "${c.image}": failed to resolve reference "${c.image}": ${c.image}: not found` });
      }
      const missingTag = c.image ? unknownOfficialTag(c.image) : undefined;
      if (missingTag) {
        problems.push({ phase: "Pending", reason: "ImagePullBackOff", message: `Back-off pulling image "${c.image}": ErrImagePull: rpc error: code = NotFound desc = failed to pull and unpack image "${missingTag}": failed to resolve reference "${missingTag}": ${missingTag}: not found` });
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
    // Pod-level start problems the kubelet reports before any container runs.
    if (!problems.length) {
      const vol = volumeProblem(this, ns, spec);
      if (vol) problems.push({ phase: "Pending", reason: "ContainerCreating", message: vol });
    }
    const init = problems.length ? {} : initState(this, pod);
    if (!problems.length && init.blockedAt === undefined) {
      for (const c of [...((spec.initContainers as Container[]) ?? []).filter((x) => isSidecar(x as Spec)), ...((spec.containers as Container[]) ?? [])]) {
        const ref = envReferenceProblem(this, ns, c as Spec);
        if (ref) {
          problems.push({ phase: "Pending", reason: "CreateContainerConfigError", message: ref });
          break;
        }
      }
    }
    const p = problems[0];
    if (!p) this.containerRuntime(pod);
    const restartPolicy = String(spec.restartPolicy ?? "Always");
    const startedAt = pod.metadata.creationTimestamp;
    const containerId = (c: Container) => `containerd://${shortHash(pod.metadata.name + c.name, 12)}${shortHash(c.name, 12)}`;
    const imageId = (c: Container) => imageRepoDigest(c.image ?? "") ?? `${String(c.image).split("@")[0]}@sha256:${sha256(`image:${c.image}`)}`;
    const unhealthy: { reason: string; message: string }[] = [];
    const runState = (c: Container, sidecar = false): Spec => {
      const base = { name: c.name, image: c.image, containerID: containerId(c), imageID: imageId(c) };
      const out = containerOutcome(c as Spec);
      const backoff = `back-off 5m0s restarting failed container=${c.name} pod=${pod.metadata.name}_${ns}(${pod.metadata.uid ?? ""})`;
      // The kernel OOM-kills a container whose working set (cks.lab/memory-usage on the first container) exceeds its memory limit.
      const memLimit = (((c as Spec).resources as Spec | undefined)?.limits as Spec | undefined)?.memory;
      const usage = pod.metadata.annotations?.["cks.lab/memory-usage"];
      if (out.kind === "running" && !sidecar && memLimit !== undefined && usage !== undefined && c === ((spec.containers as Container[]) ?? [])[0] && parseQuantity(usage) > parseQuantity(String(memLimit))) {
        const terminated = { exitCode: 137, reason: "OOMKilled", startedAt, finishedAt: startedAt };
        if (restartPolicy === "Never") return { ...base, ready: false, started: false, restartCount: 0, state: { terminated } };
        return { ...base, ready: false, started: false, restartCount: 5, state: { waiting: { reason: "CrashLoopBackOff", message: backoff } }, lastState: { terminated } };
      }
      if (out.kind === "exit") {
        const fallback = !out.message && out.code !== 0 && (c as Spec).terminationMessagePolicy === "FallbackToLogsOnError" ? scriptOutput(c as Spec).split("\n").slice(-80).join("\n").slice(-2048) : "";
        const message = out.message ?? (fallback || undefined);
        const terminated = { exitCode: out.code, reason: out.code === 128 ? "StartError" : out.reason, ...(message ? { message } : {}), startedAt, finishedAt: startedAt };
        const restarts = sidecar || restartPolicy === "Always" || (restartPolicy === "OnFailure" && out.code !== 0);
        if (restarts) return { ...base, ready: false, started: false, restartCount: 5, state: { waiting: { reason: "CrashLoopBackOff", message: backoff } }, lastState: { terminated } };
        return { ...base, ready: false, started: false, restartCount: 0, state: { terminated } };
      }
      const live = (c as Spec).livenessProbe as Spec | undefined;
      const startup = (c as Spec).startupProbe as Spec | undefined;
      // Slow starters (cks.lab/startup-seconds): a probe that gives up before the app listens kills it in a loop.
      const startSecs = Number(pod.metadata.annotations?.["cks.lab/startup-seconds"] ?? 0);
      const window = (pr: Spec) => Number(pr.initialDelaySeconds ?? 0) + Number(pr.failureThreshold ?? 3) * Number(pr.periodSeconds ?? 10);
      const gate = startup ?? live;
      if (startSecs > 0 && !sidecar && gate && window(gate) < startSecs) {
        const kind = startup ? "Startup" : "Liveness";
        const ip = String((status.podIP as string | undefined) ?? "");
        const port = ((gate.tcpSocket ?? gate.httpGet) as Spec | undefined)?.port ?? "";
        unhealthy.push({ reason: "Unhealthy", message: `${kind} probe failed: dial tcp ${ip}:${port}: connect: connection refused` });
        unhealthy.push({ reason: "Killing", message: `Container ${c.name} failed ${kind.toLowerCase()} probe, will be restarted` });
        return { ...base, ready: false, started: false, restartCount: 6, state: { waiting: { reason: "CrashLoopBackOff", message: backoff } }, lastState: { terminated: { exitCode: 137, reason: "Error", startedAt, finishedAt: startedAt } } };
      }
      for (const [probe, kind] of [[startup, "Startup"], [live, "Liveness"]] as const) {
        if (!probe) continue;
        const res = runProbe(pod, c as Spec, probe, kind);
        if (!res.ok) {
          unhealthy.push({ reason: "Unhealthy", message: res.message ?? `${kind} probe failed` });
          unhealthy.push({ reason: "Killing", message: `Container ${c.name} failed ${kind.toLowerCase()} probe, will be restarted` });
          return { ...base, ready: false, started: false, restartCount: 4, state: { waiting: { reason: "CrashLoopBackOff", message: backoff } }, lastState: { terminated: { exitCode: 137, reason: "Error", startedAt, finishedAt: startedAt } } };
        }
      }
      const readiness = (c as Spec).readinessProbe as Spec | undefined;
      let ready = true;
      if (readiness) {
        const res = runProbe(pod, c as Spec, readiness, "Readiness");
        if (!res.ok) {
          ready = false;
          unhealthy.push({ reason: "Unhealthy", message: res.message ?? "Readiness probe failed" });
        }
      }
      return { ...base, ready, started: true, restartCount: 0, state: { running: { startedAt } } };
    };
    const regularInits = ((spec.initContainers as Container[]) ?? []);
    let initStatuses: Spec[] | undefined;
    let containers: Spec[];
    if (p) {
      containers = ((spec.containers as Container[]) ?? []).map((c) => ({
        name: c.name,
        image: c.image,
        ready: false,
        restartCount: p.reason === "CrashLoopBackOff" ? 4 : 0,
        state: { waiting: { reason: p.reason, message: p.message } },
        containerID: containerId(c),
      }));
      if (regularInits.length) initStatuses = regularInits.map((c) => ({ name: c.name, image: c.image, ready: false, restartCount: 0, state: { waiting: { reason: "PodInitializing" } } }));
    } else if (init.blockedAt !== undefined) {
      initStatuses = regularInits.map((c, i) => {
        if (isSidecar(c as Spec) && i < init.blockedAt!) return { ...runState(c, true) };
        if (i < init.blockedAt!) return { name: c.name, image: c.image, ready: true, restartCount: 0, state: { terminated: { exitCode: 0, reason: "Completed", startedAt, finishedAt: startedAt } } };
        if (i === init.blockedAt) {
          if (init.display?.endsWith("CrashLoopBackOff")) return { name: c.name, image: c.image, ready: false, restartCount: 5, state: { waiting: { reason: "CrashLoopBackOff", message: init.message } }, lastState: { terminated: { exitCode: init.exitCode ?? 1, reason: "Error", ...(init.message ? { message: init.message } : {}) } } };
          if (init.display === "Init:Error") return { name: c.name, image: c.image, ready: false, restartCount: 0, state: { terminated: { exitCode: init.exitCode ?? 1, reason: "Error" } } };
          return { name: c.name, image: c.image, ready: false, restartCount: 0, state: { running: { startedAt } } };
        }
        return { name: c.name, image: c.image, ready: false, restartCount: 0, state: { waiting: { reason: "PodInitializing" } } };
      });
      containers = ((spec.containers as Container[]) ?? []).map((c) => ({ name: c.name, image: c.image, ready: false, restartCount: 0, state: { waiting: { reason: "PodInitializing" } } }));
    } else {
      if (regularInits.length) initStatuses = regularInits.map((c) => (isSidecar(c as Spec) ? runState(c, true) : { name: c.name, image: c.image, ready: true, restartCount: 0, containerID: containerId(c), imageID: imageId(c), state: { terminated: { exitCode: 0, reason: "Completed", startedAt, finishedAt: startedAt } } }));
      containers = ((spec.containers as Container[]) ?? []).map((c) => runState(c));
    }
    const prev = status.phase as string | undefined;
    const states = containers.map((c) => c.state as Spec);
    const allTerminated = !p && init.blockedAt === undefined && states.length > 0 && states.every((x) => x.terminated);
    if (p) status.phase = p.phase;
    else if (init.blockedAt !== undefined) status.phase = init.display === "Init:Error" ? "Failed" : "Pending";
    else if (allTerminated) status.phase = states.every((x) => Number((x.terminated as Spec).exitCode) === 0) ? "Succeeded" : "Failed";
    else status.phase = "Running";
    status.containerStatuses = containers;
    if (initStatuses) status.initContainerStatuses = initStatuses;
    else delete status.initContainerStatuses;
    const sidecarsReady = (initStatuses ?? []).filter((x, i) => isSidecar((regularInits[i] ?? {}) as Spec)).every((x) => x.ready);
    const ready = !p && init.blockedAt === undefined && status.phase === "Running" && containers.every((c) => c.ready) && sidecarsReady;
    status.conditions = [
      { type: "PodReadyToStartContainers", status: "True" },
      { type: "Initialized", status: init.blockedAt === undefined ? "True" : "False" },
      { type: "Ready", status: ready ? "True" : "False" },
      { type: "ContainersReady", status: ready ? "True" : "False" },
      { type: "PodScheduled", status: "True" },
    ];
    (pod as Record<string, unknown>).status = status;
    if (p && prev !== status.phase) this.event(pod, "Warning", p.reason === "ContainerCreating" ? (p.message.startsWith("MountVolume") ? "FailedMount" : "FailedCreatePodSandBox") : "Failed", p.message);
    if (!this.eventsFor(pod).some((e) => e.reason === "Scheduled")) this.event(pod, "Normal", "Scheduled", `Successfully assigned ${ns}/${pod.metadata.name} to ${spec.nodeName}`);
    if (!p && !this.eventsFor(pod).some((e) => e.reason === "Started" || e.reason === "Pulled")) {
      this.event(pod, "Normal", "Started", `Started container ${((spec.containers as Container[]) ?? [])[0]?.name ?? ""}`);
    }
    for (const u of unhealthy) if (!this.eventsFor(pod).some((e) => e.reason === u.reason && e.message === u.message)) this.event(pod, "Warning", u.reason, u.message);
    for (const c of containers) {
      const lt = ((c.lastState as Spec | undefined)?.terminated as Spec | undefined);
      if (lt?.reason === "StartError" && !this.eventsFor(pod).some((e) => e.reason === "Failed" && e.message.includes(String(lt.message)))) {
        this.event(pod, "Warning", "Failed", `Error: failed to create containerd task: failed to create shim task: OCI runtime create failed: runc create failed: unable to start container process: ${lt.message}: unknown`);
        this.event(pod, "Warning", "BackOff", "Back-off restarting failed container " + c.name + " in pod " + pod.metadata.name + "_" + ns + "(" + (pod.metadata.uid ?? "") + ")");
      } else if (lt && !this.eventsFor(pod).some((e) => e.reason === "BackOff")) {
        this.event(pod, "Warning", "BackOff", "Back-off restarting failed container " + c.name + " in pod " + pod.metadata.name + "_" + ns + "(" + (pod.metadata.uid ?? "") + ")");
      }
    }
  }

  /** Pods with labels matching a selector in a namespace. */
  podsMatching(ns: string, selector: LabelSelector | Record<string, string> | undefined): K8sObject[] {
    const sel: LabelSelector | undefined = selector && ("matchLabels" in selector || "matchExpressions" in selector) ? (selector as LabelSelector) : selector ? { matchLabels: selector as Record<string, string> } : undefined;
    return this.list("Pod", ns).filter((p) => matchesSelector(p.metadata.labels, sel));
  }

  knownKinds(): string[] {
    return allKinds().map((k) => k.kind);
  }
}

/**
 * Official Docker Hub images whose tag does not exist (a typo such as `nginx:1.277` or
 * `ngnix:1.27`): returns the fully qualified reference the pull fails on.
 */
const OFFICIAL_TAGS: Record<string, RegExp> = {
  nginx: /^(latest|stable|mainline|alpine|perl|alpine-slim|stable-alpine|mainline-alpine|1\.(1\d|2\d)(\.\d{1,2})?)(-[a-z0-9.-]+)?$/,
  busybox: /^(latest|stable|musl|glibc|uclibc|1\.(2\d|3\d)(\.\d{1,2})?)(-[a-z0-9.-]+)?$/,
  redis: /^(latest|alpine|[5-8](\.\d{1,2}){0,2})(-[a-z0-9.-]+)?$/,
  httpd: /^(latest|alpine|2(\.4(\.\d{1,2})?)?)(-[a-z0-9.-]+)?$/,
  alpine: /^(latest|edge|3(\.\d{1,2}){0,2})$/,
};
const TYPO_REPOS = new Set(["ngnix", "nignx", "nginix", "busbox", "bussybox", "reddis"]);

function unknownOfficialTag(image: string): string | undefined {
  if (image.includes("@")) return undefined;
  const m = image.match(/^(?:docker\.io\/)?(?:library\/)?([a-z0-9-]+):([^/]+)$/);
  const bare = image.match(/^(?:docker\.io\/)?(?:library\/)?([a-z0-9-]+)$/);
  const repo = m?.[1] ?? bare?.[1];
  if (!repo) return undefined;
  const tag = m?.[2] ?? "latest";
  const ref = `docker.io/library/${repo}:${tag}`;
  if (TYPO_REPOS.has(repo)) return ref;
  const re = OFFICIAL_TAGS[repo];
  return re && !re.test(tag) ? ref : undefined;
}

/** Guaranteed when every container sets equal CPU and memory requests and limits; BestEffort when none sets any. */
export function qosClass(spec: Spec): "Guaranteed" | "Burstable" | "BestEffort" {
  const cs = [...(((spec.initContainers as Spec[] | undefined) ?? [])), ...(((spec.containers as Spec[] | undefined) ?? []))];
  const res = cs.map((c) => (c.resources ?? {}) as { requests?: Record<string, string>; limits?: Record<string, string> });
  if (res.every((r) => !Object.keys(r.requests ?? {}).length && !Object.keys(r.limits ?? {}).length)) return "BestEffort";
  const guaranteed = res.every((r) =>
    ["cpu", "memory"].every((k) => {
      const lim = r.limits?.[k];
      const req = r.requests?.[k] ?? lim;
      return lim !== undefined && parseQuantity(lim) === parseQuantity(req!);
    }),
  );
  return guaranteed ? "Guaranteed" : "Burstable";
}
