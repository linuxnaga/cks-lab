/**
 * PersistentVolume controller: StorageClass defaults, static binding, dynamic provisioning
 * (Immediate and WaitForFirstConsumer), reclaim policies, PVC protection and volume expansion.
 */
import type { Cluster } from "./cluster";
import { type K8sObject, matchesSelector, type LabelSelector, shortHash } from "./k8s";
import { parseQuantity } from "./admission";

type Spec = Record<string, unknown>;

const DEFAULT_CLASS_ANNOTATION = "storageclass.kubernetes.io/is-default-class";
const NO_PROVISIONER = "kubernetes.io/no-provisioner";

export class StorageError extends Error {
  constructor(message: string, public code = 422) {
    super(message);
  }
}

export function defaultStorageClass(cluster: Cluster): K8sObject | undefined {
  const defaults = cluster.list("StorageClass").filter((sc) => sc.metadata.annotations?.[DEFAULT_CLASS_ANNOTATION] === "true");
  // With several defaults the newest wins (Kubernetes 1.28+).
  return defaults.sort((a, b) => String(b.metadata.creationTimestamp).localeCompare(String(a.metadata.creationTimestamp)))[0];
}

function requested(pvc: K8sObject): number {
  return parseQuantity((((pvc.spec as Spec).resources as Spec | undefined)?.requests as Spec | undefined)?.storage ?? "0");
}

function capacity(pv: K8sObject): number {
  return parseQuantity(((pv.spec as Spec).capacity as Spec | undefined)?.storage ?? "0");
}

function accessModes(o: K8sObject): string[] {
  return ((o.spec as Spec).accessModes as string[] | undefined) ?? [];
}

function className(o: K8sObject): string {
  return String((o.spec as Spec).storageClassName ?? "");
}

function claimKey(pvc: K8sObject): string {
  return `${pvc.metadata.namespace}/${pvc.metadata.name}`;
}

function pvPhase(pv: K8sObject): string {
  return String((((pv as Spec).status as Spec | undefined)?.phase) ?? "Available");
}

/** Pods that mount a claim. */
export function claimConsumers(cluster: Cluster, pvc: K8sObject): K8sObject[] {
  return cluster
    .list("Pod", pvc.metadata.namespace)
    .filter((p) => ((((p.spec as Spec | undefined)?.volumes as Spec[] | undefined) ?? []).some((v) => (v.persistentVolumeClaim as Spec | undefined)?.claimName === pvc.metadata.name)));
}

/** Validates a PVC on create and update. Mutates `o` with the default StorageClass on create. */
export function admitClaim(cluster: Cluster, o: K8sObject, existing: K8sObject | undefined): void {
  const spec = ((o.spec ??= {}) as Spec);
  const name = o.metadata.name;
  const invalid = (field: string, msg: string) => new StorageError(`The PersistentVolumeClaim "${name}" is invalid: ${field}: ${msg}`);
  if (!accessModes(o).length) throw invalid("spec.accessModes", "Required value: at least 1 access mode is required");
  for (const m of accessModes(o)) if (!["ReadWriteOnce", "ReadOnlyMany", "ReadWriteMany", "ReadWriteOncePod"].includes(m)) throw invalid("spec.accessModes", `Unsupported value: "${m}": supported values: "ReadOnlyMany", "ReadWriteMany", "ReadWriteOnce", "ReadWriteOncePod"`);
  const storage = (((spec.resources as Spec | undefined)?.requests as Spec | undefined)?.storage) as string | undefined;
  if (storage === undefined) throw invalid("spec.resources[storage]", "Required value");
  if (Number.isNaN(parseQuantity(storage))) throw invalid("spec.resources.requests[storage]", `Invalid value: "${storage}": quantities must match the regular expression '^([+-]?[0-9.]+)([eEinumkKMGTP]*[-+]?[0-9]*)$'`);
  if (!existing) {
    if (spec.storageClassName === undefined) {
      const def = defaultStorageClass(cluster);
      if (def) spec.storageClassName = def.metadata.name;
    }
    return;
  }
  const old = existing.spec as Spec;
  const bound = !!old.volumeName;
  // The binder owns volumeName; a re-applied manifest without it keeps the binding.
  if (spec.volumeName === undefined && old.volumeName) spec.volumeName = old.volumeName;
  if (spec.storageClassName === undefined && old.storageClassName !== undefined) spec.storageClassName = old.storageClassName;
  const strip = (s: Spec) => {
    const c = JSON.parse(JSON.stringify(s)) as Spec;
    delete (c.resources as Spec | undefined)?.requests;
    delete c.volumeAttributesClassName;
    if (!bound) delete c.volumeName;
    return JSON.stringify(c, Object.keys(c).sort());
  };
  if (strip(spec) !== strip(old)) throw invalid("spec", "Forbidden: spec is immutable after creation except resources.requests and volumeAttributesClassName for bound claims");
  const before = requested(existing);
  const after = requested(o);
  if (after < before) throw invalid("spec.resources.requests.storage", "Forbidden: field can not be less than status.capacity");
  if (after > before) {
    const sc = cluster.get("StorageClass", className(o));
    if (!bound || !sc || (sc as Spec).allowVolumeExpansion !== true) {
      throw new StorageError(`persistentvolumeclaims "${name}" is forbidden: only dynamically provisioned pvc can be resized and the storageclass that provisions the pvc must support resize`, 403);
    }
  }
}

export function validateVolume(o: K8sObject): void {
  const spec = (o.spec ?? {}) as Spec;
  const invalid = (field: string, msg: string) => new StorageError(`The PersistentVolume "${o.metadata.name}" is invalid: ${field}: ${msg}`);
  if (((spec.capacity as Spec | undefined)?.storage) === undefined) throw invalid("spec.capacity", "Required value");
  if (!accessModes(o).length) throw invalid("spec.accessModes", "Required value: at least 1 access mode is required");
  const sources = ["hostPath", "local", "nfs", "csi", "iscsi", "fc", "awsElasticBlockStore", "gcePersistentDisk", "azureDisk", "cephfs"].filter((k) => spec[k]);
  if (!sources.length) throw invalid("spec", "Required value: must specify a volume type");
  if (sources.length > 1) throw invalid("spec", `Forbidden: may not specify more than 1 volume type`);
  if (spec.local && !((spec.nodeAffinity as Spec | undefined)?.required)) throw invalid("spec.nodeAffinity", "Required value: Local volume requires node affinity");
  const policy = spec.persistentVolumeReclaimPolicy;
  if (policy !== undefined && !["Retain", "Delete", "Recycle"].includes(String(policy))) throw invalid("spec.persistentVolumeReclaimPolicy", `Unsupported value: "${policy}": supported values: "Delete", "Recycle", "Retain"`);
}

export function validateStorageClass(o: K8sObject): void {
  const sc = o as Spec;
  const invalid = (field: string, msg: string) => new StorageError(`The StorageClass "${o.metadata.name}" is invalid: ${field}: ${msg}`);
  if (!sc.provisioner) throw invalid("provisioner", "Required value");
  if (sc.volumeBindingMode !== undefined && !["Immediate", "WaitForFirstConsumer"].includes(String(sc.volumeBindingMode))) throw invalid("volumeBindingMode", `Unsupported value: "${sc.volumeBindingMode}": supported values: "Immediate", "WaitForFirstConsumer"`);
  if (sc.reclaimPolicy !== undefined && !["Retain", "Delete"].includes(String(sc.reclaimPolicy))) throw invalid("reclaimPolicy", `Unsupported value: "${sc.reclaimPolicy}": supported values: "Delete", "Retain"`);
}

/** StorageClass parameters other than metadata are immutable. */
export function checkStorageClassUpdate(o: K8sObject, existing: K8sObject): void {
  for (const k of ["provisioner", "parameters", "reclaimPolicy", "volumeBindingMode"]) {
    if (JSON.stringify((o as Spec)[k] ?? null) !== JSON.stringify((existing as Spec)[k] ?? null)) {
      throw new StorageError(`The StorageClass "${o.metadata.name}" is invalid: ${k}: Forbidden: updates to ${k} are forbidden.`);
    }
  }
}

function pvMatches(cluster: Cluster, pv: K8sObject, pvc: K8sObject): boolean {
  const spec = pv.spec as Spec;
  const ref = spec.claimRef as Spec | undefined;
  if (ref && !(ref.name === pvc.metadata.name && (ref.namespace ?? "default") === pvc.metadata.namespace)) return false;
  if (ref?.uid && ref.uid !== pvc.metadata.uid) return false;
  if (!ref && pvPhase(pv) !== "Available") return false;
  if (pv.metadata.annotations?.["cks.lab/deleting"]) return false;
  if (className(pv) !== className(pvc)) return false;
  if (String(spec.volumeMode ?? "Filesystem") !== String((pvc.spec as Spec).volumeMode ?? "Filesystem")) return false;
  if (!accessModes(pvc).every((m) => accessModes(pv).includes(m))) return false;
  if (capacity(pv) < requested(pvc)) return false;
  const sel = (pvc.spec as Spec).selector as LabelSelector | undefined;
  if (sel && !matchesSelector(pv.metadata.labels, sel)) return false;
  const wanted = (pvc.spec as Spec).volumeName;
  if (wanted && wanted !== pv.metadata.name) return false;
  void cluster;
  return true;
}

function bind(cluster: Cluster, pv: K8sObject, pvc: K8sObject): void {
  (pv.spec as Spec).claimRef = { apiVersion: "v1", kind: "PersistentVolumeClaim", name: pvc.metadata.name, namespace: pvc.metadata.namespace, uid: pvc.metadata.uid };
  (pvc.spec as Spec).volumeName = pv.metadata.name;
  cluster.event(pvc, "Normal", "Bound", `Successfully bound to PersistentVolume ${pv.metadata.name}`);
}

function provision(cluster: Cluster, pvc: K8sObject, sc: K8sObject, node?: string): K8sObject {
  const name = `pvc-${String(pvc.metadata.uid ?? shortHash(claimKey(pvc), 8))}`;
  const pv: K8sObject = {
    apiVersion: "v1",
    kind: "PersistentVolume",
    metadata: { name, annotations: { "pv.kubernetes.io/provisioned-by": String((sc as Spec).provisioner) } },
    spec: {
      accessModes: accessModes(pvc),
      capacity: { storage: (((pvc.spec as Spec).resources as Spec).requests as Spec).storage },
      persistentVolumeReclaimPolicy: String((sc as Spec).reclaimPolicy ?? "Delete"),
      storageClassName: sc.metadata.name,
      volumeMode: (pvc.spec as Spec).volumeMode ?? "Filesystem",
      hostPath: { path: `/opt/local-path-provisioner/${name}_${pvc.metadata.namespace}_${pvc.metadata.name}`, type: "DirectoryOrCreate" },
      ...(node ? { nodeAffinity: { required: { nodeSelectorTerms: [{ matchExpressions: [{ key: "kubernetes.io/hostname", operator: "In", values: [node] }] }] } } } : {}),
    },
  };
  cluster.normalize(pv);
  cluster.state.objects.push(pv);
  cluster.event(pvc, "Normal", "ProvisioningSucceeded", `Successfully provisioned volume ${name}`);
  bind(cluster, pv, pvc);
  return pv;
}

function tryBind(cluster: Cluster, pvc: K8sObject, opts: { consumerScheduled?: string } = {}): boolean {
  const pvs = cluster.list("PersistentVolume").filter((pv) => pvMatches(cluster, pv, pvc)).sort((a, b) => capacity(a) - capacity(b));
  const sc = className(pvc) ? cluster.get("StorageClass", className(pvc)) : undefined;
  const wffc = (sc as Spec | undefined)?.volumeBindingMode === "WaitForFirstConsumer";
  if (wffc && !opts.consumerScheduled) return false;
  const pre = pvs.find((pv) => (pv.spec as Spec).claimRef);
  const pick = pre ?? pvs[0];
  if (pick) {
    bind(cluster, pick, pvc);
    return true;
  }
  if (sc && String((sc as Spec).provisioner) !== NO_PROVISIONER && !(pvc.spec as Spec).volumeName && !(pvc.spec as Spec).selector) {
    provision(cluster, pvc, sc, wffc ? opts.consumerScheduled : undefined);
    return true;
  }
  return false;
}

/** Reconciles claims and volumes; runs before pods are scheduled. */
export function reconcileStorage(cluster: Cluster): void {
  const def = defaultStorageClass(cluster);
  for (const pvc of cluster.list("PersistentVolumeClaim", null)) {
    const spec = pvc.spec as Spec;
    // Retroactive default class assignment for unbound claims without a class (1.28+).
    if (spec.storageClassName === undefined && !spec.volumeName && def) spec.storageClassName = def.metadata.name;
    if (!spec.volumeName) tryBind(cluster, pvc);
    else {
      // A claim pre-bound with spec.volumeName binds to that volume once it is Available.
      const target = cluster.get("PersistentVolume", String(spec.volumeName));
      if (target && !(target.spec as Spec).claimRef && pvMatches(cluster, target, pvc)) bind(cluster, target, pvc);
    }
  }
  // PVC protection: a deleted claim stays Terminating while a pod uses it.
  for (const pvc of cluster.list("PersistentVolumeClaim", null)) {
    if (!pvc.metadata.deletionTimestamp) continue;
    if (claimConsumers(cluster, pvc).length) continue;
    cluster.state.objects = cluster.state.objects.filter((o) => o !== pvc);
    releaseVolume(cluster, pvc);
  }
  // Status of volumes and claims.
  for (const pv of cluster.list("PersistentVolume")) {
    const spec = pv.spec as Spec;
    const ref = spec.claimRef as Spec | undefined;
    const st = (((pv as Spec).status ??= {}) as Spec);
    if (!ref) st.phase = "Available";
    else {
      const claim = cluster.get("PersistentVolumeClaim", String(ref.name), String(ref.namespace ?? "default"));
      if (claim && (claim.spec as Spec).volumeName === pv.metadata.name && (!ref.uid || ref.uid === claim.metadata.uid)) st.phase = "Bound";
      else if (claim && !(claim.spec as Spec).volumeName && (!ref.uid || ref.uid === claim.metadata.uid)) st.phase = "Available";
      else st.phase = "Released";
    }
  }
  for (const pvc of cluster.list("PersistentVolumeClaim", null)) {
    const spec = pvc.spec as Spec;
    const pv = spec.volumeName ? cluster.get("PersistentVolume", String(spec.volumeName)) : undefined;
    const bound = pv && ((pv.spec as Spec).claimRef as Spec | undefined)?.name === pvc.metadata.name;
    if (bound && requested(pvc) > capacity(pv)) {
      // Online expansion by the CSI resizer.
      ((pv.spec as Spec).capacity as Spec).storage = (((spec.resources as Spec).requests as Spec).storage);
      cluster.event(pvc, "Normal", "FileSystemResizeSuccessful", `MountVolume.NodeExpandVolume succeeded for volume "${pv.metadata.name}"`);
    }
    (pvc as Spec).status = bound
      ? { phase: "Bound", accessModes: accessModes(pv), capacity: { storage: ((pv.spec as Spec).capacity as Spec).storage } }
      : spec.volumeName
        ? { phase: "Lost" }
        : { phase: "Pending" };
    if (!bound) {
      const sc = className(pvc) ? cluster.get("StorageClass", className(pvc)) : undefined;
      const msg = !className(pvc)
        ? ["Warning", "FailedBinding", "no persistent volumes available for this claim and no storage class is set"]
        : !sc
          ? ["Warning", "ProvisioningFailed", `storageclass.storage.k8s.io "${className(pvc)}" not found`]
          : (sc as Spec).volumeBindingMode === "WaitForFirstConsumer"
            ? ["Normal", "WaitForFirstConsumer", "waiting for first consumer to be created before binding"]
            : ["Warning", "FailedBinding", "no persistent volumes available for this claim and no storage class is set"];
      if (!cluster.eventsFor(pvc).some((e) => e.reason === msg[1])) cluster.event(pvc, msg[0] as "Normal" | "Warning", msg[1], msg[2]);
    }
  }
}

/** Applies the volume's reclaim policy once its claim is gone. */
export function releaseVolume(cluster: Cluster, pvc: K8sObject): void {
  const name = (pvc.spec as Spec).volumeName;
  if (!name) return;
  const pv = cluster.get("PersistentVolume", String(name));
  if (!pv) return;
  const policy = String((pv.spec as Spec).persistentVolumeReclaimPolicy ?? "Retain");
  if (policy === "Delete") cluster.state.objects = cluster.state.objects.filter((o) => o !== pv);
  else if (policy === "Recycle") delete (pv.spec as Spec).claimRef;
}

/** Deleting a claim: protected while a pod mounts it. Returns true if it was removed now. */
export function deleteClaim(cluster: Cluster, pvc: K8sObject): boolean {
  if (claimConsumers(cluster, pvc).length) {
    pvc.metadata.deletionTimestamp = new Date(cluster.env.now()).toISOString().replace(/\.\d+Z$/, "Z");
    pvc.metadata.finalizers = ["kubernetes.io/pvc-protection"];
    return false;
  }
  cluster.state.objects = cluster.state.objects.filter((o) => o !== pvc);
  releaseVolume(cluster, pvc);
  return true;
}

/** Why a pod cannot be scheduled because of its claims (undefined if it can). */
export function claimBlocksScheduling(cluster: Cluster, pod: K8sObject): string | undefined {
  const ns = pod.metadata.namespace ?? "default";
  for (const v of (((pod.spec as Spec | undefined)?.volumes as Spec[] | undefined) ?? [])) {
    const ref = v.persistentVolumeClaim as Spec | undefined;
    if (!ref) continue;
    const pvc = cluster.get("PersistentVolumeClaim", String(ref.claimName), ns);
    if (!pvc) return `0/2 nodes are available: persistentvolumeclaim "${ref.claimName}" not found. preemption: 0/2 nodes are available: 2 Preemption is not helpful for scheduling.`;
    if (pvc.metadata.deletionTimestamp) return `0/2 nodes are available: persistentvolumeclaim "${ref.claimName}" is being deleted. preemption: 0/2 nodes are available: 2 Preemption is not helpful for scheduling.`;
    if ((pvc.spec as Spec).volumeName) continue;
    const sc = className(pvc) ? cluster.get("StorageClass", className(pvc)) : undefined;
    if ((sc as Spec | undefined)?.volumeBindingMode === "WaitForFirstConsumer") {
      const canBind = cluster.list("PersistentVolume").some((pv) => pvMatches(cluster, pv, pvc)) || String((sc as Spec).provisioner) !== NO_PROVISIONER;
      if (canBind) continue;
      return `0/2 nodes are available: 2 node(s) didn't find available persistent volumes to bind. preemption: 0/2 nodes are available: 2 Preemption is not helpful for scheduling.`;
    }
    return `0/2 nodes are available: pod has unbound immediate PersistentVolumeClaims. preemption: 0/2 nodes are available: 2 Preemption is not helpful for scheduling.`;
  }
  return undefined;
}

/** WaitForFirstConsumer: binds or provisions a pod's claims once the scheduler picked a node. */
export function provisionOnSchedule(cluster: Cluster, pod: K8sObject, node: string): void {
  const ns = pod.metadata.namespace ?? "default";
  for (const v of (((pod.spec as Spec | undefined)?.volumes as Spec[] | undefined) ?? [])) {
    const ref = v.persistentVolumeClaim as Spec | undefined;
    if (!ref) continue;
    const pvc = cluster.get("PersistentVolumeClaim", String(ref.claimName), ns);
    if (pvc && !(pvc.spec as Spec).volumeName) tryBind(cluster, pvc, { consumerScheduled: node });
  }
}

/** Nodes a bound volume restricts its consumers to (local and WaitForFirstConsumer volumes). */
export function volumeNodes(cluster: Cluster, pod: K8sObject): string[] | undefined {
  let allowed: string[] | undefined;
  const ns = pod.metadata.namespace ?? "default";
  for (const v of (((pod.spec as Spec | undefined)?.volumes as Spec[] | undefined) ?? [])) {
    const ref = v.persistentVolumeClaim as Spec | undefined;
    if (!ref) continue;
    const pvc = cluster.get("PersistentVolumeClaim", String(ref.claimName), ns);
    const pv = pvc && (pvc.spec as Spec).volumeName ? cluster.get("PersistentVolume", String((pvc.spec as Spec).volumeName)) : undefined;
    const terms = ((((pv?.spec as Spec | undefined)?.nodeAffinity as Spec | undefined)?.required as Spec | undefined)?.nodeSelectorTerms as Spec[] | undefined) ?? [];
    const names = terms.flatMap((t) => ((t.matchExpressions as Spec[] | undefined) ?? []).filter((e) => e.key === "kubernetes.io/hostname" && e.operator === "In").flatMap((e) => (e.values as string[]) ?? []));
    if (names.length) allowed = allowed ? allowed.filter((n) => names.includes(n)) : names;
  }
  return allowed;
}
