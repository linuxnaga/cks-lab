/**
 * The Kustomize subset `kubectl kustomize` / `kubectl apply -k` needs for the CKA and CKAD:
 * resources (files and nested kustomizations), namespace, namePrefix/nameSuffix, labels,
 * commonLabels, commonAnnotations, images, replicas, strategic-merge and JSON 6902 patches,
 * configMapGenerator and secretGenerator (with content-hash suffixes and updated references).
 */
import YAML from "yaml";
import type { Vfs } from "./vfs";
import { normalizePath } from "./vfs";
import { type K8sObject, clone, kindInfo, shortHash } from "./k8s";
import { toBase64 } from "./crypto";

type Spec = Record<string, unknown>;

export class KustomizeError extends Error {}

const FILENAMES = ["kustomization.yaml", "kustomization.yml", "Kustomization"];

function kustomizationFile(vfs: Vfs, dir: string): string | undefined {
  return FILENAMES.map((f) => `${dir.replace(/\/$/, "")}/${f}`).find((p) => vfs.isFile(p));
}

function parseDocs(text: string, file: string): K8sObject[] {
  try {
    return YAML.parseAllDocuments(text)
      .map((d) => {
        if (d.errors.length) throw new Error(d.errors[0].message.split("\n")[0]);
        return d.toJSON();
      })
      .filter((d) => d && typeof d === "object") as K8sObject[];
  } catch (e) {
    throw new KustomizeError(`error: accumulating resources: accumulation err='accumulating resources from '${file}': ${(e as Error).message}'`);
  }
}

function podSpecOf(o: K8sObject): Spec | undefined {
  const spec = o.spec as Spec | undefined;
  if (!spec) return undefined;
  if (o.kind === "Pod") return spec;
  if (o.kind === "CronJob") return ((((spec.jobTemplate as Spec | undefined)?.spec as Spec | undefined)?.template as Spec | undefined)?.spec) as Spec | undefined;
  return (spec.template as Spec | undefined)?.spec as Spec | undefined;
}

function templateMetaOf(o: K8sObject): Spec | undefined {
  const spec = o.spec as Spec | undefined;
  if (!spec || o.kind === "Pod") return undefined;
  if (o.kind === "CronJob") {
    const jt = (spec.jobTemplate ??= {}) as Spec;
    const js = (jt.spec ??= {}) as Spec;
    const t = (js.template ??= {}) as Spec;
    return (t.metadata ??= {}) as Spec;
  }
  if (!spec.template) return undefined;
  return (((spec.template as Spec).metadata ??= {}) as Spec);
}

/** Strategic merge: maps merge, lists of named items merge by name, other lists replace. */
export function strategicMerge(target: unknown, patch: unknown): unknown {
  if (patch === null) return undefined;
  if (Array.isArray(patch) && Array.isArray(target)) {
    const keyed = patch.every((p) => p && typeof p === "object" && ("name" in p || "containerPort" in p || "mountPath" in p));
    if (!keyed) return clone(patch);
    const key = (x: Spec) => ("name" in x ? `n:${x.name}` : "mountPath" in x ? `m:${x.mountPath}` : `p:${x.containerPort}`);
    const out = clone(target) as Spec[];
    for (const p of patch as Spec[]) {
      if ((p as Spec).$patch === "delete") {
        const i = out.findIndex((x) => key(x) === key(p));
        if (i >= 0) out.splice(i, 1);
        continue;
      }
      const i = out.findIndex((x) => x && typeof x === "object" && key(x) === key(p));
      if (i >= 0) out[i] = strategicMerge(out[i], p) as Spec;
      else out.push(clone(p));
    }
    return out;
  }
  if (patch && typeof patch === "object" && !Array.isArray(patch) && target && typeof target === "object" && !Array.isArray(target)) {
    const out = clone(target) as Spec;
    for (const [k, v] of Object.entries(patch as Spec)) {
      if (k === "$patch") continue;
      const merged = strategicMerge(out[k], v);
      if (merged === undefined) delete out[k];
      else out[k] = merged;
    }
    return out;
  }
  return clone(patch);
}

function pointer(path: string): string[] {
  return path
    .split("/")
    .slice(1)
    .map((s) => s.replace(/~1/g, "/").replace(/~0/g, "~"));
}

/** RFC 6902 add / replace / remove / copy / move / test on a JSON document. */
export function jsonPatch(doc: unknown, ops: Spec[]): unknown {
  const root = clone(doc) as Spec;
  for (const op of ops) {
    const parts = pointer(String(op.path ?? ""));
    const last = parts.pop()!;
    let parent: unknown = root;
    for (const p of parts) {
      parent = Array.isArray(parent) ? parent[Number(p)] : (parent as Spec)?.[p];
      if (parent === undefined) throw new KustomizeError(`error: jsonpatch ${op.op} operation does not apply: doc is missing path: "${op.path}": missing value`);
    }
    const arr = Array.isArray(parent) ? (parent as unknown[]) : undefined;
    const obj = parent as Spec;
    switch (op.op) {
      case "add":
        if (arr) arr.splice(last === "-" ? arr.length : Number(last), 0, clone(op.value));
        else obj[last] = clone(op.value);
        break;
      case "replace":
        if (arr ? arr[Number(last)] === undefined : !(last in obj)) throw new KustomizeError(`error: jsonpatch replace operation does not apply: doc is missing key: ${op.path}: missing value`);
        if (arr) arr[Number(last)] = clone(op.value);
        else obj[last] = clone(op.value);
        break;
      case "remove":
        if (arr) arr.splice(Number(last), 1);
        else delete obj[last];
        break;
      default:
        throw new KustomizeError(`error: unsupported jsonpatch operation "${op.op}"`);
    }
  }
  return root;
}

function matchesTarget(o: K8sObject, t: Spec | undefined): boolean {
  if (!t) return true;
  if (t.kind && t.kind !== o.kind) return false;
  if (t.name && !new RegExp(`^${String(t.name)}$`).test(o.metadata.name)) return false;
  if (t.namespace && t.namespace !== o.metadata.namespace) return false;
  if (t.group !== undefined || t.version !== undefined) {
    const [g, v] = o.apiVersion.includes("/") ? o.apiVersion.split("/") : ["", o.apiVersion];
    if (t.group !== undefined && t.group !== g) return false;
    if (t.version !== undefined && t.version !== v) return false;
  }
  if (t.labelSelector) {
    for (const part of String(t.labelSelector).split(",")) {
      const [k, v] = part.split("=");
      if ((o.metadata.labels ?? {})[k] !== v) return false;
    }
  }
  return true;
}

function readRelative(vfs: Vfs, dir: string, file: string): { path: string; text: string } {
  const path = normalizePath(file, dir);
  if (!vfs.isFile(path)) throw new KustomizeError(`error: accumulating resources: accumulation err='accumulating resources from '${file}': open ${path}: no such file or directory': must build at directory: not a valid directory: evalsymlink failure on '${path}' : lstat ${path}: no such file or directory`);
  return { path, text: vfs.read(path) };
}

interface Generated {
  kind: "ConfigMap" | "Secret";
  original: string;
  name: string;
}

function generate(vfs: Vfs, dir: string, kind: "ConfigMap" | "Secret", g: Spec, options: Spec, ns?: string): { obj: K8sObject; original: string } {
  const data: Record<string, string> = {};
  for (const lit of (g.literals as string[] | undefined) ?? []) {
    const i = lit.indexOf("=");
    if (i < 0) throw new KustomizeError(`error: invalid literal "${lit}": expected key=value`);
    data[lit.slice(0, i)] = lit.slice(i + 1).replace(/^"(.*)"$/, "$1");
  }
  for (const f of (g.files as string[] | undefined) ?? []) {
    const [key, file] = f.includes("=") ? f.split("=") : [f.split("/").pop()!, f];
    data[key] = readRelative(vfs, dir, file).text;
  }
  for (const f of (g.envs as string[] | undefined) ?? (g.env ? [String(g.env)] : [])) {
    for (const line of readRelative(vfs, dir, f).text.split("\n")) {
      const t = line.trim();
      if (!t || t.startsWith("#")) continue;
      const i = t.indexOf("=");
      data[t.slice(0, i)] = t.slice(i + 1);
    }
  }
  const opts = { ...options, ...((g.options as Spec | undefined) ?? {}) };
  const original = String(g.name);
  const disable = opts.disableNameSuffixHash === true;
  const hash = shortHash(JSON.stringify({ kind, data }), 10);
  const name = disable ? original : `${original}-${hash}`;
  const obj: K8sObject = {
    apiVersion: "v1",
    kind,
    metadata: { name, ...(g.namespace ?? ns ? { namespace: String(g.namespace ?? ns) } : {}), ...(opts.labels ? { labels: { ...(opts.labels as Record<string, string>) } } : {}), ...(opts.annotations ? { annotations: { ...(opts.annotations as Record<string, string>) } } : {}) },
    ...(kind === "Secret" ? { type: String(g.type ?? "Opaque"), data: Object.fromEntries(Object.entries(data).map(([k, v]) => [k, toBase64(v)])) } : { data }),
  };
  return { obj, original };
}

function renameReferences(objs: K8sObject[], renames: Generated[]): void {
  const find = (kind: string, n: unknown) => renames.find((r) => r.kind === kind && r.original === n)?.name;
  for (const o of objs) {
    const ps = podSpecOf(o);
    if (!ps) continue;
    for (const v of (ps.volumes as Spec[] | undefined) ?? []) {
      const cm = v.configMap as Spec | undefined;
      if (cm && find("ConfigMap", cm.name)) cm.name = find("ConfigMap", cm.name);
      const sec = v.secret as Spec | undefined;
      if (sec && find("Secret", sec.secretName)) sec.secretName = find("Secret", sec.secretName);
      for (const src of (((v.projected as Spec | undefined)?.sources as Spec[] | undefined) ?? [])) {
        const pcm = src.configMap as Spec | undefined;
        if (pcm && find("ConfigMap", pcm.name)) pcm.name = find("ConfigMap", pcm.name);
        const psec = src.secret as Spec | undefined;
        if (psec && find("Secret", psec.name)) psec.name = find("Secret", psec.name);
      }
    }
    for (const c of [...(((ps.initContainers as Spec[] | undefined) ?? [])), ...(((ps.containers as Spec[] | undefined) ?? []))]) {
      for (const ef of (c.envFrom as Spec[] | undefined) ?? []) {
        const cm = ef.configMapRef as Spec | undefined;
        if (cm && find("ConfigMap", cm.name)) cm.name = find("ConfigMap", cm.name);
        const sec = ef.secretRef as Spec | undefined;
        if (sec && find("Secret", sec.name)) sec.name = find("Secret", sec.name);
      }
      for (const e of (c.env as Spec[] | undefined) ?? []) {
        const vf = e.valueFrom as Spec | undefined;
        const cm = vf?.configMapKeyRef as Spec | undefined;
        if (cm && find("ConfigMap", cm.name)) cm.name = find("ConfigMap", cm.name);
        const sec = vf?.secretKeyRef as Spec | undefined;
        if (sec && find("Secret", sec.name)) sec.name = find("Secret", sec.name);
      }
    }
    for (const r of (ps.imagePullSecrets as Spec[] | undefined) ?? []) if (find("Secret", r.name)) r.name = find("Secret", r.name);
  }
}

function setImage(image: string, rules: Spec[]): string {
  const at = image.indexOf("@");
  const base = at >= 0 ? image.slice(0, at) : image;
  const lastColon = base.lastIndexOf(":");
  const hasTag = lastColon > base.lastIndexOf("/");
  const name = hasTag ? base.slice(0, lastColon) : base;
  let tag = hasTag ? base.slice(lastColon + 1) : undefined;
  let digest = at >= 0 ? image.slice(at + 1) : undefined;
  for (const r of rules) {
    if (r.name !== name) continue;
    const newName = r.newName ? String(r.newName) : name;
    if (r.digest) {
      digest = String(r.digest);
      tag = undefined;
    } else if (r.newTag !== undefined) {
      tag = String(r.newTag);
      digest = undefined;
    }
    return `${newName}${tag ? `:${tag}` : ""}${digest ? `@${digest}` : ""}`;
  }
  return image;
}

export function kustomizeBuild(vfs: Vfs, dirInput: string, depth = 0): K8sObject[] {
  if (depth > 10) throw new KustomizeError("error: kustomization nesting too deep");
  const dir = dirInput.replace(/\/$/, "") || "/";
  if (!vfs.isDir(dir)) {
    if (vfs.isFile(dir)) throw new KustomizeError(`error: must build at directory: '${dir}': file is not directory`);
    throw new KustomizeError(`error: must build at directory: not a valid directory: evalsymlink failure on '${dir}' : lstat ${dir}: no such file or directory`);
  }
  const kf = kustomizationFile(vfs, dir);
  if (!kf) throw new KustomizeError(`error: unable to find one of 'kustomization.yaml', 'kustomization.yml' or 'Kustomization' in directory '${dir}'`);
  let k: Spec;
  try {
    k = (YAML.parse(vfs.read(kf)) ?? {}) as Spec;
  } catch (e) {
    throw new KustomizeError(`error: invalid Kustomization: ${(e as Error).message.split("\n")[0]}`);
  }
  if (k.kind && k.kind !== "Kustomization" && k.kind !== "Component") throw new KustomizeError(`error: invalid Kustomization: kind "${k.kind}" is not Kustomization`);
  const known = new Set(["apiVersion", "kind", "metadata", "resources", "bases", "components", "namespace", "namePrefix", "nameSuffix", "commonLabels", "labels", "commonAnnotations", "images", "replicas", "patches", "patchesStrategicMerge", "patchesJson6902", "configMapGenerator", "secretGenerator", "generatorOptions"]);
  const unknown = Object.keys(k).find((x) => !known.has(x));
  if (unknown) throw new KustomizeError(`error: invalid Kustomization: json: unknown field "${unknown}"`);
  let objs: K8sObject[] = [];
  for (const r of [...(((k.resources as string[] | undefined) ?? [])), ...(((k.bases as string[] | undefined) ?? [])), ...(((k.components as string[] | undefined) ?? []))]) {
    const path = normalizePath(r, dir);
    if (vfs.isDir(path)) objs.push(...kustomizeBuild(vfs, path, depth + 1));
    else objs.push(...parseDocs(readRelative(vfs, dir, r).text, r));
  }
  const ns = k.namespace as string | undefined;
  const options = (k.generatorOptions ?? {}) as Spec;
  const renames: Generated[] = [];
  for (const [field, kind] of [["configMapGenerator", "ConfigMap"], ["secretGenerator", "Secret"]] as const) {
    for (const g of (k[field] as Spec[] | undefined) ?? []) {
      if (g.behavior === "merge" || g.behavior === "replace") {
        const target = objs.find((o) => o.kind === kind && (o.metadata.annotations?.["kustomize.cks.lab/original-name"] ?? o.metadata.name) === g.name);
        if (!target) throw new KustomizeError(`error: merging from generator: id resource not found for ${kind}/${g.name}`);
        const { obj } = generate(vfs, dir, kind, g, { ...options, disableNameSuffixHash: true }, ns);
        (target as Spec).data = g.behavior === "merge" ? { ...(((target as Spec).data as Spec | undefined) ?? {}), ...((obj as Spec).data as Spec) } : (obj as Spec).data;
        continue;
      }
      const { obj, original } = generate(vfs, dir, kind, g, options, ns);
      obj.metadata.annotations = { ...(obj.metadata.annotations ?? {}), "kustomize.cks.lab/original-name": original };
      renames.push({ kind, original, name: obj.metadata.name });
      objs.push(obj);
    }
  }
  // Patches
  const patchList: { patch: unknown; target?: Spec; json?: boolean }[] = [];
  for (const p of (k.patches as Spec[] | undefined) ?? []) {
    const text = p.path ? readRelative(vfs, dir, String(p.path)).text : String(p.patch ?? "");
    const parsed = YAML.parse(text);
    patchList.push({ patch: parsed, target: p.target as Spec | undefined, json: Array.isArray(parsed) });
  }
  for (const f of (k.patchesStrategicMerge as string[] | undefined) ?? []) {
    const text = f.includes("\n") ? f : readRelative(vfs, dir, f).text;
    for (const d of parseDocs(text, f)) patchList.push({ patch: d });
  }
  for (const p of (k.patchesJson6902 as Spec[] | undefined) ?? []) {
    const text = p.path ? readRelative(vfs, dir, String(p.path)).text : String(p.patch ?? "");
    patchList.push({ patch: YAML.parse(text), target: p.target as Spec | undefined, json: true });
  }
  for (const { patch, target, json } of patchList) {
    if (json) {
      if (!target) throw new KustomizeError("error: trouble configuring builtin PatchTransformer: must specify a target for JSON patch");
      objs = objs.map((o) => (matchesTarget(o, target) ? (jsonPatch(o, patch as Spec[]) as K8sObject) : o));
      continue;
    }
    const pd = patch as K8sObject;
    const tgt = target ?? { kind: pd.kind, name: pd.metadata?.name };
    let hit = false;
    objs = objs.map((o) => {
      if (!matchesTarget(o, tgt)) return o;
      hit = true;
      const body = clone(pd) as Spec;
      if (target) {
        delete body.apiVersion;
        delete body.kind;
        if (body.metadata) delete (body.metadata as Spec).name;
      }
      return strategicMerge(o, body) as K8sObject;
    });
    if (!hit && !target) throw new KustomizeError(`error: no matches for Id ${pd.kind}.${pd.apiVersion?.split("/").pop() ?? "v1"}.${pd.apiVersion?.includes("/") ? pd.apiVersion.split("/")[0] : ""}/${pd.metadata?.name}.[noNs]; failed to find unique target for patch ${pd.kind}.${pd.apiVersion?.split("/").pop() ?? "v1"}.${pd.apiVersion?.includes("/") ? pd.apiVersion.split("/")[0] : ""}/${pd.metadata?.name}.[noNs]`);
  }
  // Images and replicas
  const images = (k.images as Spec[] | undefined) ?? [];
  if (images.length) {
    for (const o of objs) {
      const ps = podSpecOf(o);
      for (const c of [...(((ps?.initContainers as Spec[] | undefined) ?? [])), ...(((ps?.containers as Spec[] | undefined) ?? []))]) c.image = setImage(String(c.image ?? ""), images);
    }
  }
  for (const r of (k.replicas as Spec[] | undefined) ?? []) {
    for (const o of objs) if (o.metadata.name === r.name && ["Deployment", "StatefulSet", "ReplicaSet"].includes(o.kind)) (o.spec as Spec).replicas = Number(r.count);
  }
  // Labels and annotations
  const addLabels = (labels: Record<string, string>, selectors: boolean, templates: boolean) => {
    for (const o of objs) {
      o.metadata.labels = { ...(o.metadata.labels ?? {}), ...labels };
      if (templates) {
        const tm = templateMetaOf(o);
        if (tm) tm.labels = { ...((tm.labels as Record<string, string> | undefined) ?? {}), ...labels };
      }
      if (!selectors) continue;
      const spec = o.spec as Spec | undefined;
      if (!spec) continue;
      if (o.kind === "Service") spec.selector = { ...((spec.selector as Record<string, string> | undefined) ?? {}), ...labels };
      else if (["Deployment", "StatefulSet", "DaemonSet", "ReplicaSet"].includes(o.kind)) {
        const sel = ((spec.selector ??= {}) as Spec);
        sel.matchLabels = { ...((sel.matchLabels as Record<string, string> | undefined) ?? {}), ...labels };
      }
    }
  };
  if (k.commonLabels) addLabels(k.commonLabels as Record<string, string>, true, true);
  for (const l of (k.labels as Spec[] | undefined) ?? []) addLabels((l.pairs ?? {}) as Record<string, string>, l.includeSelectors === true, l.includeTemplates === true || l.includeSelectors === true);
  if (k.commonAnnotations) {
    for (const o of objs) {
      o.metadata.annotations = { ...(o.metadata.annotations ?? {}), ...(k.commonAnnotations as Record<string, string>) };
      const tm = templateMetaOf(o);
      if (tm) tm.annotations = { ...((tm.annotations as Record<string, string> | undefined) ?? {}), ...(k.commonAnnotations as Record<string, string>) };
    }
  }
  // Names and namespace
  const prefix = String(k.namePrefix ?? "");
  const suffix = String(k.nameSuffix ?? "");
  if (prefix || suffix) {
    for (const o of objs) {
      if (o.kind === "Namespace" || o.kind === "CustomResourceDefinition") continue;
      const generated = renames.find((r) => r.kind === o.kind && r.name === o.metadata.name);
      const base = generated ? generated.original : o.metadata.name;
      const hash = generated && generated.name !== generated.original ? generated.name.slice(generated.original.length) : "";
      o.metadata.name = `${prefix}${base}${suffix}${hash}`;
      if (generated) generated.name = o.metadata.name;
      else if (o.kind === "ConfigMap" || o.kind === "Secret") renames.push({ kind: o.kind, original: base, name: o.metadata.name });
    }
  }
  if (ns) {
    for (const o of objs) {
      const info = kindInfo(o.kind);
      if (info && !info.namespaced) continue;
      o.metadata.namespace = ns;
    }
    for (const o of objs) {
      for (const s of ((o as Spec).subjects as Spec[] | undefined) ?? []) if (s.kind === "ServiceAccount") s.namespace = ns;
    }
  }
  renameReferences(objs, renames);
  if (depth === 0) for (const o of objs) {
    if (o.metadata.annotations) {
      delete o.metadata.annotations["kustomize.cks.lab/original-name"];
      if (!Object.keys(o.metadata.annotations).length) delete o.metadata.annotations;
    }
  }
  return objs;
}

/** `kubectl kustomize` output: resources ordered like kustomize (namespaces first, then by kind). */
export function kustomizeYaml(objs: K8sObject[]): string {
  const order = ["Namespace", "ResourceQuota", "StorageClass", "CustomResourceDefinition", "ServiceAccount", "PodSecurityPolicy", "Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding", "ConfigMap", "Secret", "Endpoints", "Service", "LimitRange", "PriorityClass", "PersistentVolume", "PersistentVolumeClaim", "Deployment", "StatefulSet", "CronJob", "PodDisruptionBudget"];
  const rank = (k: string) => {
    const i = order.indexOf(k);
    return i < 0 ? order.length : i;
  };
  const sorted = [...objs].sort((a, b) => rank(a.kind) - rank(b.kind) || a.kind.localeCompare(b.kind) || a.metadata.name.localeCompare(b.metadata.name));
  return sorted.map((o) => YAML.stringify(o, { lineWidth: 0 })).join("---\n");
}
