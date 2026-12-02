/**
 * In-process admission beyond Pod Security: ValidatingAdmissionPolicy (CEL) with its
 * bindings, LimitRange defaulting and ResourceQuota enforcement.
 */
import type { K8sObject, LabelSelector } from "./k8s";
import { kindInfo, matchesSelector } from "./k8s";
import { celEval, celParse, CelError } from "./cel";

type Spec = Record<string, unknown>;

interface AdmissionCluster {
  get(kind: string, name: string, namespace?: string): K8sObject | undefined;
  list(kind: string, namespace?: string | null): K8sObject[];
  namespaceLabels(ns: string): Record<string, string>;
}

export type Operation = "CREATE" | "UPDATE" | "DELETE";

export class AdmissionDenied extends Error {
  constructor(message: string, public code = 403) {
    super(message);
  }
}

/** `deployments.apps "web"`: how the API server names an object in errors. */
export function resourceRef(o: K8sObject): string {
  const info = kindInfo(o.kind);
  const group = info?.apiVersion.includes("/") ? info.apiVersion.split("/")[0] : "";
  return `${info?.plural ?? o.kind.toLowerCase()}${group ? "." + group : ""} "${o.metadata.name}"`;
}

// ---------------------------------------------------------------------------
// ValidatingAdmissionPolicy
// ---------------------------------------------------------------------------

interface ResourceRule {
  apiGroups?: string[];
  apiVersions?: string[];
  operations?: string[];
  resources?: string[];
}

/** Compile-checks a policy's expressions the way the API server does on create. */
export function validatePolicy(o: K8sObject): void {
  const spec = (o.spec ?? {}) as Spec;
  const invalid = (field: string, expr: string, e: unknown) =>
    new AdmissionDenied(`The ValidatingAdmissionPolicy "${o.metadata.name}" is invalid: ${field}: Invalid value: "${expr}": compilation failed: ${(e as Error).message}`, 422);
  const check = (list: unknown, path: string) =>
    ((list as Spec[] | undefined) ?? []).forEach((v, i) => {
      for (const key of ["expression", "messageExpression"]) {
        const expr = v[key];
        if (typeof expr !== "string") continue;
        try {
          celParse(expr);
        } catch (e) {
          throw invalid(`${path}[${i}].${key}`, expr, e);
        }
      }
    });
  if (!((spec.validations as unknown[] | undefined) ?? []).length && !((spec.auditAnnotations as unknown[] | undefined) ?? []).length) {
    throw new AdmissionDenied(`The ValidatingAdmissionPolicy "${o.metadata.name}" is invalid: spec.validations: Required value: validations or auditAnnotations must contain at least one item`, 422);
  }
  if (!((spec.matchConstraints as Spec | undefined)?.resourceRules as unknown[] | undefined)?.length) {
    throw new AdmissionDenied(`The ValidatingAdmissionPolicy "${o.metadata.name}" is invalid: spec.matchConstraints.resourceRules: Required value`, 422);
  }
  const fp = spec.failurePolicy;
  if (fp !== undefined && fp !== "Fail" && fp !== "Ignore") throw new AdmissionDenied(`The ValidatingAdmissionPolicy "${o.metadata.name}" is invalid: spec.failurePolicy: Unsupported value: "${fp}": supported values: "Fail", "Ignore"`, 422);
  check(spec.validations, "spec.validations");
  check(spec.matchConditions, "spec.matchConditions");
  check(spec.variables, "spec.variables");
}

export function validateBinding(o: K8sObject): void {
  const spec = (o.spec ?? {}) as Spec;
  const name = o.metadata.name;
  if (!spec.policyName) throw new AdmissionDenied(`The ValidatingAdmissionPolicyBinding "${name}" is invalid: spec.policyName: Required value`, 422);
  const actions = (spec.validationActions as string[] | undefined) ?? [];
  if (!actions.length) throw new AdmissionDenied(`The ValidatingAdmissionPolicyBinding "${name}" is invalid: spec.validationActions: Required value: at least one validation action is required`, 422);
  for (const [i, a] of actions.entries()) {
    if (!["Deny", "Warn", "Audit"].includes(a)) throw new AdmissionDenied(`The ValidatingAdmissionPolicyBinding "${name}" is invalid: spec.validationActions[${i}]: Unsupported value: "${a}": supported values: "Audit", "Deny", "Warn"`, 422);
  }
  const pr = spec.paramRef as Spec | undefined;
  if (pr && !pr.parameterNotFoundAction) throw new AdmissionDenied(`The ValidatingAdmissionPolicyBinding "${name}" is invalid: spec.paramRef.parameterNotFoundAction: Required value`, 422);
  if (pr && pr.name && pr.selector) throw new AdmissionDenied(`The ValidatingAdmissionPolicyBinding "${name}" is invalid: spec.paramRef: Forbidden: name and selector are mutually exclusive`, 422);
  if (actions.includes("Deny") && actions.includes("Warn")) throw new AdmissionDenied(`The ValidatingAdmissionPolicyBinding "${name}" is invalid: spec.validationActions: Invalid value: ["Deny","Warn"]: must not contain both Deny and Warn (repeating the same validation failure information in the API response and headers serves no purpose)`, 422);
}

function ruleMatches(rules: ResourceRule[] | undefined, o: K8sObject, op: Operation): boolean {
  const info = kindInfo(o.kind);
  if (!info) return false;
  const group = info.apiVersion.includes("/") ? info.apiVersion.split("/")[0] : "";
  const version = info.apiVersion.split("/").pop()!;
  const any = (list: string[] | undefined, v: string) => (list ?? []).some((x) => x === "*" || x === v);
  return (rules ?? []).some((r) => any(r.apiGroups, group) && any(r.apiVersions, version) && any(r.operations, op) && any(r.resources, info.plural));
}

function bindingMatches(c: AdmissionCluster, binding: K8sObject, o: K8sObject): boolean {
  const mr = ((binding.spec as Spec | undefined)?.matchResources ?? {}) as { namespaceSelector?: LabelSelector; objectSelector?: LabelSelector };
  const info = kindInfo(o.kind);
  if (info?.namespaced && mr.namespaceSelector && !matchesSelector(c.namespaceLabels(o.metadata.namespace ?? "default"), mr.namespaceSelector)) return false;
  if (!info?.namespaced && mr.namespaceSelector && Object.keys(mr.namespaceSelector).length && o.kind === "Namespace" && !matchesSelector(c.namespaceLabels(o.metadata.name), mr.namespaceSelector)) return false;
  if (mr.objectSelector && !matchesSelector(o.metadata.labels, mr.objectSelector)) return false;
  return true;
}

export interface PolicyResult {
  warnings: string[];
  audit: string[];
}

/**
 * Runs every bound ValidatingAdmissionPolicy against `o`. Throws AdmissionDenied
 * for a Deny binding; returns warnings for Warn bindings.
 */
export function runAdmissionPolicies(c: AdmissionCluster, o: K8sObject, old: K8sObject | undefined, op: Operation, username = "kubernetes-admin"): PolicyResult {
  const result: PolicyResult = { warnings: [], audit: [] };
  const bindings = c.list("ValidatingAdmissionPolicyBinding");
  if (!bindings.length) return result;
  const ns = o.metadata.namespace;
  const nsObj = ns ? (c.get("Namespace", ns) ?? null) : null;
  const strip = (x: K8sObject | undefined) => (x ? JSON.parse(JSON.stringify(x)) : null);
  for (const policy of c.list("ValidatingAdmissionPolicy")) {
    const spec = (policy.spec ?? {}) as Spec;
    const mc = (spec.matchConstraints ?? {}) as { resourceRules?: ResourceRule[]; namespaceSelector?: LabelSelector; objectSelector?: LabelSelector };
    if (!ruleMatches(mc.resourceRules, o, op)) continue;
    if (mc.namespaceSelector && ns && !matchesSelector(c.namespaceLabels(ns), mc.namespaceSelector)) continue;
    if (mc.objectSelector && !matchesSelector(o.metadata.labels, mc.objectSelector)) continue;
    const ignore = spec.failurePolicy === "Ignore";
    for (const binding of bindings.filter((b) => (b.spec as Spec | undefined)?.policyName === policy.metadata.name)) {
      if (!bindingMatches(c, binding, o)) continue;
      const actions = ((binding.spec as Spec).validationActions as string[] | undefined) ?? [];
      const prefix = `ValidatingAdmissionPolicy '${policy.metadata.name}' with binding '${binding.metadata.name}' denied request: `;
      const fail = (msg: string) => {
        if (actions.includes("Deny")) throw new AdmissionDenied(`${resourceRef(o)} is forbidden: ${prefix}${msg}`);
        if (actions.includes("Warn")) result.warnings.push(`Warning: Validation failed for ValidatingAdmissionPolicy '${policy.metadata.name}' with binding '${binding.metadata.name}': ${msg}`);
        if (actions.includes("Audit")) result.audit.push(`${policy.metadata.name}/${binding.metadata.name}: ${msg}`);
      };
      let paramSets: (unknown | null)[] = [null];
      const pk = spec.paramKind as { apiVersion?: string; kind?: string } | undefined;
      if (pk?.kind) {
        const pr = (binding.spec as Spec).paramRef as { name?: string; namespace?: string; selector?: LabelSelector; parameterNotFoundAction?: string } | undefined;
        if (!pr) {
          fail(`failed to configure binding: paramRef is required when paramKind is set`);
          continue;
        }
        const pinfo = kindInfo(pk.kind);
        const pns = pinfo?.namespaced ? (pr.namespace ?? ns) : undefined;
        const found = pr.name
          ? [c.get(pk.kind, pr.name, pns)].filter((x): x is K8sObject => !!x)
          : c.list(pk.kind, pns ?? null).filter((x) => (!pns || x.metadata.namespace === pns) && matchesSelector(x.metadata.labels, pr.selector ?? {}));
        if (!found.length) {
          if ((pr.parameterNotFoundAction ?? "Deny") === "Deny") fail("failed to configure binding: no params found for policy binding with `Deny` parameterNotFoundAction");
          continue;
        }
        paramSets = found.map((x) => strip(x));
      }
      for (const params of paramSets) {
      const env: Record<string, unknown> = {
        object: op === "DELETE" ? null : strip(o),
        oldObject: strip(old),
        request: { operation: op, namespace: ns ?? "", name: o.metadata.name, kind: { group: "", version: "v1", kind: o.kind }, userInfo: { username, groups: username === "kubernetes-admin" ? ["kubeadm:cluster-admins", "system:authenticated"] : ["system:serviceaccounts", "system:authenticated"] } },
        namespaceObject: strip(nsObj ?? undefined),
        params,
        authorizer: null,
      };
      // Variables are evaluated lazily in real Kubernetes; evaluating them eagerly is equivalent here.
      const variables: Record<string, unknown> = {};
      env.variables = variables;
      let broken = false;
      for (const v of (spec.variables as { name: string; expression: string }[] | undefined) ?? []) {
        try {
          variables[v.name] = celEval(v.expression, env);
        } catch (e) {
          if (!ignore) fail(`expression '${v.expression}' resulted in error: ${(e as Error).message}`);
          broken = true;
          break;
        }
      }
      if (broken) continue;
      let matched = true;
      for (const m of (spec.matchConditions as { name: string; expression: string }[] | undefined) ?? []) {
        try {
          const r = celEval(m.expression, env);
          if (r !== true) {
            matched = false;
            break;
          }
        } catch (e) {
          if (!ignore) fail(`failed to evaluate matchCondition '${m.name}': ${(e as Error).message}`);
          matched = false;
          break;
        }
      }
      if (!matched) continue;
      for (const v of (spec.validations as { expression: string; message?: string; messageExpression?: string }[] | undefined) ?? []) {
        let r: unknown;
        try {
          r = celEval(v.expression, env);
        } catch (e) {
          if (!ignore) fail(`expression '${v.expression}' resulted in error: ${(e as Error).message}`);
          continue;
        }
        if (r === true) continue;
        if (r !== false) {
          if (!ignore) fail(`expression '${v.expression}' resulted in error: ${new CelError("expected boolean result").message}`);
          continue;
        }
        let msg = v.message ?? `failed expression: ${v.expression}`;
        if (v.messageExpression) {
          try {
            const m = celEval(v.messageExpression, env);
            if (typeof m === "string" && m.trim()) msg = m;
          } catch {
            // A failing messageExpression falls back to message.
          }
        }
        fail(msg);
      }
      }
    }
  }
  return result;
}

// ---------------------------------------------------------------------------
// Quantities, LimitRange and ResourceQuota
// ---------------------------------------------------------------------------

const SUFFIX: Record<string, number> = { m: 1e-3, "": 1, k: 1e3, K: 1e3, M: 1e6, G: 1e9, T: 1e12, Ki: 1024, Mi: 1024 ** 2, Gi: 1024 ** 3, Ti: 1024 ** 4 };

export function parseQuantity(q: unknown): number {
  const m = String(q ?? "").trim().match(/^(\d+(?:\.\d+)?)(m|k|K|M|G|T|Ki|Mi|Gi|Ti)?$/);
  if (!m) return NaN;
  return Number(m[1]) * SUFFIX[m[2] ?? ""];
}

/** Formats `used` in the units the quota itself was written in. */
export function formatQuantity(n: number, like: string, resource: string): string {
  if (/cpu/.test(resource)) {
    if (/m$/.test(like) || !Number.isInteger(n)) return `${Math.round(n * 1000)}m`;
    return String(n);
  }
  if (/memory|storage/.test(resource)) {
    for (const s of ["Gi", "Mi", "Ki"]) if (n >= SUFFIX[s] && Number.isInteger(n / SUFFIX[s])) return `${n / SUFFIX[s]}${s}`;
    return String(n);
  }
  return String(n);
}

const COMPUTE = ["requests.cpu", "requests.memory", "limits.cpu", "limits.memory", "cpu", "memory"];

/** Applies LimitRange container defaults (defaultRequest / default) to a pod spec in place. */
export function applyLimitRanges(c: AdmissionCluster, ns: string, spec: Spec): void {
  for (const lr of c.list("LimitRange", ns)) {
    for (const item of (((lr.spec as Spec | undefined)?.limits as Spec[] | undefined) ?? []).filter((l) => (l.type ?? "Container") === "Container")) {
      for (const ctr of (spec.containers as Spec[] | undefined) ?? []) {
        if (ctr.name === "istio-proxy") continue;
        const res = (ctr.resources ??= {}) as Spec;
        const def = item.default as Record<string, string> | undefined;
        const defReq = item.defaultRequest as Record<string, string> | undefined;
        if (def) {
          const limits = (res.limits ??= {}) as Record<string, string>;
          for (const [k, v] of Object.entries(def)) limits[k] ??= v;
        }
        const requests = (res.requests ??= {}) as Record<string, string>;
        for (const [k, v] of Object.entries(defReq ?? {})) requests[k] ??= v;
        // A container with a limit but no request requests its limit.
        for (const [k, v] of Object.entries((res.limits as Record<string, string> | undefined) ?? {})) requests[k] ??= v;
        if (!Object.keys(requests).length) delete res.requests;
        if (!Object.keys(res).length) delete ctr.resources;
      }
    }
  }
}

/** Checks LimitRange max/min for each container. */
export function checkLimitRanges(c: AdmissionCluster, pod: K8sObject): void {
  const ns = pod.metadata.namespace ?? "default";
  for (const lr of c.list("LimitRange", ns)) {
    for (const item of (((lr.spec as Spec | undefined)?.limits as Spec[] | undefined) ?? []).filter((l) => (l.type ?? "Container") === "Container")) {
      for (const ctr of ((pod.spec as Spec).containers as Spec[] | undefined) ?? []) {
        if (ctr.name === "istio-proxy") continue;
        const res = (ctr.resources ?? {}) as Spec;
        for (const [k, max] of Object.entries((item.max as Record<string, string> | undefined) ?? {})) {
          const lim = (res.limits as Record<string, string> | undefined)?.[k];
          if (lim === undefined) throw new AdmissionDenied(`pods "${pod.metadata.name}" is forbidden: maximum ${k} usage per Container is ${max}.  No limit is specified`);
          if (parseQuantity(lim) > parseQuantity(max)) throw new AdmissionDenied(`pods "${pod.metadata.name}" is forbidden: maximum ${k} usage per Container is ${max}, but limit is ${lim}`);
        }
        for (const [k, min] of Object.entries((item.min as Record<string, string> | undefined) ?? {})) {
          const req = (res.requests as Record<string, string> | undefined)?.[k];
          if (req !== undefined && parseQuantity(req) < parseQuantity(min)) throw new AdmissionDenied(`pods "${pod.metadata.name}" is forbidden: minimum ${k} usage per Container is ${min}, but request is ${req}`);
        }
      }
    }
  }
}

function podUsage(pod: K8sObject): Record<string, number> {
  const u: Record<string, number> = { pods: 1, "requests.cpu": 0, "requests.memory": 0, "limits.cpu": 0, "limits.memory": 0 };
  for (const ctr of ((pod.spec as Spec | undefined)?.containers as Spec[] | undefined) ?? []) {
    const res = (ctr.resources ?? {}) as { requests?: Record<string, string>; limits?: Record<string, string> };
    for (const r of ["cpu", "memory"]) {
      u[`requests.${r}`] += parseQuantity(res.requests?.[r] ?? 0) || 0;
      u[`limits.${r}`] += parseQuantity(res.limits?.[r] ?? 0) || 0;
    }
  }
  u.cpu = u["requests.cpu"];
  u.memory = u["requests.memory"];
  return u;
}

/** Current usage for each resource a quota tracks. */
export function quotaUsage(c: AdmissionCluster, quota: K8sObject): Record<string, number> {
  const ns = quota.metadata.namespace ?? "default";
  const hard = (((quota.spec as Spec | undefined)?.hard ?? {}) as Record<string, string>);
  const used: Record<string, number> = {};
  const pods = c.list("Pod", ns);
  for (const key of Object.keys(hard)) {
    if (key === "pods" || COMPUTE.includes(key)) used[key] = pods.reduce((s, p) => s + (podUsage(p)[key] ?? 0), 0);
    else if (key.startsWith("count/")) {
      const [plural] = key.slice(6).split(".");
      used[key] = c.list(plural === "deployments" ? "Deployment" : plural === "secrets" ? "Secret" : plural === "configmaps" ? "ConfigMap" : plural === "services" ? "Service" : plural === "pods" ? "Pod" : "", ns).length;
    } else if (key === "services") used[key] = c.list("Service", ns).length;
    else if (key === "secrets") used[key] = c.list("Secret", ns).length;
    else if (key === "configmaps") used[key] = c.list("ConfigMap", ns).length;
    else used[key] = 0;
  }
  return used;
}

/** Enforces every ResourceQuota in the pod's namespace. */
export function checkQuota(c: AdmissionCluster, pod: K8sObject): void {
  const ns = pod.metadata.namespace ?? "default";
  const want = podUsage(pod);
  for (const q of c.list("ResourceQuota", ns)) {
    const hard = (((q.spec as Spec | undefined)?.hard ?? {}) as Record<string, string>);
    const missing: string[] = [];
    for (const key of Object.keys(hard).filter((k) => COMPUTE.includes(k)).sort()) {
      const [kind, res] = key.includes(".") ? key.split(".") : ["requests", key];
      const lacking = (((pod.spec as Spec).containers as Spec[] | undefined) ?? []).filter((ctr) => !((ctr.resources as Spec | undefined)?.[kind] as Record<string, string> | undefined)?.[res]).map((ctr) => String(ctr.name));
      if (lacking.length) missing.push(`${key} for: ${lacking.join(",")}`);
    }
    if (missing.length) throw new AdmissionDenied(`pods "${pod.metadata.name}" is forbidden: failed quota: ${q.metadata.name}: must specify ${missing.join("; ")}`);
    const used = quotaUsage(c, q);
    const over = Object.keys(hard).filter((k) => (k === "pods" || COMPUTE.includes(k)) && used[k] + (want[k] ?? 0) > parseQuantity(hard[k]) + 1e-9);
    if (over.length) {
      const fmt = (vals: Record<string, number>) => over.map((k) => `${k}=${formatQuantity(vals[k] ?? 0, hard[k], k)}`).join(",");
      throw new AdmissionDenied(`pods "${pod.metadata.name}" is forbidden: exceeded quota: ${q.metadata.name}, requested: ${fmt(want)}, used: ${fmt(used)}, limited: ${over.map((k) => `${k}=${hard[k]}`).join(",")}`);
    }
  }
}

/** Object-count quotas (count/deployments.apps, secrets, services ...) for non-pod creates. */
export function checkCountQuota(c: AdmissionCluster, o: K8sObject): void {
  const ns = o.metadata.namespace;
  if (!ns || o.kind === "Pod") return;
  const info = kindInfo(o.kind);
  if (!info) return;
  const group = info.apiVersion.includes("/") ? info.apiVersion.split("/")[0] : "";
  const keys = [`count/${info.plural}${group ? "." + group : ""}`, ...(group ? [] : [info.plural])];
  for (const q of c.list("ResourceQuota", ns)) {
    const hard = (((q.spec as Spec | undefined)?.hard ?? {}) as Record<string, string>);
    const key = keys.find((k) => hard[k] !== undefined);
    if (!key) continue;
    const used = c.list(o.kind, ns).length;
    if (used + 1 > Number(hard[key])) throw new AdmissionDenied(`${resourceRef(o)} is forbidden: exceeded quota: ${q.metadata.name}, requested: ${key}=1, used: ${key}=${used}, limited: ${key}=${hard[key]}`);
  }
}
