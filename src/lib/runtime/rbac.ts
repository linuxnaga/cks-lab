/** RBAC authorizer used by `kubectl auth can-i` and the verify engine. */
import type { Cluster } from "./cluster";
import type { K8sObject } from "./k8s";
import { matchesSelector, resolveKind, type LabelSelector } from "./k8s";

type Spec = Record<string, unknown>;

export interface Subject {
  user: string;
  groups: string[];
  /** For service accounts: namespace/name */
  serviceAccount?: { namespace: string; name: string };
}

export function parseSubject(as: string, groups: string[] = []): Subject {
  const m = as.match(/^system:serviceaccount:([^:]+):(.+)$/);
  if (m) {
    return { user: as, groups: ["system:serviceaccounts", `system:serviceaccounts:${m[1]}`, "system:authenticated", ...groups], serviceAccount: { namespace: m[1], name: m[2] } };
  }
  if (as === "system:anonymous") return { user: as, groups: [...groups, "system:unauthenticated"] };
  const node = as.startsWith("system:node:") ? ["system:nodes"] : [];
  const base = as === "kubernetes-admin" ? ["kubeadm:cluster-admins"] : [];
  return { user: as, groups: [...base, ...node, ...groups, "system:authenticated"] };
}

function subjectMatches(subjects: Spec[] | undefined, s: Subject, bindingNs?: string): boolean {
  return (subjects ?? []).some((sub) => {
    if (sub.kind === "User") return sub.name === s.user;
    if (sub.kind === "Group") return s.groups.includes(String(sub.name));
    if (sub.kind === "ServiceAccount") {
      const ns = (sub.namespace as string | undefined) ?? bindingNs;
      return !!s.serviceAccount && s.serviceAccount.name === sub.name && s.serviceAccount.namespace === ns;
    }
    return false;
  });
}

function ruleMatches(rule: Spec, verb: string, apiGroup: string, resource: string, subresource: string | undefined, name?: string): boolean {
  const verbs = (rule.verbs as string[]) ?? [];
  const groups = (rule.apiGroups as string[]) ?? [];
  const resources = (rule.resources as string[]) ?? [];
  const names = rule.resourceNames as string[] | undefined;
  if (!verbs.includes("*") && !verbs.includes(verb)) return false;
  if (!groups.includes("*") && !groups.includes(apiGroup)) return false;
  const full = subresource ? `${resource}/${subresource}` : resource;
  if (!resources.includes("*") && !resources.includes(full) && !(subresource && resources.includes(`*/${subresource}`))) return false;
  if (names && names.length) {
    if (!name) return false;
    if (!names.includes(name)) return false;
  }
  return true;
}

function rulesOf(cluster: Cluster, roleRef: Spec, ns?: string): Spec[] {
  const kind = String(roleRef.kind);
  const role = kind === "ClusterRole" ? cluster.get("ClusterRole", String(roleRef.name)) : cluster.get("Role", String(roleRef.name), ns);
  const own = ((role as Spec | undefined)?.rules as Spec[]) ?? [];
  return kind === "ClusterRole" && role ? [...own, ...aggregatedRules(cluster, role)] : own;
}

export interface CanResult {
  allowed: boolean;
  via?: string;
}

export function can(cluster: Cluster, subject: Subject, verb: string, resourceToken: string, namespace: string | undefined, name?: string): CanResult {
  if (subject.groups.includes("system:masters")) return { allowed: true, via: "system:masters" };
  let [resource, subresource] = resourceToken.split("/");
  let apiGroup = "";
  const info = resolveKind(resource);
  if (info) {
    resource = info.plural;
    apiGroup = info.apiVersion.includes("/") ? info.apiVersion.split("/")[0] : "";
  } else if (resource.includes(".")) {
    const [r, ...g] = resource.split(".");
    resource = r;
    apiGroup = g.join(".");
  }
  for (const crb of cluster.list("ClusterRoleBinding")) {
    const b = crb as Spec;
    if (!subjectMatches(b.subjects as Spec[], subject)) continue;
    if (rulesOf(cluster, b.roleRef as Spec).some((r) => ruleMatches(r, verb, apiGroup, resource, subresource, name))) return { allowed: true, via: `ClusterRoleBinding/${crb.metadata.name}` };
  }
  if (namespace) {
    for (const rb of cluster.list("RoleBinding", namespace)) {
      const b = rb as Spec;
      if (!subjectMatches(b.subjects as Spec[], subject, namespace)) continue;
      if (rulesOf(cluster, b.roleRef as Spec, namespace).some((r) => ruleMatches(r, verb, apiGroup, resource, subresource, name))) return { allowed: true, via: `RoleBinding/${namespace}/${rb.metadata.name}` };
    }
  }
  return { allowed: false };
}

/**
 * Runs the API server's authorizer chain (--authorization-mode, evaluated in order).
 * Node and Webhook have no opinion here; RBAC allows or passes; AlwaysAllow/AlwaysDeny decide.
 */
export function authorizeChain(modes: string[], cluster: Cluster, subject: Subject, verb: string, resourceToken: string, namespace: string | undefined, name?: string): CanResult {
  for (const mode of modes) {
    if (mode === "AlwaysAllow") return { allowed: true, via: "AlwaysAllow" };
    if (mode === "AlwaysDeny") return { allowed: false, via: "AlwaysDeny" };
    if (mode === "RBAC") {
      const res = can(cluster, subject, verb, resourceToken, namespace, name);
      if (res.allowed) return res;
    }
  }
  return { allowed: false };
}

export function bindingsFor(cluster: Cluster, subject: Subject): K8sObject[] {
  return [...cluster.list("ClusterRoleBinding"), ...cluster.list("RoleBinding", null)].filter((b) => subjectMatches((b as Spec).subjects as Spec[], subject, b.metadata.namespace));
}

/**
 * Rules the ClusterRole aggregation controller adds: from ClusterRoles matching `aggregationRule`
 * selectors, and for the built-in admin/edit/view roles from those labelled
 * rbac.authorization.k8s.io/aggregate-to-<role>: "true".
 */
export function aggregatedRules(cluster: Cluster, role: K8sObject): Spec[] {
  const selectors = ((((role as Spec).aggregationRule as Spec | undefined)?.clusterRoleSelectors as LabelSelector[] | undefined) ?? []).slice();
  if (["admin", "edit", "view"].includes(role.metadata.name) && role.metadata.labels?.["kubernetes.io/bootstrapping"] === "rbac-defaults") {
    selectors.push({ matchLabels: { [`rbac.authorization.k8s.io/aggregate-to-${role.metadata.name}`]: "true" } });
  }
  if (!selectors.length) return [];
  return cluster
    .list("ClusterRole")
    .filter((r) => r !== role && selectors.some((sel) => matchesSelector(r.metadata.labels, sel)))
    .flatMap((r) => ((r as Spec).rules as Spec[] | undefined) ?? []);
}
