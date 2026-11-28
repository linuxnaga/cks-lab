/** Audit policy evaluation (audit.k8s.io/v1 Policy): which level a request is logged at. */
import YAML from "yaml";

export type AuditLevel = "None" | "Metadata" | "Request" | "RequestResponse";

export interface AuditRequest {
  user: string;
  groups?: string[];
  verb: string;
  /** Resource plural, optionally with a subresource: "pods" or "pods/exec". */
  resource?: string;
  /** API group of the resource ("" for core). */
  group?: string;
  namespace?: string;
  name?: string;
  /** Non-resource URL such as /healthz (instead of a resource). */
  path?: string;
}

interface GroupResources {
  group?: string;
  resources?: string[];
  resourceNames?: string[];
}

interface PolicyRule {
  level?: string;
  users?: string[];
  userGroups?: string[];
  verbs?: string[];
  resources?: GroupResources[];
  namespaces?: string[];
  nonResourceURLs?: string[];
  omitStages?: string[];
}

export interface AuditPolicy {
  rules: PolicyRule[];
  omitStages: string[];
}

export function parseAuditPolicy(content: string): AuditPolicy | { error: string } {
  try {
    const doc = YAML.parse(content) as { kind?: string; rules?: PolicyRule[]; omitStages?: string[] } | null;
    if (!doc || doc.kind !== "Policy") return { error: "not an audit.k8s.io Policy" };
    if (!Array.isArray(doc.rules)) return { error: "rules: Required value" };
    return { rules: doc.rules, omitStages: doc.omitStages ?? [] };
  } catch (e) {
    return { error: `yaml: ${(e as Error).message.split("\n")[0]}` };
  }
}

function matchResource(rule: PolicyRule, req: AuditRequest): boolean {
  if (req.path !== undefined) {
    if (!rule.nonResourceURLs) return !rule.resources && !rule.namespaces;
    return rule.nonResourceURLs.some((u) => u === req.path || (u.endsWith("*") && req.path!.startsWith(u.slice(0, -1))));
  }
  if (rule.nonResourceURLs && !rule.resources) return false;
  if (rule.namespaces && rule.namespaces.length) {
    if (!req.namespace) return rule.namespaces.includes("");
    if (!rule.namespaces.includes(req.namespace)) return false;
  }
  if (!rule.resources || !rule.resources.length) return true;
  const [res, sub] = (req.resource ?? "").split("/");
  return rule.resources.some((gr) => {
    if ((gr.group ?? "") !== (req.group ?? "") && gr.group !== "*") return false;
    if (gr.resourceNames?.length && (!req.name || !gr.resourceNames.includes(req.name))) return false;
    if (!gr.resources || !gr.resources.length) return true;
    return gr.resources.some((r) => {
      if (r === "*" || r === "*/*") return true;
      if (sub) return r === `${res}/${sub}` || r === `*/${sub}` || r === `${res}/*`;
      return r === res;
    });
  });
}

/** First matching rule wins; a request no rule matches is not logged. */
export function auditLevelFor(policy: AuditPolicy, req: AuditRequest): { level: AuditLevel; rule?: number } {
  for (let i = 0; i < policy.rules.length; i++) {
    const r = policy.rules[i];
    if (r.users?.length && !r.users.includes(req.user)) continue;
    if (r.userGroups?.length && !(req.groups ?? []).some((g) => r.userGroups!.includes(g))) continue;
    if (r.verbs?.length && !r.verbs.includes(req.verb)) continue;
    if (!matchResource(r, req)) continue;
    const level = (["None", "Metadata", "Request", "RequestResponse"].includes(String(r.level)) ? r.level : "None") as AuditLevel;
    return { level, rule: i };
  }
  return { level: "None" };
}
