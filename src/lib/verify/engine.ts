/**
 * Verification engine: evaluates a lab's objective checks against the live MockRuntime
 * (files, YAML paths, static pod flags, cluster objects, network reachability, RBAC,
 * kubelet/AppArmor/service state, command output and shell history).
 */
import YAML from "yaml";
import type { Check, Comparator, Lab } from "../types";
import { MockRuntime } from "../runtime/runtime";
import { MANIFEST_PATH, parseStaticPod } from "../runtime/control-plane";
import { deepEqual, matchesSelector, parseSelectorString, queryAll, resolveKind } from "../runtime/k8s";
import { normalizePath } from "../runtime/vfs";
import { probe } from "../runtime/commands/net";
import { parseSubject } from "../runtime/rbac";
import { auditLevelFor, parseAuditPolicy } from "../runtime/audit";
import { stripAnsi } from "../runtime/commands/util";

export interface CheckResult {
  check: Check;
  passed: boolean;
  message: string;
}

export interface ObjectiveResult {
  id: string;
  text: string;
  passed: boolean;
  results: CheckResult[];
}

export interface VerifyReport {
  passed: boolean;
  objectives: ObjectiveResult[];
  score: number; // 0..100
}

function show(v: unknown): string {
  if (v === undefined) return "<unset>";
  if (typeof v === "string") return JSON.stringify(v);
  return JSON.stringify(v);
}

export function compare(values: unknown[], c: Comparator): { ok: boolean; expected: string } {
  if ("equals" in c) return { ok: values.some((v) => deepEqual(v, c.equals)), expected: `= ${show(c.equals)}` };
  if ("notEquals" in c) return { ok: !values.some((v) => deepEqual(v, c.notEquals)), expected: `!= ${show(c.notEquals)}` };
  if ("contains" in c) return { ok: values.some((v) => (typeof v === "string" ? v : JSON.stringify(v ?? "")).includes(c.contains)), expected: `contains ${show(c.contains)}` };
  if ("notContains" in c) return { ok: !values.some((v) => (typeof v === "string" ? v : JSON.stringify(v ?? "")).includes(c.notContains)), expected: `does not contain ${show(c.notContains)}` };
  if ("matches" in c) {
    const re = new RegExp(c.matches, "m");
    return { ok: values.some((v) => re.test(typeof v === "string" ? v : JSON.stringify(v ?? ""))), expected: `matches /${c.matches}/` };
  }
  if ("exists" in c) return { ok: values.length > 0 && values.some((v) => v !== undefined && v !== null), expected: "is set" };
  if ("absent" in c) return { ok: values.length === 0 || values.every((v) => v === undefined || v === null), expected: "is not set" };
  if ("includes" in c) {
    const flat = values.flatMap((v) => (Array.isArray(v) ? v : [v]));
    return { ok: flat.some((v) => deepEqual(v, c.includes)), expected: `includes ${show(c.includes)}` };
  }
  if ("gte" in c) return { ok: values.some((v) => Number(v) >= c.gte), expected: `>= ${c.gte}` };
  if ("lte" in c) return { ok: values.some((v) => Number(v) <= c.lte), expected: `<= ${c.lte}` };
  return { ok: false, expected: "?" };
}

function comparatorOf(check: Check): Comparator {
  const c = check as unknown as Record<string, unknown>;
  for (const k of ["equals", "notEquals", "contains", "notContains", "matches", "exists", "absent", "includes", "gte", "lte"]) if (k in c) return { [k]: c[k] } as Comparator;
  return { exists: true };
}

function modeWithin(actual: string, max: string): boolean {
  const a = actual.padStart(4, "0").slice(-4);
  const m = max.padStart(4, "0").slice(-4);
  return [0, 1, 2, 3].every((i) => (Number(a[i]) & ~Number(m[i])) === 0);
}

export function runCheck(rt: MockRuntime, check: Check): CheckResult {
  const r = (passed: boolean, message: string): CheckResult => ({ check, passed, message });
  const vfs = rt.vfs;
  switch (check.type) {
    case "fileExists": {
      const exists = vfs.exists(normalizePath(check.path));
      return check.negate ? r(!exists, exists ? `${check.path} should not exist` : `${check.path} removed`) : r(exists, exists ? `${check.path} exists` : `${check.path} not found`);
    }
    case "fileContains": {
      const p = normalizePath(check.path);
      if (!vfs.isFile(p)) return r(!!check.negate, `${check.path} not found`);
      const re = new RegExp(check.pattern, check.flags ?? "m");
      const found = re.test(vfs.read(p));
      return check.negate ? r(!found, found ? `${check.path} still matches /${check.pattern}/` : `${check.path} does not match /${check.pattern}/`) : r(found, found ? `${check.path} matches /${check.pattern}/` : `${check.path} does not match /${check.pattern}/`);
    }
    case "fileMode": {
      const n = vfs.stat(check.path);
      if (!n) return r(false, `${check.path} not found`);
      const ok = check.atMost ? modeWithin(n.mode, check.mode) : n.mode.padStart(4, "0").slice(-4) === check.mode.padStart(4, "0").slice(-4);
      return r(ok, `${check.path} has mode ${n.mode} (expected ${check.atMost ? "at most " : ""}${check.mode})`);
    }
    case "fileOwner": {
      const n = vfs.stat(check.path);
      if (!n) return r(false, `${check.path} not found`);
      return r(n.owner === check.owner, `${check.path} is owned by ${n.owner} (expected ${check.owner})`);
    }
    case "yamlPath": {
      const p = normalizePath(check.path);
      if (!vfs.isFile(p)) return r(false, `${check.path} not found`);
      let docs: unknown[];
      try {
        docs = YAML.parseAllDocuments(vfs.read(p)).map((d) => d.toJSON());
      } catch (e) {
        return r(false, `${check.path} is not valid YAML: ${(e as Error).message.split("\n")[0]}`);
      }
      const targets = check.doc !== undefined ? [docs[check.doc]] : docs;
      const values = targets.flatMap((d) => queryAll(d, check.query));
      const cmp = compare(values, comparatorOf(check));
      return r(cmp.ok, `${check.path}: ${check.query} ${cmp.ok ? "" : "expected to be "}${cmp.expected}${cmp.ok ? "" : ` (found ${values.length ? values.map(show).join(", ") : "nothing"})`}`);
    }
    case "staticPodFlag": {
      const path = MANIFEST_PATH[check.component];
      if (!vfs.isFile(path)) return r(false, `${path} not found`);
      const parsed = parseStaticPod(vfs.read(path));
      if (!parsed.ok) return r(false, `${path} cannot be parsed: ${parsed.error}`);
      const v = parsed.flags.get(check.flag);
      if (check.absent) return r(v === undefined, v === undefined ? `--${check.flag} is not set` : `--${check.flag}=${v} should be removed`);
      if (v === undefined) return r(false, `--${check.flag} is not set on ${check.component}`);
      if (check.value !== undefined && v !== check.value) return r(false, `--${check.flag}=${v} (expected ${check.value})`);
      const list = v.split(",");
      if (check.includes !== undefined && !list.includes(check.includes)) return r(false, `--${check.flag}=${v} does not include ${check.includes}`);
      if (check.excludes !== undefined && list.includes(check.excludes)) return r(false, `--${check.flag}=${v} must not include ${check.excludes}`);
      return r(true, `--${check.flag}=${v}`);
    }
    case "resourceExists": {
      const info = resolveKind(check.kind);
      const o = info ? rt.cluster.get(info.kind, check.name, check.namespace) : undefined;
      const label = `${check.kind}/${check.namespace ? check.namespace + "/" : ""}${check.name}`;
      return check.negate ? r(!o, o ? `${label} should not exist` : `${label} does not exist`) : r(!!o, o ? `${label} exists` : `${label} not found`);
    }
    case "resourceField": {
      const info = resolveKind(check.kind);
      const o = info ? rt.cluster.get(info.kind, check.name, check.namespace) : undefined;
      const label = `${check.kind}/${check.namespace ? check.namespace + "/" : ""}${check.name}`;
      if (!o) return r(false, `${label} not found`);
      const values = queryAll(o, check.query);
      const cmp = compare(values, comparatorOf(check));
      return r(cmp.ok, `${label} ${check.query} ${cmp.ok ? "" : "expected to be "}${cmp.expected}${cmp.ok ? "" : ` (found ${values.length ? values.map(show).join(", ") : "nothing"})`}`);
    }
    case "connectivity": {
      const pod = rt.cluster.get("Pod", check.from.pod, check.from.namespace);
      if (!pod) return r(false, `source pod ${check.from.namespace}/${check.from.pod} not found`);
      let host = check.to;
      if (check.to.includes("/")) {
        const [ns, name] = check.to.split("/");
        const target = rt.cluster.get("Pod", name, ns);
        if (!target) return r(false, `target pod ${check.to} not found`);
        host = String(((target as Record<string, unknown>).status as Record<string, unknown>)?.podIP ?? "");
      }
      const res = probe(rt, { pod }, { scheme: "http", host, port: check.port, path: "/" });
      const allowed = res.ok;
      const want = check.expect === "allow";
      return r(allowed === want, `${check.from.namespace}/${check.from.pod} -> ${check.to}:${check.port} is ${allowed ? "reachable" : "blocked"} (expected ${want ? "reachable" : "blocked"})`);
    }
    case "commandOutput": {
      const sandbox = MockRuntime.restore(rt.snapshot(), rt.clock);
      const out = stripAnsi(sandbox.exec(check.command, { recordHistory: false }).output);
      const cmp = compare([out], comparatorOf(check));
      return r(cmp.ok, `\`${check.command}\` output ${cmp.expected}`);
    }
    case "historyMatches": {
      const re = new RegExp(check.pattern);
      const ok = rt.state.history.some((h) => re.test(h));
      return r(ok, ok ? `ran a command matching /${check.pattern}/` : `no command matching /${check.pattern}/ found in history`);
    }
    case "kubeletLoaded": {
      const svc = rt.state.services.kubelet;
      if (!svc?.active) return r(false, `kubelet is not running${svc?.error ? `: ${svc.error}` : ""}`);
      const values = queryAll(rt.state.kubeletLoaded, check.query);
      const cmp = compare(values, comparatorOf(check));
      return r(cmp.ok, `running kubelet ${check.query} ${cmp.expected}${cmp.ok ? "" : " (did you restart the kubelet?)"}`);
    }
    case "apparmorLoaded": {
      const mode = rt.state.apparmor[check.profile];
      const ok = !!mode && (!check.mode || mode === check.mode);
      return r(ok, mode ? `AppArmor profile ${check.profile} loaded in ${mode} mode` : `AppArmor profile ${check.profile} is not loaded`);
    }
    case "serviceRestarted": {
      const s = rt.state.services[check.service];
      const ok = !!s && s.active && s.restarts > 0;
      return r(ok, ok ? `${check.service} restarted and running` : `${check.service} has not been restarted successfully`);
    }
    case "apiServerHealthy": {
      const h = rt.apiServerHealth();
      return r(h.running, h.running ? "kube-apiserver is running" : `kube-apiserver is not running: ${h.error}`);
    }
    case "auditLevel": {
      const flag = rt.apiServerFlags().get("audit-policy-file");
      if (!flag) return r(false, "the API server has no --audit-policy-file");
      const host = rt.hostPathFor("kube-apiserver", flag) ?? flag;
      if (!vfs.isFile(host)) return r(false, `audit policy ${flag} not found`);
      const policy = parseAuditPolicy(vfs.read(host));
      if ("error" in policy) return r(false, `audit policy ${flag}: ${policy.error}`);
      const res = auditLevelFor(policy, { user: check.user, groups: parseSubject(check.user, check.groups ?? []).groups, verb: check.verb, resource: check.resource, group: check.group, namespace: check.namespace, name: check.name, path: check.path });
      const what = `${check.user} ${check.verb} ${check.path ?? `${check.group ? check.group + "/" : ""}${check.resource}${check.name ? `/${check.name}` : ""}`}${check.namespace ? ` in ${check.namespace}` : ""}`;
      return r(res.level === check.expect, `${what} is logged at ${res.level}${res.rule !== undefined ? ` (rule ${res.rule + 1})` : " (no rule matches)"}${res.level === check.expect ? "" : `, expected ${check.expect}`}`);
    }
    case "rbacCan": {
      const res = rt.authorize(parseSubject(check.as, check.groups ?? []), check.verb, check.resource, check.namespace, check.name);
      const who = `${check.as}${check.groups?.length ? ` (groups ${check.groups.join(",")})` : ""}`;
      const what = `${check.verb} ${check.resource}${check.name ? `/${check.name}` : ""}${check.namespace ? ` in ${check.namespace}` : ""}`;
      return r(res.allowed === check.expect, `${who} ${res.allowed ? "can" : "cannot"} ${what} (expected ${check.expect ? "allowed" : "denied"})`);
    }
    case "podCount": {
      const sel = check.selector ? parseSelectorString(check.selector) : undefined;
      const wantReady = check.ready ?? (check.phase === undefined ? true : undefined);
      const wantPhase = check.phase ?? "Running";
      const isReady = (p: Record<string, unknown>) => (((p.status as Record<string, unknown> | undefined)?.conditions as { type: string; status: string }[] | undefined) ?? []).some((c) => c.type === "Ready" && c.status === "True");
      const pods = rt.cluster
        .list("Pod", check.namespace)
        .filter((p) => matchesSelector(p.metadata.labels, sel))
        .filter((p) => String(((p as Record<string, unknown>).status as Record<string, unknown> | undefined)?.phase ?? "Pending") === wantPhase)
        .filter((p) => wantReady === undefined || isReady(p as Record<string, unknown>) === wantReady)
        .filter((p) => !check.node || (p.spec as Record<string, unknown> | undefined)?.nodeName === check.node);
      const min = check.min ?? 1;
      const ok = pods.length >= min && (check.max === undefined || pods.length <= check.max);
      const what = `${wantPhase}${wantReady === true ? " and Ready" : wantReady === false ? " and not Ready" : ""} pods${check.selector ? ` matching ${check.selector}` : ""} in ${check.namespace}${check.node ? ` on ${check.node}` : ""}`;
      const range = check.max === undefined ? `at least ${min}` : min === check.max ? `exactly ${min}` : `${min}-${check.max}`;
      return r(ok, `${pods.length} ${what} (expected ${range})`);
    }
  }
}

export function verifyLab(rt: MockRuntime, lab: Lab): VerifyReport {
  rt.cluster.syncCustomKinds();
  rt.cluster.reconcile();
  const objectives = lab.objectives.map((o) => {
    const results = o.checks.map((c) => runCheck(rt, c));
    return { id: o.id, text: o.text, passed: results.every((x) => x.passed), results };
  });
  const passedCount = objectives.filter((o) => o.passed).length;
  return { passed: passedCount === objectives.length, objectives, score: Math.round((passedCount / Math.max(1, objectives.length)) * 100) };
}
