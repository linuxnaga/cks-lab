/**
 * kube-controller-manager pieces beyond the ReplicaSet controller: Jobs, CronJobs,
 * HorizontalPodAutoscalers, Deployment revision history and Endpoints.
 */
import type { Cluster } from "./cluster";
import { type K8sObject, clone, deepEqual, matchesSelector, shortHash } from "./k8s";
import { containerOutcome } from "./lifecycle";

type Spec = Record<string, unknown>;

export class ControllerError extends Error {
  constructor(message: string, public code = 422) {
    super(message);
  }
}

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

const CRON_FIELD = /^(\*|\?|[0-9A-Za-z]+(-[0-9A-Za-z]+)?)(\/\d+)?(,(\*|[0-9A-Za-z]+(-[0-9A-Za-z]+)?)(\/\d+)?)*$/;
const CRON_MACROS = ["@yearly", "@annually", "@monthly", "@weekly", "@daily", "@midnight", "@hourly"];
const CRON_RANGES: [number, number][] = [[0, 59], [0, 23], [1, 31], [1, 12], [0, 7]];

export function validCron(schedule: string): boolean {
  const s = schedule.trim().replace(/^(CRON_)?TZ=\S+\s+/, "");
  if (CRON_MACROS.includes(s)) return true;
  const fields = s.split(/\s+/);
  if (fields.length !== 5) return false;
  return fields.every((f, i) => {
    if (!CRON_FIELD.test(f)) return false;
    const nums = f.split(/[,/-]/).filter((x) => /^\d+$/.test(x)).map(Number);
    const [lo, hi] = CRON_RANGES[i];
    // Step values may exceed the range only as a step.
    const steps = [...f.matchAll(/\/(\d+)/g)].map((m) => Number(m[1]));
    return nums.filter((n) => !steps.includes(n)).every((n) => n >= lo && n <= hi);
  });
}

function validateJobTemplate(kind: string, name: string, path: string, tmpl: Spec | undefined): void {
  const invalid = (field: string, msg: string) => new ControllerError(`The ${kind} "${name}" is invalid: ${path}${field}: ${msg}`);
  const spec = (tmpl?.spec ?? {}) as Spec;
  const cs = (spec.containers as Spec[] | undefined) ?? [];
  if (!cs.length) throw invalid(".spec.containers", "Required value");
  const rp = spec.restartPolicy;
  if (rp === undefined) throw invalid(".spec.restartPolicy", 'Required value: valid values: "OnFailure", "Never"');
  if (rp !== "OnFailure" && rp !== "Never") throw invalid(".spec.restartPolicy", `Unsupported value: "${rp}": supported values: "OnFailure", "Never"`);
}

export function validateJob(o: K8sObject, existing: K8sObject | undefined): void {
  const spec = (o.spec ?? {}) as Spec;
  validateJobTemplate("Job", o.metadata.name, "spec.template", spec.template as Spec | undefined);
  for (const k of ["completions", "parallelism", "backoffLimit", "activeDeadlineSeconds", "ttlSecondsAfterFinished"]) {
    if (spec[k] !== undefined && (typeof spec[k] !== "number" || (spec[k] as number) < 0)) throw new ControllerError(`The Job "${o.metadata.name}" is invalid: spec.${k}: Invalid value: ${JSON.stringify(spec[k])}: must be greater than or equal to 0`);
  }
  if (spec.completionMode !== undefined && !["NonIndexed", "Indexed"].includes(String(spec.completionMode))) throw new ControllerError(`The Job "${o.metadata.name}" is invalid: spec.completionMode: Unsupported value: "${spec.completionMode}": supported values: "NonIndexed", "Indexed"`);
  if (existing) {
    const tmpl = (t: K8sObject) => {
      const x = clone(((t.spec as Spec).template ?? {}) as Spec);
      const md = (x.metadata ?? {}) as Spec;
      for (const l of ["batch.kubernetes.io/controller-uid", "batch.kubernetes.io/job-name", "controller-uid", "job-name"]) delete (md.labels as Spec | undefined)?.[l];
      return x;
    };
    if (!deepEqual(tmpl(o), tmpl(existing))) throw new ControllerError(`The Job "${o.metadata.name}" is invalid: spec.template: Invalid value: core.PodTemplateSpec{...}: field is immutable`);
    for (const k of ["completions", "completionMode"]) {
      if ((existing.spec as Spec)[k] !== undefined && !deepEqual((o.spec as Spec)[k], (existing.spec as Spec)[k])) throw new ControllerError(`The Job "${o.metadata.name}" is invalid: spec.${k}: Invalid value: ${JSON.stringify((o.spec as Spec)[k])}: field is immutable`);
    }
  }
}

export function validateCronJob(o: K8sObject): void {
  const spec = (o.spec ?? {}) as Spec;
  const name = o.metadata.name;
  if (spec.schedule === undefined || spec.schedule === "") throw new ControllerError(`The CronJob "${name}" is invalid: spec.schedule: Required value`);
  if (!validCron(String(spec.schedule))) throw new ControllerError(`The CronJob "${name}" is invalid: spec.schedule: Invalid value: "${spec.schedule}": unparseable schedule`);
  if (spec.concurrencyPolicy !== undefined && !["Allow", "Forbid", "Replace"].includes(String(spec.concurrencyPolicy))) throw new ControllerError(`The CronJob "${name}" is invalid: spec.concurrencyPolicy: Unsupported value: "${spec.concurrencyPolicy}": supported values: "Allow", "Forbid", "Replace"`);
  if (name.length > 52) throw new ControllerError(`The CronJob "${name}" is invalid: metadata.name: Invalid value: "${name}": must be no more than 52 characters`);
  const jt = spec.jobTemplate as Spec | undefined;
  if (!jt) throw new ControllerError(`The CronJob "${name}" is invalid: spec.jobTemplate: Required value`);
  validateJobTemplate("CronJob", name, "spec.jobTemplate.spec.template", (jt.spec as Spec | undefined)?.template as Spec | undefined);
}

export function validateHpa(o: K8sObject): void {
  const spec = (o.spec ?? {}) as Spec;
  const name = o.metadata.name;
  const ref = spec.scaleTargetRef as Spec | undefined;
  if (!ref?.kind || !ref?.name) throw new ControllerError(`The HorizontalPodAutoscaler "${name}" is invalid: spec.scaleTargetRef.kind: Required value`);
  if (spec.maxReplicas === undefined) throw new ControllerError(`The HorizontalPodAutoscaler "${name}" is invalid: spec.maxReplicas: Required value`);
  const min = Number(spec.minReplicas ?? 1);
  if (min < 1) throw new ControllerError(`The HorizontalPodAutoscaler "${name}" is invalid: spec.minReplicas: Invalid value: ${min}: must be greater than or equal to 1`);
  if (Number(spec.maxReplicas) < min) throw new ControllerError(`The HorizontalPodAutoscaler "${name}" is invalid: spec.maxReplicas: Invalid value: ${spec.maxReplicas}: must be greater than or equal to \`minReplicas\``);
}

// ---------------------------------------------------------------------------
// Jobs
// ---------------------------------------------------------------------------

function jobPods(cluster: Cluster, job: K8sObject): K8sObject[] {
  return cluster.list("Pod", job.metadata.namespace).filter((p) => p.metadata.ownerReferences?.some((r) => r.kind === "Job" && r.name === job.metadata.name));
}

function podPhase(p: K8sObject): string {
  return String((((p as Spec).status as Spec | undefined)?.phase) ?? "Pending");
}

function iso(ms: number): string {
  return new Date(ms).toISOString().replace(/\.\d+Z$/, "Z");
}

/** Labels the Job controller puts on its pods (and its selector). */
export function jobLabels(job: K8sObject): Record<string, string> {
  const uid = String(job.metadata.uid ?? "");
  return { "batch.kubernetes.io/controller-uid": uid, "batch.kubernetes.io/job-name": job.metadata.name, "controller-uid": uid, "job-name": job.metadata.name };
}

/** Defaults the API server sets on a new Job. */
export function defaultJob(job: K8sObject): void {
  const spec = ((job.spec ??= {}) as Spec);
  if (spec.parallelism === undefined) spec.parallelism = 1;
  if (spec.completions === undefined && spec.parallelism !== undefined) spec.completions = 1;
  if (spec.backoffLimit === undefined) spec.backoffLimit = 6;
  spec.completionMode ??= "NonIndexed";
  spec.suspend ??= false;
}

export function reconcileJob(cluster: Cluster, job: K8sObject, controllersUp: boolean): void {
  const spec = job.spec as Spec;
  const ns = job.metadata.namespace!;
  const st = (((job as Spec).status ??= {}) as Spec);
  const conditions = (st.conditions as Spec[] | undefined) ?? [];
  const finished = conditions.some((c) => (c.type === "Complete" || c.type === "Failed") && c.status === "True");
  const completions = Number(spec.completions ?? 1);
  const parallelism = Number(spec.parallelism ?? 1);
  const backoff = Number(spec.backoffLimit ?? 6);
  const tmpl = clone((spec.template ?? {}) as { metadata?: K8sObject["metadata"]; spec: Spec });
  const now = cluster.env.now();
  const pods = () => jobPods(cluster, job);
  if (!finished && !spec.suspend && controllersUp) {
    st.startTime ??= iso(now);
    const indexed = spec.completionMode === "Indexed";
    const outcome = containerOutcome(((tmpl.spec.containers as Spec[]) ?? [])[0] ?? {});
    // Guard against runaway loops: a Job never needs more pods than completions + retries.
    for (let guard = 0; guard < completions + backoff + 2; guard++) {
      const all = pods();
      const succeeded = all.filter((p) => podPhase(p) === "Succeeded").length;
      const failed = all.filter((p) => podPhase(p) === "Failed").length;
      const active = all.filter((p) => !["Succeeded", "Failed"].includes(podPhase(p))).length;
      if (succeeded >= completions || failed > backoff) break;
      if (active >= Math.min(parallelism, completions - succeeded)) break;
      if (outcome.kind === "running" && active > 0) break;
      const index = indexed ? all.filter((p) => podPhase(p) !== "Failed").length : undefined;
      const pod: K8sObject = {
        apiVersion: "v1",
        kind: "Pod",
        metadata: {
          name: `${job.metadata.name}-${indexed ? `${index}-` : ""}${shortHash(`${job.metadata.uid}-${all.length}`, 5)}`,
          namespace: ns,
          labels: { ...(tmpl.metadata?.labels ?? {}), ...jobLabels(job), ...(indexed ? { "batch.kubernetes.io/job-completion-index": String(index) } : {}) },
          ...(tmpl.metadata?.annotations ? { annotations: { ...tmpl.metadata.annotations } } : {}),
          ownerReferences: [{ kind: "Job", name: job.metadata.name }],
        },
        spec: clone(tmpl.spec),
      };
      cluster.normalize(pod);
      cluster.state.objects.push(pod);
      cluster.event(job, "Normal", "SuccessfulCreate", `Created pod: ${pod.metadata.name}`);
      cluster.reconcilePodStatus(pod);
    }
  }
  const all = pods();
  const succeeded = all.filter((p) => podPhase(p) === "Succeeded").length;
  const failed = all.filter((p) => podPhase(p) === "Failed").length;
  const active = all.filter((p) => !["Succeeded", "Failed"].includes(podPhase(p))).length;
  const ready = all.filter((p) => podPhase(p) === "Running").length;
  Object.assign(st, { active: active || undefined, succeeded: succeeded || undefined, failed: failed || undefined, ready, terminating: 0 });
  if (!finished) {
    if (succeeded >= completions) {
      st.completionTime = iso(now);
      st.conditions = [
        { type: "SuccessCriteriaMet", status: "True", lastProbeTime: iso(now), lastTransitionTime: iso(now) },
        { type: "Complete", status: "True", lastProbeTime: iso(now), lastTransitionTime: iso(now) },
      ];
      cluster.event(job, "Normal", "Completed", "Job completed");
    } else if (failed > backoff) {
      st.conditions = [
        { type: "FailureTarget", status: "True", reason: "BackoffLimitExceeded", message: "Job has reached the specified backoff limit", lastProbeTime: iso(now), lastTransitionTime: iso(now) },
        { type: "Failed", status: "True", reason: "BackoffLimitExceeded", message: "Job has reached the specified backoff limit", lastProbeTime: iso(now), lastTransitionTime: iso(now) },
      ];
      cluster.event(job, "Warning", "BackoffLimitExceeded", "Job has reached the specified backoff limit");
    } else if (spec.suspend) {
      st.conditions = [{ type: "Suspended", status: "True", reason: "JobSuspended", message: "Job suspended", lastProbeTime: iso(now), lastTransitionTime: iso(now) }];
    }
  }
  // ttlSecondsAfterFinished: 0 removes a finished Job (and its pods) right away.
  const done = ((st.conditions as Spec[] | undefined) ?? []).some((c) => (c.type === "Complete" || c.type === "Failed") && c.status === "True");
  if (done && spec.ttlSecondsAfterFinished === 0) {
    cluster.state.objects = cluster.state.objects.filter((o) => o !== job && !all.includes(o));
  }
}

/** The Job a CronJob (or `kubectl create job --from=cronjob/...`) creates. */
export function jobFromCronJob(cj: K8sObject, name: string, manual: boolean): K8sObject {
  const jt = clone(((cj.spec as Spec).jobTemplate ?? {}) as Spec);
  const md = (jt.metadata ?? {}) as K8sObject["metadata"];
  return {
    apiVersion: "batch/v1",
    kind: "Job",
    metadata: {
      ...md,
      name,
      namespace: cj.metadata.namespace,
      ...(manual ? { annotations: { ...(md.annotations ?? {}), "cronjob.kubernetes.io/instantiate": "manual" } } : {}),
      ownerReferences: [{ kind: "CronJob", name: cj.metadata.name }],
    },
    spec: (jt.spec ?? {}) as Spec,
  };
}

export function reconcileCronJob(cluster: Cluster, cj: K8sObject): void {
  const spec = cj.spec as Spec;
  spec.concurrencyPolicy ??= "Allow";
  spec.suspend ??= false;
  spec.successfulJobsHistoryLimit ??= 3;
  spec.failedJobsHistoryLimit ??= 1;
  const owned = cluster.list("Job", cj.metadata.namespace).filter((j) => j.metadata.ownerReferences?.some((r) => r.kind === "CronJob" && r.name === cj.metadata.name));
  const isDone = (j: K8sObject, t: string) => ((((j as Spec).status as Spec | undefined)?.conditions as Spec[] | undefined) ?? []).some((c) => c.type === t && c.status === "True");
  const active = owned.filter((j) => !isDone(j, "Complete") && !isDone(j, "Failed"));
  // History limits prune the oldest finished Jobs.
  for (const [type, limit] of [["Complete", Number(spec.successfulJobsHistoryLimit)], ["Failed", Number(spec.failedJobsHistoryLimit)]] as const) {
    const finished = owned.filter((j) => isDone(j, type)).sort((a, b) => String(a.metadata.creationTimestamp).localeCompare(String(b.metadata.creationTimestamp)));
    const extra = finished.slice(0, Math.max(0, finished.length - limit));
    if (extra.length) {
      cluster.state.objects = cluster.state.objects.filter((o) => !extra.includes(o) && !(o.kind === "Pod" && o.metadata.namespace === cj.metadata.namespace && o.metadata.ownerReferences?.some((r) => r.kind === "Job" && extra.some((e) => e.metadata.name === r.name))));
    }
  }
  (cj as Spec).status = { ...(active.length ? { active: active.map((j) => ({ apiVersion: "batch/v1", kind: "Job", name: j.metadata.name, namespace: j.metadata.namespace })) } : {}), ...(owned.length ? { lastScheduleTime: owned.map((j) => j.metadata.creationTimestamp).sort().pop() } : {}) };
}

// ---------------------------------------------------------------------------
// HorizontalPodAutoscaler
// ---------------------------------------------------------------------------

function hpaTargetPercent(hpa: K8sObject): { resource: string; percent?: number; value?: string } | undefined {
  const spec = hpa.spec as Spec;
  if (spec.targetCPUUtilizationPercentage !== undefined) return { resource: "cpu", percent: Number(spec.targetCPUUtilizationPercentage) };
  const m = ((spec.metrics as Spec[] | undefined) ?? []).find((x) => x.type === "Resource");
  const r = m?.resource as Spec | undefined;
  if (!r) return undefined;
  const t = (r.target ?? {}) as Spec;
  return { resource: String(r.name), percent: t.averageUtilization !== undefined ? Number(t.averageUtilization) : undefined, value: t.averageValue as string | undefined };
}

export function hpaTargets(hpa: K8sObject, current?: number): string {
  const t = hpaTargetPercent(hpa);
  if (!t) return "<none>";
  const cur = current === undefined ? "<unknown>" : `${current}%`;
  return `${t.resource}: ${cur}/${t.percent !== undefined ? `${t.percent}%` : t.value}`;
}

export function reconcileHpa(cluster: Cluster, hpa: K8sObject, utilization?: (target: K8sObject, resource: string) => number | undefined): void {
  const spec = hpa.spec as Spec;
  const ref = spec.scaleTargetRef as Spec;
  const target = cluster.get(String(ref.kind), String(ref.name), hpa.metadata.namespace);
  const st: Spec = { currentReplicas: 0, desiredReplicas: 0 };
  if (!target) {
    st.conditions = [{ type: "AbleToScale", status: "False", reason: "FailedGetScale", message: `the HPA controller was unable to get the target's current scale: ${String(ref.kind).toLowerCase()}s.apps "${ref.name}" not found` }];
    (hpa as Spec).status = st;
    return;
  }
  const min = Number(spec.minReplicas ?? 1);
  const max = Number(spec.maxReplicas);
  const replicas = Number((target.spec as Spec).replicas ?? 1);
  const t = hpaTargetPercent(hpa);
  const util = t && utilization ? utilization(target, t.resource) : undefined;
  let desired = replicas;
  if (util !== undefined && t?.percent) desired = Math.ceil(replicas * (util / t.percent));
  desired = Math.min(max, Math.max(min, desired));
  if (desired !== replicas) {
    (target.spec as Spec).replicas = desired;
    cluster.event(hpa, "Normal", "SuccessfulRescale", `New size: ${desired}; reason: ${util === undefined ? (replicas < min ? "Current number of replicas below Spec.MinReplicas" : "Current number of replicas above Spec.MaxReplicas") : `${t!.resource} resource utilization (percentage of request) ${util > (t!.percent ?? 0) ? "above" : "below"} target`}`);
  }
  st.currentReplicas = replicas;
  st.desiredReplicas = desired;
  if (util !== undefined) st.currentMetrics = [{ type: "Resource", resource: { name: t!.resource, current: { averageUtilization: util } } }];
  st.conditions = [
    { type: "AbleToScale", status: "True", reason: "ReadyForNewScale", message: "recommended size matches current size" },
    util === undefined
      ? { type: "ScalingActive", status: "False", reason: "FailedGetResourceMetric", message: `the HPA was unable to compute the replica count: failed to get ${t?.resource ?? "cpu"} utilization: unable to get metrics for resource ${t?.resource ?? "cpu"}: no metrics returned from resource metrics API` }
      : { type: "ScalingActive", status: "True", reason: "ValidMetricFound", message: `the HPA was able to successfully calculate a replica count from ${t!.resource} resource utilization (percentage of request)` },
  ];
  (hpa as Spec).status = st;
}

// ---------------------------------------------------------------------------
// Deployment revisions
// ---------------------------------------------------------------------------

export interface Revision {
  revision: number;
  template: Spec;
  changeCause?: string;
}

const REVISION = "deployment.kubernetes.io/revision";
const CHANGE_CAUSE = "kubernetes.io/change-cause";

function revKey(d: K8sObject): string {
  return `${d.metadata.namespace}/${d.metadata.name}`;
}

function normTemplate(t: unknown): Spec {
  const c = clone((t ?? {}) as Spec);
  const md = (c.metadata ?? {}) as Spec;
  // The restart annotation is part of the template, so `rollout restart` is a new revision.
  if (md.labels) delete (md.labels as Spec)["pod-template-hash"];
  return c;
}

export function revisions(cluster: Cluster, d: K8sObject): Revision[] {
  return ((cluster.state.revisions ??= {})[revKey(d)] ??= []);
}

/** Records a new revision when a Deployment's pod template changes (called on create and update). */
export function recordRevision(cluster: Cluster, d: K8sObject, existing: K8sObject | undefined): void {
  const list = revisions(cluster, d);
  const tmpl = normTemplate((d.spec as Spec).template);
  if (existing && !list.length) list.push({ revision: Number(existing.metadata.annotations?.[REVISION] ?? 1), template: normTemplate((existing.spec as Spec).template), changeCause: existing.metadata.annotations?.[CHANGE_CAUSE] });
  const current = list[list.length - 1];
  const cause = d.metadata.annotations?.[CHANGE_CAUSE];
  // A paused Deployment creates no new ReplicaSet: template edits become one revision on resume.
  if ((d.spec as Spec).paused === true && existing && current) {
    d.metadata.annotations = { ...(d.metadata.annotations ?? {}), [REVISION]: String(current.revision) };
    return;
  }
  if (current && deepEqual(current.template, tmpl)) {
    // Same template: keep the revision; annotating change-cause updates the current one.
    if (cause !== undefined) current.changeCause = cause;
  } else {
    const next = (current?.revision ?? 0) + 1;
    // Rolling back to an old template moves that revision to the top.
    const old = list.findIndex((r) => deepEqual(r.template, tmpl));
    const prevCause = old >= 0 ? list[old].changeCause : undefined;
    if (old >= 0) list.splice(old, 1);
    const unchangedCause = existing?.metadata.annotations?.[CHANGE_CAUSE] === cause;
    list.push({ revision: next, template: tmpl, changeCause: unchangedCause && old >= 0 ? prevCause : cause });
  }
  // Deployment revisionHistoryLimit (default 10) bounds the old ReplicaSets kept; the controller prunes on every sync.
  const limit = Number((d.spec as Spec).revisionHistoryLimit ?? 10);
  while (list.length > limit + 1) list.shift();
  d.metadata.annotations = { ...(d.metadata.annotations ?? {}), [REVISION]: String(list[list.length - 1].revision) };
}

// ---------------------------------------------------------------------------
// Endpoints
// ---------------------------------------------------------------------------

function isReady(p: K8sObject): boolean {
  return ((((p as Spec).status as Spec | undefined)?.conditions as Spec[] | undefined) ?? []).some((c) => c.type === "Ready" && c.status === "True");
}

/** Keeps an Endpoints object per selector-based Service, as the endpoints controller does. */
export function reconcileEndpoints(cluster: Cluster): void {
  const services = cluster.list("Service", null).filter((s) => (s.spec as Spec | undefined)?.selector);
  const wanted = new Set(services.map((s) => `${s.metadata.namespace}/${s.metadata.name}`));
  cluster.state.objects = cluster.state.objects.filter((o) => o.kind !== "Endpoints" || o.metadata.annotations?.["cks.lab/managed"] !== "true" || wanted.has(`${o.metadata.namespace}/${o.metadata.name}`));
  for (const svc of services) {
    const spec = svc.spec as Spec;
    const pods = cluster.list("Pod", svc.metadata.namespace).filter((p) => matchesSelector(p.metadata.labels, { matchLabels: spec.selector as Record<string, string> }) && (((p as Spec).status as Spec | undefined)?.podIP) && ["Running", "Pending"].includes(podPhase(p)) && (p.spec as Spec | undefined)?.nodeName);
    const addr = (p: K8sObject) => ({ ip: String(((p as Spec).status as Spec).podIP), nodeName: (p.spec as Spec).nodeName, targetRef: { kind: "Pod", name: p.metadata.name, namespace: p.metadata.namespace, uid: p.metadata.uid } });
    const ready = pods.filter((p) => podPhase(p) === "Running" && isReady(p)).map(addr);
    const notReady = pods.filter((p) => !(podPhase(p) === "Running" && isReady(p))).map(addr);
    const ports = ((spec.ports as Spec[] | undefined) ?? []).map((sp) => {
      let port = sp.targetPort ?? sp.port;
      if (typeof port === "string" && !/^\d+$/.test(port)) {
        const named = pods.flatMap((p) => ((p.spec as Spec).containers as Spec[]).flatMap((c) => (c.ports as Spec[] | undefined) ?? [])).find((x) => x.name === port);
        port = named ? named.containerPort : undefined;
      }
      return { ...(sp.name ? { name: sp.name } : {}), port: port === undefined ? undefined : Number(port), protocol: sp.protocol ?? "TCP" };
    }).filter((p) => p.port !== undefined);
    const subsets = ready.length || notReady.length ? [{ ...(ready.length ? { addresses: ready } : {}), ...(notReady.length ? { notReadyAddresses: notReady } : {}), ports }] : undefined;
    const existing = cluster.get("Endpoints", svc.metadata.name, svc.metadata.namespace);
    const body = { apiVersion: "v1", kind: "Endpoints", metadata: { name: svc.metadata.name, namespace: svc.metadata.namespace, labels: { ...(svc.metadata.labels ?? {}) }, annotations: { "cks.lab/managed": "true" } }, ...(subsets ? { subsets } : {}) } as K8sObject;
    if (existing) {
      if (existing.metadata.annotations?.["cks.lab/managed"] !== "true") continue;
      if (deepEqual((existing as Spec).subsets, (body as Spec).subsets)) continue;
      (existing as Spec).subsets = (body as Spec).subsets;
      continue;
    }
    cluster.normalize(body);
    cluster.state.objects.push(body);
  }
}
