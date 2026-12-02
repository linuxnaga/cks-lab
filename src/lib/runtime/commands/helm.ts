/**
 * A Helm 3 client for the simulated cluster. Repositories come from a built-in index; charts
 * render a small, fixed set of objects driven by their values. Releases are stored the way Helm
 * stores them: one Secret per revision (`sh.helm.release.v1.<name>.v<n>`) in the release namespace.
 * Local chart directories are supported with simple `{{ .Values.x }}` / `{{ .Release.Name }}` templates.
 */
import YAML from "yaml";
import type { Command, CmdCtx, CmdResult } from "../shell";
import { abs, fail, ok, parseArgs, table, type ParsedArgs } from "./util";
import { clone, kindInfo, type K8sObject } from "../k8s";
import { fromBase64, toBase64 } from "../crypto";
import { resolveIdentity } from "../kubeconfig";

type Spec = Record<string, unknown>;
type Values = Record<string, unknown>;

interface ChartVersion {
  version: string;
  appVersion: string;
}

interface ChartDef {
  repoUrl: string;
  name: string;
  description: string;
  versions: ChartVersion[];
  values: (v: ChartVersion) => Values;
  render: (release: string, ns: string, values: Values, v: ChartVersion) => K8sObject[];
}

const KNOWN_REPOS: Record<string, string> = {
  "https://charts.bitnami.com/bitnami": "bitnami",
  "https://kubernetes.github.io/ingress-nginx": "ingress-nginx",
  "https://prometheus-community.github.io/helm-charts": "prometheus-community",
  "https://kubernetes-sigs.github.io/metrics-server/": "metrics-server",
  "https://kubernetes-sigs.github.io/metrics-server": "metrics-server",
};

function labels(release: string, chart: string, v: ChartVersion, name: string): Record<string, string> {
  return {
    "app.kubernetes.io/name": name,
    "app.kubernetes.io/instance": release,
    "app.kubernetes.io/managed-by": "Helm",
    "app.kubernetes.io/version": v.appVersion,
    "helm.sh/chart": `${chart}-${v.version}`,
  };
}

function get(values: Values, path: string): unknown {
  let cur: unknown = values;
  for (const k of path.split(".")) {
    if (cur === null || typeof cur !== "object") return undefined;
    cur = (cur as Values)[k];
  }
  return cur;
}

/** A Deployment + Service web app chart. */
function webApp(opts: { chart: string; image: (v: ChartVersion) => string; port: number; containerPort: number; extraValues?: Values }): Pick<ChartDef, "values" | "render"> {
  return {
    values: (v) => ({
      replicaCount: 1,
      image: { repository: opts.image(v).split(":")[0], tag: opts.image(v).split(":")[1], pullPolicy: "IfNotPresent" },
      service: { type: "ClusterIP", port: opts.port, nodePort: "" },
      resources: {},
      nodeSelector: {},
      tolerations: [],
      ...(opts.extraValues ?? {}),
    }),
    render: (release, ns, values, v) => {
      const name = release.includes(opts.chart) ? release : `${release}-${opts.chart}`;
      const sel = { "app.kubernetes.io/name": opts.chart, "app.kubernetes.io/instance": release };
      const lb = labels(release, opts.chart, v, opts.chart);
      const svcType = String(get(values, "service.type") ?? "ClusterIP");
      const nodePort = get(values, "service.nodePort");
      const resources = (get(values, "resources") as Spec | undefined) ?? {};
      const container: Spec = {
        name: opts.chart,
        image: `${get(values, "image.repository")}:${get(values, "image.tag")}`,
        imagePullPolicy: String(get(values, "image.pullPolicy") ?? "IfNotPresent"),
        ports: [{ name: "http", containerPort: opts.containerPort }],
      };
      if (Object.keys(resources).length) container.resources = resources;
      const args = get(values, "args") as unknown[] | undefined;
      if (Array.isArray(args) && args.length) container.args = args.map(String);
      const podSpec: Spec = { containers: [container] };
      const nodeSelector = get(values, "nodeSelector") as Spec | undefined;
      if (nodeSelector && Object.keys(nodeSelector).length) podSpec.nodeSelector = nodeSelector;
      const tolerations = get(values, "tolerations") as unknown[] | undefined;
      if (tolerations?.length) podSpec.tolerations = tolerations;
      const port: Spec = { name: "http", port: Number(get(values, "service.port") ?? opts.port), targetPort: "http" };
      if ((svcType === "NodePort" || svcType === "LoadBalancer") && nodePort !== "" && nodePort !== undefined && nodePort !== null) port.nodePort = Number(nodePort);
      return [
        { apiVersion: "v1", kind: "Service", metadata: { name, namespace: ns, labels: lb }, spec: { type: svcType, selector: sel, ports: [port] } },
        {
          apiVersion: "apps/v1",
          kind: "Deployment",
          metadata: { name, namespace: ns, labels: lb },
          spec: { replicas: Number(get(values, "replicaCount") ?? 1), selector: { matchLabels: sel }, template: { metadata: { labels: { ...lb } }, spec: podSpec } },
        },
      ];
    },
  };
}

const CHARTS: Record<string, ChartDef> = {
  "bitnami/nginx": {
    repoUrl: "https://charts.bitnami.com/bitnami",
    name: "nginx",
    description: "NGINX Open Source is a web server that can be also used as a reverse proxy, load balancer, and HTTP cache.",
    versions: [
      { version: "18.2.4", appVersion: "1.27.2" },
      { version: "18.1.6", appVersion: "1.27.1" },
      { version: "17.3.3", appVersion: "1.27.0" },
    ],
    ...webApp({ chart: "nginx", image: (v) => `nginx:${v.appVersion}`, port: 80, containerPort: 80 }),
  },
  "bitnami/redis": {
    repoUrl: "https://charts.bitnami.com/bitnami",
    name: "redis",
    description: "Redis(R) is an open source, advanced key-value store.",
    versions: [
      { version: "20.1.7", appVersion: "7.4.1" },
      { version: "19.6.4", appVersion: "7.2.5" },
    ],
    ...webApp({ chart: "redis", image: (v) => `redis:${v.appVersion}`, port: 6379, containerPort: 6379 }),
  },
  "ingress-nginx/ingress-nginx": {
    repoUrl: "https://kubernetes.github.io/ingress-nginx",
    name: "ingress-nginx",
    description: "Ingress controller for Kubernetes using NGINX as a reverse proxy and load balancer",
    versions: [
      { version: "4.11.3", appVersion: "1.11.3" },
      { version: "4.10.1", appVersion: "1.10.1" },
    ],
    values: (v) => ({ controller: { replicaCount: 1, image: { tag: `v${v.appVersion}` }, service: { type: "LoadBalancer" }, ingressClassResource: { name: "nginx", default: false } } }),
    render: (release, ns, values, v) => {
      const name = `${release}-controller`;
      const sel = { "app.kubernetes.io/name": "ingress-nginx", "app.kubernetes.io/instance": release, "app.kubernetes.io/component": "controller" };
      const lb = { ...labels(release, "ingress-nginx", v, "ingress-nginx"), "app.kubernetes.io/component": "controller" };
      const cls = String(get(values, "controller.ingressClassResource.name") ?? "nginx");
      const out: K8sObject[] = [
        { apiVersion: "v1", kind: "ServiceAccount", metadata: { name: release, namespace: ns, labels: lb } },
        { apiVersion: "v1", kind: "Service", metadata: { name, namespace: ns, labels: lb }, spec: { type: String(get(values, "controller.service.type") ?? "LoadBalancer"), selector: sel, ports: [{ name: "http", port: 80, targetPort: "http" }, { name: "https", port: 443, targetPort: "https" }] } },
        {
          apiVersion: "apps/v1",
          kind: "Deployment",
          metadata: { name, namespace: ns, labels: lb },
          spec: {
            replicas: Number(get(values, "controller.replicaCount") ?? 1),
            selector: { matchLabels: sel },
            template: { metadata: { labels: { ...lb } }, spec: { serviceAccountName: release, containers: [{ name: "controller", image: `registry.k8s.io/ingress-nginx/controller:${get(values, "controller.image.tag")}`, args: ["/nginx-ingress-controller", `--ingress-class=${cls}`, `--controller-class=k8s.io/${release}`], ports: [{ name: "http", containerPort: 80 }, { name: "https", containerPort: 443 }] }] } },
          },
        },
      ];
      const ic: K8sObject = { apiVersion: "networking.k8s.io/v1", kind: "IngressClass", metadata: { name: cls, labels: lb }, spec: { controller: `k8s.io/${release}` } };
      if (get(values, "controller.ingressClassResource.default") === true) ic.metadata.annotations = { "ingressclass.kubernetes.io/is-default-class": "true" };
      out.push(ic);
      return out;
    },
  },
  "prometheus-community/kube-state-metrics": {
    repoUrl: "https://prometheus-community.github.io/helm-charts",
    name: "kube-state-metrics",
    description: "Install kube-state-metrics to generate and expose cluster-level metrics",
    versions: [
      { version: "5.25.1", appVersion: "2.13.0" },
      { version: "5.20.0", appVersion: "2.12.0" },
    ],
    ...webApp({ chart: "kube-state-metrics", image: (v) => `registry.k8s.io/kube-state-metrics/kube-state-metrics:v${v.appVersion}`, port: 8080, containerPort: 8080 }),
  },
  "metrics-server/metrics-server": {
    repoUrl: "https://kubernetes-sigs.github.io/metrics-server/",
    name: "metrics-server",
    description: "Metrics Server is a scalable, efficient source of container resource metrics for Kubernetes built-in autoscaling pipelines.",
    versions: [{ version: "3.12.2", appVersion: "0.7.2" }],
    ...webApp({ chart: "metrics-server", image: (v) => `registry.k8s.io/metrics-server/metrics-server:v${v.appVersion}`, port: 443, containerPort: 10250, extraValues: { args: [] } }),
  },
};

const REPO_FILE = "/root/.config/helm/repositories.yaml";

interface RepoEntry {
  name: string;
  url: string;
}

function repos(ctx: CmdCtx): RepoEntry[] {
  if (!ctx.rt.vfs.isFile(REPO_FILE)) return [];
  try {
    const doc = YAML.parse(ctx.rt.vfs.read(REPO_FILE)) as { repositories?: RepoEntry[] } | null;
    return doc?.repositories ?? [];
  } catch {
    return [];
  }
}

function saveRepos(ctx: CmdCtx, list: RepoEntry[]): void {
  ctx.rt.vfs.mkdirp("/root/.config/helm");
  ctx.rt.vfs.write(REPO_FILE, YAML.stringify({ apiVersion: "", generated: "0001-01-01T00:00:00Z", repositories: list.map((r) => ({ name: r.name, url: r.url })) }));
}

/** Charts visible through the configured repositories, keyed "<local repo name>/<chart>". */
function visibleCharts(ctx: CmdCtx): Record<string, ChartDef> {
  const out: Record<string, ChartDef> = {};
  for (const r of repos(ctx)) {
    for (const c of Object.values(CHARTS)) if (c.repoUrl.replace(/\/$/, "") === r.url.replace(/\/$/, "")) out[`${r.name}/${c.name}`] = c;
  }
  return out;
}

interface LocalChart {
  name: string;
  version: string;
  appVersion: string;
  values: Values;
  templates: string[];
}

function loadLocalChart(ctx: CmdCtx, dir: string): LocalChart | string {
  const root = abs(ctx, dir).replace(/\/$/, "");
  if (!ctx.rt.vfs.isFile(`${root}/Chart.yaml`)) return `Error: path "${dir}" not found`;
  let meta: Spec;
  try {
    meta = (YAML.parse(ctx.rt.vfs.read(`${root}/Chart.yaml`)) ?? {}) as Spec;
  } catch (e) {
    return `Error: cannot load Chart.yaml: error converting YAML to JSON: ${(e as Error).message.split("\n")[0]}`;
  }
  if (!meta.name) return "Error: validation: chart.metadata.name is required";
  if (!meta.version) return "Error: validation: chart.metadata.version is required";
  if (meta.apiVersion !== "v2" && meta.apiVersion !== "v1") return "Error: apiVersion is required. The value must be either \"v1\" or \"v2\"";
  let values: Values = {};
  if (ctx.rt.vfs.isFile(`${root}/values.yaml`)) {
    try {
      values = (YAML.parse(ctx.rt.vfs.read(`${root}/values.yaml`)) ?? {}) as Values;
    } catch (e) {
      return `Error: cannot load values.yaml: error converting YAML to JSON: ${(e as Error).message.split("\n")[0]}`;
    }
  }
  const tdir = `${root}/templates`;
  const templates = ctx.rt.vfs.isDir(tdir) ? ctx.rt.vfs.list(tdir).filter((f) => /\.ya?ml$/.test(f)).sort().map((f) => ctx.rt.vfs.read(`${tdir}/${f}`)) : [];
  return { name: String(meta.name), version: String(meta.version), appVersion: String(meta.appVersion ?? ""), values, templates };
}

function renderTemplate(tpl: string, ctxObj: Values, file: string): string {
  return tpl.replace(/\{\{-?\s*(.+?)\s*-?\}\}/g, (_m, expr: string) => {
    const pipes = expr.split("|").map((s) => s.trim());
    const ref = pipes[0];
    let val: unknown;
    if (/^\.[A-Za-z]/.test(ref)) val = get(ctxObj, ref.slice(1));
    else if (/^"/.test(ref)) val = ref.replace(/^"|"$/g, "");
    else throw new Error(`Error: parse error at (${file}): function "${ref.split(/\s/)[0]}" not defined`);
    for (const p of pipes.slice(1)) {
      const [fn, ...args] = p.split(/\s+/);
      if (fn === "default") {
        if (val === undefined || val === null || val === "") val = args.join(" ").replace(/^"|"$/g, "");
      } else if (fn === "quote") val = JSON.stringify(String(val ?? ""));
      else if (fn === "upper") val = String(val ?? "").toUpperCase();
      else if (fn === "lower") val = String(val ?? "").toLowerCase();
      else throw new Error(`Error: parse error at (${file}): function "${fn}" not defined`);
    }
    if (val !== null && typeof val === "object") return JSON.stringify(val);
    return val === undefined ? "" : String(val);
  });
}

function deepMergeValues(base: Values, over: Values): Values {
  const out = clone(base);
  for (const [k, v] of Object.entries(over)) {
    if (v && typeof v === "object" && !Array.isArray(v) && out[k] && typeof out[k] === "object" && !Array.isArray(out[k])) out[k] = deepMergeValues(out[k] as Values, v as Values);
    else out[k] = clone(v);
  }
  return out;
}

function parseSetValue(raw: string): unknown {
  if (raw === "true") return true;
  if (raw === "false") return false;
  if (raw === "null") return null;
  if (/^-?\d+$/.test(raw)) return Number(raw);
  const list = raw.match(/^\{(.*)\}$/);
  if (list) return list[1] === "" ? [] : list[1].split(",").map(parseSetValue);
  return raw;
}

/** `--set a.b=1,c=x` and `--set-string`. */
function applySets(values: Values, sets: string[], asString: boolean): Values {
  const out = clone(values);
  for (const group of sets) {
    for (const pair of group.split(/,(?=[^,={}]+=)(?![^{]*\})/)) {
      const eq = pair.indexOf("=");
      if (eq < 0) throw new Error(`Error: failed parsing --set data: key "${pair}" has no value`);
      const path = pair.slice(0, eq).split(".");
      let cur = out;
      for (const k of path.slice(0, -1)) {
        if (!cur[k] || typeof cur[k] !== "object") cur[k] = {};
        cur = cur[k] as Values;
      }
      const last = path[path.length - 1];
      const value = asString ? pair.slice(eq + 1) : parseSetValue(pair.slice(eq + 1));
      const idx = last.match(/^(.+)\[(\d+)\]$/);
      if (idx) {
        if (!Array.isArray(cur[idx[1]])) cur[idx[1]] = [];
        (cur[idx[1]] as unknown[])[Number(idx[2])] = value;
      } else cur[last] = value;
    }
  }
  return out;
}

interface Release {
  name: string;
  namespace: string;
  revision: number;
  status: "deployed" | "superseded" | "failed" | "uninstalled";
  chart: string;
  chartVersion: string;
  appVersion: string;
  /** Values the user supplied (what `helm get values` prints). */
  config: Values;
  /** Chart defaults merged with config. */
  computed: Values;
  manifest: string;
  updated: string;
  description: string;
  /** Where the chart came from (for upgrades with --reuse-values). */
  source: string;
}

function releaseSecrets(ctx: CmdCtx, ns: string | null, name?: string): K8sObject[] {
  return ctx.rt.cluster
    .list("Secret", ns)
    .filter((s) => (s as Spec).type === "helm.sh/release.v1" && (!name || s.metadata.labels?.name === name));
}

function decodeRelease(s: K8sObject): Release {
  return JSON.parse(fromBase64(((s as Spec).data as Record<string, string>).release)) as Release;
}

function releases(ctx: CmdCtx, ns: string | null, name?: string): Release[] {
  return releaseSecrets(ctx, ns, name).map(decodeRelease).sort((a, b) => a.revision - b.revision);
}

function storeRelease(ctx: CmdCtx, r: Release): void {
  const name = `sh.helm.release.v1.${r.name}.v${r.revision}`;
  const secret = {
    apiVersion: "v1",
    kind: "Secret",
    metadata: { name, namespace: r.namespace, labels: { name: r.name, owner: "helm", status: r.status, version: String(r.revision) } },
    type: "helm.sh/release.v1",
    data: { release: toBase64(JSON.stringify(r)) },
  } as unknown as K8sObject;
  ctx.rt.cluster.apply(secret);
}

function setStatus(ctx: CmdCtx, r: Release, status: Release["status"]): void {
  storeRelease(ctx, { ...r, status });
}

function iso(ctx: CmdCtx): string {
  return new Date(ctx.rt.clock()).toISOString().replace("T", " ").replace(/\.\d+Z$/, " +0000 UTC");
}

function nsOf(a: ParsedArgs, ctx: CmdCtx): string {
  if (a.flags.namespace ?? a.flags.n) return String(a.flags.namespace ?? a.flags.n);
  const id = resolveIdentity(ctx.rt, { kubeconfig: a.flags.kubeconfig as string | undefined, context: a.flags["kube-context"] as string | undefined });
  return ("namespace" in id && id.namespace) || "default";
}

interface Resolved {
  chart: string;
  version: ChartVersion;
  defaults: Values;
  render: (release: string, ns: string, values: Values) => K8sObject[] | string;
  source: string;
}

function resolveChart(ctx: CmdCtx, ref: string, wantVersion: string | undefined): Resolved | string {
  if (ref.startsWith("./") || ref.startsWith("/") || ref.startsWith("../") || (!ref.includes("/") && ctx.rt.vfs.isDir(abs(ctx, ref)))) {
    const local = loadLocalChart(ctx, ref);
    if (typeof local === "string") return local;
    const v = { version: local.version, appVersion: local.appVersion };
    return {
      chart: local.name,
      version: v,
      defaults: local.values,
      source: ref,
      render: (release, ns, values) => {
        const scope = { Values: values, Release: { Name: release, Namespace: ns, Service: "Helm" }, Chart: { Name: local.name, Version: local.version, AppVersion: local.appVersion } };
        const docs: K8sObject[] = [];
        try {
          for (const [i, t] of local.templates.entries()) {
            const text = renderTemplate(t, scope, `${local.name}/templates/${i}`);
            for (const d of YAML.parseAllDocuments(text)) {
              const o = d.toJSON() as K8sObject | null;
              if (!o) continue;
              if (!o.kind || !kindInfo(o.kind)) return `Error: INSTALLATION FAILED: unable to build kubernetes objects from release manifest: resource mapping not found for name: "${o.metadata?.name ?? ""}" namespace: "" from "": no matches for kind "${o.kind ?? ""}" in version "${o.apiVersion ?? ""}"\nensure CRDs are installed first`;
              o.metadata ??= { name: "" };
              if (kindInfo(o.kind)!.namespaced) o.metadata.namespace ??= ns;
              docs.push(o);
            }
          }
        } catch (e) {
          return (e as Error).message;
        }
        return docs;
      },
    };
  }
  if (ref.startsWith("oci://") || /^https?:/.test(ref)) return `Error: failed to download "${ref}" (the simulator only serves charts from its built-in repositories)`;
  const visible = visibleCharts(ctx);
  const c = visible[ref];
  if (!c) {
    const repo = ref.split("/")[0];
    if (ref.includes("/") && !repos(ctx).some((r) => r.name === repo)) return `Error: INSTALLATION FAILED: repo ${repo} not found`;
    return `Error: INSTALLATION FAILED: chart "${ref.split("/").pop()}" matching ${wantVersion ?? ""} not found in ${repo} index. (try 'helm repo update'): no chart name found`;
  }
  const v = wantVersion ? c.versions.find((x) => x.version === wantVersion.replace(/^v/, "")) : c.versions[0];
  if (!v) return `Error: INSTALLATION FAILED: chart "${c.name}" matching ${wantVersion} not found in ${ref.split("/")[0]} index. (try 'helm repo update'): no chart version found for ${c.name}-${wantVersion}`;
  return { chart: c.name, version: v, defaults: c.values(v), source: ref, render: (release, ns, values) => c.render(release, ns, values, v) };
}

function userValues(ctx: CmdCtx, a: ParsedArgs): Values | string {
  let vals: Values = {};
  for (const f of [...(a.multi.values ?? []), ...(a.multi.f ?? [])]) {
    const p = abs(ctx, f);
    if (!ctx.rt.vfs.isFile(p)) return `Error: open ${f}: no such file or directory`;
    try {
      vals = deepMergeValues(vals, (YAML.parse(ctx.rt.vfs.read(p)) ?? {}) as Values);
    } catch (e) {
      return `Error: failed to parse ${f}: error converting YAML to JSON: ${(e as Error).message.split("\n")[0]}`;
    }
  }
  try {
    if (a.multi.set?.length) vals = applySets(vals, a.multi.set, false);
    if (a.multi["set-string"]?.length) vals = applySets(vals, a.multi["set-string"], true);
  } catch (e) {
    return (e as Error).message;
  }
  return vals;
}

function toManifest(objs: K8sObject[], chart: string): string {
  return objs.map((o) => `---\n# Source: ${chart}/templates/${o.kind.toLowerCase()}.yaml\n${YAML.stringify(o)}`).join("");
}

/** Creates or updates the release's objects and deletes those the new manifest no longer has. */
function deploy(ctx: CmdCtx, objs: K8sObject[], previous: K8sObject[], release: string, ns: string): string | undefined {
  for (const o of objs) {
    o.metadata.labels = { ...(o.metadata.labels ?? {}), "app.kubernetes.io/managed-by": "Helm" };
    o.metadata.annotations = { ...(o.metadata.annotations ?? {}), "meta.helm.sh/release-name": release, "meta.helm.sh/release-namespace": ns };
    const existing = ctx.rt.cluster.get(o.kind, o.metadata.name, o.metadata.namespace);
    if (existing && existing.metadata.annotations?.["meta.helm.sh/release-name"] !== release) {
      return `Error: INSTALLATION FAILED: Unable to continue with install: ${o.kind} "${o.metadata.name}" in namespace "${o.metadata.namespace ?? ""}" exists and cannot be imported into the current release: invalid ownership metadata; label validation error: missing key "app.kubernetes.io/managed-by": must be set to "Helm"; annotation validation error: missing key "meta.helm.sh/release-name": must be set to "${release}"; annotation validation error: missing key "meta.helm.sh/release-namespace": must be set to "${ns}"`;
    }
  }
  try {
    for (const o of objs) {
      const existing = ctx.rt.cluster.get(o.kind, o.metadata.name, o.metadata.namespace);
      if (existing) ctx.rt.cluster.update({ ...clone(existing), metadata: { ...existing.metadata, labels: o.metadata.labels, annotations: o.metadata.annotations }, ...(o.spec !== undefined ? { spec: o.spec } : {}), ...((o as Spec).data !== undefined ? { data: (o as Spec).data } : {}) } as K8sObject);
      else ctx.rt.cluster.apply(o, "create");
    }
  } catch (e) {
    return `Error: ${(e as Error).message}`;
  }
  for (const old of previous) {
    if (!objs.some((o) => o.kind === old.kind && o.metadata.name === old.metadata.name && o.metadata.namespace === old.metadata.namespace) && ctx.rt.cluster.get(old.kind, old.metadata.name, old.metadata.namespace)) {
      ctx.rt.cluster.delete(old.kind, old.metadata.name, old.metadata.namespace);
    }
  }
  ctx.rt.cluster.reconcile();
  return undefined;
}

function manifestObjects(manifest: string): K8sObject[] {
  return YAML.parseAllDocuments(manifest).map((d) => d.toJSON() as K8sObject).filter(Boolean);
}

function notes(r: Release): string {
  return `NAME: ${r.name}\nLAST DEPLOYED: ${r.updated.replace(/ \+0000 UTC$/, "")}\nNAMESPACE: ${r.namespace}\nSTATUS: ${r.status}\nREVISION: ${r.revision}\nTEST SUITE: None\n`;
}

const SPEC = {
  bool: ["create-namespace", "dry-run", "install", "reuse-values", "reset-values", "all", "all-namespaces", "A", "a", "keep-history", "versions", "wait", "atomic", "debug", "generate-name", "force", "short", "q", "help", "h", "uninstalled", "deployed", "failed"],
  string: ["namespace", "n", "version", "set", "set-string", "values", "f", "output", "o", "timeout", "kube-context", "kubeconfig", "description", "revision", "max", "filter"],
  alias: { "all-namespaces": "A" },
};

function install(ctx: CmdCtx, a: ParsedArgs, name: string, chartRef: string, upgrade: Release[] | undefined): CmdResult {
  const ns = nsOf(a, ctx);
  if (!ctx.rt.cluster.get("Namespace", ns)) {
    if (!a.flags["create-namespace"]) return fail(`Error: INSTALLATION FAILED: create: failed to create: namespaces "${ns}" not found`);
    if (!a.flags["dry-run"]) ctx.rt.cluster.apply({ apiVersion: "v1", kind: "Namespace", metadata: { name: ns } } as K8sObject);
  }
  if (!/^[a-z0-9]([-a-z0-9]*[a-z0-9])?$/.test(name) || name.length > 53) return fail(`Error: INSTALLATION FAILED: release name "${name}": invalid release name, must match regex ^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$ and the length must not be longer than 53`);
  const res = resolveChart(ctx, chartRef, a.flags.version as string | undefined);
  if (typeof res === "string") return fail(upgrade ? res.replace("INSTALLATION FAILED", "UPGRADE FAILED") : res);
  const supplied = userValues(ctx, a);
  if (typeof supplied === "string") return fail(supplied);
  const last = upgrade?.filter((r) => r.status === "deployed").pop() ?? upgrade?.[upgrade.length - 1];
  const config = upgrade && a.flags["reuse-values"] && last ? deepMergeValues(last.config, supplied) : supplied;
  const computed = deepMergeValues(res.defaults, config);
  const objs = res.render(name, ns, computed);
  if (typeof objs === "string") return fail(upgrade ? objs.replace("INSTALLATION FAILED", "UPGRADE FAILED") : objs);
  const r: Release = {
    name,
    namespace: ns,
    revision: (upgrade?.[upgrade.length - 1]?.revision ?? 0) + 1,
    status: "deployed",
    chart: res.chart,
    chartVersion: res.version.version,
    appVersion: res.version.appVersion,
    config,
    computed,
    manifest: toManifest(objs, res.chart),
    updated: iso(ctx),
    description: upgrade ? "Upgrade complete" : "Install complete",
    source: res.source,
  };
  if (a.flags["dry-run"]) return ok(`${notes({ ...r, status: "pending-install" as Release["status"] })}HOOKS:\nMANIFEST:\n${r.manifest}`);
  const err = deploy(ctx, objs, last ? manifestObjects(last.manifest) : [], name, ns);
  if (err) {
    storeRelease(ctx, { ...r, status: "failed", description: err });
    return fail(upgrade ? err.replace("INSTALLATION FAILED", "UPGRADE FAILED") : err);
  }
  for (const old of upgrade ?? []) if (old.status === "deployed") setStatus(ctx, old, "superseded");
  storeRelease(ctx, r);
  return ok(upgrade ? `Release "${name}" has been upgraded. Happy Helming!\n${notes(r)}` : notes(r));
}

export const helm: Command = (ctx) => {
  const sub = ctx.argv[1];
  const a = parseArgs(ctx.argv.slice(2), SPEC);
  if (!sub || sub === "help" || sub === "--help" || sub === "-h") return ok("The Kubernetes package manager\n\nUsage:\n  helm [command]\n\nAvailable Commands:\n  get, history, install, list, repo, rollback, search, show, status, template, uninstall, upgrade, version\n");
  if (sub === "version") return ok(a.flags.short ? "v3.16.2+g13654a5\n" : 'version.BuildInfo{Version:"v3.16.2", GitCommit:"13654a52f7c70a143b1dd51416d633e1071faffb", GitTreeState:"clean", GoVersion:"go1.22.7"}\n');
  if (sub === "repo") {
    const [verb, name, url] = a.positional;
    const list = repos(ctx);
    if (verb === "add") {
      if (!name || !url) return fail('Error: "helm repo add" requires 2 arguments\n\nUsage:  helm repo add [NAME] [URL] [flags]');
      const known = Object.keys(KNOWN_REPOS).find((u) => u.replace(/\/$/, "") === url.replace(/\/$/, ""));
      if (!known) return fail(`Error: looks like "${url}" is not a valid chart repository or cannot be reached: failed to fetch ${url.replace(/\/$/, "")}/index.yaml : 404 Not Found`);
      const same = list.find((r) => r.name === name);
      if (same && same.url.replace(/\/$/, "") === url.replace(/\/$/, "")) return ok(`"${name}" already exists with the same configuration, skipping\n`);
      if (same && !a.flags.force) return fail(`Error: repository name (${name}) already exists, please specify a different name`);
      saveRepos(ctx, [...list.filter((r) => r.name !== name), { name, url }]);
      return ok(`"${name}" has been added to your repositories\n`);
    }
    if (verb === "list" || verb === "ls") {
      if (!list.length) return fail("Error: no repositories to show");
      return ok(table([["NAME", "URL"], ...list.map((r) => [r.name, r.url])], 1).replace(/ +$/gm, ""));
    }
    if (verb === "update" || verb === "up") {
      if (!list.length) return fail("Error: no repositories found. You must add one before updating");
      return ok(`Hang tight while we grab the latest from your chart repositories...\n${list.map((r) => `...Successfully got an update from the "${r.name}" chart repository\n`).join("")}Update Complete. ⎈Happy Helming!⎈\n`);
    }
    if (verb === "remove" || verb === "rm") {
      if (!list.some((r) => r.name === name)) return fail(`Error: no repo named "${name}" found`);
      saveRepos(ctx, list.filter((r) => r.name !== name));
      return ok(`"${name}" has been removed from your repositories\n`);
    }
    return fail(`Error: unknown command "${verb ?? ""}" for "helm repo"`);
  }
  if (sub === "search") {
    if (a.positional[0] !== "repo") return fail(`Error: unknown command "${a.positional[0] ?? ""}" for "helm search"`);
    const kw = (a.positional[1] ?? "").toLowerCase();
    const rows = [["NAME", "CHART VERSION", "APP VERSION", "DESCRIPTION"]];
    for (const [ref, c] of Object.entries(visibleCharts(ctx))) {
      if (kw && !ref.toLowerCase().includes(kw) && !c.description.toLowerCase().includes(kw)) continue;
      for (const v of a.flags.versions ? c.versions : c.versions.slice(0, 1)) rows.push([ref, v.version, v.appVersion, c.description.slice(0, 60)]);
    }
    if (rows.length === 1) return ok("No results found\n");
    return ok(table(rows, 1));
  }
  if (sub === "show" || sub === "inspect") {
    const [what, ref] = a.positional;
    const res = resolveChart(ctx, ref ?? "", a.flags.version as string | undefined);
    if (typeof res === "string") return fail(res.replace("INSTALLATION FAILED: ", ""));
    const chartYaml = `apiVersion: v2\nappVersion: ${res.version.appVersion}\nname: ${res.chart}\nversion: ${res.version.version}\n`;
    if (what === "values") return ok(YAML.stringify(res.defaults));
    if (what === "chart") return ok(chartYaml);
    if (what === "all") return ok(`${chartYaml}---\n${YAML.stringify(res.defaults)}`);
    return fail(`Error: unknown command "${what ?? ""}" for "helm show"`);
  }
  if (!ctx.rt.apiServerHealth().running) return fail("Error: Kubernetes cluster unreachable: Get \"https://172.30.1.2:6443/version\": dial tcp 172.30.1.2:6443: connect: connection refused");
  if (sub === "install") {
    let [name, chart] = a.positional;
    if (a.flags["generate-name"]) {
      chart = name;
      name = `${(chart ?? "").split("/").pop()}-${String(ctx.rt.clock()).slice(-10)}`;
    }
    if (!name || !chart) return fail('Error: "helm install" requires at least 1 argument\n\nUsage:  helm install [NAME] [CHART] [flags]');
    const ns = nsOf(a, ctx);
    const existing = releases(ctx, ns, name);
    if (existing.some((r) => r.status !== "uninstalled")) return fail("Error: INSTALLATION FAILED: cannot re-use a name that is still in use");
    return install(ctx, a, name, chart, undefined);
  }
  if (sub === "upgrade") {
    const [name, chart] = a.positional;
    if (!name || !chart) return fail('Error: "helm upgrade" requires 2 arguments\n\nUsage:  helm upgrade [RELEASE] [CHART] [flags]');
    const ns = nsOf(a, ctx);
    const hist = releases(ctx, ns, name);
    if (!hist.length || hist.every((r) => r.status === "uninstalled")) {
      if (!a.flags.install) return fail(`Error: UPGRADE FAILED: "${name}" has no deployed releases`);
      const out = install(ctx, a, name, chart, undefined);
      return out.code ? out : ok(`Release "${name}" does not exist. Installing it now.\n${out.stdout}`);
    }
    return install(ctx, a, name, chart, hist);
  }
  if (sub === "list" || sub === "ls") {
    const all = !!a.flags.A;
    const ns = all ? null : nsOf(a, ctx);
    const latest = new Map<string, Release>();
    for (const r of releases(ctx, ns)) latest.set(`${r.namespace}/${r.name}`, r);
    let rows = [...latest.values()];
    if (!a.flags.a && !a.flags.all && !a.flags.uninstalled && !a.flags.failed) rows = rows.filter((r) => r.status === "deployed");
    if (a.flags.uninstalled) rows = rows.filter((r) => r.status === "uninstalled");
    if (a.flags.failed) rows = rows.filter((r) => r.status === "failed");
    if (a.flags.q || a.flags.short) return ok(rows.map((r) => r.name).join("\n") + (rows.length ? "\n" : ""));
    if (String(a.flags.output ?? a.flags.o ?? "") === "json") return ok(JSON.stringify(rows.map((r) => ({ name: r.name, namespace: r.namespace, revision: String(r.revision), updated: r.updated, status: r.status, chart: `${r.chart}-${r.chartVersion}`, app_version: r.appVersion }))) + "\n");
    return ok(table([["NAME", "NAMESPACE", "REVISION", "UPDATED", "STATUS", "CHART", "APP VERSION"], ...rows.map((r) => [r.name, r.namespace, String(r.revision), r.updated, r.status, `${r.chart}-${r.chartVersion}`, r.appVersion])], 1));
  }
  const name = a.positional[sub === "get" ? 1 : 0];
  const ns = nsOf(a, ctx);
  const hist = name ? releases(ctx, ns, name) : [];
  if (["status", "history", "rollback", "uninstall", "delete", "get"].includes(sub) && !hist.length) return fail(`Error: ${sub === "uninstall" || sub === "delete" ? "uninstall: Release not loaded" : sub === "rollback" ? "release" : "release"}: ${name ?? ""}: release: not found`);
  const current = hist[hist.length - 1];
  if (sub === "status") return ok(notes(current));
  if (sub === "history" || sub === "hist") {
    return ok(table([["REVISION", "UPDATED", "STATUS", "CHART", "APP VERSION", "DESCRIPTION"], ...hist.map((r) => [String(r.revision), r.updated.replace(/ \+0000 UTC$/, ""), r.status, `${r.chart}-${r.chartVersion}`, r.appVersion, r.description])], 1));
  }
  if (sub === "get") {
    const what = a.positional[0];
    const rev = a.flags.revision ? hist.find((r) => r.revision === Number(a.flags.revision)) : current;
    if (!rev) return fail("Error: release: not found");
    if (what === "values") return ok(a.flags.all ? `COMPUTED VALUES:\n${YAML.stringify(rev.computed)}` : `USER-SUPPLIED VALUES:\n${Object.keys(rev.config).length ? YAML.stringify(rev.config) : "null\n"}`);
    if (what === "manifest") return ok(rev.manifest);
    if (what === "notes") return ok("NOTES:\n");
    if (what === "all") return ok(`${notes(rev)}USER-SUPPLIED VALUES:\n${YAML.stringify(rev.config)}\nMANIFEST:\n${rev.manifest}`);
    return fail(`Error: unknown command "${what ?? ""}" for "helm get"`);
  }
  if (sub === "rollback") {
    const want = a.positional[1] ? Number(a.positional[1]) : (hist.filter((r) => r.status !== "deployed").pop()?.revision ?? current.revision - 1);
    const target = hist.find((r) => r.revision === want);
    if (!target || want === 0) return fail(`Error: release has no ${want} version`);
    const deployed = hist.find((r) => r.status === "deployed");
    const objs = manifestObjects(target.manifest);
    const err = deploy(ctx, objs, deployed ? manifestObjects(deployed.manifest) : [], current.name, ns);
    if (err) return fail(err.replace("INSTALLATION FAILED", "ROLLBACK FAILED"));
    for (const r of hist) if (r.status === "deployed") setStatus(ctx, r, "superseded");
    storeRelease(ctx, { ...target, revision: current.revision + 1, status: "deployed", updated: iso(ctx), description: `Rollback to ${want}` });
    return ok("Rollback was a success! Happy Helming!\n");
  }
  if (sub === "uninstall" || sub === "delete" || sub === "un") {
    if (current.status === "uninstalled") return fail(`Error: uninstall: Release not loaded: ${name}: release: not found`);
    for (const o of manifestObjects(current.manifest)) if (ctx.rt.cluster.get(o.kind, o.metadata.name, o.metadata.namespace)) ctx.rt.cluster.delete(o.kind, o.metadata.name, o.metadata.namespace);
    if (a.flags["keep-history"]) setStatus(ctx, current, "uninstalled");
    else for (const s of releaseSecrets(ctx, ns, name)) ctx.rt.cluster.delete("Secret", s.metadata.name, ns);
    ctx.rt.cluster.reconcile();
    return ok(`release "${name}" uninstalled\n`);
  }
  if (sub === "template") {
    const [rel, chart] = a.positional;
    const res = resolveChart(ctx, chart ?? rel ?? "", a.flags.version as string | undefined);
    if (typeof res === "string") return fail(res.replace("INSTALLATION FAILED: ", ""));
    const supplied = userValues(ctx, a);
    if (typeof supplied === "string") return fail(supplied);
    const objs = res.render(chart ? rel : "release-name", nsOf(a, ctx), deepMergeValues(res.defaults, supplied));
    if (typeof objs === "string") return fail(objs.replace("INSTALLATION FAILED: ", ""));
    return ok(toManifest(objs, res.chart));
  }
  return fail(`Error: unknown command "${sub}" for "helm"\nRun 'helm --help' for usage.`);
};
