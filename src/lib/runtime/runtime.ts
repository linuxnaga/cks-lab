/**
 * MockRuntime: the stateful, client-side Kubernetes node + cluster simulator.
 *
 *   const rt = MockRuntime.fromSetup(lab.setup);
 *   const out = rt.exec("kubectl get pods -A");
 *
 * Everything is serializable via `rt.snapshot()` / `MockRuntime.restore()`.
 */
import YAML from "yaml";
import type { ControlPlaneComponent, LabSetup } from "../types";
import { Vfs, type VfsState, normalizePath } from "./vfs";
import { Cluster, type ClusterState } from "./cluster";
import { binaryContent, buildBaseNode, DEFAULT_KUBELET_CONFIG } from "./base-image";
import { CATALOG, defaultPackages, upstream, type InstalledPackage } from "./packages";
import { BOOL_FLAGS, COMPONENTS, FILE_FLAGS, K8S_VERSION, KNOWN_FLAGS, MANIFEST_PATH, parseStaticPod } from "./control-plane";
import { clone, type K8sObject } from "./k8s";
import { Shell, type ExecOutcome } from "./shell";
import type { FalcoEvent } from "./falco";
import { authorizeChain, parseSubject, type CanResult, type Subject } from "./rbac";

export interface ServiceState {
  active: boolean;
  restarts: number;
  restartedAt?: number;
  error?: string;
  enabled?: boolean;
  masked?: boolean;
  port?: number;
  description?: string;
  command?: string;
}

export interface RuntimeState {
  vfs: VfsState;
  cluster: ClusterState;
  kubeletLoaded: Record<string, unknown>;
  apparmor: Record<string, "enforce" | "complain">;
  services: Record<string, ServiceState>;
  history: string[];
  cwd: string;
  env: Record<string, string>;
  aliases: Record<string, string>;
  hostname: string;
  falcoLoadedRules: string[];
  falcoEvents: FalcoEvent[];
  startedAt: number;
  /** Installed Debian packages (absent in snapshots taken before packages existed). */
  packages?: Record<string, InstalledPackage>;
}

export interface ComponentHealth {
  component: ControlPlaneComponent;
  running: boolean;
  error?: string;
}

export interface EditorSession {
  path: string;
  /** Present for `kubectl edit`: the object reference to re-apply on save. */
  kubectlEdit?: { kind: string; name: string; namespace?: string };
  mode: "vi" | "nano";
  content: string;
  isNew: boolean;
}

export class MockRuntime {
  state: RuntimeState;
  vfs: Vfs;
  cluster: Cluster;
  private shell: Shell;
  clock: () => number;

  private constructor(state: RuntimeState, clock: () => number) {
    this.state = state;
    state.packages ??= defaultPackages();
    this.clock = clock;
    this.vfs = new Vfs(state.vfs, clock);
    this.cluster = new Cluster(
      {
        now: clock,
        apparmorLoaded: (p) => !!this.state.apparmor[p],
        fileExists: (p) => this.vfs.isFile(p),
        readFile: (p) => (this.vfs.isFile(p) ? this.vfs.read(p) : undefined),
        encryptionProvider: () => this.encryptionProvider(),
      },
      state.cluster,
    );
    this.shell = new Shell(this);
  }

  static fromSetup(setup: LabSetup = {}, clock: () => number = () => Date.now()): MockRuntime {
    const base = buildBaseNode(setup);
    const state: RuntimeState = {
      vfs: base.vfs.state,
      cluster: { objects: [], events: [], nextIp: 10, rv: 1000 },
      kubeletLoaded: clone(base.kubeletConfig),
      apparmor: base.apparmorLoaded,
      services: {
        kubelet: { active: true, restarts: 0 },
        containerd: { active: true, restarts: 0 },
        falco: { active: true, restarts: 0 },
        apparmor: { active: true, restarts: 0 },
        ssh: { active: true, restarts: 0, port: 22 },
        ...Object.fromEntries(Object.entries(setup.services ?? {}).map(([k, v]) => [k, { restarts: 0, enabled: true, ...v }])),
      },
      history: [],
      cwd: setup.cwd ?? "/root",
      env: { HOME: "/root", USER: "root", SHELL: "/bin/bash", PATH: "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", KUBECONFIG: "/root/.kube/config", do: "--dry-run=client -o yaml", now: "--force --grace-period 0" },
      aliases: { k: "kubectl", ll: "ls -l" },
      hostname: setup.hostname ?? "controlplane",
      falcoLoadedRules: [],
      falcoEvents: setup.falcoEvents ?? [],
      startedAt: clock(),
    };
    const rt = new MockRuntime(state, clock);
    for (const [name, version] of Object.entries(setup.packages ?? {})) {
      if (version === null) {
        rt.removePackage(name);
        continue;
      }
      rt.state.packages![name] = { ...(rt.state.packages![name] ?? {}), version };
      for (const [path, label] of Object.entries(CATALOG[name]?.binaries ?? {})) rt.vfs.write(path, binaryContent(label(version)), { mode: "755" });
    }
    for (const doc of base.resources) rt.cluster.seed(doc);
    rt.syncKubeletVersion();
    rt.state.falcoLoadedRules = rt.loadFalcoRules().rules;
    return rt;
  }

  static restore(state: RuntimeState, clock: () => number = () => Date.now()): MockRuntime {
    return new MockRuntime(clone(state), clock);
  }

  snapshot(): RuntimeState {
    return clone(this.state);
  }

  exec(input: string, opts: { recordHistory?: boolean } = {}): ExecOutcome {
    const trimmed = input.trim();
    if (trimmed && opts.recordHistory !== false) {
      this.state.history.push(trimmed);
      if (this.state.history.length > 1000) this.state.history.shift();
    }
    return this.shell.run(input);
  }

  needsContinuation(input: string): boolean {
    return this.shell.needsContinuation(input);
  }

  complete(line: string): { replacement: string; options: string[] } {
    return this.shell.complete(line);
  }

  prompt(): string {
    const home = this.state.env.HOME ?? "/root";
    const cwd = this.state.cwd === home ? "~" : this.state.cwd.startsWith(home + "/") ? "~" + this.state.cwd.slice(home.length) : this.state.cwd;
    return `root@${this.state.hostname}:${cwd}# `;
  }

  // -------------------------------------------------------------------------
  // Editor integration
  // -------------------------------------------------------------------------

  /** Persist content saved from the editor. Returns terminal output. */
  saveEditor(session: EditorSession, content: string): { output: string; ok: boolean } {
    if (session.kubectlEdit) {
      if (content.trim() === session.content.trim()) return { output: "Edit cancelled, no changes made.\n", ok: true };
      try {
        const docs = this.cluster.parseManifests(content.replace(/^#.*$/gm, ""));
        const obj = docs[0];
        if (!obj) return { output: "Edit cancelled, no valid changes were saved.\n", ok: false };
        const { kind, name } = session.kubectlEdit;
        const res = this.cluster.apply(obj, "apply");
        const tok = kind.toLowerCase() + (obj.apiVersion.includes("/") ? "." + obj.apiVersion.split("/")[0] : "");
        return { output: `${res.warnings.map((w) => w + "\n").join("")}${tok}/${name} ${res.action === "unchanged" ? "skipped" : "edited"}\n`, ok: true };
      } catch (e) {
        const tmp = `/tmp/kubectl-edit-${Math.floor(this.clock() / 1000) % 100000}.yaml`;
        this.vfs.write(tmp, content);
        return { output: `error: ${(e as Error).message}\nA copy of your changes has been stored to "${tmp}"\nerror: Edit cancelled, no valid changes were saved.\n`, ok: false };
      }
    }
    try {
      const path = normalizePath(session.path, this.state.cwd);
      const parent = path.slice(0, path.lastIndexOf("/")) || "/";
      if (!this.vfs.isDir(parent)) return { output: `"${session.path}" E212: Can't open file for writing\n`, ok: false };
      this.vfs.write(path, content.endsWith("\n") || content === "" ? content : content + "\n");
      return { output: "", ok: true };
    } catch (e) {
      return { output: `${(e as Error).message}\n`, ok: false };
    }
  }

  // -------------------------------------------------------------------------
  // Control plane health
  // -------------------------------------------------------------------------

  componentHealth(component: ControlPlaneComponent): ComponentHealth {
    const path = MANIFEST_PATH[component];
    if (!this.vfs.isFile(path)) return { component, running: false, error: "static pod manifest not found" };
    const parsed = parseStaticPod(this.vfs.read(path));
    if (!parsed.ok) return { component, running: false, error: `failed to decode static pod manifest ${path}: ${parsed.error}` };
    const seen = new Set<string>();
    for (const [flag, value] of parsed.flagList) {
      if (!KNOWN_FLAGS[component].has(flag)) return { component, running: false, error: `Error: unknown flag: --${flag}` };
      if (BOOL_FLAGS.has(flag) && value !== "" && !["true", "false"].includes(value)) {
        return { component, running: false, error: `Error: invalid argument "${value}" for "--${flag}" flag: strconv.ParseBool: parsing "${value}": invalid syntax` };
      }
      seen.add(flag);
    }
    for (const flag of FILE_FLAGS[component]) {
      const file = parsed.flags.get(flag);
      if (!file) continue;
      const mount = parsed.mounts.find((m) => file === m.mountPath || file.startsWith(m.mountPath.replace(/\/$/, "") + "/"));
      const vol = mount && parsed.volumes.find((v) => v.name === mount.name);
      if (!mount || !vol?.hostPath) {
        return { component, running: false, error: `E0115 09:00:00.000000       1 run.go:72] "command failed" err="open ${file}: no such file or directory"` };
      }
      const hostFile = normalizePath(vol.hostPath.path + file.slice(mount.mountPath.replace(/\/$/, "").length));
      if (!this.vfs.isFile(hostFile)) {
        return { component, running: false, error: `E0115 09:00:00.000000       1 run.go:72] "command failed" err="open ${file}: no such file or directory"` };
      }
      const err = this.validateReferencedFile(flag, hostFile);
      if (err) return { component, running: false, error: err };
    }
    if (component === "kube-apiserver") {
      const auditPath = parsed.flags.get("audit-log-path");
      if (auditPath && auditPath !== "-") {
        const dir = auditPath.slice(0, auditPath.lastIndexOf("/")) || "/";
        const mounted = parsed.mounts.some((m) => auditPath.startsWith(m.mountPath.replace(/\/$/, "") + "/") || dir === m.mountPath || auditPath === m.mountPath);
        if (!mounted) return { component, running: false, error: `Error: failed to open log file "${auditPath}": open ${auditPath}: no such file or directory` };
      }
      if (parsed.flags.has("audit-log-path") && !parsed.flags.has("audit-policy-file")) {
        // Real apiserver starts but logs nothing; keep it running.
      }
      const authz = parsed.flags.get("authorization-mode");
      if (authz !== undefined) {
        const modes = authz.split(",");
        const valid = ["AlwaysAllow", "AlwaysDeny", "ABAC", "Webhook", "RBAC", "Node"];
        const bad = modes.find((m) => !valid.includes(m));
        if (bad) return { component, running: false, error: `Error: authorization-mode "${bad}" is not a valid mode` };
      }
      const plugins = parsed.flags.get("enable-admission-plugins");
      if (plugins) {
        const valid = ["NodeRestriction", "PodSecurity", "AlwaysPullImages", "ImagePolicyWebhook", "EventRateLimit", "NamespaceLifecycle", "LimitRanger", "ServiceAccount", "DefaultStorageClass", "ResourceQuota", "MutatingAdmissionWebhook", "ValidatingAdmissionWebhook", "ValidatingAdmissionPolicy", "DenyServiceExternalIPs", "LimitPodHardAntiAffinityTopology", "PodNodeSelector", "PodTolerationRestriction", "Priority", "RuntimeClass", "DefaultTolerationSeconds", "StorageObjectInUseProtection", "TaintNodesByCondition", "PersistentVolumeClaimResize", "CertificateApproval", "CertificateSigning", "CertificateSubjectRestriction", "DefaultIngressClass", "AlwaysAdmit", "AlwaysDeny", "SecurityContextDeny"];
        const bad = plugins.split(",").find((p) => !valid.includes(p));
        if (bad) return { component, running: false, error: `Error: enable-admission-plugins plugin "${bad}" is unknown` };
        if (plugins.split(",").includes("ImagePolicyWebhook") && !parsed.flags.get("admission-control-config-file")) {
          return { component, running: false, error: 'Error: failed to initialize admission: couldn\'t init admission plugin "ImagePolicyWebhook": no config specified' };
        }
      }
    }
    return { component, running: true };
  }

  private validateReferencedFile(flag: string, hostFile: string): string | undefined {
    const content = this.vfs.read(hostFile);
    if (["encryption-provider-config", "audit-policy-file", "admission-control-config-file", "authorization-config"].includes(flag)) {
      try {
        const doc = YAML.parse(content) as Record<string, unknown> | null;
        if (!doc || typeof doc !== "object" || !doc.kind) return `Error: error loading ${flag} ${hostFile}: missing kind`;
        const expected: Record<string, string[]> = {
          "encryption-provider-config": ["EncryptionConfiguration"],
          "audit-policy-file": ["Policy"],
          "admission-control-config-file": ["AdmissionConfiguration"],
          "authorization-config": ["AuthorizationConfiguration"],
        };
        if (!expected[flag].includes(String(doc.kind))) return `Error: error loading ${flag} ${hostFile}: no kind "${doc.kind}" is registered`;
        if (flag === "audit-policy-file" && !Array.isArray(doc.rules)) return `Error: loading audit policy file: failed decoding: rules: Required value`;
        if (flag === "audit-policy-file") {
          const bad = (doc.rules as { level?: unknown }[]).findIndex((r) => !["None", "Metadata", "Request", "RequestResponse"].includes(String(r?.level)));
          if (bad >= 0) return `Error: loading audit policy file: invalid audit policy ${hostFile}: rules[${bad}].level: Unsupported value: "${(doc.rules as { level?: unknown }[])[bad]?.level ?? ""}": supported values: "None", "Metadata", "Request", "RequestResponse"`;
          if (doc.apiVersion !== "audit.k8s.io/v1") return `Error: loading audit policy file: failed decoding: no kind "Policy" is registered for version "${doc.apiVersion ?? ""}" in scheme "k8s.io/apiserver/pkg/apis/audit/install/install.go:29"`;
        }
        if (flag === "encryption-provider-config" && doc.apiVersion !== "apiserver.config.k8s.io/v1") return `Error: error while parsing file: no kind "EncryptionConfiguration" is registered for version "${doc.apiVersion ?? ""}"`;
      } catch (e) {
        return `Error: error loading ${flag} ${hostFile}: yaml: ${(e as Error).message.split("\n")[0]}`;
      }
    }
    return undefined;
  }

  apiServerHealth(): ComponentHealth {
    const etcd = this.componentHealth("etcd");
    if (!etcd.running) return { component: "kube-apiserver", running: false, error: `etcd is not running: ${etcd.error}` };
    return this.componentHealth("kube-apiserver");
  }

  /** Every stored-data prefix the API server can still decrypt (identity is plain text). */
  readableProviders(): string[] {
    const path = this.apiServerFlags().get("encryption-provider-config");
    if (!path || !this.vfs.isFile(path)) return ["identity"];
    try {
      const cfg = YAML.parse(this.vfs.read(path)) as { resources?: { resources?: string[]; providers?: Record<string, { keys?: { name: string }[] }>[] }[] };
      const entry = (cfg.resources ?? []).find((r) => (r.resources ?? []).some((x) => x === "secrets" || x === "*.*"));
      if (!entry) return ["identity"];
      return (entry.providers ?? []).flatMap((p) => {
        const name = Object.keys(p)[0];
        if (name === "identity") return ["identity"];
        const keys = p[name]?.keys ?? [];
        return keys.length ? keys.map((k) => `${name}:v1:${k.name}`) : [`${name}:v1`];
      });
    } catch {
      return ["identity"];
    }
  }

  /** Error the API server returns when a stored Secret was written with a key it no longer has. */
  secretReadError(namespace: string, name: string): string | undefined {
    const stored = this.cluster.state.storage?.[`Secret/${namespace}/${name}`] ?? "identity";
    if (this.readableProviders().includes(stored)) return undefined;
    return `Error from server (InternalError): Internal error occurred: unable to transform key "/registry/secrets/${namespace}/${name}": ${stored === "identity" ? "identity transformer tried to read encrypted data" : "no matching prefix found"}`;
  }

  /** Maps a path inside a control plane container to the host path through its hostPath mounts. */
  hostPathFor(component: ControlPlaneComponent, containerPath: string): string | undefined {
    const path = MANIFEST_PATH[component];
    if (!this.vfs.isFile(path)) return undefined;
    const parsed = parseStaticPod(this.vfs.read(path));
    const mount = parsed.mounts.find((m) => containerPath === m.mountPath || containerPath.startsWith(m.mountPath.replace(/\/$/, "") + "/"));
    const vol = mount && parsed.volumes.find((v) => v.name === mount.name);
    if (!mount || !vol?.hostPath) return undefined;
    return normalizePath(vol.hostPath.path + containerPath.slice(mount.mountPath.replace(/\/$/, "").length));
  }

  /** Provider used to store new Secrets in etcd, per --encryption-provider-config. */
  encryptionProvider(): string {
    const path = this.apiServerFlags().get("encryption-provider-config");
    if (!path || !this.vfs.isFile(path) || !this.componentHealth("kube-apiserver").running) return "identity";
    try {
      const cfg = YAML.parse(this.vfs.read(path)) as { resources?: { resources?: string[]; providers?: Record<string, { keys?: { name: string }[] }>[] }[] };
      const entry = (cfg.resources ?? []).find((r) => (r.resources ?? []).some((x) => x === "secrets" || x === "*.*"));
      const first = entry?.providers?.[0];
      if (!first) return "identity";
      const name = Object.keys(first)[0];
      const key = first[name]?.keys?.[0]?.name;
      return name === "identity" ? "identity" : `${name}:v1${key ? `:${key}` : ""}`;
    } catch {
      return "identity";
    }
  }

  /** Authorizes a request the way the running API server would (honours --authorization-mode). */
  authorize(subject: Subject | string, verb: string, resourceToken: string, namespace: string | undefined, name?: string): CanResult {
    const sub = typeof subject === "string" ? parseSubject(subject) : subject;
    const modes = (this.apiServerFlags().get("authorization-mode") ?? "AlwaysAllow").split(",").filter(Boolean);
    return authorizeChain(modes, this.cluster, sub, verb, resourceToken, namespace, name);
  }

  /** Version of the running kube-apiserver, taken from the static pod image tag. */
  apiServerVersion(): string {
    const path = MANIFEST_PATH["kube-apiserver"];
    if (!this.vfs.isFile(path)) return K8S_VERSION;
    const doc = parseStaticPod(this.vfs.read(path)).doc as { spec?: { containers?: { image?: string }[] } } | undefined;
    const tag = doc?.spec?.containers?.[0]?.image?.split(":").pop();
    return tag && /^v\d+\.\d+\.\d+/.test(tag) ? tag : K8S_VERSION;
  }

  /** Upstream version (vX.Y.Z) of an installed package, if installed. */
  packageVersion(name: string): string | undefined {
    const p = this.state.packages?.[name];
    return p ? `v${upstream(p.version)}` : undefined;
  }

  /** Removes a package with its binaries and systemd unit. */
  removePackage(name: string): boolean {
    const pkgs = (this.state.packages ??= defaultPackages());
    if (!pkgs[name]) return false;
    delete pkgs[name];
    const entry = CATALOG[name];
    for (const path of Object.keys(entry?.binaries ?? {})) if (this.vfs.exists(path)) this.vfs.remove(path);
    const svc = entry?.service ?? (this.state.services[name] ? name : undefined);
    if (svc && this.state.services[svc]) delete this.state.services[svc];
    return true;
  }

  /** The kubelet reports the version it was started with on its Node object. */
  syncKubeletVersion(): void {
    const node = this.cluster.get("Node", this.state.hostname) ?? this.cluster.get("Node", "controlplane");
    const v = this.packageVersion("kubelet");
    if (!node || !v) return;
    const status = ((node as Record<string, unknown>).status ??= {}) as Record<string, unknown>;
    status.nodeInfo = { ...((status.nodeInfo as Record<string, unknown>) ?? {}), kubeletVersion: v };
  }

  apiServerFlags(): Map<string, string> {
    const path = MANIFEST_PATH["kube-apiserver"];
    if (!this.vfs.isFile(path)) return new Map();
    return parseStaticPod(this.vfs.read(path)).flags;
  }

  /** Static control plane pods derived from /etc/kubernetes/manifests. */
  staticPods(): K8sObject[] {
    const out: K8sObject[] = [];
    for (const c of COMPONENTS) {
      const path = MANIFEST_PATH[c];
      if (!this.vfs.isFile(path)) continue;
      const parsed = parseStaticPod(this.vfs.read(path));
      const health = this.componentHealth(c);
      const doc = (parsed.doc ? clone(parsed.doc) : { apiVersion: "v1", kind: "Pod", metadata: { name: c, namespace: "kube-system" }, spec: { containers: [{ name: c, image: "unknown" }] } }) as K8sObject;
      doc.metadata = { ...(doc.metadata ?? {}), name: `${c}-controlplane`, namespace: "kube-system", labels: { component: c, tier: "control-plane", ...(doc.metadata?.labels ?? {}) }, creationTimestamp: new Date(this.state.startedAt).toISOString().replace(/\.\d+Z$/, "Z") };
      (doc.spec as Record<string, unknown>).nodeName = "controlplane";
      (doc as Record<string, unknown>).status = {
        phase: health.running ? "Running" : "Pending",
        podIP: "172.30.1.2",
        hostIP: "172.30.1.2",
        containerStatuses: [{ name: c, ready: health.running, restartCount: health.running ? 0 : 3, state: health.running ? { running: {} } : { waiting: { reason: "CrashLoopBackOff", message: health.error } } }],
      };
      out.push(doc);
    }
    return out;
  }

  // -------------------------------------------------------------------------
  // Kubelet & services
  // -------------------------------------------------------------------------

  readKubeletConfigFile(): { ok: boolean; config?: Record<string, unknown>; error?: string } {
    const path = "/var/lib/kubelet/config.yaml";
    if (!this.vfs.isFile(path)) return { ok: false, error: `failed to load Kubelet config file ${path}, error failed to read kubelet config file "${path}", error: open ${path}: no such file or directory` };
    try {
      const doc = YAML.parse(this.vfs.read(path));
      if (!doc || typeof doc !== "object" || doc.kind !== "KubeletConfiguration") return { ok: false, error: `failed to load Kubelet config file ${path}: kind is not KubeletConfiguration` };
      return { ok: true, config: doc };
    } catch (e) {
      return { ok: false, error: `failed to load Kubelet config file ${path}, error: yaml: ${(e as Error).message.split("\n")[0]}` };
    }
  }

  restartService(name: string): { ok: boolean; message?: string } {
    const svc = (this.state.services[name] ??= { active: false, restarts: 0 });
    svc.restarts++;
    svc.restartedAt = this.clock();
    if (name === "kubelet") {
      const res = this.readKubeletConfigFile();
      if (!res.ok) {
        svc.active = false;
        svc.error = res.error;
        return { ok: true };
      }
      svc.active = true;
      svc.error = undefined;
      this.state.kubeletLoaded = res.config ?? clone(DEFAULT_KUBELET_CONFIG);
      this.syncKubeletVersion();
      return { ok: true };
    }
    if (name === "falco") {
      const res = this.loadFalcoRules();
      if (res.error) {
        svc.active = false;
        svc.error = res.error;
        return { ok: true };
      }
      svc.active = true;
      svc.error = undefined;
      this.state.falcoLoadedRules = res.rules;
      return { ok: true };
    }
    if (name === "apparmor") {
      svc.active = true;
      return { ok: true };
    }
    svc.active = true;
    return { ok: true };
  }

  loadFalcoRules(): { rules: string[]; error?: string } {
    const files = ["/etc/falco/falco_rules.yaml", "/etc/falco/falco_rules.local.yaml", ...this.vfs.list("/etc/falco/rules.d").map((f) => `/etc/falco/rules.d/${f}`)];
    const rules: string[] = [];
    for (const f of files) {
      if (!this.vfs.isFile(f)) continue;
      try {
        const doc = YAML.parse(this.vfs.read(f));
        if (doc === null || doc === undefined) continue;
        if (!Array.isArray(doc)) return { rules, error: `${f}: Rules content is not yaml array of objects` };
        for (const item of doc) {
          if (item && typeof item === "object" && "rule" in item) {
            const r = item as Record<string, unknown>;
            if (!r.override && !r.append && (!r.condition || !r.output || !r.priority || !r.desc)) {
              return { rules, error: `${f}: Rule "${r.rule}" is missing required fields (desc, condition, output, priority)` };
            }
            const pri = String(r.priority ?? "").toUpperCase();
            if (r.priority && !["EMERGENCY", "ALERT", "CRITICAL", "ERROR", "WARNING", "NOTICE", "INFORMATIONAL", "INFO", "DEBUG"].includes(pri)) {
              return { rules, error: `${f}: Rule "${r.rule}": invalid priority ${r.priority}` };
            }
            if (!rules.includes(String(r.rule))) rules.push(String(r.rule));
          }
        }
      } catch (e) {
        return { rules, error: `${f}: yaml: ${(e as Error).message.split("\n")[0]}` };
      }
    }
    return { rules };
  }
}
