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
import { Cluster, IMAGE_POLICY_BACKENDS, type ClusterState, type ImagePolicy, type PodSecurityDefaults } from "./cluster";
import { BASE_APPARMOR_PROFILES, binaryContent, buildBaseNode, DEFAULT_KUBELET_CONFIG } from "./base-image";
import { bootModules, bootSysctls, defaultUfw, DEFAULT_MODULES, DEFAULT_SYSCTLS, KUBELET_KERNEL_DEFAULTS, normalizeSysctlValue, type UfwState } from "./host";
import { effectiveSshd, readSshdConfig } from "./sshd";
import { parseApparmorProfile } from "./apparmor";
import { CATALOG, defaultPackages, upstream, type InstalledPackage } from "./packages";
import type { CosignEntry } from "./sigstore";
import { BOOL_FLAGS, COMPONENTS, FILE_FLAGS, K8S_VERSION, KNOWN_FLAGS, MANIFEST_PATH, parseStaticPod } from "./control-plane";
import { clone, type K8sObject } from "./k8s";
import { Shell, type ExecOutcome } from "./shell";
import { alertJson, evaluateDetailed, loadRuleset, type FalcoAlert, type FalcoEvent } from "./falco";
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
  /** Configuration the running daemon loaded at its last (re)start (sshd). */
  loaded?: Record<string, string>;
}

export interface RuntimeState {
  vfs: VfsState;
  cluster: ClusterState;
  kubeletLoaded: Record<string, unknown>;
  /** /etc/containerd/config.toml as containerd last loaded it (changes need a restart). */
  containerdLoaded?: string;
  apparmor: Record<string, "enforce" | "complain">;
  services: Record<string, ServiceState>;
  history: string[];
  cwd: string;
  env: Record<string, string>;
  aliases: Record<string, string>;
  hostname: string;
  falcoLoadedRules: string[];
  /** falco.yaml and rule files as Falco loaded them at its last (re)start. */
  falcoLoaded?: { config: Record<string, unknown>; files: { path: string; content: string }[] };
  falcoEvents: FalcoEvent[];
  startedAt: number;
  /** Installed Debian packages (absent in snapshots taken before packages existed). */
  packages?: Record<string, InstalledPackage>;
  /** Running kernel parameters. */
  sysctls?: Record<string, string>;
  /** Loaded kernel modules. */
  modules?: string[];
  ufw?: UfwState;
  /** Rules of each loaded AppArmor profile, as the kernel enforces them. */
  apparmorRules?: Record<string, string[]>;
  /** Signatures and attestations pushed with `cosign`, by image repo digest. */
  signatures?: Record<string, CosignEntry[]>;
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

const CONTAINERD_CONFIG = "/etc/containerd/config.toml";
const FALCO_CONFIG = "/etc/falco/falco.yaml";

export class MockRuntime {
  state: RuntimeState;
  vfs: Vfs;
  cluster: Cluster;
  private shell: Shell;
  clock: () => number;

  private constructor(state: RuntimeState, clock: () => number) {
    this.state = state;
    state.packages ??= defaultPackages();
    state.sysctls ??= { ...DEFAULT_SYSCTLS };
    state.modules ??= [...DEFAULT_MODULES];
    state.ufw ??= defaultUfw();
    state.apparmorRules ??= {};
    this.clock = clock;
    this.vfs = new Vfs(state.vfs, clock);
    this.cluster = new Cluster(
      {
        now: clock,
        apparmorLoaded: (p) => !!this.state.apparmor[p],
        fileExists: (p) => this.vfs.isFile(p),
        readFile: (p) => (this.vfs.isFile(p) ? this.vfs.read(p) : undefined),
        encryptionProvider: () => this.encryptionProvider(),
        kubeletConfig: () => this.state.kubeletLoaded,
        podSecurityDefaults: () => this.podSecurityDefaults(),
        imagePolicy: () => this.imagePolicy(),
        admissionPlugins: () => (this.componentHealth("kube-apiserver").running ? (this.apiServerFlags().get("enable-admission-plugins") ?? "").split(",").filter(Boolean) : []),
        nodePortRange: () => {
          const m = (this.apiServerFlags().get("service-node-port-range") ?? "").match(/^(\d+)-(\d+)$/);
          return m ? [Number(m[1]), Number(m[2])] : [30000, 32767];
        },
        containerdConfig: () => this.state.containerdLoaded ?? (this.vfs.isFile(CONTAINERD_CONFIG) ? this.vfs.read(CONTAINERD_CONFIG) : ""),
        schedulerRunning: () => this.componentHealth("kube-scheduler").running && this.apiServerHealth().running,
        controllerManagerRunning: () => this.componentHealth("kube-controller-manager").running && this.apiServerHealth().running,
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
    rt.state.containerdLoaded = rt.vfs.isFile(CONTAINERD_CONFIG) ? rt.vfs.read(CONTAINERD_CONFIG) : "";
    for (const [name, version] of Object.entries(setup.packages ?? {})) {
      if (version === null) {
        rt.removePackage(name);
        continue;
      }
      rt.installPackageFiles(name, version);
    }
    for (const [k, v] of Object.entries(setup.services ?? {})) rt.state.services[k] = { enabled: true, ...(rt.state.services[k] ?? { restarts: 0 }), ...v };
    rt.state.sysctls = { ...bootSysctls(rt.vfs), ...Object.fromEntries(Object.entries(setup.sysctls ?? {}).map(([k, v]) => [k, normalizeSysctlValue(v)])) };
    rt.state.modules = bootModules(rt.vfs);
    for (const m of setup.modules ?? []) if (!rt.state.modules.includes(m)) rt.state.modules.push(m);
    rt.loadSshd(rt.state.services.ssh);
    if (setup.ufw) {
      rt.state.ufw = { ...defaultUfw(), ...setup.ufw, rules: [...(setup.ufw.rules ?? [])] };
      if (rt.state.ufw.enabled && rt.vfs.isFile("/etc/ufw/ufw.conf")) rt.vfs.write("/etc/ufw/ufw.conf", rt.vfs.read("/etc/ufw/ufw.conf").replace(/^ENABLED=no$/m, "ENABLED=yes"));
    }
    for (const doc of base.resources) rt.cluster.seed(doc);
    rt.syncKubeletVersion();
    const falco = rt.loadFalcoRules();
    rt.state.falcoLoadedRules = falco.rules;
    // A broken rule file left in place means Falco failed at its last start.
    if (falco.error) Object.assign(rt.state.services.falco, { active: false, error: falco.error });
    // Likewise a kubelet config the kubelet cannot load leaves it crash-looping (node NotReady).
    const kcfg = rt.readKubeletConfigFile();
    if (!kcfg.ok && !(rt.vfs.isFile("/var/lib/kubelet/config.yaml") && rt.vfs.read("/var/lib/kubelet/config.yaml").includes("protectKernelDefaults")) && rt.state.services.kubelet.active) Object.assign(rt.state.services.kubelet, { active: false, error: kcfg.error });
    for (const line of setup.commands ?? []) {
      const res = rt.exec(line, { recordHistory: false });
      if (res.code !== 0) throw new Error(`lab setup command failed: ${line}\n${res.output}`);
    }
    rt.state.cwd = setup.cwd ?? "/root";
    return rt;
  }

  static restore(state: RuntimeState, clock: () => number = () => Date.now()): MockRuntime {
    return new MockRuntime(clone(state), clock);
  }

  snapshot(): RuntimeState {
    return clone(this.state);
  }

  exec(input: string, opts: { recordHistory?: boolean } = {}): ExecOutcome {
    this.cluster.syncCustomKinds();
    const trimmed = input.trim();
    if (trimmed && opts.recordHistory !== false) {
      this.state.history.push(trimmed);
      if (this.state.history.length > 1000) this.state.history.shift();
    }
    // Controllers and the kubelet keep reconciling between commands (e.g. a container retried after its profile is loaded).
    if (trimmed) this.cluster.reconcile();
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
      const etcdServers = parsed.flags.get("etcd-servers");
      if (etcdServers !== undefined) {
        const listening = /^https:\/\/(127\.0\.0\.1|localhost|172\.30\.1\.2):2379$/;
        const bad = etcdServers.split(",").find((u) => !listening.test(u.trim()));
        if (bad || !etcdServers) {
          const addr = (bad ?? "").replace(/^\w+:\/\//, "");
          return { component, running: false, error: `W0115 09:00:00.000000       1 logging.go:59] [core] [Channel #1 SubChannel #2]grpc: addrConn.createTransport failed to connect to {Addr: "${addr}", ServerName: "${addr}", }. Err: connection error: desc = "transport: Error while dialing: dial tcp ${addr}: connect: connection refused"\nE0115 09:00:00.000000       1 run.go:72] "command failed" err="context deadline exceeded"` };
        }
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
        if (flag === "admission-control-config-file") {
          if (!["apiserver.config.k8s.io/v1", "apiserver.k8s.io/v1alpha1"].includes(String(doc.apiVersion))) return `Error: failed to read plugin config: no kind "AdmissionConfiguration" is registered for version "${doc.apiVersion ?? ""}"`;
          const err = this.readPodSecurityConfig(hostFile).error;
          if (err) return err;
          if ((this.apiServerFlags().get("enable-admission-plugins") ?? "").split(",").includes("ImagePolicyWebhook")) {
            const ipw = this.readImagePolicyConfig(hostFile);
            if (ipw.error) return ipw.error;
          }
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
    const tag = doc?.spec?.containers?.[0]?.image?.split("@")[0].split(":").pop();
    return tag && /^v\d+\.\d+\.\d+/.test(tag) ? tag : K8S_VERSION;
  }

  /** Upstream version (vX.Y.Z) of an installed package, if installed. */
  packageVersion(name: string): string | undefined {
    const p = this.state.packages?.[name];
    return p ? `v${upstream(p.version)}` : undefined;
  }

  /** Records a package as installed: writes its binaries and config files and registers its service. */
  installPackageFiles(name: string, version: string): void {
    const pkgs = (this.state.packages ??= defaultPackages());
    pkgs[name] = { ...(pkgs[name] ?? {}), version };
    const entry = CATALOG[name];
    for (const [path, label] of Object.entries(entry?.binaries ?? {})) this.vfs.put(path, binaryContent(label(version)), "755");
    for (const [path, content] of Object.entries(entry?.configFiles ?? {})) if (!this.vfs.exists(path)) this.vfs.put(path, content);
    if (entry?.service && entry.unit && !this.state.services[entry.service]) {
      this.state.services[entry.service] = { active: true, enabled: true, restarts: 0, port: entry.unit.port, description: entry.unit.description, command: entry.unit.command };
      if (entry.unit.socket) this.state.services[`${entry.service}.socket`] = { active: true, enabled: true, restarts: 0, description: `${entry.unit.description} (socket)` };
    }
  }

  /** Removes a package with its binaries and systemd unit; `purge` also deletes its configuration files. */
  removePackage(name: string, purge = true): boolean {
    const pkgs = (this.state.packages ??= defaultPackages());
    if (!pkgs[name]) return false;
    delete pkgs[name];
    const entry = CATALOG[name];
    for (const path of Object.keys(entry?.binaries ?? {})) if (this.vfs.exists(path)) this.vfs.remove(path);
    const svc = entry?.service ?? (this.state.services[name] ? name : undefined);
    if (svc && this.state.services[svc]) delete this.state.services[svc];
    if (svc && this.state.services[`${svc}.socket`]) delete this.state.services[`${svc}.socket`];
    if (purge) for (const path of Object.keys(entry?.configFiles ?? {})) if (this.vfs.exists(path)) this.vfs.remove(path, true);
    if (purge) for (const dir of entry?.configDirs ?? []) if (this.vfs.exists(dir)) this.vfs.remove(dir, true);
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

  /** PodSecurity defaults and exemptions from the API server's --admission-control-config-file. */
  podSecurityDefaults(): PodSecurityDefaults | undefined {
    const path = this.apiServerFlags().get("admission-control-config-file");
    if (!path || !this.vfs.isFile(path)) return undefined;
    const res = this.readPodSecurityConfig(path);
    return res.error ? undefined : res.defaults;
  }

  /** Maps a path inside the kube-apiserver container to the node through its hostPath mounts. */
  apiServerHostPath(containerPath: string): string | undefined {
    const path = MANIFEST_PATH["kube-apiserver"];
    if (!this.vfs.isFile(path)) return undefined;
    const parsed = parseStaticPod(this.vfs.read(path));
    const mount = [...parsed.mounts].sort((a, b) => b.mountPath.length - a.mountPath.length).find((m) => containerPath === m.mountPath || containerPath.startsWith(m.mountPath.replace(/\/$/, "") + "/"));
    const vol = mount && parsed.volumes.find((v) => v.name === mount.name);
    if (!mount || !vol?.hostPath) return undefined;
    return normalizePath(vol.hostPath.path + containerPath.slice(mount.mountPath.replace(/\/$/, "").length));
  }

  /** ImagePolicyWebhook settings from the AdmissionConfiguration (`hostFile` is on the node). */
  readImagePolicyConfig(hostFile: string): { policy?: ImagePolicy; error?: string } {
    const fail = (msg: string) => ({ error: `Error: failed to initialize admission: couldn't init admission plugin "ImagePolicyWebhook": ${msg}` });
    let doc: Record<string, unknown> | null;
    try {
      doc = YAML.parse(this.vfs.read(hostFile)) as Record<string, unknown> | null;
    } catch (e) {
      return fail(`yaml: ${(e as Error).message.split("\n")[0]}`);
    }
    const plugin = ((doc?.plugins as Record<string, unknown>[] | undefined) ?? []).find((p) => p?.name === "ImagePolicyWebhook");
    if (!plugin) return fail("no config specified");
    let cfg = plugin.configuration as Record<string, unknown> | undefined;
    if (!cfg && typeof plugin.path === "string") {
      const p = plugin.path.startsWith("/") ? (this.apiServerHostPath(plugin.path) ?? "") : normalizePath(hostFile.slice(0, hostFile.lastIndexOf("/") + 1) + plugin.path);
      if (!p || !this.vfs.isFile(p)) return fail(`open ${plugin.path}: no such file or directory`);
      try {
        cfg = YAML.parse(this.vfs.read(p)) as Record<string, unknown>;
      } catch (e) {
        return fail(`yaml: ${(e as Error).message.split("\n")[0]}`);
      }
    }
    const ip = cfg?.imagePolicy as Record<string, unknown> | undefined;
    if (!ip) return fail("no config specified");
    const kc = ip.kubeConfigFile;
    if (typeof kc !== "string" || !kc) return fail("invalid configuration: kubeConfigFile is required");
    const kcHost = this.apiServerHostPath(kc);
    if (!kcHost || !this.vfs.isFile(kcHost)) return fail(`stat ${kc}: no such file or directory`);
    for (const key of ["allowTTL", "denyTTL", "retryBackoff"]) {
      if (ip[key] !== undefined && (typeof ip[key] !== "number" || (ip[key] as number) < 0)) return fail(`invalid configuration: ${key} must be a non-negative number`);
    }
    let server = "";
    try {
      const k = YAML.parse(this.vfs.read(kcHost)) as { clusters?: { cluster?: { server?: string; "certificate-authority"?: string } }[] };
      const cluster = k?.clusters?.[0]?.cluster;
      server = String(cluster?.server ?? "");
      const ca = cluster?.["certificate-authority"];
      if (ca) {
        const caHost = this.apiServerHostPath(ca.startsWith("/") ? ca : normalizePath(kc.slice(0, kc.lastIndexOf("/") + 1) + ca));
        if (!caHost || !this.vfs.isFile(caHost)) return fail(`invalid configuration: unable to read certificate-authority ${ca} for image-checker due to open ${ca}: no such file or directory`);
      }
    } catch (e) {
      return fail(`yaml: ${(e as Error).message.split("\n")[0]}`);
    }
    if (!server) return fail("invalid configuration: no server found for cluster");
    return { policy: { server, defaultAllow: ip.defaultAllow === true, reachable: IMAGE_POLICY_BACKENDS.includes(server.replace(/\/$/, "")) } };
  }

  /** Active ImagePolicyWebhook settings, when the plugin is enabled and configured. */
  imagePolicy(): ImagePolicy | undefined {
    const flags = this.apiServerFlags();
    if (!(flags.get("enable-admission-plugins") ?? "").split(",").includes("ImagePolicyWebhook")) return undefined;
    const cfg = flags.get("admission-control-config-file");
    const host = cfg && this.apiServerHostPath(cfg);
    if (!host || !this.vfs.isFile(host)) return undefined;
    return this.readImagePolicyConfig(host).policy;
  }

  readPodSecurityConfig(path: string): { defaults?: PodSecurityDefaults; error?: string } {
    let doc: Record<string, unknown> | null;
    try {
      doc = YAML.parse(this.vfs.read(path)) as Record<string, unknown> | null;
    } catch (e) {
      return { error: `yaml: ${(e as Error).message.split("\n")[0]}` };
    }
    const plugin = ((doc?.plugins as Record<string, unknown>[] | undefined) ?? []).find((p) => p?.name === "PodSecurity");
    if (!plugin) return {};
    const fail = (msg: string) => ({ error: `Error: failed to initialize admission: couldn't init admission plugin "PodSecurity": ${msg}` });
    let cfg = plugin.configuration as Record<string, unknown> | undefined;
    if (!cfg && typeof plugin.path === "string") {
      const p = plugin.path.startsWith("/") ? plugin.path : normalizePath(path.slice(0, path.lastIndexOf("/") + 1) + plugin.path);
      if (!this.vfs.isFile(p)) return fail(`unable to read plugin config: open ${p}: no such file or directory`);
      try {
        cfg = YAML.parse(this.vfs.read(p)) as Record<string, unknown>;
      } catch (e) {
        return fail(`yaml: ${(e as Error).message.split("\n")[0]}`);
      }
    }
    if (!cfg) return {};
    if (cfg.kind !== "PodSecurityConfiguration") return fail(`no kind "${cfg.kind ?? ""}" is registered for version "${cfg.apiVersion ?? ""}"`);
    if (!["pod-security.admission.config.k8s.io/v1", "pod-security.admission.config.k8s.io/v1beta1"].includes(String(cfg.apiVersion))) return fail(`no kind "PodSecurityConfiguration" is registered for version "${cfg.apiVersion ?? ""}"`);
    const d = (cfg.defaults ?? {}) as Record<string, string>;
    for (const m of ["enforce", "audit", "warn"]) {
      if (d[m] !== undefined && !["privileged", "baseline", "restricted"].includes(d[m])) return fail(`invalid configuration: defaults.${m}: Invalid value: "${d[m]}": must be one of privileged, baseline, restricted`);
      const v = d[`${m}-version`];
      if (v !== undefined && !/^(latest|v1\.\d+)$/.test(v)) return fail(`invalid configuration: defaults.${m}-version: Invalid value: "${v}": must be "latest" or "v1.x"`);
    }
    const ex = (cfg.exemptions ?? {}) as Record<string, string[]>;
    return { defaults: { enforce: d.enforce, warn: d.warn, audit: d.audit, exemptNamespaces: ex.namespaces ?? [], exemptRuntimeClasses: ex.runtimeClasses ?? [], exemptUsernames: ex.usernames ?? [] } };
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
    // Any other Pod manifest in the kubelet's staticPodPath becomes a mirror pod on the control plane node.
    const dir = String((this.state.kubeletLoaded as Record<string, unknown> | undefined)?.staticPodPath ?? "/etc/kubernetes/manifests").replace(/\/$/, "");
    const known = new Set(Object.values(MANIFEST_PATH));
    const created = new Date(this.state.startedAt).toISOString().replace(/\.\d+Z$/, "Z");
    (this.vfs.isDir(dir) ? this.vfs.list(dir) : []).forEach((f, i) => {
      const path = `${dir}/${f}`;
      if (known.has(path) || !/\.(ya?ml|json)$/.test(f) || !this.vfs.isFile(path)) return;
      let doc: K8sObject | undefined;
      try {
        doc = YAML.parse(this.vfs.read(path)) as K8sObject;
      } catch {
        return;
      }
      if (!doc || doc.kind !== "Pod" || !doc.metadata?.name) return;
      const pod = clone(doc);
      const ns = pod.metadata.namespace ?? "default";
      const containers = (((pod.spec as Record<string, unknown> | undefined)?.containers as Record<string, unknown>[] | undefined) ?? []);
      pod.metadata = { ...pod.metadata, name: `${doc.metadata.name}-controlplane`, namespace: ns, uid: `static-${ns}-${doc.metadata.name}`, creationTimestamp: created, annotations: { ...(pod.metadata.annotations ?? {}), "kubernetes.io/config.source": "file", "kubernetes.io/config.mirror": `static-${f}` }, ownerReferences: [{ kind: "Node", name: "controlplane" }] };
      (pod.spec as Record<string, unknown>).nodeName = "controlplane";
      (pod as Record<string, unknown>).status = {
        phase: "Running",
        podIP: `10.244.0.${200 + i}`,
        hostIP: "172.30.1.2",
        conditions: [{ type: "Ready", status: "True" }],
        containerStatuses: containers.map((c) => ({ name: c.name, image: c.image, ready: true, restartCount: 0, state: { running: { startedAt: created } } })),
      };
      out.push(pod);
    });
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
      if (doc.protectKernelDefaults === true || doc.protectKernelDefaults === "true") {
        // With protectKernelDefaults the kubelet refuses to start instead of tuning these itself.
        const bad = Object.entries(KUBELET_KERNEL_DEFAULTS).filter(([k, v]) => (this.state.sysctls?.[k] ?? DEFAULT_SYSCTLS[k]) !== v);
        if (bad.length) return { ok: false, error: `failed to run Kubelet: failed to start ContainerManager: [${bad.map(([k, v]) => `invalid kernel flag: ${k.replace(/\./g, "/")}, expected value: ${v}, actual value: ${this.state.sysctls?.[k] ?? DEFAULT_SYSCTLS[k]}`).join(", ")}]` };
      }
      const ca = (((doc.authentication as Record<string, unknown> | undefined)?.x509 as Record<string, unknown> | undefined)?.clientCAFile) as string | undefined;
      if (ca && !this.vfs.isFile(ca)) return { ok: false, error: `failed to run Kubelet: unable to load client CA file ${ca}: open ${ca}: no such file or directory` };
      const sp = doc.staticPodPath as string | undefined;
      if (doc.cgroupDriver !== undefined && !["systemd", "cgroupfs"].includes(String(doc.cgroupDriver))) return { ok: false, error: `failed to run Kubelet: invalid configuration: cgroupDriver must be one of "systemd", "cgroupfs", got "${doc.cgroupDriver}"` };
      if (sp && !sp.startsWith("/")) return { ok: false, error: `failed to run Kubelet: invalid configuration: staticPodPath (--pod-manifest-path) ${sp} must be an absolute path` };
      return { ok: true, config: doc };
    } catch (e) {
      return { ok: false, error: `failed to load Kubelet config file ${path}, error: yaml: ${(e as Error).message.split("\n")[0]}` };
    }
  }

  /** sshd validates its configuration on start and keeps what it loaded until the next restart. */
  loadSshd(svc: ServiceState | undefined): void {
    if (!svc) return;
    const cfg = readSshdConfig(this.vfs);
    if (cfg.errors.length) {
      svc.active = false;
      svc.error = cfg.errors.join("\n");
      return;
    }
    svc.active = true;
    svc.error = undefined;
    svc.loaded = effectiveSshd(cfg);
    svc.port = Number(svc.loaded.port);
  }

  /** Loads every profile in /etc/apparmor.d (what apparmor.service does at boot or on reload). */
  loadApparmorDir(): string[] {
    const errors: string[] = [];
    for (const f of this.vfs.list("/etc/apparmor.d")) {
      const path = `/etc/apparmor.d/${f}`;
      if (!this.vfs.isFile(path) || f.startsWith(".") || f.endsWith("~") || /\.(dpkg-[a-z]+|rpmnew|rpmsave)$/.test(f)) continue;
      if (this.vfs.exists(`/etc/apparmor.d/disable/${f}`)) continue;
      const res = parseApparmorProfile(this.vfs.read(path), path);
      if (res.error) {
        errors.push(res.error);
        continue;
      }
      const forceComplain = this.vfs.exists(`/etc/apparmor.d/force-complain/${f}`);
      for (const p of res.profiles) {
        this.state.apparmor[p.name] = p.complain || forceComplain ? "complain" : "enforce";
        this.state.apparmorRules![p.name] = p.rules;
      }
    }
    return errors;
  }

  /**
   * Simulated reboot: runtime-only changes are lost and everything is reloaded from disk:
   * kernel parameters, modules, AppArmor profiles, enabled services and container processes.
   */
  reboot(): void {
    this.state.sysctls = bootSysctls(this.vfs);
    this.state.modules = bootModules(this.vfs);
    this.state.apparmor = { ...BASE_APPARMOR_PROFILES };
    this.state.apparmorRules = {};
    const names = Object.keys(this.state.services).sort((a, b) => Number(b.endsWith(".socket")) - Number(a.endsWith(".socket")));
    for (const name of names) {
      const svc = this.state.services[name];
      const socket = this.state.services[`${name}.socket`];
      const wanted = !svc.masked && (svc.enabled !== false || (!!socket && socket.active && !socket.masked));
      if (name === "apparmor" && wanted) {
        this.loadApparmorDir();
        svc.active = true;
        continue;
      }
      if (wanted) this.restartService(name);
      else {
        svc.active = false;
        svc.error = undefined;
      }
    }
    if (this.state.ufw && this.vfs.isFile("/etc/ufw/ufw.conf")) this.state.ufw.enabled = /^ENABLED=yes\s*$/m.test(this.vfs.read("/etc/ufw/ufw.conf"));
    this.state.startedAt = this.clock();
    this.cluster.restartContainers();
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
      this.loadApparmorDir();
      svc.active = true;
      return { ok: true };
    }
    if (name === "ssh") {
      this.loadSshd(svc);
      return { ok: true };
    }
    if (name === "containerd") {
      const toml = this.vfs.isFile(CONTAINERD_CONFIG) ? this.vfs.read(CONTAINERD_CONFIG) : "";
      const bad = toml.split("\n").findIndex((l) => /^\s*\[[^\]]*$/.test(l) || /^\s*[A-Za-z_]+\s*=\s*$/.test(l));
      if (bad >= 0) {
        svc.active = false;
        svc.error = `containerd: failed to load TOML: ${CONTAINERD_CONFIG}: (${bad + 1}, 1): parsing error`;
        return { ok: true };
      }
      svc.active = true;
      svc.error = undefined;
      this.state.containerdLoaded = toml;
      this.cluster.reconcile();
      return { ok: true };
    }
    svc.active = true;
    return { ok: true };
  }

  /** falco.yaml and the rule files it lists, as they are on disk now. */
  falcoSources(): { config: Record<string, unknown>; files: { path: string; content: string }[] } {
    let config: Record<string, unknown> = {};
    try {
      config = (YAML.parse(this.vfs.isFile(FALCO_CONFIG) ? this.vfs.read(FALCO_CONFIG) : "") ?? {}) as Record<string, unknown>;
    } catch {
      config = {};
    }
    const list = ((config.rules_files ?? config.rules_file) as string[] | undefined) ?? ["/etc/falco/falco_rules.yaml", "/etc/falco/falco_rules.local.yaml", "/etc/falco/rules.d"];
    const files: { path: string; content: string }[] = [];
    for (const p of list) {
      if (this.vfs.isDir(p)) for (const f of this.vfs.list(p).sort()) files.push({ path: `${p}/${f}`, content: this.vfs.read(`${p}/${f}`) });
      else if (this.vfs.isFile(p)) files.push({ path: p, content: this.vfs.read(p) });
    }
    return { config, files };
  }

  loadFalcoRules(): { rules: string[]; error?: string } {
    const rules: string[] = [];
    if (this.vfs.isFile(FALCO_CONFIG)) {
      try {
        YAML.parse(this.vfs.read(FALCO_CONFIG));
      } catch (e) {
        return { rules, error: `${FALCO_CONFIG}: yaml: ${(e as Error).message.split("\n")[0]}` };
      }
    }
    const { config, files } = this.falcoSources();
    for (const { path: f, content } of files) {
      try {
        const doc = YAML.parse(content);
        if (doc === null || doc === undefined) continue;
        if (!Array.isArray(doc)) return { rules, error: `${f}: Rules content is not yaml array of objects` };
        for (const item of doc) {
          if (item && typeof item === "object" && "rule" in item) {
            const r = item as Record<string, unknown>;
            const onlyEnabled = Object.keys(r).length <= 2 && "enabled" in r;
            if (!r.override && !r.append && !onlyEnabled && (!r.condition || !r.output || !r.priority || !r.desc)) {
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
    const rs = loadRuleset(files);
    const compiled = evaluateDetailed(rs, []);
    if (compiled.errors.length) return { rules, error: compiled.errors[0] };
    this.state.falcoLoaded = { config, files };
    this.syncFalcoOutputs();
    return { rules };
  }

  /** Alerts from the running Falco: the rules and config it loaded at its last (re)start. */
  falcoRunningAlerts(): FalcoAlert[] {
    const svc = this.state.services.falco;
    if (!svc?.active) return [];
    const loaded = this.state.falcoLoaded ?? this.falcoSources();
    return evaluateDetailed(loadRuleset(loaded.files), this.state.falcoEvents ?? [], String(loaded.config.priority ?? "debug")).alerts;
  }

  /** Lines as Falco prints them (text or JSON, per json_output). */
  falcoAlertLines(): string[] {
    const loaded = this.state.falcoLoaded ?? this.falcoSources();
    const json = loaded.config.json_output === true;
    return this.falcoRunningAlerts().map((a) => (json ? alertJson(a, this.state.hostname) : a.text));
  }

  /** Writes file_output when enabled; call after new events or a restart. */
  syncFalcoOutputs(): void {
    const loaded = this.state.falcoLoaded;
    const fo = loaded?.config.file_output as { enabled?: boolean; filename?: string } | undefined;
    if (!fo?.enabled || !fo.filename || !this.state.services.falco?.active) return;
    const lines = this.falcoAlertLines();
    this.vfs.write(fo.filename, lines.join("\n") + (lines.length ? "\n" : ""));
  }

  /** Records simulated syscall events and refreshes Falco's outputs. */
  recordFalcoEvents(events: FalcoEvent[]): void {
    if (!events.length) return;
    (this.state.falcoEvents ??= []).push(...events);
    this.syncFalcoOutputs();
  }
}
