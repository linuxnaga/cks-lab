/**
 * Container lifecycle as the kubelet sees it: whether a container's command exists, whether
 * its script runs forever or exits (and with which code), config references, init containers,
 * native sidecars and liveness/readiness/startup probes.
 */
import type { Cluster } from "./cluster";
import type { K8sObject } from "./k8s";
import { podListens } from "./network";

type Spec = Record<string, unknown>;

/** Programs present in the lab images. Anything else as a container command fails to start. */
const BINARIES = new Set([
  "sh", "ash", "bash", "dash", "zsh", "sleep", "echo", "printf", "cat", "ls", "env", "printenv", "true", "false", "date", "tail", "head", "wget", "curl", "nc", "netcat",
  "nslookup", "dig", "host", "ping", "touch", "mkdir", "cp", "mv", "rm", "sed", "awk", "grep", "egrep", "watch", "timeout", "top", "ps", "id", "whoami", "hostname", "yes", "dd", "cut",
  "tr", "wc", "sort", "uniq", "find", "test", "[", "xargs", "seq", "expr", "tee", "chmod", "chown", "ln", "df", "du", "free", "uname", "kill", "wait", "read", "exec", "stat",
  "nginx", "httpd", "httpd-foreground", "apache2-foreground", "redis-server", "redis-cli", "postgres", "mysqld", "mongod", "python", "python3", "node", "npm", "java", "ruby", "perl", "php",
  "docker-entrypoint.sh", "entrypoint.sh", "kubectl", "agnhost", "pause", "tini", "dumb-init", "su-exec", "gosu", "trivy", "falco", "etcd", "kube-apiserver", "coredns",
  "base64", "md5sum", "sha256sum", "gzip", "tar", "unzip", "jq", "openssl", "ip", "ifconfig", "netstat", "ss", "mount", "umount", "logger", "basename", "dirname", "readlink",
  "busybox", "while", "until", "for", "if", "do", "done", "then", "else", "fi", "set", "export", "trap", "cd", "source", ".", ":", "exit", "return", "shift", "local",
]);

/** Shell words that start a statement without being a program. */
const SHELL_WORDS = new Set(["while", "until", "for", "if", "do", "done", "then", "else", "elif", "fi", "case", "esac", "in", "{", "}", "!", "[[", "]]", "function", "select"]);

function words(c: Spec): string[] {
  return [...(((c.command as unknown[]) ?? []).map(String)), ...(((c.args as unknown[]) ?? []).map(String))];
}

/** Images without an ENTRYPOINT: `args` alone are the command they run. */
const PLAIN_IMAGE = /(^|\/)(busybox|alpine|ubuntu|debian|centos|fedora|rockylinux|almalinux|amazonlinux|archlinux)(:|@|$)/;

/** The shell script a container runs (`sh -c "..."`), or its argv joined. */
export function containerScript(c: Spec): string | undefined {
  // Args without a command go to the image's ENTRYPOINT, which we do not interpret.
  if (!((c.command as unknown[] | undefined) ?? []).length && !PLAIN_IMAGE.test(String(c.image ?? ""))) return undefined;
  const w = words(c);
  if (!w.length) return undefined;
  const ci = w.findIndex((x) => x === "-c" || x === "-ec" || x === "-ce");
  if (ci >= 0 && /(^|\/)(ba|da|a)?sh$/.test(w[0])) return w.slice(ci + 1).join(" ");
  return w.join(" ");
}

function basename(p: string): string {
  return p.split("/").pop() ?? p;
}

/** Program that fails to exec, when the container command names one that is not in the image. */
export function missingBinary(c: Spec): string | undefined {
  const cmd = (c.command as unknown[] | undefined) ?? [];
  if (!cmd.length) return undefined;
  const bin = String(cmd[0]);
  if (bin.startsWith("/") && !/^\/(usr\/)?s?bin\//.test(bin)) return undefined;
  return BINARIES.has(basename(bin)) ? undefined : bin;
}

function statements(script: string): string[] {
  return script
    .split(/;|&&|\n|\|\|/)
    .map((s) => s.trim())
    .filter(Boolean);
}

/** First unknown program a script calls (sh reports "not found", exit 127). */
export function scriptUnknownCommand(script: string): string | undefined {
  for (const st of statements(script)) {
    const parts = st.split(/\s+/).filter((p) => !/^[A-Za-z_][A-Za-z0-9_]*=/.test(p) && !SHELL_WORDS.has(p));
    const first = parts[0];
    if (!first || /^[$"'(<>|&0-9./]/.test(first) || first.includes("=")) continue;
    // `for f in a b c` and redirect targets are not commands.
    if (/^(for|case)\b/.test(st)) continue;
    if (!BINARIES.has(basename(first))) return first;
  }
  return undefined;
}

export type Outcome = { kind: "running" } | { kind: "exit"; code: number; reason: "Completed" | "Error"; message?: string };

const LONG_RUNNING_IMAGE = /(^|\/)(nginx|httpd|apache|redis|postgres|mysql|mariadb|mongo|memcached|rabbitmq|traefik|haproxy|envoy|coredns|etcd|kube-|registry|grafana|prometheus|elasticsearch|kibana|wordpress|ghost|agnhost|pause|metrics-server|falco|tomcat|jenkins|vault|consul|minio|node-exporter|fluentd|fluent-bit|logstash|kafka|zookeeper|nats|caddy|python|node|ruby|golang|openjdk|java)/;

/** Whether a script keeps running (a server, a sleep loop, a long sleep). */
function scriptRunsForever(script: string): boolean {
  if (/\bwhile\s+(true|:)|\buntil\s+false|\btail\s+(-[a-zA-Z]*[fF]|--follow)\b|sleep\s+(infinity|inf)\b|\bnc\s+-l|\b(nginx|httpd|redis-server|python3?\s+-m\s+http\.server|agnhost)\b|\bwatch\b|\bpause\b|\bexec\s+sleep\b/.test(script)) return true;
  const sleeps = [...script.matchAll(/\bsleep\s+(\d+)([smhd]?)/g)].map((m) => Number(m[1]) * ({ s: 1, m: 60, h: 3600, d: 86400 } as Record<string, number>)[m[2] || "s"]);
  return sleeps.some((s) => s >= 30);
}

/** Short-lived programs: run directly (not through a shell) they exit when done. */
const SHORT_LIVED = new Set(["echo", "printf", "true", "false", "date", "ls", "cat", "env", "printenv", "id", "whoami", "hostname", "uname", "nslookup", "wget", "curl", "sleep", "exit"]);

function isShellExec(c: Spec): boolean {
  const w = words(c);
  return /(^|\/)(ba|da|a)?sh$/.test(w[0] ?? "") && w.some((x) => x === "-c" || x === "-ec" || x === "-ce");
}

/** What a container does once started. */
export function containerOutcome(c: Spec): Outcome {
  const bin = missingBinary(c);
  if (bin) return { kind: "exit", code: 128, reason: "Error", message: `exec: "${bin}": executable file not found in $PATH` };
  const script = containerScript(c);
  if (script === undefined) return { kind: "running" };
  if (!isShellExec(c)) {
    const prog = basename(words(c)[0] ?? "");
    if (!SHORT_LIVED.has(prog)) return { kind: "running" };
    if (prog === "false") return { kind: "exit", code: 1, reason: "Error" };
    if (prog === "sleep") return scriptRunsForever(script) ? { kind: "running" } : { kind: "exit", code: 0, reason: "Completed" };
    return { kind: "exit", code: 0, reason: "Completed" };
  }
  const unknown = scriptUnknownCommand(script);
  if (unknown) return { kind: "exit", code: 127, reason: "Error", message: `sh: ${unknown}: not found` };
  if (scriptRunsForever(script)) return { kind: "running" };
  const exit = script.match(/\bexit\s+(\d+)/);
  if (exit && Number(exit[1]) !== 0) return { kind: "exit", code: Number(exit[1]), reason: "Error" };
  if (/(^|[;&|\s])false(\s|;|$)/.test(script) && !/\|\|/.test(script)) return { kind: "exit", code: 1, reason: "Error" };
  // A command whose image runs a server keeps that server in the foreground.
  if (!(c.command as unknown[] | undefined)?.length && LONG_RUNNING_IMAGE.test(String(c.image ?? ""))) return { kind: "running" };
  return { kind: "exit", code: 0, reason: "Completed" };
}

/** stdout of the echo statements of a script (what `kubectl logs` shows). */
export function scriptOutput(c: Spec, env: Record<string, string> = {}): string {
  const script = containerScript(c);
  if (!script) return "";
  const out: string[] = [];
  for (const st of statements(script)) {
    const m = st.match(/^(?:do\s+|then\s+)?echo\s+(?:-[ne]\s+)?(.*?)(\s*>>?\s*\S+)?$/);
    if (!m || m[2]) continue;
    let text = m[1].trim();
    if (/^(["']).*\1$/.test(text)) text = text.slice(1, -1);
    text = text.replace(/\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?/g, (_, k: string) => env[k] ?? "");
    text = text.replace(/\$\(date[^)]*\)/g, "Thu Jan 15 10:00:00 UTC 2026").replace(/\$\(hostname\)/g, "");
    out.push(text);
  }
  return out.length ? out.join("\n") + "\n" : "";
}

/** Files a container's script writes with `echo ... > /path` / `>> /path`, with what it writes. */
export function scriptFiles(c: Spec, env: Record<string, string> = {}): Record<string, string> {
  const script = containerScript(c);
  if (!script) return {};
  const out: Record<string, string> = {};
  for (const st of statements(script)) {
    const m = st.match(/^(?:do\s+|then\s+)?(?:echo|printf)\s+(?:-[ne]\s+)?(.*?)\s*(>>?)\s*(\/\S+)$/) ?? st.match(/^(?:do\s+|then\s+)?(date|hostname)\s*(>>?)\s*(\/\S+)$/);
    if (!m) continue;
    let text = m[1].trim();
    if (text === "date") text = "Thu Jan 15 10:00:00 UTC 2026";
    if (/^(["']).*\1$/.test(text)) text = text.slice(1, -1);
    text = text.replace(/\\n$/, "").replace(/\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?/g, (_, k: string) => env[k] ?? "");
    text = text.replace(/\$\(date[^)]*\)/g, "Thu Jan 15 10:00:00 UTC 2026");
    out[m[3]] = m[2] === ">>" && out[m[3]] !== undefined ? `${out[m[3]]}${text}\n` : `${text}\n`;
  }
  return out;
}

/** The file a container's script follows or prints (`tail -F /x`, `cat /x`): its logs show that file. */
export function scriptFollows(c: Spec): string | undefined {
  const script = containerScript(c) ?? "";
  return script.match(/\btail\s+(?:-[fFn]+\s+(?:\d+\s+)?)*(\/\S+)/)?.[1] ?? script.match(/^\s*cat\s+(\/\S+)/)?.[1];
}

/** Files that the pod's containers write and that `container` can see: its own, and those written into volumes it also mounts. */
export function podScriptFiles(pod: K8sObject, container: Spec): Record<string, string> {
  const spec = (pod.spec ?? {}) as Spec;
  const all = [...((spec.initContainers as Spec[]) ?? []), ...((spec.containers as Spec[]) ?? [])];
  const mine = ((container.volumeMounts as Spec[] | undefined) ?? []);
  const under = (path: string, dir: string) => path === dir || path.startsWith(dir.replace(/\/$/, "") + "/");
  const out: Record<string, string> = {};
  for (const c of all) {
    const env = Object.fromEntries(((c.env as Spec[] | undefined) ?? []).filter((e) => e.value !== undefined).map((e) => [String(e.name), String(e.value)]));
    for (const [path, content] of Object.entries(scriptFiles(c, env))) {
      if (c === container) {
        out[path] = content;
        continue;
      }
      const mount = ((c.volumeMounts as Spec[] | undefined) ?? []).find((m) => under(path, String(m.mountPath)));
      if (!mount) continue;
      const shared = mine.find((m) => m.name === mount.name);
      if (shared) out[`${String(shared.mountPath).replace(/\/$/, "")}${path.slice(String(mount.mountPath).replace(/\/$/, "").length)}`] = content;
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// Config references
// ---------------------------------------------------------------------------

/** CreateContainerConfigError for env/envFrom references to missing ConfigMaps, Secrets or keys. */
export function envReferenceProblem(cluster: Cluster, ns: string, c: Spec): string | undefined {
  for (const e of (c.env as Spec[] | undefined) ?? []) {
    const vf = e.valueFrom as Spec | undefined;
    for (const [field, kind] of [["configMapKeyRef", "ConfigMap"], ["secretKeyRef", "Secret"]] as const) {
      const ref = vf?.[field] as Spec | undefined;
      if (!ref) continue;
      const obj = cluster.get(kind, String(ref.name), ns) as Spec | undefined;
      if (!obj) {
        if (ref.optional === true) continue;
        return `${kind.toLowerCase()} "${ref.name}" not found`;
      }
      const data = { ...((obj.data as Record<string, string> | undefined) ?? {}), ...((obj.stringData as Record<string, string> | undefined) ?? {}) };
      if (!(String(ref.key) in data) && ref.optional !== true) return `couldn't find key ${ref.key} in ${kind} ${ns}/${ref.name}`;
    }
  }
  for (const ef of (c.envFrom as Spec[] | undefined) ?? []) {
    for (const [field, kind] of [["configMapRef", "ConfigMap"], ["secretRef", "Secret"]] as const) {
      const ref = ef[field] as Spec | undefined;
      if (!ref) continue;
      if (!cluster.get(kind, String(ref.name), ns) && ref.optional !== true) return `${kind.toLowerCase()} "${ref.name}" not found`;
    }
  }
  return undefined;
}

/** FailedMount for configMap/secret/projected volumes whose source does not exist. */
export function volumeProblem(cluster: Cluster, ns: string, spec: Spec): string | undefined {
  for (const v of (spec.volumes as Spec[] | undefined) ?? []) {
    const cm = v.configMap as Spec | undefined;
    if (cm && cm.optional !== true && !cluster.get("ConfigMap", String(cm.name), ns)) return `MountVolume.SetUp failed for volume "${v.name}" : configmap "${cm.name}" not found`;
    const sec = v.secret as Spec | undefined;
    if (sec && sec.optional !== true && !cluster.get("Secret", String(sec.secretName), ns)) return `MountVolume.SetUp failed for volume "${v.name}" : secret "${sec.secretName}" not found`;
    for (const src of (((v.projected as Spec | undefined)?.sources as Spec[] | undefined) ?? [])) {
      const pcm = src.configMap as Spec | undefined;
      if (pcm && pcm.optional !== true && !cluster.get("ConfigMap", String(pcm.name), ns)) return `MountVolume.SetUp failed for volume "${v.name}" : configmap "${pcm.name}" not found`;
      const ps = src.secret as Spec | undefined;
      if (ps && ps.optional !== true && !cluster.get("Secret", String(ps.name), ns)) return `MountVolume.SetUp failed for volume "${v.name}" : secret "${ps.name}" not found`;
    }
  }
  return undefined;
}

/** Every container must mount only volumes the pod defines (the API server rejects the rest). */
export function undefinedMount(spec: Spec): { container: string; volume: string } | undefined {
  const names = new Set(((spec.volumes as Spec[] | undefined) ?? []).map((v) => String(v.name)));
  for (const c of [...(((spec.initContainers as Spec[] | undefined) ?? [])), ...(((spec.containers as Spec[] | undefined) ?? []))]) {
    for (const m of (c.volumeMounts as Spec[] | undefined) ?? []) if (!names.has(String(m.name))) return { container: String(c.name), volume: String(m.name) };
  }
  return undefined;
}

// ---------------------------------------------------------------------------
// Init containers and sidecars
// ---------------------------------------------------------------------------

export function isSidecar(c: Spec): boolean {
  return c.restartPolicy === "Always";
}

/** Hosts an init container waits for (`until nslookup db; do sleep 2; done`). */
function awaitedHosts(script: string): string[] {
  if (!/\buntil\b|\bwhile\s*!/.test(script)) return [];
  const hosts: string[] = [];
  for (const m of script.matchAll(/\b(?:nslookup|getent hosts|host|dig)\s+([A-Za-z0-9.-]+)/g)) hosts.push(m[1]);
  for (const m of script.matchAll(/\bnc\s+(?:-[a-z]+\s+)*([A-Za-z0-9.-]+)\s+\d+/g)) hosts.push(m[1]);
  for (const m of script.matchAll(/\b(?:wget|curl)\s+(?:-[A-Za-z-]+\s+(?:\S+\s+)?)*(?:https?:\/\/)?([A-Za-z0-9.-]+)/g)) hosts.push(m[1]);
  return hosts;
}

function hostResolves(cluster: Cluster, host: string, ns: string): boolean {
  const parts = host.replace(/\.$/, "").split(".");
  const svcNs = parts.length >= 2 && cluster.get("Namespace", parts[1]) ? parts[1] : ns;
  return !!cluster.get("Service", parts[0], svcNs);
}

export interface InitState {
  /** Index of the init container the pod is stuck on, if any. */
  blockedAt?: number;
  /** Status reason shown as Init:<reason> (e.g. Init:0/1, Init:CrashLoopBackOff). */
  display?: string;
  message?: string;
  exitCode?: number;
}

export function initState(cluster: Cluster, pod: K8sObject): InitState {
  const spec = (pod.spec ?? {}) as Spec;
  const inits = ((spec.initContainers as Spec[] | undefined) ?? []);
  const regular = inits.filter((c) => !isSidecar(c));
  let done = 0;
  for (let i = 0; i < inits.length; i++) {
    const c = inits[i];
    if (isSidecar(c)) {
      const out = containerOutcome(c);
      if (out.kind === "exit" && out.reason === "Error") return { blockedAt: i, display: "Init:CrashLoopBackOff", message: out.message, exitCode: out.code };
      continue;
    }
    const script = containerScript(c) ?? "";
    const waiting = awaitedHosts(script).filter((h) => !hostResolves(cluster, h, pod.metadata.namespace ?? "default"));
    if (waiting.length) return { blockedAt: i, display: `Init:${done}/${regular.length}`, message: `waiting for ${waiting[0]}` };
    const out = containerOutcome(c);
    if (out.kind === "running") return { blockedAt: i, display: `Init:${done}/${regular.length}` };
    if (out.reason === "Error") return { blockedAt: i, display: spec.restartPolicy === "Never" ? "Init:Error" : "Init:CrashLoopBackOff", message: out.message, exitCode: out.code };
    done++;
  }
  return {};
}

// ---------------------------------------------------------------------------
// Probes
// ---------------------------------------------------------------------------

export interface ProbeResult {
  ok: boolean;
  message?: string;
}

/** Files a container's own command creates (`touch /tmp/healthy`, `echo ok > /tmp/ready`). */
function createdFiles(c: Spec): string[] {
  const script = containerScript(c) ?? "";
  const files: string[] = [];
  for (const m of script.matchAll(/\btouch\s+((?:\/[^\s;&|]+\s*)+)/g)) files.push(...m[1].trim().split(/\s+/));
  for (const m of script.matchAll(/>>?\s*(\/[^\s;&|]+)/g)) files.push(m[1]);
  for (const m of script.matchAll(/\bmkdir\s+(?:-p\s+)?(\/[^\s;&|]+)/g)) files.push(m[1]);
  // `rm -f /tmp/healthy` later in the script removes it again (the liveness demo).
  const removed = [...script.matchAll(/\brm\s+(?:-[rf]+\s+)?(\/[^\s;&|]+)/g)].map((m) => m[1]);
  return files.filter((f) => !removed.includes(f));
}

const IMAGE_FILES: [RegExp, string[]][] = [
  [/nginx/, ["/usr/share/nginx/html/index.html", "/etc/nginx/nginx.conf", "/etc/nginx/conf.d/default.conf"]],
  [/httpd|apache/, ["/usr/local/apache2/htdocs/index.html"]],
  [/redis/, ["/usr/local/bin/redis-server"]],
];

const BASE_FILES = ["/etc/hosts", "/etc/passwd", "/etc/hostname", "/etc/resolv.conf", "/bin/sh", "/tmp", "/"];

function fileInContainer(pod: K8sObject, c: Spec, path: string, mounts: string[]): boolean {
  if (BASE_FILES.includes(path)) return true;
  if (createdFiles(c).includes(path)) return true;
  if (IMAGE_FILES.some(([re, files]) => re.test(String(c.image ?? "")) && files.includes(path))) return true;
  if (mounts.some((m) => path === m || path.startsWith(m.replace(/\/$/, "") + "/"))) return true;
  void pod;
  return false;
}

function resolvePort(c: Spec, port: unknown): number | undefined {
  if (typeof port === "number" || /^\d+$/.test(String(port))) return Number(port);
  const p = ((c.ports as Spec[] | undefined) ?? []).find((x) => x.name === port);
  return p ? Number(p.containerPort) : undefined;
}

function servesPath(pod: K8sObject, c: Spec, path: string): boolean {
  const image = String(c.image ?? "");
  const p = path.split("?")[0] || "/";
  const listed = pod.metadata?.annotations?.["cks.lab/http-paths"];
  if (listed) return listed.split(",").map((x) => x.trim()).includes(p);
  if (/nginx|httpd|apache/.test(image)) return ["/", "/index.html"].includes(p) || (/nginx/.test(image) && p === "/50x.html");
  if (/agnhost/.test(image)) return ["/", "/healthz", "/readyz", "/hostname"].includes(p);
  return true;
}

export function runProbe(pod: K8sObject, c: Spec, probe: Spec, kind: "Liveness" | "Readiness" | "Startup"): ProbeResult {
  const single: K8sObject = { ...pod, spec: { ...((pod.spec ?? {}) as Spec), containers: [c] } };
  const http = probe.httpGet as Spec | undefined;
  if (http) {
    const port = resolvePort(c, http.port);
    const path = String(http.path ?? "/");
    const scheme = String(http.scheme ?? "HTTP").toLowerCase();
    if (port === undefined) return { ok: false, message: `${kind} probe failed: port "${http.port}" not found in container ports` };
    if (!podListens(single, port)) return { ok: false, message: `${kind} probe failed: Get "${scheme}://${(pod as Spec).status ? String((((pod as Spec).status as Spec).podIP) ?? "") : ""}:${port}${path}": dial tcp ${String((((pod as Spec).status as Spec | undefined)?.podIP) ?? "")}:${port}: connect: connection refused` };
    if (!servesPath(pod, c, path)) return { ok: false, message: `${kind} probe failed: HTTP probe failed with statuscode: 404` };
    return { ok: true };
  }
  const tcp = probe.tcpSocket as Spec | undefined;
  if (tcp) {
    const port = resolvePort(c, tcp.port);
    if (port === undefined || !podListens(single, port)) return { ok: false, message: `${kind} probe failed: dial tcp ${String((((pod as Spec).status as Spec | undefined)?.podIP) ?? "")}:${port ?? tcp.port}: connect: connection refused` };
    return { ok: true };
  }
  const grpc = probe.grpc as Spec | undefined;
  if (grpc) {
    if (!podListens(single, Number(grpc.port))) return { ok: false, message: `${kind} probe failed: timeout: failed to connect service ":${grpc.port}" within 1s: context deadline exceeded` };
    return { ok: true };
  }
  const exec = probe.exec as Spec | undefined;
  if (exec) {
    const cmd = ((exec.command as unknown[]) ?? []).map(String);
    const script = /(^|\/)(ba)?sh$/.test(cmd[0] ?? "") && cmd[1] === "-c" ? cmd.slice(2).join(" ") : cmd.join(" ");
    const mounts = ((c.volumeMounts as Spec[] | undefined) ?? []).map((m) => String(m.mountPath));
    const file = script.match(/^(?:cat|ls|test\s+-[efs]|stat|\[\s+-[efs])\s+(\/\S+)/);
    if (file && !fileInContainer(pod, c, file[1], mounts)) return { ok: false, message: `${kind} probe failed: cat: can't open '${file[1]}': No such file or directory` };
    const bin = (cmd[0] ?? "").split("/").pop() ?? "";
    if (!BINARIES.has(bin)) return { ok: false, message: `${kind} probe errored: rpc error: code = Unknown desc = failed to exec in container: OCI runtime exec failed: exec failed: unable to start container process: exec: "${cmd[0]}": executable file not found in $PATH: unknown` };
    if (/\bexit\s+[1-9]|^false\b/.test(script)) return { ok: false, message: `${kind} probe failed: command terminated with exit code 1` };
    return { ok: true };
  }
  return { ok: true };
}
