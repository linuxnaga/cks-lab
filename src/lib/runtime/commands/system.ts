/** systemd, process/socket listing, crictl, kubeadm, etcdctl, editors and host networking. */
import YAML from "yaml";
import type { Command, CmdCtx } from "../shell";
import { abs, fail, ok, parseArgs, table, C } from "./util";
import { COMPONENTS, K8S_VERSION, MANIFEST_PATH, NODE_IP, parseStaticPod } from "../control-plane";
import { shortHash, queryOne, type K8sObject } from "../k8s";
import { lookupImage, normalizeImage } from "../images";
import { decodePem, fromBase64 } from "../crypto";
import { curl, nc, wget } from "./net";
import { falcoAlerts } from "./security";

type Spec = Record<string, unknown>;

const UNIT_DESC: Record<string, string> = {
  kubelet: "kubelet: The Kubernetes Node Agent",
  containerd: "containerd container runtime",
  falco: "Falco: Container Native Runtime Security with modern ebpf",
  apparmor: "Load AppArmor profiles",
  ssh: "OpenBSD Secure Shell server",
};

function unitName(n: string): string {
  return n.replace(/\.service$/, "").replace(/^falco-modern-bpf$/, "falco");
}

function kubeletLogs(ctx: CmdCtx): string {
  const svc = ctx.rt.state.services.kubelet;
  const ts = "Jan 15 09:00:00 controlplane kubelet[2154]:";
  if (!svc?.active) return `${ts} E0115 09:00:00.123456    2154 run.go:74] "command failed" err="${svc?.error ?? "kubelet stopped"}"\nJan 15 09:00:00 controlplane systemd[1]: kubelet.service: Main process exited, code=exited, status=1/FAILURE\nJan 15 09:00:00 controlplane systemd[1]: kubelet.service: Failed with result 'exit-code'.\n`;
  const lines = [`${ts} I0115 09:00:00.100000    2154 server.go:484] "Kubelet version" kubeletVersion="${K8S_VERSION}"`, `${ts} I0115 09:00:00.200000    2154 kubelet_node_status.go:76] "Successfully registered node" node="controlplane"`];
  for (const c of COMPONENTS) {
    const h = ctx.rt.componentHealth(c);
    if (!h.running) lines.push(`${ts} E0115 09:00:01.000000    2154 pod_workers.go:1301] "Error syncing pod, skipping" err="failed to \\"StartContainer\\" for \\"${c}\\" with CrashLoopBackOff: \\"back-off 40s restarting failed container=${c} pod=${c}-controlplane_kube-system\\"" pod="kube-system/${c}-controlplane"`);
    if (!h.running && h.error?.startsWith("failed to decode")) lines.push(`${ts} E0115 09:00:01.000000    2154 file.go:187] "Could not process manifest file" err="${h.error}" path="${MANIFEST_PATH[c]}"`);
  }
  return lines.join("\n") + "\n";
}

const systemctl: Command = (ctx) => {
  const args = ctx.argv.slice(1).filter((x) => !x.startsWith("--no-pager") && x !== "-l" && x !== "--now" && x !== "-q");
  const now = ctx.argv.includes("--now");
  const [verb, ...units] = args;
  const svcs = ctx.rt.state.services;
  if (!verb || verb === "list-units" || verb === "list-unit-files") {
    const rows = [["UNIT", "LOAD", "ACTIVE", "SUB", "DESCRIPTION"], ...Object.entries(svcs).filter(([, s]) => !ctx.argv.includes("--state=running") || s.active).map(([n, s]) => [`${n}.service`, "loaded", s.active ? "active" : "failed", s.active ? "running" : "failed", UNIT_DESC[n] ?? s.description ?? n])];
    return ok(table(rows, 1));
  }
  if (verb === "daemon-reload" || verb === "daemon-reexec") return ok();
  if (!units.length) return fail(`Too few arguments.`);
  let out = "";
  let code = 0;
  for (const raw of units) {
    const name = unitName(raw);
    const svc = svcs[name];
    if (!svc) {
      if (verb === "status") {
        out += `Unit ${name}.service could not be found.\n`;
        code = 4;
        continue;
      }
      return fail(`Failed to ${verb} ${name}.service: Unit ${name}.service not found.`, 5);
    }
    switch (verb) {
      case "restart":
      case "start":
      case "reload":
      case "try-restart":
        ctx.rt.restartService(name);
        if (name === "falco" && !svcs.falco.active) {
          out += `Job for falco-modern-bpf.service failed because the control process exited with error code.\nSee "systemctl status falco-modern-bpf.service" and "journalctl -xeu falco-modern-bpf.service" for details.\n`;
          code = 1;
        }
        break;
      case "stop":
        svc.active = false;
        svc.error = undefined;
        if (name === "kubelet") svc.error = "stopped by administrator";
        break;
      case "enable":
        svc.enabled = true;
        if (now) ctx.rt.restartService(name);
        out += `Created symlink /etc/systemd/system/multi-user.target.wants/${name}.service → /lib/systemd/system/${name}.service.\n`;
        break;
      case "disable":
        svc.enabled = false;
        if (now) svc.active = false;
        out += `Removed /etc/systemd/system/multi-user.target.wants/${name}.service.\n`;
        break;
      case "mask":
        svc.enabled = false;
        svc.masked = true;
        svc.active = false;
        out += `Created symlink /etc/systemd/system/${name}.service → /dev/null.\n`;
        break;
      case "unmask":
        svc.masked = false;
        out += `Removed /etc/systemd/system/${name}.service.\n`;
        break;
      case "is-active":
        out += svc.active ? "active\n" : name === "kubelet" && svc.error ? "activating\n" : "inactive\n";
        if (!svc.active) code = 3;
        break;
      case "is-enabled":
        out += svc.masked ? "masked\n" : svc.enabled === false ? "disabled\n" : "enabled\n";
        if (svc.enabled === false) code = 1;
        break;
      case "status": {
        const since = new Date(svc.restartedAt ?? ctx.rt.state.startedAt).toUTCString();
        const dot = svc.active ? C.green("●") : C.red("●");
        const activeLine = svc.active ? `${C.green("active (running)")} since ${since}` : svc.error && name === "kubelet" ? `${C.red("activating (auto-restart)")} (Result: exit-code) since ${since}` : svc.error ? `${C.red("failed")} (Result: exit-code) since ${since}` : "inactive (dead)";
        out += `${dot} ${name}.service - ${UNIT_DESC[name] ?? svc.description ?? name}\n     Loaded: loaded (/lib/systemd/system/${name}.service; ${svc.masked ? "masked" : svc.enabled === false ? "disabled" : "enabled"}; vendor preset: enabled)\n`;
        if (name === "kubelet") out += `    Drop-In: /etc/systemd/system/kubelet.service.d\n             └─10-kubeadm.conf\n`;
        out += `     Active: ${activeLine}\n       Docs: https://kubernetes.io/docs/\n   Main PID: ${svc.active ? 2154 + svc.restarts : "(code=exited, status=1/FAILURE)"}\n`;
        if (name === "kubelet") out += "\n" + kubeletLogs(ctx).split("\n").slice(-4).join("\n") + "\n";
        if (name === "falco" && svc.error) out += `\nJan 15 09:41:10 controlplane falco[3121]: Error: ${svc.error}\n`;
        if (!svc.active) code = 3;
        break;
      }
      default:
        return fail(`Unknown command verb ${verb}.`);
    }
  }
  return { stdout: out, code };
};

const service: Command = (ctx) => {
  const [name, verb] = ctx.argv.slice(1);
  return systemctl({ ...ctx, argv: ["systemctl", verb ?? "status", name ?? ""] });
};

const journalctl: Command = (ctx) => {
  const a = parseArgs(ctx.argv.slice(1), { bool: ["f", "x", "e", "xe", "no-pager", "r"], string: ["u", "n", "since", "unit"] });
  const unit = unitName(String(a.flags.u ?? a.flags.unit ?? ""));
  let text = "";
  if (unit === "kubelet") text = kubeletLogs(ctx);
  else if (unit === "falco") {
    const svc = ctx.rt.state.services.falco;
    if (svc && !svc.active && svc.error) text = `Jan 15 09:41:10 controlplane falco[3121]: Error: ${svc.error}\n`;
    else if (svc?.active) {
      const { alerts } = falcoAlerts(ctx);
      text = `Jan 15 09:41:10 controlplane falco[3121]: Falco version: 0.39.1 (x86_64)\nJan 15 09:41:10 controlplane falco[3121]: Loading rules from file /etc/falco/falco_rules.yaml\nJan 15 09:41:10 controlplane falco[3121]: Loading rules from file /etc/falco/falco_rules.local.yaml\n` + alerts.map((l) => `Jan 15 09:41:12 controlplane falco[3121]: ${l}`).join("\n") + (alerts.length ? "\n" : "");
    } else text = "-- No entries --\n";
  } else if (unit === "containerd") text = 'Jan 15 09:00:00 controlplane containerd[812]: time="2026-01-15T09:00:00Z" level=info msg="containerd successfully booted in 0.071s"\n';
  else if (unit) text = "-- No entries --\n";
  else text = kubeletLogs(ctx);
  if (a.flags.n) text = text.split("\n").filter(Boolean).slice(-Number(a.flags.n)).join("\n") + "\n";
  return ok(text);
};

function processes(ctx: CmdCtx): { user: string; pid: number; cmd: string }[] {
  const procs: { user: string; pid: number; cmd: string }[] = [
    { user: "root", pid: 1, cmd: "/sbin/init" },
    { user: "root", pid: 712, cmd: "/usr/sbin/chronyd -F 1" },
    { user: "root", pid: 790, cmd: "/usr/sbin/sshd -D" },
  ];
  if (ctx.rt.state.services.containerd?.active) procs.push({ user: "root", pid: 812, cmd: "/usr/bin/containerd" });
  if (ctx.rt.state.services.kubelet?.active) {
    const env = ctx.rt.vfs.isFile("/var/lib/kubelet/kubeadm-flags.env") ? ctx.rt.vfs.read("/var/lib/kubelet/kubeadm-flags.env") : "";
    const extra = env.match(/"(.*)"/)?.[1] ?? "";
    procs.push({ user: "root", pid: 2154, cmd: `/usr/bin/kubelet --bootstrap-kubeconfig=/etc/kubernetes/bootstrap-kubelet.conf --kubeconfig=/etc/kubernetes/kubelet.conf --config=/var/lib/kubelet/config.yaml ${extra}`.trim() });
  }
  let pid = 3000;
  for (const c of COMPONENTS) {
    const h = ctx.rt.componentHealth(c);
    if (!h.running) continue;
    const parsed = parseStaticPod(ctx.rt.vfs.read(MANIFEST_PATH[c]));
    procs.push({ user: c === "etcd" ? "root" : "root", pid: pid++, cmd: [c, ...parsed.flagList.map(([k, v]) => (v === "" ? `--${k}` : `--${k}=${v}`))].join(" ") });
  }
  if (ctx.rt.state.services.falco?.active) procs.push({ user: "root", pid: 3121, cmd: "/usr/bin/falco -o engine.kind=modern_ebpf" });
  for (const [name, s] of Object.entries(ctx.rt.state.services)) {
    if (["kubelet", "containerd", "falco", "apparmor"].includes(name) || !s.active) continue;
    procs.push({ user: "root", pid: pid++, cmd: s.command ?? `/usr/sbin/${name}` });
  }
  for (const p of ctx.rt.cluster.list("Pod", null)) {
    if (((p as Spec).status as Spec | undefined)?.phase !== "Running") continue;
    for (const c of ((p.spec as Spec).containers as Spec[]) ?? []) {
      const sc = (c.securityContext ?? {}) as Spec;
      const uid = sc.runAsUser ?? (((p.spec as Spec).securityContext as Spec | undefined)?.runAsUser) ?? 0;
      const cmdline = [...(((c.command as string[]) ?? []) as string[]), ...(((c.args as string[]) ?? []) as string[])].join(" ") || (String(c.image).includes("nginx") ? "nginx: master process nginx -g daemon off;" : String(c.image).includes("redis") ? "redis-server *:6379" : "sleep 3600");
      procs.push({ user: uid === 0 ? "root" : String(uid), pid: pid++, cmd: cmdline });
    }
  }
  return procs;
}

const ps: Command = (ctx) => {
  const procs = processes(ctx);
  const full = ctx.argv.slice(1).some((x) => /aux|-ef|-e|axf/.test(x));
  if (!full) return ok("    PID TTY          TIME CMD\n   4242 pts/0    00:00:00 bash\n   4300 pts/0    00:00:00 ps\n");
  return ok(["USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND", ...procs.map((p) => `${p.user.padEnd(10)} ${String(p.pid).padStart(5)}  0.4  1.2 1234567 98765 ?        Ssl  09:00   0:12 ${p.cmd}`)].join("\n") + "\n");
};

const pgrep: Command = (ctx) => {
  const full = ctx.argv.includes("-a") || ctx.argv.includes("-f");
  const pat = ctx.argv.slice(1).filter((x) => !x.startsWith("-"))[0] ?? "";
  const matches = processes(ctx).filter((p) => p.cmd.includes(pat));
  if (!matches.length) return { code: 1 };
  return ok(matches.map((p) => (full ? `${p.pid} ${p.cmd}` : String(p.pid))).join("\n") + "\n");
};

function listeners(ctx: CmdCtx): { port: number; addr: string; proc: string; pid: number }[] {
  const l: { port: number; addr: string; proc: string; pid: number }[] = [{ port: 22, addr: "0.0.0.0", proc: "sshd", pid: 790 }];
  const k = ctx.rt.state.kubeletLoaded;
  if (ctx.rt.state.services.kubelet?.active) {
    l.push({ port: 10250, addr: "*", proc: "kubelet", pid: 2154 }, { port: 10248, addr: "127.0.0.1", proc: "kubelet", pid: 2154 });
    const ro = Number(queryOne(k, "readOnlyPort") ?? 0);
    if (ro > 0) l.push({ port: ro, addr: "*", proc: "kubelet", pid: 2154 });
  }
  if (ctx.rt.state.services.containerd?.active) l.push({ port: 45127, addr: "127.0.0.1", proc: "containerd", pid: 812 });
  if (ctx.rt.componentHealth("etcd").running) l.push({ port: 2379, addr: NODE_IP, proc: "etcd", pid: 3000 }, { port: 2380, addr: NODE_IP, proc: "etcd", pid: 3000 }, { port: 2381, addr: "127.0.0.1", proc: "etcd", pid: 3000 });
  if (ctx.rt.componentHealth("kube-apiserver").running) l.push({ port: 6443, addr: "*", proc: "kube-apiserver", pid: 3001 });
  if (ctx.rt.componentHealth("kube-controller-manager").running) {
    const bind = parseStaticPod(ctx.rt.vfs.read(MANIFEST_PATH["kube-controller-manager"])).flags.get("bind-address") ?? "0.0.0.0";
    l.push({ port: 10257, addr: bind === "0.0.0.0" ? "*" : bind, proc: "kube-controller", pid: 3002 });
  }
  if (ctx.rt.componentHealth("kube-scheduler").running) {
    const bind = parseStaticPod(ctx.rt.vfs.read(MANIFEST_PATH["kube-scheduler"])).flags.get("bind-address") ?? "0.0.0.0";
    l.push({ port: 10259, addr: bind === "0.0.0.0" ? "*" : bind, proc: "kube-scheduler", pid: 3003 });
  }
  for (const [name, s] of Object.entries(ctx.rt.state.services)) if (s.active && s.port) l.push({ port: s.port, addr: "0.0.0.0", proc: name, pid: 3500 });
  return l.sort((a, b) => a.port - b.port);
}

const ss: Command = (ctx) => {
  const rows = listeners(ctx).map((x) => `LISTEN 0      4096   ${(x.addr + ":" + x.port).padEnd(22)} ${x.addr === "*" || x.addr === "0.0.0.0" ? "0.0.0.0:*" : "*:*"}        users:(("${x.proc}",pid=${x.pid},fd=3))`);
  return ok(["State  Recv-Q Send-Q Local Address:Port      Peer Address:Port Process", ...rows].join("\n") + "\n");
};

const netstat: Command = (ctx) => {
  const rows = listeners(ctx).map((x) => `tcp        0      0 ${(x.addr === "*" ? "0.0.0.0" : x.addr) + ":" + x.port}`.padEnd(44) + `0.0.0.0:*               LISTEN      ${x.pid}/${x.proc}`);
  return ok(["Active Internet connections (only servers)", "Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name", ...rows].join("\n") + "\n");
};

const lsof: Command = (ctx) => {
  const portArg = ctx.argv.find((x) => x.startsWith("-i:") || x.startsWith(":"))?.replace(/^-i/, "") ?? "";
  const port = Number(portArg.replace(":", ""));
  const l = listeners(ctx).filter((x) => !port || x.port === port);
  if (!l.length) return { code: 1 };
  return ok(["COMMAND     PID USER   FD   TYPE DEVICE SIZE/OFF NODE NAME", ...l.map((x) => `${x.proc.padEnd(10)} ${String(x.pid).padStart(5)} root    3u  IPv4  12345      0t0  TCP ${x.addr}:${x.port} (LISTEN)`)].join("\n") + "\n");
};

// ---------------------------------------------------------------------------
// crictl
// ---------------------------------------------------------------------------

interface CriContainer {
  id: string;
  podId: string;
  name: string;
  image: string;
  pod: string;
  ns: string;
  state: "Running" | "Exited";
  attempt: number;
  obj?: K8sObject;
  container?: Spec;
  logs?: string;
}

function containers(ctx: CmdCtx): CriContainer[] {
  const out: CriContainer[] = [];
  for (const c of COMPONENTS) {
    const h = ctx.rt.componentHealth(c);
    const id = shortHash(`static-${c}`, 13) + shortHash(c, 13);
    out.push({ id, podId: shortHash(`sandbox-${c}`, 13), name: c, image: c === "etcd" ? "2e96e5913fc06" : shortHash(c, 13), pod: `${c}-controlplane`, ns: "kube-system", state: h.running ? "Running" : "Exited", attempt: h.running ? 0 : 4, logs: h.running ? `I0115 09:00:00.000000       1 server.go:150] Version: ${K8S_VERSION}\n` : `${h.error}\n` });
  }
  for (const p of ctx.rt.cluster.list("Pod", null)) {
    const st = (p as Spec).status as Spec | undefined;
    for (const c of ((p.spec as Spec).containers as Spec[]) ?? []) {
      const cs = ((st?.containerStatuses as Spec[]) ?? []).find((x) => x.name === c.name);
      const running = st?.phase === "Running" && !((cs?.state as Spec | undefined)?.waiting);
      if (!running && (cs?.state as Spec | undefined)?.waiting && String(((cs?.state as Spec).waiting as Spec).reason) !== "CrashLoopBackOff") continue;
      out.push({ id: String(cs?.containerID ?? "").replace("containerd://", "") || shortHash(p.metadata.name + c.name, 26), podId: shortHash(`sandbox-${p.metadata.namespace}-${p.metadata.name}`, 13), name: String(c.name), image: String(c.image), pod: p.metadata.name, ns: p.metadata.namespace!, state: running ? "Running" : "Exited", attempt: Number(cs?.restartCount ?? 0), obj: p, container: c, logs: p.metadata.annotations?.["cks.lab/logs"] });
    }
  }
  return out;
}

const crictl: Command = (ctx) => {
  const [sub, ...rest] = ctx.argv.slice(1);
  if (!ctx.rt.state.services.containerd?.active) return fail('E0115 09:00:00.000000   validate service connection: validate CRI v1 runtime API for endpoint "unix:///run/containerd/containerd.sock": rpc error: code = Unavailable desc = connection error');
  const a = parseArgs(rest, { bool: ["a", "all", "q", "quiet", "v", "verbose", "latest", "l"], string: ["name", "namespace", "pod", "p", "o", "output", "label", "state", "tail", "image"] });
  const list = containers(ctx);
  const nameRe = a.flags.name ? new RegExp(String(a.flags.name)) : undefined;
  switch (sub) {
    case "ps": {
      let cs = a.flags.a || a.flags.all ? list : list.filter((c) => c.state === "Running");
      if (nameRe) cs = cs.filter((c) => nameRe.test(c.name));
      if (a.flags.namespace) cs = cs.filter((c) => c.ns === a.flags.namespace);
      if (a.flags.pod || a.flags.p) cs = cs.filter((c) => c.podId.startsWith(String(a.flags.pod ?? a.flags.p)));
      if (a.flags.label) {
        const [k, v] = String(a.flags.label).split("=");
        cs = cs.filter((c) => (k === "io.kubernetes.pod.name" && c.pod === v) || (k === "io.kubernetes.pod.namespace" && c.ns === v) || (k === "io.kubernetes.container.name" && c.name === v));
      }
      if (a.flags.q || a.flags.quiet) return ok(cs.map((c) => c.id).join("\n") + (cs.length ? "\n" : ""));
      if (a.flags.o === "json") return ok(JSON.stringify({ containers: cs.map((c) => ({ id: c.id, podSandboxId: c.podId, metadata: { name: c.name, attempt: c.attempt }, image: { image: c.image }, state: c.state === "Running" ? "CONTAINER_RUNNING" : "CONTAINER_EXITED", labels: { "io.kubernetes.pod.name": c.pod, "io.kubernetes.pod.namespace": c.ns, "io.kubernetes.container.name": c.name } })) }, null, 2) + "\n");
      return ok(table([["CONTAINER", "IMAGE", "CREATED", "STATE", "NAME", "ATTEMPT", "POD ID", "POD"], ...cs.map((c) => [c.id.slice(0, 13), c.image.slice(0, 13), c.state === "Running" ? "5 minutes ago" : "20 seconds ago", c.state, c.name, String(c.attempt), c.podId, c.pod])]));
    }
    case "pods": {
      const seen = new Map<string, CriContainer>();
      for (const c of list) if (!seen.has(c.podId)) seen.set(c.podId, c);
      let pods = [...seen.values()];
      if (nameRe) pods = pods.filter((c) => nameRe.test(c.pod));
      if (a.flags.namespace) pods = pods.filter((c) => c.ns === a.flags.namespace);
      if (a.flags.q || a.flags.quiet) return ok(pods.map((p) => p.podId).join("\n") + "\n");
      return ok(table([["POD ID", "CREATED", "STATE", "NAME", "NAMESPACE", "ATTEMPT", "RUNTIME"], ...pods.map((p) => [p.podId, "5 minutes ago", "Ready", p.pod, p.ns, "0", String(((p.obj?.spec as Spec | undefined)?.runtimeClassName as string | undefined) ? (ctx.rt.cluster.get("RuntimeClass", String((p.obj!.spec as Spec).runtimeClassName)) as Spec | undefined)?.handler ?? "(default)" : "(default)")])]));
    }
    case "images":
    case "img": {
      const imgs = new Set(list.map((c) => c.image).filter((i) => i.includes(":") || i.includes("/")));
      for (const c of COMPONENTS) imgs.add(c === "etcd" ? "registry.k8s.io/etcd:3.5.15-0" : `registry.k8s.io/${c}:${K8S_VERSION}`);
      imgs.add("registry.k8s.io/pause:3.10");
      return ok(table([["IMAGE", "TAG", "IMAGE ID", "SIZE"], ...[...imgs].sort().map((i) => {
        const n = normalizeImage(i);
        const idx = n.lastIndexOf(":");
        const repo = n.includes("/") || n.includes(".") ? n.slice(0, idx) : `docker.io/library/${n.slice(0, idx)}`;
        return [repo, n.slice(idx + 1), (lookupImage(i)?.digest ?? "sha256:" + shortHash(i, 13)).replace("sha256:", "").slice(0, 13), lookupImage(i)?.size ?? "24.5MB"];
      })]));
    }
    case "inspect": {
      const id = a.positional[0];
      const c = list.find((x) => x.id.startsWith(id ?? "~"));
      if (!c) return fail(`E0115 09:00:00 remote_runtime.go:432] "ContainerStatus from runtime service failed" err="rpc error: code = NotFound desc = an error occurred when try to find container \\"${id}\\": not found"`);
      const sc = (c.container?.securityContext ?? {}) as Spec;
      const info = {
        status: { id: c.id, metadata: { attempt: c.attempt, name: c.name }, state: c.state === "Running" ? "CONTAINER_RUNNING" : "CONTAINER_EXITED", image: { image: c.image }, labels: { "io.kubernetes.container.name": c.name, "io.kubernetes.pod.name": c.pod, "io.kubernetes.pod.namespace": c.ns }, mounts: (((c.container?.volumeMounts as Spec[]) ?? []).map((m) => ({ containerPath: m.mountPath, readonly: !!m.readOnly }))) },
        info: { sandboxID: c.podId, pid: 31000 + (parseInt(c.id.slice(0, 4), 36) % 9000), runtimeSpec: { process: { user: { uid: Number(sc.runAsUser ?? 0), gid: Number(sc.runAsGroup ?? 0) }, args: [...(((c.container?.command as string[]) ?? []) as string[]), ...(((c.container?.args as string[]) ?? []) as string[])], capabilities: { bounding: sc.privileged ? ["CAP_SYS_ADMIN", "CAP_NET_ADMIN", "..."] : ["CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_FOWNER", "CAP_KILL", "CAP_NET_BIND_SERVICE", "CAP_SETGID", "CAP_SETUID"] }, apparmorProfile: ((sc.appArmorProfile as Spec | undefined)?.localhostProfile as string | undefined) ?? "cri-containerd.apparmor.d" }, root: { readonly: sc.readOnlyRootFilesystem === true } }, privileged: sc.privileged === true },
      };
      if (a.flags.o === "go-template" || rest.some((x) => x.startsWith("--template"))) return ok(`${info.info.pid}\n`);
      return ok(JSON.stringify(info, null, 2) + "\n");
    }
    case "inspectp": {
      const id = a.positional[0];
      const c = list.find((x) => x.podId.startsWith(id ?? "~"));
      if (!c) return fail(`getting the pod sandbox status for "${id}": not found`);
      return ok(JSON.stringify({ status: { id: c.podId, metadata: { name: c.pod, namespace: c.ns }, state: "SANDBOX_READY", runtimeHandler: (c.obj?.spec as Spec | undefined)?.runtimeClassName ? String((ctx.rt.cluster.get("RuntimeClass", String((c.obj!.spec as Spec).runtimeClassName)) as Spec | undefined)?.handler ?? "") : "", network: { ip: String(((c.obj as Spec | undefined)?.status as Spec | undefined)?.podIP ?? NODE_IP) } } }, null, 2) + "\n");
    }
    case "logs": {
      const id = a.positional[0];
      const c = list.find((x) => x.id.startsWith(id ?? "~"));
      if (!c) return fail(`E0115 09:00:00 "ContainerStatus from runtime service failed" err="rpc error: code = NotFound desc = an error occurred when try to find container \\"${id}\\": not found"`);
      return ok(c.logs ?? `Started ${c.name}\n`);
    }
    case "stop":
    case "rm":
    case "rmp":
    case "stopp":
      return ok(a.positional.join("\n") + "\n");
    case "info":
      return ok(JSON.stringify({ status: { conditions: [{ type: "RuntimeReady", status: true }, { type: "NetworkReady", status: true }] }, config: { containerd: { defaultRuntimeName: "runc", runtimes: { runc: { runtimeType: "io.containerd.runc.v2" }, runsc: { runtimeType: "io.containerd.runsc.v1" } } } } }, null, 2) + "\n");
    case "version":
      return ok("Version:  0.1.0\nRuntimeName:  containerd\nRuntimeVersion:  v1.7.22\nRuntimeApiVersion:  v1\n");
    default:
      return fail(`No help topic for '${sub ?? ""}'`);
  }
};

// ---------------------------------------------------------------------------
// kubeadm / kubelet / etcdctl
// ---------------------------------------------------------------------------

const kubeadm: Command = (ctx) => {
  const [sub, sub2] = ctx.argv.slice(1);
  if (sub === "version") return ok(`kubeadm version: &version.Info{Major:"1", Minor:"31", GitVersion:"${K8S_VERSION}", GitTreeState:"clean", GoVersion:"go1.22.8", Compiler:"gc", Platform:"linux/amd64"}\n`);
  if (sub === "certs" && sub2 === "check-expiration") {
    const certs: [string, string][] = [["admin.conf", "/etc/kubernetes/pki/ca.crt"], ["apiserver", "/etc/kubernetes/pki/apiserver.crt"], ["apiserver-etcd-client", "/etc/kubernetes/pki/apiserver-etcd-client.crt"], ["apiserver-kubelet-client", "/etc/kubernetes/pki/apiserver-kubelet-client.crt"], ["front-proxy-client", "/etc/kubernetes/pki/front-proxy-client.crt"], ["etcd-server", "/etc/kubernetes/pki/etcd/server.crt"]];
    const rows = [["CERTIFICATE", "EXPIRES", "RESIDUAL TIME", "CERTIFICATE AUTHORITY", "EXTERNALLY MANAGED"]];
    for (const [n, p] of certs) {
      const m = ctx.rt.vfs.isFile(p) ? decodePem(ctx.rt.vfs.read(p)) : null;
      rows.push([n, m?.kind === "cert" ? m.notAfter : "<missing>", "364d", n.startsWith("etcd") || n.includes("etcd") ? "etcd-ca" : n.startsWith("front") ? "front-proxy-ca" : "ca", "no"]);
    }
    return ok("[check-expiration] Reading configuration from the cluster...\n\n" + table(rows));
  }
  if (sub === "upgrade" && sub2 === "plan") return ok(`[upgrade/versions] Cluster version: ${K8S_VERSION}\n[upgrade/versions] kubeadm version: ${K8S_VERSION}\n[upgrade/versions] Target version: v1.31.4\n\nComponents that must be upgraded manually after you have upgraded the control plane with 'kubeadm upgrade apply':\nCOMPONENT   NODE           CURRENT   TARGET\nkubelet     controlplane   ${K8S_VERSION}   v1.31.4\n\nYou can now apply the upgrade by executing the following command:\n\n\tkubeadm upgrade apply v1.31.4\n`);
  if (sub === "token" && sub2 === "list") return ok(table([["TOKEN", "TTL", "EXPIRES", "USAGES", "DESCRIPTION", "EXTRA GROUPS"], ["abcdef.0123456789abcdef", "23h", "2026-01-16T09:00:00Z", "authentication,signing", "<none>", "system:bootstrappers:kubeadm:default-node-token"]]));
  return fail(`unknown command "${sub ?? ""}" for "kubeadm"`);
};

const kubelet: Command = (ctx) => {
  if (ctx.argv.includes("--version")) return ok(`Kubernetes ${K8S_VERSION}\n`);
  return fail("kubelet is managed by systemd. Use: systemctl status kubelet / systemctl restart kubelet");
};

function encryptionState(ctx: CmdCtx): { provider: string; key?: string } {
  const flags = ctx.rt.apiServerFlags();
  const path = flags.get("encryption-provider-config");
  if (!path || !ctx.rt.vfs.isFile(path)) return { provider: "identity" };
  try {
    const cfg = YAML.parse(ctx.rt.vfs.read(path)) as { resources?: { resources?: string[]; providers?: Record<string, { keys?: { name: string }[] }>[] }[] };
    const entry = (cfg.resources ?? []).find((r) => (r.resources ?? []).some((x) => x === "secrets" || x === "*.*"));
    const first = entry?.providers?.[0];
    if (!first) return { provider: "identity" };
    const name = Object.keys(first)[0];
    return { provider: name, key: first[name]?.keys?.[0]?.name };
  } catch {
    return { provider: "identity" };
  }
}

const etcdctl: Command = (ctx) => {
  const a = parseArgs(ctx.argv.slice(1), { bool: ["prefix", "keys-only", "write-out", "print-value-only", "hex"], string: ["cacert", "cert", "key", "endpoints", "w"] });
  const [sub, key] = a.positional;
  if (sub === "version" || ctx.argv.includes("--version")) return ok("etcdctl version: 3.5.15\nAPI version: 3.5\n");
  if (!a.flags.cacert || !a.flags.cert || !a.flags.key) return fail(`{"level":"warn","ts":"2026-01-15T09:00:05Z","logger":"etcd-client","caller":"v3@v3.5.15/retry_interceptor.go:62","msg":"retrying of unary invoker failed","error":"rpc error: code = DeadlineExceeded desc = latest balancer error: last connection error: connection error: desc = \\"error reading server preface: EOF\\""}\nError: context deadline exceeded`);
  for (const f of ["cacert", "cert", "key"]) if (!ctx.rt.vfs.isFile(abs(ctx, String(a.flags[f])))) return fail(`Error: open ${a.flags[f]}: no such file or directory`);
  if (sub === "endpoint" && key === "health") return ok(`https://127.0.0.1:2379 is healthy: successfully committed proposal: took = 9.2ms\n`);
  if (sub === "member" && key === "list") return ok(`8e9e05c52164694d, started, controlplane, https://${NODE_IP}:2380, https://${NODE_IP}:2379, false\n`);
  if (sub === "snapshot") return ok(`{"level":"info","msg":"saved","path":"${a.positional[2] ?? "snapshot.db"}"}\nSnapshot saved at ${a.positional[2] ?? "snapshot.db"}\n`);
  if (sub !== "get" || !key) return fail(`Error: unknown command "${sub ?? ""}" for "etcdctl"`);
  const m = key.match(/^\/registry\/secrets\/([^/]+)\/([^/]+)$/);
  if (!m) {
    if (a.flags.prefix && key.startsWith("/registry/secrets")) {
      const secrets = ctx.rt.cluster.list("Secret", null).filter((s) => `/registry/secrets/${s.metadata.namespace}/${s.metadata.name}`.startsWith(key));
      return ok(secrets.map((s) => `/registry/secrets/${s.metadata.namespace}/${s.metadata.name}`).join("\n") + "\n");
    }
    return ok("");
  }
  const s = ctx.rt.cluster.get("Secret", m[2], m[1]);
  if (!s) return ok("");
  const stored = ctx.rt.cluster.state.storage?.[`Secret/${m[1]}/${m[2]}`] ?? "identity";
  if (stored !== "identity") return ok(`${key}\nk8s:enc:${stored}:${shortHash(key, 6)}\u0000\u0012§þ${shortHash(key + "x", 40)}³\u0091\n`);
  const data = Object.entries(((s as Spec).data as Record<string, string>) ?? {}).map(([k, v]) => {
    let plain = v;
    try {
      plain = fromBase64(v);
    } catch {
      /* raw */
    }
    return `\u0012\u000b${k}\u0012\u0006${plain}`;
  });
  return ok(`${key}\nk8s\u0000\n\u000c\n\u0002v1\u0012\u0006Secret\u0012Ó\u0001\n¹\u0001\n\u0002${m[2]}\u0012\u0000\u001a\u0007${m[1]}${data.join("")}\u001a\u0006Opaque\u001a\u0000\"\u0000\n`);
};

// ---------------------------------------------------------------------------
// Editors
// ---------------------------------------------------------------------------

function editor(mode: "vi" | "nano"): Command {
  return (ctx) => {
    const file = ctx.argv.slice(1).filter((x) => !x.startsWith("-") && !x.startsWith("+"))[0];
    if (!file) return fail(`${ctx.argv[0]}: a file name is required in the simulator (e.g. ${ctx.argv[0]} /tmp/pod.yaml)`);
    const p = abs(ctx, file);
    if (ctx.rt.vfs.isDir(p)) return fail(`"${file}" is a directory`);
    const exists = ctx.rt.vfs.isFile(p);
    return { editor: { path: p, mode, content: exists ? ctx.rt.vfs.read(p) : "", isNew: !exists } };
  };
}

export const SYSTEM_COMMANDS: Record<string, Command> = {
  systemctl,
  service,
  journalctl,
  ps,
  pgrep,
  ss,
  netstat,
  lsof,
  crictl,
  kubeadm,
  kubelet,
  etcdctl,
  vi: editor("vi"),
  vim: editor("vi"),
  "vim.tiny": editor("vi"),
  nano: editor("nano"),
  curl: (ctx) => curl(ctx.rt, ctx.argv, {}),
  wget: (ctx) => wget(ctx.rt, ctx.argv, {}),
  nc: (ctx) => nc(ctx.rt, ctx.argv, {}),
  ip: (ctx) => (ctx.argv[1]?.startsWith("a") ? ok(`1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536\n    inet 127.0.0.1/8 scope host lo\n2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500\n    inet ${NODE_IP}/24 brd 172.30.1.255 scope global eth0\n`) : ok(`default via 172.30.1.1 dev eth0\n10.244.1.0/24 via ${"172.30.2.2"} dev eth0\n172.30.1.0/24 dev eth0 proto kernel scope link src ${NODE_IP}\n`)),
  sysctl: (ctx) => {
    const sysctls: Record<string, string> = { "net.ipv4.ip_forward": "1", "kernel.panic": "10", "kernel.panic_on_oops": "1", "vm.overcommit_memory": "1", "kernel.keys.root_maxkeys": "1000000", "kernel.keys.root_maxbytes": "25000000", "net.ipv4.conf.all.forwarding": "1" };
    const arg = ctx.argv.slice(1).filter((x) => !x.startsWith("-"))[0];
    if (ctx.argv.includes("-a")) return ok(Object.entries(sysctls).map(([k, v]) => `${k} = ${v}`).join("\n") + "\n");
    if (!arg) return fail("sysctl: no variables specified");
    if (arg.includes("=")) {
      const [k, v] = arg.split("=");
      return ok(`${k} = ${v}\n`);
    }
    return sysctls[arg] !== undefined ? ok(`${arg} = ${sysctls[arg]}\n`) : fail(`sysctl: cannot stat /proc/sys/${arg.replace(/\./g, "/")}: No such file or directory`, 255);
  },
};
