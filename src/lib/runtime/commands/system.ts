/** systemd, process/socket listing, crictl, kubeadm, etcdctl, editors and host networking. */
import YAML from "yaml";
import type { Command, CmdCtx, CmdResult } from "../shell";
import { abs, fail, ok, parseArgs, table, C } from "./util";
import { COMPONENTS, K8S_VERSION, MANIFEST_PATH, NODE_IP, parseStaticPod } from "../control-plane";
import { K8S_PATCH_RELEASES } from "../packages";
import { shortHash, queryOne, type K8sObject } from "../k8s";
import { imageRepository, lookupImage, normalizeImage } from "../images";
import { decodePem, encodePem, fromBase64, sha256 } from "../crypto";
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

function unitFile(n: string): string {
  return /\.(socket|timer|target|path)$/.test(n) ? n : `${n}.service`;
}

function unitName(n: string): string {
  return n.replace(/\.service$/, "").replace(/^falco-modern-bpf$/, "falco");
}

function kubeletLogs(ctx: CmdCtx): string {
  const svc = ctx.rt.state.services.kubelet;
  const ts = "Jan 15 09:00:00 controlplane kubelet[2154]:";
  if (!svc?.active) return `${ts} E0115 09:00:00.123456    2154 run.go:74] "command failed" err="${svc?.error ?? "kubelet stopped"}"\nJan 15 09:00:00 controlplane systemd[1]: kubelet.service: Main process exited, code=exited, status=1/FAILURE\nJan 15 09:00:00 controlplane systemd[1]: kubelet.service: Failed with result 'exit-code'.\n`;
  const lines = [`${ts} I0115 09:00:00.100000    2154 server.go:484] "Kubelet version" kubeletVersion="${ctx.rt.packageVersion("kubelet") ?? K8S_VERSION}"`, `${ts} I0115 09:00:00.200000    2154 kubelet_node_status.go:76] "Successfully registered node" node="controlplane"`];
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
    const entries = Object.entries(svcs).sort(([a], [b]) => unitFile(a).localeCompare(unitFile(b)));
    const typeArg = ctx.argv.find((x) => x.startsWith("--type="))?.slice(7) ?? (ctx.argv.includes("-t") ? ctx.argv[ctx.argv.indexOf("-t") + 1] : undefined);
    const ofType = ([n]: [string, unknown]) => !typeArg || unitFile(n).endsWith("." + typeArg);
    if (verb === "list-unit-files") {
      const rows = [["UNIT FILE", "STATE", "VENDOR PRESET"], ...entries.filter(ofType).map(([n, s]) => [unitFile(n), s.masked ? "masked" : s.enabled === false ? "disabled" : "enabled", "enabled"])];
      return ok(table(rows, 1) + `\n${rows.length - 1} unit files listed.\n`);
    }
    const stateArg = ctx.argv.find((x) => x.startsWith("--state="))?.slice(8);
    const sub = (s: { active: boolean; error?: string }) => (s.active ? "running" : s.error ? "failed" : "dead");
    const rows = [["UNIT", "LOAD", "ACTIVE", "SUB", "DESCRIPTION"], ...entries.filter(ofType).filter(([, s]) => (stateArg ? stateArg.split(",").includes(sub(s)) || (stateArg === "active" && s.active) : s.active || !!s.error || ctx.argv.includes("--all"))).map(([n, s]) => [unitFile(n), s.masked ? "masked" : "loaded", s.active ? "active" : s.error ? "failed" : "inactive", n.endsWith(".socket") && s.active ? "listening" : sub(s), UNIT_DESC[n] ?? s.description ?? n])];
    return ok(table(rows, 1));
  }
  if (verb === "daemon-reload" || verb === "daemon-reexec") return ok();
  if (verb === "reboot") {
    ctx.rt.reboot();
    return ok("\x1b[33mnote:\x1b[0m the node rebooted. Kernel parameters, modules, AppArmor profiles and enabled services were reloaded from disk; anything changed only at runtime is gone.\n");
  }
  if (!units.length) return fail(`Too few arguments.`);
  let out = "";
  let code = 0;
  for (const raw of units) {
    const name = unitName(raw);
    const svc = svcs[name];
    if (!svc) {
      if (verb === "status") {
        out += `Unit ${unitFile(name)} could not be found.\n`;
        code = 4;
        continue;
      }
      return fail(`Failed to ${verb} ${unitFile(name)}: Unit ${unitFile(name)} not found.`, 5);
    }
    if (svc.masked && ["restart", "start", "reload", "try-restart", "enable"].includes(verb)) {
      out += `Failed to ${verb} ${unitFile(name)}: Unit ${unitFile(name)} is masked.\n`;
      code = 1;
      continue;
    }
    switch (verb) {
      case "restart":
      case "start":
      case "reload":
      case "try-restart":
        ctx.rt.restartService(name);
        if (name === "ssh" && !svcs.ssh.active) {
          out += `Job for ssh.service failed because the control process exited with error code.\nSee "systemctl status ssh.service" and "journalctl -xeu ssh.service" for details.\n`;
          code = 1;
        }
        if (name === "falco" && !svcs.falco.active) {
          out += `Job for falco-modern-bpf.service failed because the control process exited with error code.\nSee "systemctl status falco-modern-bpf.service" and "journalctl -xeu falco-modern-bpf.service" for details.\n`;
          code = 1;
        }
        break;
      case "stop":
        svc.active = false;
        if (svcs[`${name}.socket`]?.active) out += `Warning: Stopping ${unitFile(name)}, but it can still be activated by:\n  ${name}.socket\n`;
        svc.error = undefined;
        if (name === "kubelet") svc.error = "stopped by administrator";
        break;
      case "enable":
        svc.enabled = true;
        if (now) ctx.rt.restartService(name);
        out += `Created symlink /etc/systemd/system/multi-user.target.wants/${unitFile(name)} → /lib/systemd/system/${unitFile(name)}.\n`;
        break;
      case "disable":
        svc.enabled = false;
        if (now) svc.active = false;
        out += `Removed /etc/systemd/system/multi-user.target.wants/${unitFile(name)}.\n`;
        break;
      case "mask":
        svc.enabled = false;
        svc.masked = true;
        svc.active = false;
        out += `Created symlink /etc/systemd/system/${unitFile(name)} → /dev/null.\n`;
        break;
      case "unmask":
        svc.masked = false;
        out += `Removed /etc/systemd/system/${unitFile(name)}.\n`;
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
        out += `${dot} ${unitFile(name)} - ${UNIT_DESC[name] ?? svc.description ?? name}\n     Loaded: loaded (/lib/systemd/system/${unitFile(name)}; ${svc.masked ? "masked" : svc.enabled === false ? "disabled" : "enabled"}; vendor preset: enabled)\n`;
        if (name === "kubelet") out += `    Drop-In: /etc/systemd/system/kubelet.service.d\n             └─10-kubeadm.conf\n`;
        out += `     Active: ${activeLine}\n       Docs: https://kubernetes.io/docs/\n   Main PID: ${svc.active ? 2154 + svc.restarts : "(code=exited, status=1/FAILURE)"}\n`;
        if (name === "kubelet") out += "\n" + kubeletLogs(ctx).split("\n").slice(-4).join("\n") + "\n";
        if (name === "falco" && svc.error) out += `\nJan 15 09:41:10 controlplane falco[3121]: Error: ${svc.error}\n`;
        if (name === "ssh" && svc.error) out += "\n" + svc.error.split("\n").map((l) => `Jan 15 09:41:10 controlplane sshd[3319]: ${l}`).join("\n") + "\n";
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
  } else if (unit === "ssh" || unit === "sshd") {
    const svc = ctx.rt.state.services.ssh;
    text = svc?.error ? svc.error.split("\n").map((l) => `Jan 15 09:41:10 controlplane sshd[3319]: ${l}`).join("\n") + "\nJan 15 09:41:10 controlplane systemd[1]: ssh.service: Failed with result 'exit-code'.\n" : `Jan 15 09:41:10 controlplane sshd[790]: Server listening on 0.0.0.0 port ${svc?.port ?? 22}.\nJan 15 09:41:10 controlplane sshd[790]: Server listening on :: port ${svc?.port ?? 22}.\n`;
  } else if (unit === "containerd") text = 'Jan 15 09:00:00 controlplane containerd[812]: time="2026-01-15T09:00:00Z" level=info msg="containerd successfully booted in 0.071s"\n';
  else if (unit) text = "-- No entries --\n";
  else text = kubeletLogs(ctx);
  if (a.flags.n) text = text.split("\n").filter(Boolean).slice(-Number(a.flags.n)).join("\n") + "\n";
  return ok(text);
};

/** The host PID of a container's init process, as `crictl inspect` and `ps` report it. */
export function containerPid(id: string): number {
  return 31000 + (parseInt(id.slice(0, 4), 36) % 9000);
}

function processes(ctx: CmdCtx): { user: string; pid: number; cmd: string }[] {
  const procs: { user: string; pid: number; cmd: string }[] = [
    { user: "root", pid: 1, cmd: "/sbin/init" },
    { user: "root", pid: 712, cmd: "/usr/sbin/chronyd -F 1" },
  ];
  if (ctx.rt.state.services.ssh?.active) procs.push({ user: "root", pid: 790, cmd: "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups" });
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
    if (["kubelet", "containerd", "falco", "apparmor", "ssh"].includes(name) || name.includes(".") || !s.active) continue;
    procs.push({ user: "root", pid: pid++, cmd: s.command ?? `/usr/sbin/${name}` });
  }
  for (const p of ctx.rt.cluster.list("Pod", null)) {
    if (((p as Spec).status as Spec | undefined)?.phase !== "Running") continue;
    const statuses = ((((p as Spec).status as Spec | undefined)?.containerStatuses as Spec[] | undefined) ?? []);
    for (const c of ((p.spec as Spec).containers as Spec[]) ?? []) {
      const cid = String(statuses.find((x) => x.name === c.name)?.containerID ?? "").replace("containerd://", "") || shortHash(p.metadata.name + String(c.name), 26);
      const sc = (c.securityContext ?? {}) as Spec;
      const uid = sc.runAsUser ?? (((p.spec as Spec).securityContext as Spec | undefined)?.runAsUser) ?? 0;
      const cmdline = [...(((c.command as string[]) ?? []) as string[]), ...(((c.args as string[]) ?? []) as string[])].join(" ") || (String(c.image).includes("nginx") ? "nginx: master process nginx -g daemon off;" : String(c.image).includes("redis") ? "redis-server *:6379" : "sleep 3600");
      procs.push({ user: uid === 0 ? "root" : String(uid), pid: containerPid(cid), cmd: cmdline });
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
  const flags = ctx.argv.slice(1).filter((x) => /^-[a-z]+$/.test(x)).join("");
  const full = flags.includes("a");
  const pat = ctx.argv.slice(1).filter((x) => !x.startsWith("-"))[0] ?? "";
  const matches = processes(ctx).filter((p) => p.cmd.includes(pat));
  if (!matches.length) return { code: 1 };
  return ok(matches.map((p) => (full ? `${p.pid} ${p.cmd}` : String(p.pid))).join("\n") + "\n");
};

function listeners(ctx: CmdCtx): { port: number; addr: string; proc: string; pid: number }[] {
  const l: { port: number; addr: string; proc: string; pid: number }[] = [];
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
  const svcs = ctx.rt.state.services;
  Object.entries(svcs).forEach(([name, s], i) => {
    if (name.endsWith(".socket")) return;
    const sock = svcs[`${name}.socket`];
    if (s.active && s.port) l.push({ port: s.port, addr: "0.0.0.0", proc: name === "ssh" ? "sshd" : (s.command?.split(/\s+/)[0].split("/").pop()?.replace(/:$/, "") ?? name).slice(0, 15), pid: name === "ssh" ? 790 : 3500 + i });
    else if (sock?.active && s.port) l.push({ port: s.port, addr: "0.0.0.0", proc: "systemd", pid: 1 });
  });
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
    out.push({ id, podId: shortHash(`sandbox-${c}`, 13), name: c, image: c === "etcd" ? "2e96e5913fc06" : shortHash(c, 13), pod: `${c}-controlplane`, ns: "kube-system", state: h.running ? "Running" : "Exited", attempt: h.running ? 0 : 4, logs: h.running ? `I0115 09:00:00.000000       1 server.go:150] Version: ${ctx.rt.apiServerVersion()}\n` : `${h.error}\n` });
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
  const a = parseArgs(rest, { bool: ["a", "all", "q", "quiet", "v", "verbose", "latest", "l", "digests"], string: ["name", "namespace", "pod", "p", "o", "output", "label", "state", "tail", "image", "template"] });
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
      for (const c of COMPONENTS) imgs.add(c === "etcd" ? "registry.k8s.io/etcd:3.5.15-0" : `registry.k8s.io/${c}:${ctx.rt.apiServerVersion()}`);
      imgs.add("registry.k8s.io/pause:3.10");
      const digests = !!a.flags.digests;
      const rows = [...imgs].map((i) => {
        const n = normalizeImage(i).split("@")[0];
        const tag = n.match(/:([^/:]+)$/)?.[1] ?? "<none>";
        const info = lookupImage(i);
        const digest = info?.digest ?? `sha256:${sha256(`image:${i}`)}`;
        return [imageRepository(i), i.includes("@") && !/:[^/:]+@/.test(i) ? "<none>" : tag, ...(digests ? [digest.replace("sha256:", "").slice(0, 13)] : []), digest.replace("sha256:", "").slice(0, 13), info?.size ?? "24.5MB"];
      });
      const seen = new Set<string>();
      const unique = rows.filter((r) => !seen.has(r.join(" ")) && !!seen.add(r.join(" "))).sort((x, y) => x[0].localeCompare(y[0]) || x[1].localeCompare(y[1]));
      return ok(table([["IMAGE", "TAG", ...(digests ? ["DIGEST"] : []), "IMAGE ID", "SIZE"], ...unique]));
    }
    case "inspect": {
      const id = a.positional[0];
      const c = list.find((x) => x.id.startsWith(id ?? "~"));
      if (!c) return fail(`E0115 09:00:00 remote_runtime.go:432] "ContainerStatus from runtime service failed" err="rpc error: code = NotFound desc = an error occurred when try to find container \\"${id}\\": not found"`);
      const sc = (c.container?.securityContext ?? {}) as Spec;
      const info = {
        status: { id: c.id, metadata: { attempt: c.attempt, name: c.name }, state: c.state === "Running" ? "CONTAINER_RUNNING" : "CONTAINER_EXITED", image: { image: c.image }, labels: { "io.kubernetes.container.name": c.name, "io.kubernetes.pod.name": c.pod, "io.kubernetes.pod.namespace": c.ns }, mounts: (((c.container?.volumeMounts as Spec[]) ?? []).map((m) => ({ containerPath: m.mountPath, readonly: !!m.readOnly }))) },
        info: { sandboxID: c.podId, pid: containerPid(c.id), runtimeSpec: { process: { user: { uid: Number(sc.runAsUser ?? 0), gid: Number(sc.runAsGroup ?? 0) }, args: [...(((c.container?.command as string[]) ?? []) as string[]), ...(((c.container?.args as string[]) ?? []) as string[])], capabilities: { bounding: sc.privileged ? ["CAP_SYS_ADMIN", "CAP_NET_ADMIN", "..."] : ["CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_FOWNER", "CAP_KILL", "CAP_NET_BIND_SERVICE", "CAP_SETGID", "CAP_SETUID"] }, apparmorProfile: ((sc.appArmorProfile as Spec | undefined)?.localhostProfile as string | undefined) ?? "cri-containerd.apparmor.d" }, root: { readonly: sc.readOnlyRootFilesystem === true } }, privileged: sc.privileged === true },
      };
      if (a.flags.template !== undefined || (a.flags.o ?? a.flags.output) === "go-template") {
        // Minimal go-template support: {{.path.to.field}} placeholders.
        const tpl = String(a.flags.template ?? "{{.info.pid}}");
        const text = tpl.replace(/\{\{\s*\.([A-Za-z0-9_.]+)\s*\}\}/g, (_m, path: string) => {
          const v = path.split(".").reduce<unknown>((o, k) => (o && typeof o === "object" ? (o as Record<string, unknown>)[k] : undefined), info);
          return v === undefined ? "<no value>" : typeof v === "object" ? JSON.stringify(v) : String(v);
        });
        return ok(text.endsWith("\n") ? text : `${text}\n`);
      }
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

const semver = (v: string) => v.replace(/^v/, "").split(".").map(Number);
const cmpSemver = (a: string, b: string) => {
  const [x, y] = [semver(a), semver(b)];
  return x[0] - y[0] || x[1] - y[1] || x[2] - y[2];
};

function kubeadmUpgrade(ctx: CmdCtx, sub: string | undefined, kubeadmVersion: string): CmdResult {
  const cluster = ctx.rt.apiServerVersion();
  const kubelet = String(queryOne(ctx.rt.cluster.get("Node", "controlplane") ?? {}, "status.nodeInfo.kubeletVersion") ?? K8S_VERSION);
  const newest = `v${K8S_PATCH_RELEASES[K8S_PATCH_RELEASES.length - 1]}`;
  const health = ctx.rt.apiServerHealth();
  const preflight = "[upgrade/config] Making sure the configuration is correct:\n[preflight] Running pre-flight checks.\n";
  if (!health.running) return fail(`${preflight}[upgrade/health] FATAL: the control plane is not healthy: kube-apiserver is not running: ${health.error}`);
  if (sub === "plan") {
    let out = `${preflight}[upgrade] Running cluster health checks\n[upgrade] Fetching available versions to upgrade to\n[upgrade/versions] Cluster version: ${cluster}\n[upgrade/versions] kubeadm version: ${kubeadmVersion}\n[upgrade/versions] Target version: ${newest}\n[upgrade/versions] Latest version in the v1.31 series: ${newest}\n\n`;
    if (cmpSemver(cluster, newest) >= 0) return ok(out + "Awesome, you're up-to-date! Enjoy!\n");
    out += `Components that must be upgraded manually after you have upgraded the control plane with 'kubeadm upgrade apply':\nCOMPONENT   NODE           CURRENT   TARGET\nkubelet     controlplane   ${kubelet}   ${newest}\nkubelet     node01         ${K8S_VERSION}   ${newest}\n\nUpgrade to the latest version in the v1.31 series:\n\nCOMPONENT                 NODE           CURRENT    TARGET\nkube-apiserver            controlplane   ${cluster}    ${newest}\nkube-controller-manager   controlplane   ${cluster}    ${newest}\nkube-scheduler            controlplane   ${cluster}    ${newest}\nkube-proxy                               ${cluster}    ${newest}\nCoreDNS                                  v1.11.3    v1.11.3\netcd                      controlplane   3.5.15-0   3.5.15-0\n\nYou can now apply the upgrade by executing the following command:\n\n\tkubeadm upgrade apply ${newest}\n\n`;
    if (cmpSemver(kubeadmVersion, newest) < 0) out += `Note: Before you can perform this upgrade, you have to update kubeadm to ${newest}.\n\n`;
    return ok(out + "_____________________________________________________________________\n");
  }
  if (sub === "apply") {
    const args = ctx.argv.slice(3);
    const target = args.find((x) => !x.startsWith("-"));
    if (!target) return fail(`${preflight}[upgrade/version] FATAL: missing one or more required arguments. Required arguments: [version]`);
    if (!/^v\d+\.\d+\.\d+$/.test(target)) return fail(`[upgrade/version] FATAL: unable to parse version "${target}": could not parse "${target}" as version`);
    if (!K8S_PATCH_RELEASES.includes(target.slice(1)) && semver(target)[1] === 31) return fail(`[upgrade/version] FATAL: the version "${target}" does not exist in the v1.31 release channel`);
    if (semver(target)[1] !== semver(cluster)[1]) return fail(`[upgrade/version] FATAL: the specified version to upgrade to "${target}" is not supported by this simulator: only patch upgrades within v1.31 are available`);
    if (cmpSemver(target, kubeadmVersion) > 0) return fail(`${preflight}[upgrade/version] FATAL: the --version argument is invalid due to these errors:\n\n\t- Specified version to upgrade to "${target}" is higher than the kubeadm version "${kubeadmVersion}". Upgrade kubeadm first using the tool you used to install kubeadm\n\nCan be bypassed if you pass the --force flag`);
    if (cmpSemver(target, cluster) <= 0) return fail(`${preflight}[upgrade/version] FATAL: the --version argument is invalid due to these errors:\n\n\t- Specified version to upgrade to "${target}" is equal to or lower than the cluster version "${cluster}". Downgrades are not supported yet`);
    if (!args.includes("-y") && !args.includes("--yes") && !args.includes("-f") && !args.includes("--force")) {
      return { stdout: `${preflight}[upgrade/version] You have chosen to change the cluster version to "${target}"\n[upgrade/versions] Cluster version: ${cluster}\n[upgrade/versions] kubeadm version: ${kubeadmVersion}\n[upgrade] Are you sure you want to proceed? [y/N]: `, stderr: "error: won't proceed; the user didn't answer (Y|y) in order to continue (use --yes to answer non-interactively)\n", code: 1 };
    }
    for (const c of ["kube-apiserver", "kube-controller-manager", "kube-scheduler"] as const) {
      const path = MANIFEST_PATH[c];
      if (!ctx.rt.vfs.isFile(path)) continue;
      ctx.rt.vfs.write(path, ctx.rt.vfs.read(path).replace(new RegExp(`(image: registry\\.k8s\\.io/${c}):v[0-9.]+`), `$1:${target}`));
    }
    for (const ds of ctx.rt.cluster.list("DaemonSet", "kube-system").filter((d) => d.metadata.name === "kube-proxy")) {
      const cs = (((ds.spec as Spec).template as Spec).spec as Spec).containers as Spec[];
      for (const c of cs) c.image = String(c.image).replace(/:v[0-9.]+$/, `:${target}`);
    }
    return ok(`${preflight}[upgrade/version] You have chosen to change the cluster version to "${target}"\n[upgrade/versions] Cluster version: ${cluster}\n[upgrade/versions] kubeadm version: ${kubeadmVersion}\n[upgrade/prepull] Pulling images required for setting up a Kubernetes cluster\n[upgrade/apply] Upgrading your Static Pod-hosted control plane to version "${target}" (timeout: 5m0s)...\n[upgrade/staticpods] Writing new Static Pod manifests to "/etc/kubernetes/tmp/kubeadm-upgraded-manifests"\n[upgrade/staticpods] Moving new manifest to "/etc/kubernetes/manifests/kube-apiserver.yaml" and backing up old manifest to "/etc/kubernetes/tmp/kubeadm-backup-manifests"\n[upgrade/staticpods] Component "kube-apiserver" upgraded successfully!\n[upgrade/staticpods] Component "kube-controller-manager" upgraded successfully!\n[upgrade/staticpods] Component "kube-scheduler" upgraded successfully!\n[addons] Applied essential addon: CoreDNS\n[addons] Applied essential addon: kube-proxy\n\n[upgrade/successful] SUCCESS! Your cluster was upgraded to "${target}". Enjoy!\n\n[upgrade/kubelet] Now that your control plane is upgraded, please proceed with upgrading your kubelets if you haven't already done so.\n`);
  }
  if (sub === "node") return ok("[upgrade] Reading configuration from the cluster...\n[upgrade] Upgrading your Static Pod-hosted control plane instance to version \"" + cluster + "\"...\n[upgrade] The control plane instance for this node was successfully updated!\n[upgrade] The configuration for this node was successfully updated!\n");
  return fail(`unknown command "${sub ?? ""}" for "kubeadm upgrade"`);
}

const KUBEADM_CERTS: { name: string; path: string; ca: string; long: string }[] = [
  { name: "apiserver", path: "/etc/kubernetes/pki/apiserver.crt", ca: "ca", long: "certificate for serving the Kubernetes API" },
  { name: "apiserver-etcd-client", path: "/etc/kubernetes/pki/apiserver-etcd-client.crt", ca: "etcd-ca", long: "certificate the apiserver uses to access etcd" },
  { name: "apiserver-kubelet-client", path: "/etc/kubernetes/pki/apiserver-kubelet-client.crt", ca: "ca", long: "certificate for the API server to connect to kubelet" },
  { name: "etcd-healthcheck-client", path: "/etc/kubernetes/pki/etcd/healthcheck-client.crt", ca: "etcd-ca", long: "certificate for liveness probes to healthcheck etcd" },
  { name: "etcd-peer", path: "/etc/kubernetes/pki/etcd/peer.crt", ca: "etcd-ca", long: "certificate for etcd nodes to communicate with each other" },
  { name: "etcd-server", path: "/etc/kubernetes/pki/etcd/server.crt", ca: "etcd-ca", long: "certificate for serving etcd" },
  { name: "front-proxy-client", path: "/etc/kubernetes/pki/front-proxy-client.crt", ca: "front-proxy-ca", long: "certificate for the front proxy client" },
];

const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

/** Parses openssl's "Jan 15 09:00:00 2027 GMT". */
export function parseCertDate(s: string): number {
  const m = s.match(/^(\w{3})\s+(\d+)\s+(\d+):(\d+):(\d+)\s+(\d{4})/);
  if (!m) return NaN;
  return Date.UTC(Number(m[6]), MONTHS.indexOf(m[1]), Number(m[2]), Number(m[3]), Number(m[4]), Number(m[5]));
}

function residual(notAfter: string, now: number): string {
  const ms = parseCertDate(notAfter) - now;
  if (Number.isNaN(ms)) return "<unknown>";
  if (ms <= 0) return "<invalid>";
  const days = Math.floor(ms / 86_400_000);
  if (days >= 365 * 2) return `${Math.floor(days / 365)}y`;
  if (days >= 1) return `${days}d`;
  return `${Math.floor(ms / 3_600_000)}h`;
}

function fmtCertDate(ms: number): string {
  const d = new Date(ms);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${MONTHS[d.getUTCMonth()]} ${String(d.getUTCDate()).padStart(2, " ")} ${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())} ${d.getUTCFullYear()} GMT`;
}

function kubeadmCerts(ctx: CmdCtx, sub: string | undefined): CmdResult {
  const now = ctx.rt.clock();
  if (sub === "check-expiration") {
    const rows = [["CERTIFICATE", "EXPIRES", "RESIDUAL TIME", "CERTIFICATE AUTHORITY", "EXTERNALLY MANAGED"]];
    for (const c of KUBEADM_CERTS) {
      const m = ctx.rt.vfs.isFile(c.path) ? decodePem(ctx.rt.vfs.read(c.path)) : null;
      rows.push([c.name, m?.kind === "cert" ? m.notAfter.replace(/\s+/g, " ") : "<missing>", m?.kind === "cert" ? residual(m.notAfter, now) : "", c.ca, "no"]);
    }
    const cas = [["CERTIFICATE AUTHORITY", "EXPIRES", "RESIDUAL TIME", "EXTERNALLY MANAGED"]];
    for (const [n, p] of [["ca", "/etc/kubernetes/pki/ca.crt"], ["etcd-ca", "/etc/kubernetes/pki/etcd/ca.crt"], ["front-proxy-ca", "/etc/kubernetes/pki/front-proxy-ca.crt"]]) {
      const m = ctx.rt.vfs.isFile(p) ? decodePem(ctx.rt.vfs.read(p)) : null;
      cas.push([n, m?.kind === "cert" ? m.notAfter.replace(/\s+/g, " ") : "<missing>", m?.kind === "cert" ? residual(m.notAfter, now) : "", "no"]);
    }
    return ok("[check-expiration] Reading configuration from the cluster...\n[check-expiration] FYI: You can look at this config file with 'kubectl -n kube-system get cm kubeadm-config -o yaml'\n\n" + table(rows) + "\n" + table(cas));
  }
  if (sub === "renew") {
    const which = ctx.argv.slice(3).filter((x) => !x.startsWith("-"));
    if (!which.length) return fail('Error: missing subcommand; "renew" is not meant to be run on its own\nTo see the stack trace of this error execute with --v=5 or higher');
    const targets = which[0] === "all" ? KUBEADM_CERTS : KUBEADM_CERTS.filter((c) => c.name === which[0]);
    const kubeconfigs = ["admin.conf", "super-admin.conf", "controller-manager.conf", "scheduler.conf"];
    if (!targets.length && !kubeconfigs.includes(which[0])) return fail(`unknown command "${which[0]}" for "kubeadm certs renew"`);
    let out = "[renew] Reading configuration from the cluster...\n[renew] FYI: You can look at this config file with 'kubectl -n kube-system get cm kubeadm-config -o yaml'\n\n";
    for (const c of targets) {
      const m = ctx.rt.vfs.isFile(c.path) ? decodePem(ctx.rt.vfs.read(c.path)) : null;
      if (m?.kind !== "cert") return fail(`${out}error: failed to renew ${c.long}: open ${c.path}: no such file or directory`);
      const renewed = { ...m, notBefore: fmtCertDate(now), notAfter: fmtCertDate(now + 365 * 86_400_000), serial: sha256(`${m.serial}:${now}`).slice(0, 16) };
      ctx.rt.vfs.write(c.path, encodePem(renewed));
      out += `${c.long} renewed\n`;
    }
    if (which[0] === "all") for (const k of kubeconfigs) out += `certificate embedded in the kubeconfig file for ${k === "admin.conf" ? "the admin to use and for kubeadm itself" : k === "super-admin.conf" ? "the super-admin" : k === "scheduler.conf" ? "the scheduler manager to use" : "the controller manager to use"} renewed\n`;
    else if (kubeconfigs.includes(which[0])) out += `certificate embedded in the kubeconfig file for ${which[0]} renewed\n`;
    return ok(`${out}\nDone renewing certificates. You must restart the kube-apiserver, kube-controller-manager, kube-scheduler and etcd, so that they can use the new certificates.\n`);
  }
  return fail(`unknown command "${sub ?? ""}" for "kubeadm certs"`);
}

const BASE_TOKEN = { id: "abcdef", secret: "0123456789abcdef", expires: "2026-01-16T09:00:00Z" };

function tokenSecrets(ctx: CmdCtx): K8sObject[] {
  return ctx.rt.cluster.list("Secret", "kube-system").filter((s) => (s as Record<string, unknown>).type === "bootstrap.kubernetes.io/token");
}

function kubeadmToken(ctx: CmdCtx, sub: string | undefined): CmdResult {
  const now = ctx.rt.clock();
  const a = parseArgs(ctx.argv.slice(3), { bool: ["print-join-command"], string: ["ttl", "description", "groups", "usages"] });
  const ttlText = (exp: string | undefined) => {
    if (!exp) return "<forever>";
    const ms = Date.parse(exp) - now;
    if (ms <= 0) return "<invalid>";
    const h = Math.floor(ms / 3_600_000);
    return h >= 1 ? `${h}h` : `${Math.max(1, Math.floor(ms / 60_000))}m`;
  };
  if (sub === "list") {
    const rows = [["TOKEN", "TTL", "EXPIRES", "USAGES", "DESCRIPTION", "EXTRA GROUPS"]];
    if (!ctx.rt.vfs.isFile("/etc/kubernetes/.bootstrap-token-deleted")) rows.push([`${BASE_TOKEN.id}.${BASE_TOKEN.secret}`, ttlText(BASE_TOKEN.expires), BASE_TOKEN.expires, "authentication,signing", "<none>", "system:bootstrappers:kubeadm:default-node-token"]);
    for (const s of tokenSecrets(ctx)) {
      const d = Object.fromEntries(Object.entries(((s as Spec).data as Record<string, string>) ?? {}).map(([k, v]) => [k, fromBase64(v)]));
      const usages = ["authentication", "signing"].filter((u) => d[`usage-bootstrap-${u}`] === "true").join(",");
      rows.push([`${d["token-id"]}.${d["token-secret"]}`, ttlText(d.expiration), d.expiration ?? "<never>", usages, d.description ?? "<none>", d["auth-extra-groups"] ?? "system:bootstrappers:kubeadm:default-node-token"]);
    }
    return ok(table(rows));
  }
  if (sub === "create") {
    const ttl = String(a.flags.ttl ?? "24h");
    const m = ttl.match(/^(\d+)(h|m|s)?$/) ?? ttl.match(/^(\d+)h0m0s$/);
    if (!m) return fail(`invalid argument "${ttl}" for "--ttl" flag: time: invalid duration "${ttl}"`);
    const secs = Number(m[1]) * (m[2] === "m" ? 60 : m[2] === "s" ? 1 : 3600);
    const n = tokenSecrets(ctx).length + 1;
    const id = shortHash(`token-id-${n}-${now}`, 6).toLowerCase().replace(/[^a-z0-9]/g, "x");
    const secret = (shortHash(`token-secret-${n}-${now}`, 8) + shortHash(`token-secret2-${n}`, 8)).toLowerCase().replace(/[^a-z0-9]/g, "x");
    const data: Record<string, string> = { "token-id": id, "token-secret": secret, "usage-bootstrap-authentication": "true", "usage-bootstrap-signing": "true", "auth-extra-groups": "system:bootstrappers:kubeadm:default-node-token" };
    if (secs > 0) data.expiration = new Date(now + secs * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
    if (a.flags.description) data.description = String(a.flags.description);
    ctx.rt.cluster.apply({ apiVersion: "v1", kind: "Secret", metadata: { name: `bootstrap-token-${id}`, namespace: "kube-system" }, type: "bootstrap.kubernetes.io/token", stringData: data } as K8sObject, "create");
    ctx.rt.cluster.reconcile();
    const token = `${id}.${secret}`;
    if (a.flags["print-join-command"]) return ok(`kubeadm join ${NODE_IP}:6443 --token ${token} --discovery-token-ca-cert-hash sha256:${sha256("ca-public-key")}\n`);
    return ok(`${token}\n`);
  }
  if (sub === "delete") {
    const ids = a.positional;
    if (!ids.length) return fail("missing argument; 'token delete' is missing token of form \"[a-z0-9]{6}\" or \"[a-z0-9]{6}\\.[a-z0-9]{16}\"");
    let out = "";
    for (const raw of ids) {
      const id = raw.split(".")[0];
      if (id === BASE_TOKEN.id) {
        ctx.rt.vfs.write("/etc/kubernetes/.bootstrap-token-deleted", "");
        out += `bootstrap token "${id}" deleted\n`;
        continue;
      }
      if (!ctx.rt.cluster.get("Secret", `bootstrap-token-${id}`, "kube-system")) return fail(`${out}failed to delete bootstrap token: secrets "bootstrap-token-${id}" not found`);
      ctx.rt.cluster.delete("Secret", `bootstrap-token-${id}`, "kube-system");
      out += `bootstrap token "${id}" deleted\n`;
    }
    return ok(out);
  }
  if (sub === "generate") return ok(`${shortHash(`gen-${now}`, 6).toLowerCase()}.${shortHash(`gen2-${now}`, 16).toLowerCase()}\n`);
  return fail(`unknown command "${sub ?? ""}" for "kubeadm token"`);
}

const kubeadm: Command = (ctx) => {
  const [sub, sub2] = ctx.argv.slice(1);
  const kubeadmVersion = ctx.rt.packageVersion("kubeadm");
  if (!kubeadmVersion) return fail("bash: kubeadm: command not found", 127);
  if (sub === "version") return ok(`kubeadm version: &version.Info{Major:"1", Minor:"31", GitVersion:"${kubeadmVersion}", GitTreeState:"clean", GoVersion:"go1.22.8", Compiler:"gc", Platform:"linux/amd64"}\n`);
  if (sub === "certs") return kubeadmCerts(ctx, sub2);
  if (sub === "upgrade") return kubeadmUpgrade(ctx, sub2, kubeadmVersion);
  if (sub === "token") return kubeadmToken(ctx, sub2);
  return fail(`unknown command "${sub ?? ""}" for "kubeadm"`);
};

const kubelet: Command = (ctx) => {
  if (ctx.argv.includes("--version")) return ok(`Kubernetes ${ctx.rt.packageVersion("kubelet") ?? K8S_VERSION}\n`);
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

/** Mutual TLS between etcdctl and etcd, honouring etcd's --client-cert-auth and --trusted-ca-file. */
function etcdTls(ctx: CmdCtx, flags: Record<string, string | boolean>): string | undefined {
  const deadline = `{"level":"warn","ts":"2026-01-15T09:00:05Z","logger":"etcd-client","caller":"v3@v3.5.15/retry_interceptor.go:62","msg":"retrying of unary invoker failed","error":"rpc error: code = DeadlineExceeded desc = latest balancer error: last connection error: connection error: desc = \\"error reading server preface: EOF\\""}\nError: context deadline exceeded`;
  if (!ctx.rt.componentHealth("etcd").running) return deadline.replace("error reading server preface: EOF", "transport: Error while dialing: dial tcp 127.0.0.1:2379: connect: connection refused");
  const endpoints = String(flags.endpoints ?? "https://127.0.0.1:2379");
  if (!endpoints.split(",").every((e) => /^(https:\/\/)?(127\.0\.0\.1|localhost|172\.30\.1\.2):2379$/.test(e))) return deadline;
  const pem = (f: string) => {
    const p = abs(ctx, String(flags[f]));
    return ctx.rt.vfs.isFile(p) ? decodePem(ctx.rt.vfs.read(p)) : undefined;
  };
  for (const f of ["cacert", "cert", "key"]) if (flags[f] && !ctx.rt.vfs.isFile(abs(ctx, String(flags[f])))) return `Error: open ${flags[f]}: no such file or directory`;
  if (!flags.cacert) return `${deadline.replace("error reading server preface: EOF", "tls: failed to verify certificate: x509: certificate signed by unknown authority")}`;
  const etcdFlags = parseStaticPod(ctx.rt.vfs.read(MANIFEST_PATH.etcd)).flags;
  const ca = pem("cacert");
  const server = ctx.rt.vfs.isFile("/etc/kubernetes/pki/etcd/server.crt") ? decodePem(ctx.rt.vfs.read("/etc/kubernetes/pki/etcd/server.crt")) : undefined;
  if (ca?.kind !== "cert" || (server?.kind === "cert" && ca.subject !== server.issuer)) return deadline.replace("error reading server preface: EOF", "tls: failed to verify certificate: x509: certificate signed by unknown authority");
  if (etcdFlags.get("client-cert-auth") !== "true") return undefined;
  const bad = deadline.replace("error reading server preface: EOF", "remote error: tls: bad certificate");
  if (!flags.cert || !flags.key) return bad;
  const cert = pem("cert");
  const key = pem("key");
  if (cert?.kind !== "cert" || key?.kind !== "key") return `Error: tls: failed to find any PEM data in certificate input`;
  if (cert.keyId !== key.keyId) return `Error: tls: private key does not match public key`;
  const trusted = etcdFlags.get("trusted-ca-file");
  const trustedCa = trusted && ctx.rt.vfs.isFile(trusted) ? decodePem(ctx.rt.vfs.read(trusted)) : undefined;
  if (trustedCa?.kind === "cert" && cert.issuer !== trustedCa.subject) return bad;
  return undefined;
}

function snapshotStatus(ctx: CmdCtx, file: string | undefined, format: unknown, deprecated: boolean): CmdResult {
  const warn = deprecated ? "Deprecated: Use `etcdutl snapshot status` instead.\n\n" : "";
  if (!file) return fail("Error: snapshot filename expected");
  const p = abs(ctx, file);
  if (!ctx.rt.vfs.isFile(p)) return fail(`${warn}Error: stat ${file}: no such file or directory`);
  const content = ctx.rt.vfs.read(p);
  const rev = content.match(/revision=(\d+)/)?.[1];
  if (!rev) return fail(`${warn}Error: invalid database`);
  const hash = parseInt(sha256(content).slice(0, 8), 16).toString();
  const keys = String(content.split("\n").length + 1200);
  if (format === "table") return ok(warn + table([["HASH", "REVISION", "TOTAL KEYS", "TOTAL SIZE", "VERSION"], [hash, rev, keys, "5.2 MB", "3.5.0"]]));
  if (format === "json") return ok(warn + JSON.stringify({ hash: Number(hash), revision: Number(rev), totalKey: Number(keys), totalSize: 5242880, version: "3.5.0" }) + "\n");
  return ok(`${warn}${hash}, ${rev}, ${keys}, 5.2 MB, 3.5.0\n`);
}

const etcdutl: Command = (ctx) => {
  const a = parseArgs(ctx.argv.slice(1), { string: ["w", "write-out", "data-dir"] });
  const [sub, key, file] = a.positional;
  if (sub === "version" || ctx.argv.includes("--version")) return ok("etcdutl version: 3.5.15\nAPI version: 3.5\n");
  if (sub !== "snapshot") return fail(`Error: unknown command "${sub ?? ""}" for "etcdutl"`);
  if (key === "status") return snapshotStatus(ctx, file, a.flags.w ?? a.flags["write-out"], false);
  if (key === "restore") {
    if (!file || !ctx.rt.vfs.isFile(abs(ctx, file))) return fail(`Error: stat ${file ?? ""}: no such file or directory`);
    const dir = String(a.flags["data-dir"] ?? `${file}.etcd`);
    const d = abs(ctx, dir);
    if (ctx.rt.vfs.exists(d) && ctx.rt.vfs.list(d).length) return fail(`Error: data-dir "${dir}" not empty or could not be read`);
    ctx.rt.vfs.mkdirp(`${d}/member/snap`, "700");
    ctx.rt.vfs.write(`${d}/member/snap/db`, ctx.rt.vfs.read(abs(ctx, file)), { mode: "600" });
    return ok(`{"level":"info","msg":"restored snapshot","path":"${file}","wal-dir":"${dir}/member/wal","data-dir":"${dir}","snap-dir":"${dir}/member/snap"}\n`);
  }
  return fail(`Error: unknown command "snapshot ${key ?? ""}"`);
};

const etcdctl: Command = (ctx) => {
  const a = parseArgs(ctx.argv.slice(1), { bool: ["prefix", "keys-only", "write-out", "print-value-only", "hex"], string: ["cacert", "cert", "key", "endpoints", "w"] });
  const [sub, key] = a.positional;
  if (sub === "version" || ctx.argv.includes("--version")) return ok("etcdctl version: 3.5.15\nAPI version: 3.5\n");
  if (sub === "snapshot" && key === "status") return snapshotStatus(ctx, a.positional[2], a.flags.w ?? a.flags["write-out"], true);
  const tls = etcdTls(ctx, a.flags);
  if (tls) return fail(tls);
  if (sub === "endpoint" && key === "health") return ok(`https://127.0.0.1:2379 is healthy: successfully committed proposal: took = 9.2ms\n`);
  if (sub === "endpoint" && key === "status") return ok(`https://127.0.0.1:2379, 8e9e05c52164694d, 3.5.15, 5.2 MB, true, false, 4, 18342, 18342, \n`);
  if (sub === "member" && key === "list") return ok(`8e9e05c52164694d, started, controlplane, https://${NODE_IP}:2380, https://${NODE_IP}:2379, false\n`);
  if (sub === "snapshot") {
    const file = a.positional[2];
    if (key !== "save" || !file) return fail(`Error: unknown command "snapshot ${key ?? ""}"; use "etcdctl snapshot save <file>"; restore with "etcdutl snapshot restore"`);
    const p = abs(ctx, file);
    const dir = p.slice(0, p.lastIndexOf("/")) || "/";
    if (!ctx.rt.vfs.isDir(dir)) return fail(`Error: could not open ${p}.part (open ${p}.part: no such file or directory)`);
    const secrets = ctx.rt.cluster.list("Secret", null).map((x) => `/registry/secrets/${x.metadata.namespace}/${x.metadata.name}`);
    ctx.rt.vfs.write(p, `etcd-snapshot v3.5.15 revision=${18342 + ctx.rt.state.history.length}\n${secrets.join("\n")}\n`, { mode: "600" });
    return ok(`{"level":"info","ts":"2026-01-15T09:00:05Z","caller":"snapshot/v3_snapshot.go:65","msg":"created temporary db file","path":"${p}.part"}\n{"level":"info","ts":"2026-01-15T09:00:05Z","caller":"snapshot/v3_snapshot.go:88","msg":"fetched snapshot","endpoint":"127.0.0.1:2379","size":"5.2 MB","took":"now"}\n{"level":"info","ts":"2026-01-15T09:00:05Z","caller":"snapshot/v3_snapshot.go:97","msg":"saved","path":"${p}"}\nSnapshot saved at ${p}\n`);
  }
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
  etcdutl,
  vi: editor("vi"),
  vim: editor("vi"),
  "vim.tiny": editor("vi"),
  nano: editor("nano"),
  curl: (ctx) => curl(ctx.rt, ctx.argv, {}),
  wget: (ctx) => wget(ctx.rt, ctx.argv, {}),
  nc: (ctx) => nc(ctx.rt, ctx.argv, {}),
  ip: (ctx) => (ctx.argv[1]?.startsWith("a") ? ok(`1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536\n    inet 127.0.0.1/8 scope host lo\n2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500\n    inet ${NODE_IP}/24 brd 172.30.1.255 scope global eth0\n`) : ok(`default via 172.30.1.1 dev eth0\n10.244.1.0/24 via ${"172.30.2.2"} dev eth0\n172.30.1.0/24 dev eth0 proto kernel scope link src ${NODE_IP}\n`)),
};
