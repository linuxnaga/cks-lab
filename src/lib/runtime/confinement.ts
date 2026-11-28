/** Security confinement of a running container: AppArmor, seccomp and kernel parameters as seen from inside. */
import type { MockRuntime } from "./runtime";
import type { K8sObject } from "./k8s";
import { apparmorAllows, apparmorAllowsNetwork, parseApparmorProfile, type Access } from "./apparmor";
import { COMMAND_SYSCALLS, parseSeccompProfile, RUNTIME_DEFAULT_BLOCKED, seccompAction, type SeccompOutcome } from "./seccomp";
import { DEFAULT_SYSCTLS, isNamespacedSysctl } from "./host";

type Spec = Record<string, unknown>;

export interface Confinement {
  apparmor: { profile: string; mode?: "enforce" | "complain"; rules?: string[] };
  seccomp: { type: "Unconfined" | "RuntimeDefault" | "Localhost"; path?: string };
  privileged: boolean;
  /** "errno" / "kill" when seccomp stops `bin`. */
  syscall(bin: string): SeccompOutcome;
  /** Whether AppArmor lets the container access a path. */
  file(path: string, access: Access): boolean;
  network(): boolean;
  sysctl(name: string): string | undefined;
}

function rulesFor(rt: MockRuntime, profile: string): string[] | undefined {
  const cached = rt.state.apparmorRules?.[profile];
  if (cached) return cached;
  for (const f of rt.vfs.walk("/etc/apparmor.d")) {
    if (!rt.vfs.isFile(f)) continue;
    const res = parseApparmorProfile(rt.vfs.read(f), f);
    const p = res.profiles.find((x) => x.name === profile);
    if (p) return p.rules;
  }
  return undefined;
}

export function confinementOf(rt: MockRuntime, pod: K8sObject, container: Spec): Confinement {
  const spec = (pod.spec ?? {}) as Spec;
  const sc = (container.securityContext ?? {}) as Spec;
  const podSc = (spec.securityContext ?? {}) as Spec;
  const privileged = sc.privileged === true;
  // AppArmor: field, then legacy annotation, then the runtime default.
  const field = (sc.appArmorProfile ?? podSc.appArmorProfile) as { type?: string; localhostProfile?: string } | undefined;
  const ann = pod.metadata.annotations?.[`container.apparmor.security.beta.kubernetes.io/${container.name}`];
  let profile = privileged ? "unconfined" : "cri-containerd.apparmor.d";
  if (field?.type === "Localhost" && field.localhostProfile) profile = field.localhostProfile;
  else if (field?.type === "Unconfined") profile = "unconfined";
  else if (field?.type === "RuntimeDefault") profile = "cri-containerd.apparmor.d";
  else if (ann?.startsWith("localhost/")) profile = ann.slice("localhost/".length);
  else if (ann === "unconfined") profile = "unconfined";
  const mode = profile === "unconfined" ? undefined : rt.state.apparmor[profile];
  const rules = profile === "cri-containerd.apparmor.d" ? ["file", "deny /proc/sysrq-trigger rwklx", "deny /sys/firmware/** rwklx", "deny /sys/kernel/security/** rwklx"] : mode ? rulesFor(rt, profile) : undefined;
  // Seccomp: field, then kubelet seccompDefault at container creation.
  const sp = (sc.seccompProfile ?? podSc.seccompProfile) as { type?: string; localhostProfile?: string } | undefined;
  const seccompDefault = rt.cluster.containerRuntime(pod).seccompDefault;
  const type = (sp?.type as Confinement["seccomp"]["type"] | undefined) ?? (seccompDefault && !privileged ? "RuntimeDefault" : "Unconfined");
  const seccomp: Confinement["seccomp"] = { type, path: type === "Localhost" ? `/var/lib/kubelet/seccomp/${sp?.localhostProfile ?? ""}` : undefined };
  const localProfile = seccomp.path && rt.vfs.isFile(seccomp.path) ? parseSeccompProfile(rt.vfs.read(seccomp.path)).profile : undefined;
  const sysctls = Object.fromEntries((((podSc.sysctls as { name: string; value: string }[] | undefined) ?? []).map((s) => [s.name, String(s.value)])));
  const enforce = mode === "enforce" && !!rules;
  return {
    apparmor: { profile, mode, rules },
    seccomp,
    privileged,
    syscall(bin) {
      const calls = COMMAND_SYSCALLS[bin] ?? [];
      for (const c of calls) {
        if (seccomp.type === "RuntimeDefault" && RUNTIME_DEFAULT_BLOCKED.includes(c)) return "errno";
        if (localProfile) {
          const out = seccompAction(localProfile, c);
          if (out !== "allow") return out;
        }
      }
      return "allow";
    },
    file(path, access) {
      if (!enforce) return true;
      return apparmorAllows(rules!, path, access);
    },
    network() {
      return !enforce || apparmorAllowsNetwork(rules!);
    },
    sysctl(name) {
      if (sysctls[name] !== undefined) return sysctls[name];
      if (isNamespacedSysctl(name)) return DEFAULT_SYSCTLS[name];
      return rt.state.sysctls?.[name] ?? DEFAULT_SYSCTLS[name];
    },
  };
}
