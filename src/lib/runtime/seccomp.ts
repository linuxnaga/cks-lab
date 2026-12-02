/** Seccomp profiles (OCI/Docker JSON format) and the syscalls simulated container commands make. */

export interface SeccompProfile {
  defaultAction: string;
  defaultErrnoRet?: number;
  syscalls: { names: string[]; action: string; errnoRet?: number }[];
}

export type SeccompOutcome = "allow" | "errno" | "kill";

const ACTIONS = new Set(["SCMP_ACT_ALLOW", "SCMP_ACT_LOG", "SCMP_ACT_ERRNO", "SCMP_ACT_KILL", "SCMP_ACT_KILL_PROCESS", "SCMP_ACT_KILL_THREAD", "SCMP_ACT_TRAP", "SCMP_ACT_TRACE", "SCMP_ACT_NOTIFY"]);

export function parseSeccompProfile(text: string): { profile?: SeccompProfile; error?: string } {
  let doc: unknown;
  try {
    doc = JSON.parse(text);
  } catch (e) {
    return { error: (e as Error).message };
  }
  const d = doc as Record<string, unknown>;
  if (!d || typeof d !== "object" || typeof d.defaultAction !== "string") return { error: "defaultAction is required" };
  if (!ACTIONS.has(d.defaultAction)) return { error: `unknown action "${d.defaultAction}"` };
  const syscalls: SeccompProfile["syscalls"] = [];
  for (const raw of (d.syscalls as Record<string, unknown>[] | undefined) ?? []) {
    const names = (raw.names as string[] | undefined) ?? (raw.name ? [String(raw.name)] : []);
    const action = String(raw.action ?? "");
    if (!ACTIONS.has(action)) return { error: `unknown action "${action}"` };
    syscalls.push({ names, action, errnoRet: raw.errnoRet as number | undefined });
  }
  return { profile: { defaultAction: d.defaultAction, defaultErrnoRet: d.defaultErrnoRet as number | undefined, syscalls } };
}

function outcome(action: string): SeccompOutcome {
  if (action === "SCMP_ACT_ALLOW" || action === "SCMP_ACT_LOG" || action === "SCMP_ACT_TRACE" || action === "SCMP_ACT_NOTIFY") return "allow";
  if (action.startsWith("SCMP_ACT_KILL") || action === "SCMP_ACT_TRAP") return "kill";
  return "errno";
}

export function seccompAction(profile: SeccompProfile, syscall: string): SeccompOutcome {
  const rule = profile.syscalls.find((s) => s.names.includes(syscall));
  return outcome(rule ? rule.action : profile.defaultAction);
}

/** Syscalls the container runtime's default profile (RuntimeDefault) refuses for unprivileged containers. */
export const RUNTIME_DEFAULT_BLOCKED = ["unshare", "setns", "mount", "umount2", "pivot_root", "keyctl", "add_key", "request_key", "bpf", "ptrace", "perf_event_open", "reboot", "swapon", "swapoff", "init_module", "finit_module", "delete_module", "kexec_load", "open_by_handle_at", "userfaultfd", "acct", "settimeofday", "clock_settime"];

/** Syscalls each simulated in-container command needs (besides execve). */
export const COMMAND_SYSCALLS: Record<string, string[]> = {
  cat: ["openat", "read"],
  ls: ["openat", "getdents64"],
  touch: ["openat", "utimensat"],
  mkdir: ["mkdir"],
  chmod: ["fchmodat"],
  chown: ["fchownat"],
  tee: ["openat", "write"],
  echo: ["write"],
  rm: ["unlinkat"],
  unshare: ["unshare"],
  mount: ["mount"],
  hostname: ["uname"],
  uname: ["uname"],
  id: ["getuid", "getgid"],
  whoami: ["geteuid"],
  ps: ["openat", "getdents64"],
  curl: ["socket", "connect"],
  wget: ["socket", "connect"],
  nc: ["socket", "connect"],
  nslookup: ["socket", "sendto"],
  dig: ["socket", "sendto"],
  host: ["socket", "sendto"],
  sleep: ["clock_nanosleep"],
  sysctl: ["openat", "read"],
  date: ["clock_gettime"],
  ping: ["socket", "sendto"],
  dmesg: ["syslog"],
};
