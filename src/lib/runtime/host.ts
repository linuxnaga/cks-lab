/** Host operating system state of the simulated node: kernel parameters, kernel modules and the ufw firewall. */

export const DEFAULT_SYSCTLS: Record<string, string> = {
  "fs.protected_hardlinks": "1",
  "fs.protected_symlinks": "1",
  "fs.file-max": "9223372036854775807",
  "fs.suid_dumpable": "2",
  "kernel.core_uses_pid": "1",
  "kernel.dmesg_restrict": "0",
  "kernel.keys.root_maxbytes": "25000000",
  "kernel.keys.root_maxkeys": "1000000",
  "kernel.kptr_restrict": "1",
  "kernel.panic": "10",
  "kernel.panic_on_oops": "1",
  "kernel.perf_event_paranoid": "4",
  "kernel.pid_max": "4194304",
  "kernel.randomize_va_space": "2",
  "kernel.shm_rmid_forced": "0",
  "kernel.sysrq": "176",
  "kernel.unprivileged_bpf_disabled": "2",
  "kernel.unprivileged_userns_clone": "1",
  "kernel.yama.ptrace_scope": "1",
  "net.bridge.bridge-nf-call-ip6tables": "1",
  "net.bridge.bridge-nf-call-iptables": "1",
  "net.core.rmem_max": "212992",
  "net.core.somaxconn": "4096",
  "net.core.wmem_max": "212992",
  "net.ipv4.conf.all.accept_redirects": "1",
  "net.ipv4.conf.all.accept_source_route": "0",
  "net.ipv4.conf.all.forwarding": "1",
  "net.ipv4.conf.all.log_martians": "0",
  "net.ipv4.conf.all.rp_filter": "2",
  "net.ipv4.conf.all.send_redirects": "1",
  "net.ipv4.conf.default.accept_redirects": "1",
  "net.ipv4.conf.default.accept_source_route": "1",
  "net.ipv4.conf.default.log_martians": "0",
  "net.ipv4.conf.default.rp_filter": "2",
  "net.ipv4.conf.default.send_redirects": "1",
  "net.ipv4.icmp_echo_ignore_broadcasts": "1",
  "net.ipv4.icmp_ignore_bogus_error_responses": "1",
  "net.ipv4.ip_forward": "1",
  "net.ipv4.ip_local_port_range": "32768\t60999",
  "net.ipv4.ip_unprivileged_port_start": "1024",
  "net.ipv4.ping_group_range": "0\t2147483647",
  "net.ipv4.tcp_fin_timeout": "60",
  "net.ipv4.tcp_keepalive_time": "7200",
  "net.ipv4.tcp_syncookies": "1",
  "net.ipv6.conf.all.accept_redirects": "1",
  "net.ipv6.conf.all.disable_ipv6": "0",
  "net.ipv6.conf.default.accept_redirects": "1",
  "user.max_user_namespaces": "63379",
  "vm.overcommit_memory": "1",
  "vm.panic_on_oom": "0",
  "vm.swappiness": "60",
};

/** Kernel parameters the kubelet requires when protectKernelDefaults is true. */
export const KUBELET_KERNEL_DEFAULTS: Record<string, string> = {
  "vm.overcommit_memory": "1",
  "vm.panic_on_oom": "0",
  "kernel.panic": "10",
  "kernel.panic_on_oops": "1",
  "kernel.keys.root_maxkeys": "1000000",
  "kernel.keys.root_maxbytes": "25000000",
};

/** Kernel modules that exist on the node, with their size and whether Kubernetes needs them. */
export const MODULES: Record<string, { size: number; deps?: string; required?: boolean; path?: string; description?: string }> = {
  overlay: { size: 151552, required: true },
  br_netfilter: { size: 32768, deps: "", required: true },
  bridge: { size: 315392, deps: "br_netfilter", required: true },
  nf_conntrack: { size: 172032, deps: "xt_conntrack,nf_nat", required: true },
  nf_nat: { size: 49152, deps: "iptable_nat", required: true },
  iptable_nat: { size: 16384, required: true },
  ip_tables: { size: 32768, deps: "iptable_nat", required: true },
  x_tables: { size: 53248, deps: "xt_conntrack,ip_tables", required: true },
  xt_conntrack: { size: 16384, required: true },
  veth: { size: 36864, required: true },
  vxlan: { size: 94208, required: true },
  dccp: { size: 94208, path: "kernel/net/dccp/dccp.ko", description: "Datagram Congestion Controlled Protocol" },
  sctp: { size: 434176, path: "kernel/net/sctp/sctp.ko", description: "Support for the SCTP protocol (RFC2960)" },
  rds: { size: 65536, path: "kernel/net/rds/rds.ko", description: "The RDS core module" },
  tipc: { size: 266240, path: "kernel/net/tipc/tipc.ko", description: "TIPC: Transparent Inter Process Communication" },
  cramfs: { size: 28672, path: "kernel/fs/cramfs/cramfs.ko", description: "Compressed ROM file system support" },
  freevxfs: { size: 32768, path: "kernel/fs/freevxfs/freevxfs.ko", description: "Veritas Filesystem (VxFS) driver" },
  hfs: { size: 65536, path: "kernel/fs/hfs/hfs.ko", description: "Apple Macintosh file system support" },
  hfsplus: { size: 122880, path: "kernel/fs/hfsplus/hfsplus.ko", description: "Extended Macintosh Filesystem" },
  jffs2: { size: 237568, path: "kernel/fs/jffs2/jffs2.ko", description: "The Journalling Flash File System, v2" },
  udf: { size: 118784, path: "kernel/fs/udf/udf.ko", description: "Universal Disk Format Filesystem" },
  usb_storage: { size: 81920, path: "kernel/drivers/usb/storage/usb-storage.ko", description: "USB Mass Storage driver for Linux" },
  bluetooth: { size: 864256, path: "kernel/net/bluetooth/bluetooth.ko", description: "Bluetooth Core ver 2.22" },
  firewire_core: { size: 86016, path: "kernel/drivers/firewire/firewire-core.ko", description: "Core IEEE1394 transaction logic" },
};

export const KERNEL_RELEASE = "5.15.0-122-generic";

export const DEFAULT_MODULES = ["overlay", "br_netfilter", "bridge", "nf_conntrack", "nf_nat", "iptable_nat", "ip_tables", "x_tables", "xt_conntrack", "veth", "vxlan"];

export interface UfwRule {
  action: "ALLOW" | "DENY" | "REJECT" | "LIMIT";
  /** "22", "2379:2380" or "" for any port. */
  port: string;
  proto: "" | "tcp" | "udp";
  from: string;
}

export interface UfwState {
  enabled: boolean;
  incoming: "deny" | "allow" | "reject";
  outgoing: "deny" | "allow" | "reject";
  rules: UfwRule[];
}

export function defaultUfw(): UfwState {
  return { enabled: false, incoming: "deny", outgoing: "allow", rules: [] };
}

/** Parses sysctl.conf syntax into key/value pairs (comments and blank lines ignored). */
export function parseSysctlConf(content: string): { key: string; value: string; line: number }[] {
  const out: { key: string; value: string; line: number }[] = [];
  content.split("\n").forEach((raw, i) => {
    const line = raw.trim();
    if (!line || line.startsWith("#") || line.startsWith(";")) return;
    const m = line.replace(/^-/, "").match(/^([^=\s]+)\s*=\s*(.*)$/);
    if (m) out.push({ key: m[1].replace(/\//g, "."), value: m[2].trim(), line: i + 1 });
  });
  return out;
}

/** Sysctls considered safe by the kubelet: namespaced and isolated between pods. */
export const SAFE_POD_SYSCTLS = [
  "kernel.shm_rmid_forced",
  "net.ipv4.ip_local_port_range",
  "net.ipv4.tcp_syncookies",
  "net.ipv4.ping_group_range",
  "net.ipv4.ip_unprivileged_port_start",
  "net.ipv4.ip_local_reserved_ports",
  "net.ipv4.tcp_keepalive_time",
  "net.ipv4.tcp_fin_timeout",
  "net.ipv4.tcp_keepalive_intvl",
  "net.ipv4.tcp_keepalive_probes",
];

/** Namespaced sysctls can be set per pod; everything else belongs to the node. */
export function isNamespacedSysctl(name: string): boolean {
  return /^(kernel\.shm|kernel\.msg|kernel\.sem$|fs\.mqueue\.|net\.)/.test(name) && !/^net\.(core\.(rmem|wmem)_max|ipv4\.conf\.all\.forwarding_placeholder)/.test(name);
}

/** Matches kubelet allowedUnsafeSysctls patterns ("net.core.somaxconn" or "net.core.*"). */
export function sysctlAllowed(name: string, patterns: string[]): boolean {
  return patterns.some((p) => (p.endsWith("*") ? name.startsWith(p.slice(0, -1)) : p === name));
}

/** Minimal read-only file access, satisfied by Vfs. */
interface Files {
  isFile(path: string): boolean;
  isDir(path: string): boolean;
  list(path: string): string[];
  read(path: string): string;
}

/** Files `sysctl --system` and systemd-sysctl read, in the order they are applied (later files win). */
export function sysctlFiles(fs: Files): string[] {
  const byName = new Map<string, string>();
  for (const dir of ["/usr/lib/sysctl.d", "/run/sysctl.d", "/etc/sysctl.d"]) {
    if (!fs.isDir(dir)) continue;
    for (const f of fs.list(dir)) if (f.endsWith(".conf") && fs.isFile(`${dir}/${f}`)) byName.set(f, `${dir}/${f}`);
  }
  const files = [...byName.keys()].sort().map((k) => byName.get(k)!);
  if (fs.isFile("/etc/sysctl.conf")) files.push("/etc/sysctl.conf");
  return files;
}

/** Kernel parameters after boot: compiled-in defaults overridden by every sysctl configuration file. */
export function bootSysctls(fs: Files): Record<string, string> {
  const out = { ...DEFAULT_SYSCTLS };
  for (const f of sysctlFiles(fs)) for (const { key, value } of parseSysctlConf(fs.read(f))) if (key in out && validSysctlValue(key, value)) out[key] = normalizeSysctlValue(value);
  return out;
}

export function normalizeSysctlValue(v: string): string {
  return v.trim().split(/\s+/).join("\t");
}

export function validSysctlValue(key: string, value: string): boolean {
  const current = DEFAULT_SYSCTLS[key];
  if (current === undefined) return false;
  const parts = value.trim().split(/\s+/);
  return parts.length === current.split("\t").length && parts.every((p) => /^-?\d+$/.test(p));
}

export interface ModprobeConfig {
  install: Record<string, string>;
  blacklist: Set<string>;
  files: string[];
}

/** Parses /etc/modprobe.d and /lib/modprobe.d. Only files ending in .conf are read, as kmod does. */
export function modprobeConfig(fs: Files): ModprobeConfig {
  const cfg: ModprobeConfig = { install: {}, blacklist: new Set(), files: [] };
  for (const dir of ["/lib/modprobe.d", "/etc/modprobe.d"]) {
    if (!fs.isDir(dir)) continue;
    for (const f of fs.list(dir)) {
      const path = `${dir}/${f}`;
      if (!f.endsWith(".conf") || !fs.isFile(path)) continue;
      cfg.files.push(path);
      const text = fs.read(path).replace(/\\\n/g, " ");
      for (const raw of text.split("\n")) {
        const line = raw.replace(/#.*$/, "").trim();
        const m = line.match(/^(install|blacklist)\s+(\S+)\s*(.*)$/);
        if (!m) continue;
        const mod = m[2].replace(/-/g, "_");
        if (m[1] === "blacklist") cfg.blacklist.add(mod);
        else if (!(mod in cfg.install)) cfg.install[mod] = m[3].trim();
      }
    }
  }
  return cfg;
}

/** Outcome of `modprobe <name>` given the modprobe configuration. */
export function modprobeLoad(fs: Files, name: string): { load: boolean; error?: string; install?: string } {
  const mod = name.replace(/-/g, "_");
  if (!MODULES[mod]) return { load: false, error: `modprobe: FATAL: Module ${name} not found in directory /lib/modules/${KERNEL_RELEASE}` };
  const install = modprobeConfig(fs).install[mod];
  if (install === undefined) return { load: true };
  const cmd = install.trim();
  if (/^(\/usr)?\/bin\/true$/.test(cmd)) return { load: false, install: cmd };
  if (/^(\/usr)?\/bin\/false$/.test(cmd) || /^\/sbin\/nologin|\/usr\/sbin\/nologin$/.test(cmd)) {
    return { load: false, install: cmd, error: `modprobe: ERROR: ../libkmod/libkmod-module.c:1032 command_do() Error running install command '${cmd}' for module ${mod}: retcode 1\nmodprobe: ERROR: could not insert '${mod}': Invalid argument` };
  }
  return { load: /modprobe\s+--ignore-install\s+\S+/.test(cmd), install: cmd };
}

/** Modules present after boot: the defaults plus everything listed in modules-load.d, filtered through modprobe.d. */
export function bootModules(fs: Files, extra: string[] = []): string[] {
  const wanted = [...DEFAULT_MODULES, ...extra];
  for (const dir of ["/etc/modules-load.d", "/usr/lib/modules-load.d"]) {
    if (!fs.isDir(dir)) continue;
    for (const f of fs.list(dir)) if (f.endsWith(".conf") && fs.isFile(`${dir}/${f}`)) wanted.push(...listedModules(fs.read(`${dir}/${f}`)));
  }
  if (fs.isFile("/etc/modules")) wanted.push(...listedModules(fs.read("/etc/modules")));
  const out: string[] = [];
  for (const m of wanted) {
    const mod = m.replace(/-/g, "_");
    if (out.includes(mod) || !MODULES[mod]) continue;
    if (modprobeLoad(fs, mod).load) out.push(mod);
  }
  return out;
}

function listedModules(text: string): string[] {
  return text.split("\n").map((l) => l.replace(/[#;].*$/, "").trim().split(/\s+/)[0]).filter(Boolean);
}

/** Port and protocol a packet to `port` matches a ufw rule. */
export function ufwRuleMatches(rule: UfwRule, port: number, proto: "tcp" | "udp", src: string): boolean {
  if (rule.proto && rule.proto !== proto) return false;
  if (rule.port) {
    const [lo, hi] = rule.port.split(":").map(Number);
    if (port < lo || port > (hi ?? lo)) return false;
  }
  return rule.from === "Anywhere" || cidrContains(rule.from, src);
}

export function cidrContains(cidr: string, ip: string): boolean {
  const [base, bits] = cidr.split("/");
  const n = Number(bits ?? 32);
  const toInt = (a: string) => a.split(".").reduce((acc, o) => (acc << 8) + Number(o), 0) >>> 0;
  if (!/^\d+\.\d+\.\d+\.\d+$/.test(base) || !/^\d+\.\d+\.\d+\.\d+$/.test(ip)) return false;
  const mask = n === 0 ? 0 : (~0 << (32 - n)) >>> 0;
  return (toInt(base) & mask) === (toInt(ip) & mask);
}
