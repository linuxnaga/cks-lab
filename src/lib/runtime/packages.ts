/** Debian package database of the simulated node (apt / dpkg). */
import { K8S_VERSION } from "./control-plane";

export interface InstalledPackage {
  version: string;
  held?: boolean;
}

export interface CatalogEntry {
  /** Available versions, oldest first. */
  versions: string[];
  description: string;
  repo: string;
  /** Binaries owned by the package, rewritten on install and deleted on removal. */
  binaries?: Record<string, (version: string) => string>;
  /** systemd unit owned by the package (stopped and removed with it). */
  service?: string;
  /** How the service runs once installed. */
  unit?: { port?: number; description: string; command: string; socket?: boolean };
  /** Configuration files kept by `apt remove` and deleted by `apt purge`. */
  configFiles?: Record<string, string>;
  configDirs?: string[];
}

const K8S_REPO = "https://pkgs.k8s.io/core:/stable:/v1.31/deb  Packages";
const UBUNTU = "http://archive.ubuntu.com/ubuntu jammy-updates/main amd64 Packages";
const UNIVERSE = "http://archive.ubuntu.com/ubuntu jammy/universe amd64 Packages";

export const K8S_PATCH_RELEASES = ["1.31.2", "1.31.3", "1.31.4"];
const k8sVersions = K8S_PATCH_RELEASES.map((v) => `${v}-1.1`);
const k8sBin = (name: string) => (v: string) => `${name} v${upstream(v)} linux/amd64 go1.22.8`;

export const CATALOG: Record<string, CatalogEntry> = {
  kubeadm: { versions: k8sVersions, description: "Command-line utility for administering a Kubernetes cluster", repo: K8S_REPO, binaries: { "/usr/bin/kubeadm": k8sBin("kubeadm") } },
  kubelet: { versions: k8sVersions, description: "Node agent for Kubernetes clusters", repo: K8S_REPO, binaries: { "/usr/bin/kubelet": k8sBin("kubelet") }, service: "kubelet" },
  kubectl: { versions: k8sVersions, description: "Command-line utility for interacting with a Kubernetes cluster", repo: K8S_REPO, binaries: { "/usr/bin/kubectl": k8sBin("kubectl") } },
  "cri-tools": { versions: ["1.31.1-1.1"], description: "Command-line utility for interacting with a container runtime", repo: K8S_REPO },
  "kubernetes-cni": { versions: ["1.5.1-1.1"], description: "Binaries required to provision kubernetes container networking", repo: K8S_REPO },
  "containerd.io": { versions: ["1.7.22-1"], description: "An open and reliable container runtime", repo: "https://download.docker.com/linux/ubuntu jammy/stable amd64 Packages", service: "containerd" },
  apparmor: { versions: ["3.0.4-2ubuntu2.4"], description: "user-space parser utility for AppArmor", repo: UBUNTU, service: "apparmor" },
  "apparmor-utils": { versions: ["3.0.4-2ubuntu2.4"], description: "utilities for controlling AppArmor", repo: UBUNTU },
  falco: { versions: ["0.39.1"], description: "Falco - Cloud Native Runtime Security", repo: "https://download.falco.org/packages/deb stable/main amd64 Packages", service: "falco" },
  "openssh-server": { versions: ["1:8.9p1-3ubuntu0.10"], description: "secure shell (SSH) server, for secure access from remote machines", repo: UBUNTU, service: "ssh" },
  curl: { versions: ["7.81.0-1ubuntu1.18"], description: "command line tool for transferring data with URL syntax", repo: UBUNTU },
  vim: { versions: ["2:8.2.3995-1ubuntu2.19"], description: "Vi IMproved - enhanced vi editor", repo: UBUNTU },
  openssl: { versions: ["3.0.2-0ubuntu1.18"], description: "Secure Sockets Layer toolkit - cryptographic utility", repo: UBUNTU },
  jq: { versions: ["1.6-2.1ubuntu3"], description: "lightweight and flexible command-line JSON processor", repo: UNIVERSE },
  ufw: { versions: ["0.36.1-4ubuntu0.1"], description: "program for managing a Netfilter firewall", repo: UBUNTU, binaries: { "/usr/sbin/ufw": () => "ufw 0.36.1" } },
  telnetd: {
    versions: ["0.17+2.2-2ubuntu1"],
    description: "basic telnet server (transitional package)",
    repo: UNIVERSE,
    binaries: { "/usr/sbin/in.telnetd": () => "in.telnetd 2.2" },
    service: "inetutils-inetd",
    unit: { port: 23, description: "Internet superserver", command: "/usr/sbin/inetutils-inetd" },
    configFiles: { "/etc/inetd.conf": "telnet\tstream\ttcp\tnowait\ttelnetd\t/usr/sbin/tcpd\t/usr/sbin/in.telnetd\n" },
  },
  vsftpd: {
    versions: ["3.0.5-0ubuntu1.1"],
    description: "lightweight, efficient FTP server written for security",
    repo: UBUNTU,
    binaries: { "/usr/sbin/vsftpd": () => "vsftpd 3.0.5" },
    service: "vsftpd",
    unit: { port: 21, description: "vsftpd FTP server", command: "/usr/sbin/vsftpd /etc/vsftpd.conf" },
    configFiles: { "/etc/vsftpd.conf": "listen=NO\nlisten_ipv6=YES\nanonymous_enable=YES\nlocal_enable=YES\nwrite_enable=YES\n" },
  },
  nmap: { versions: ["7.91+dfsg1+really7.80+dfsg1-2ubuntu0.1"], description: "The Network Mapper", repo: UNIVERSE, binaries: { "/usr/bin/nmap": () => "nmap 7.80" } },
  netcat: { versions: ["1.218-4ubuntu1"], description: "TCP/IP swiss army knife -- transitional package", repo: UBUNTU, binaries: { "/usr/bin/nc.traditional": () => "nc.traditional 1.10" } },
  rpcbind: {
    versions: ["1.2.6-2build1"],
    description: "converts RPC program numbers into universal addresses",
    repo: UBUNTU,
    binaries: { "/usr/sbin/rpcbind": () => "rpcbind 1.2.6" },
    service: "rpcbind",
    unit: { port: 111, description: "RPC bind portmap service", command: "/sbin/rpcbind -f -w", socket: true },
  },
  cups: {
    versions: ["2.4.1op1-1ubuntu4.10"],
    description: "Common UNIX Printing System(tm) - PPD/driver support, web interface",
    repo: UBUNTU,
    binaries: { "/usr/sbin/cupsd": () => "cupsd 2.4.1" },
    service: "cups",
    unit: { port: 631, description: "CUPS Scheduler", command: "/usr/sbin/cupsd -l", socket: true },
    configDirs: ["/etc/cups"],
    configFiles: { "/etc/cups/cupsd.conf": "Listen 0.0.0.0:631\nBrowsing On\n" },
  },
  "avahi-daemon": {
    versions: ["0.8-5ubuntu5.2"],
    description: "Avahi mDNS/DNS-SD daemon",
    repo: UBUNTU,
    binaries: { "/usr/sbin/avahi-daemon": () => "avahi-daemon 0.8" },
    service: "avahi-daemon",
    unit: { port: 5353, description: "Avahi mDNS/DNS-SD Stack", command: "avahi-daemon: running [controlplane.local]", socket: true },
    configDirs: ["/etc/avahi"],
    configFiles: { "/etc/avahi/avahi-daemon.conf": "[server]\nuse-ipv4=yes\nuse-ipv6=yes\n" },
  },
  apache2: {
    versions: ["2.4.52-1ubuntu4.12"],
    description: "Apache HTTP Server",
    repo: UBUNTU,
    binaries: { "/usr/sbin/apache2": () => "apache2 2.4.52" },
    service: "apache2",
    unit: { port: 8080, description: "The Apache HTTP Server", command: "/usr/sbin/apache2 -k start" },
    configDirs: ["/etc/apache2"],
    configFiles: { "/etc/apache2/ports.conf": "Listen 8080\n" },
  },
  snmpd: {
    versions: ["5.9.1+dfsg-1ubuntu2.6"],
    description: "SNMP (Simple Network Management Protocol) agents",
    repo: UBUNTU,
    binaries: { "/usr/sbin/snmpd": () => "snmpd 5.9.1" },
    service: "snmpd",
    unit: { port: 161, description: "Simple Network Management Protocol (SNMP) Daemon.", command: "/usr/sbin/snmpd -LOw -u Debian-snmp -g Debian-snmp -I -smux,mteTrigger,mteTriggerConf -f -p /run/snmpd.pid" },
    configFiles: { "/etc/snmp/snmpd.conf": "agentaddress udp:161\nrocommunity public default\n" },
  },
  gcc: { versions: ["4:11.2.0-1ubuntu1"], description: "GNU C compiler", repo: UBUNTU, binaries: { "/usr/bin/gcc": () => "gcc 11.2.0" } },
  make: { versions: ["4.3-4.1build1"], description: "utility for directing compilation", repo: UBUNTU, binaries: { "/usr/bin/make": () => "GNU Make 4.3" } },
  gdb: { versions: ["12.1-0ubuntu1~22.04.2"], description: "GNU Debugger", repo: UBUNTU, binaries: { "/usr/bin/gdb": () => "GNU gdb 12.1" } },
  strace: { versions: ["5.16-0ubuntu3"], description: "System call tracer", repo: UBUNTU, binaries: { "/usr/bin/strace": () => "strace 5.16" } },
  tcpdump: { versions: ["4.99.1-3ubuntu0.2"], description: "command-line network traffic analyzer", repo: UBUNTU, binaries: { "/usr/bin/tcpdump": () => "tcpdump 4.99.1" } },
  "etcd-client": { versions: ["3.3.25+dfsg-7ubuntu0.22.04.1"], description: "highly-available key value store -- client", repo: UNIVERSE },
};

export function upstream(debVersion: string): string {
  return debVersion.replace(/^\d+:/, "").replace(/-[^-]+$/, "");
}

export function defaultPackages(): Record<string, InstalledPackage> {
  const base = `${K8S_VERSION.slice(1)}-1.1`;
  return {
    kubeadm: { version: base, held: true },
    kubelet: { version: base, held: true },
    kubectl: { version: base, held: true },
    "cri-tools": { version: "1.31.1-1.1" },
    "kubernetes-cni": { version: "1.5.1-1.1" },
    "containerd.io": { version: "1.7.22-1" },
    apparmor: { version: "3.0.4-2ubuntu2.4" },
    "apparmor-utils": { version: "3.0.4-2ubuntu2.4" },
    falco: { version: "0.39.1" },
    "openssh-server": { version: "1:8.9p1-3ubuntu0.10" },
    curl: { version: "7.81.0-1ubuntu1.18" },
    vim: { version: "2:8.2.3995-1ubuntu2.19" },
    openssl: { version: "3.0.2-0ubuntu1.18" },
    ufw: { version: "0.36.1-4ubuntu0.1" },
  };
}

/** Compares Debian versions well enough for the catalog (epoch, then numeric segments). */
export function compareDebVersions(a: string, b: string): number {
  const parts = (v: string) => {
    const epoch = Number(v.match(/^(\d+):/)?.[1] ?? 0);
    return [epoch, ...v.replace(/^\d+:/, "").split(/[^0-9]+/).filter(Boolean).map(Number)];
  };
  const pa = parts(a);
  const pb = parts(b);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const d = (pa[i] ?? 0) - (pb[i] ?? 0);
    if (d) return d;
  }
  return 0;
}
