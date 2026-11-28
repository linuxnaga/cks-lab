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
