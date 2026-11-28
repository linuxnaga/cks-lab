/**
 * Control plane static pod manifests (kubeadm layout) and flag helpers.
 */
import YAML from "yaml";
import { toYaml } from "./k8s";
import type { ControlPlaneComponent, FlagPatch } from "../types";

export const K8S_VERSION = "v1.31.2";
export const NODE_IP = "172.30.1.2";
export const WORKER_IP = "172.30.2.2";

export type FlagList = [string, string][];

export const DEFAULT_FLAGS: Record<ControlPlaneComponent, FlagList> = {
  "kube-apiserver": [
    ["advertise-address", NODE_IP],
    ["allow-privileged", "true"],
    ["authorization-mode", "Node,RBAC"],
    ["client-ca-file", "/etc/kubernetes/pki/ca.crt"],
    ["enable-admission-plugins", "NodeRestriction"],
    ["enable-bootstrap-token-auth", "true"],
    ["etcd-cafile", "/etc/kubernetes/pki/etcd/ca.crt"],
    ["etcd-certfile", "/etc/kubernetes/pki/apiserver-etcd-client.crt"],
    ["etcd-keyfile", "/etc/kubernetes/pki/apiserver-etcd-client.key"],
    ["etcd-servers", "https://127.0.0.1:2379"],
    ["kubelet-client-certificate", "/etc/kubernetes/pki/apiserver-kubelet-client.crt"],
    ["kubelet-client-key", "/etc/kubernetes/pki/apiserver-kubelet-client.key"],
    ["kubelet-preferred-address-types", "InternalIP,ExternalIP,Hostname"],
    ["proxy-client-cert-file", "/etc/kubernetes/pki/front-proxy-client.crt"],
    ["proxy-client-key-file", "/etc/kubernetes/pki/front-proxy-client.key"],
    ["requestheader-allowed-names", "front-proxy-client"],
    ["requestheader-client-ca-file", "/etc/kubernetes/pki/front-proxy-ca.crt"],
    ["requestheader-extra-headers-prefix", "X-Remote-Extra-"],
    ["requestheader-group-headers", "X-Remote-Group"],
    ["requestheader-username-headers", "X-Remote-User"],
    ["secure-port", "6443"],
    ["service-account-issuer", "https://kubernetes.default.svc.cluster.local"],
    ["service-account-key-file", "/etc/kubernetes/pki/sa.pub"],
    ["service-account-signing-key-file", "/etc/kubernetes/pki/sa.key"],
    ["service-cluster-ip-range", "10.96.0.0/12"],
    ["tls-cert-file", "/etc/kubernetes/pki/apiserver.crt"],
    ["tls-private-key-file", "/etc/kubernetes/pki/apiserver.key"],
  ],
  "kube-controller-manager": [
    ["allocate-node-cidrs", "true"],
    ["authentication-kubeconfig", "/etc/kubernetes/controller-manager.conf"],
    ["authorization-kubeconfig", "/etc/kubernetes/controller-manager.conf"],
    ["bind-address", "127.0.0.1"],
    ["client-ca-file", "/etc/kubernetes/pki/ca.crt"],
    ["cluster-cidr", "10.244.0.0/16"],
    ["cluster-name", "kubernetes"],
    ["cluster-signing-cert-file", "/etc/kubernetes/pki/ca.crt"],
    ["cluster-signing-key-file", "/etc/kubernetes/pki/ca.key"],
    ["controllers", "*,bootstrapsigner,tokencleaner"],
    ["kubeconfig", "/etc/kubernetes/controller-manager.conf"],
    ["leader-elect", "true"],
    ["requestheader-client-ca-file", "/etc/kubernetes/pki/front-proxy-ca.crt"],
    ["root-ca-file", "/etc/kubernetes/pki/ca.crt"],
    ["service-account-private-key-file", "/etc/kubernetes/pki/sa.key"],
    ["service-cluster-ip-range", "10.96.0.0/12"],
    ["use-service-account-credentials", "true"],
  ],
  "kube-scheduler": [
    ["authentication-kubeconfig", "/etc/kubernetes/scheduler.conf"],
    ["authorization-kubeconfig", "/etc/kubernetes/scheduler.conf"],
    ["bind-address", "127.0.0.1"],
    ["kubeconfig", "/etc/kubernetes/scheduler.conf"],
    ["leader-elect", "true"],
  ],
  etcd: [
    ["advertise-client-urls", `https://${NODE_IP}:2379`],
    ["cert-file", "/etc/kubernetes/pki/etcd/server.crt"],
    ["client-cert-auth", "true"],
    ["data-dir", "/var/lib/etcd"],
    ["experimental-initial-corrupt-check", "true"],
    ["experimental-watch-progress-notify-interval", "5s"],
    ["initial-advertise-peer-urls", `https://${NODE_IP}:2380`],
    ["initial-cluster", `controlplane=https://${NODE_IP}:2380`],
    ["key-file", "/etc/kubernetes/pki/etcd/server.key"],
    ["listen-client-urls", `https://127.0.0.1:2379,https://${NODE_IP}:2379`],
    ["listen-metrics-urls", "http://127.0.0.1:2381"],
    ["listen-peer-urls", `https://${NODE_IP}:2380`],
    ["name", "controlplane"],
    ["peer-cert-file", "/etc/kubernetes/pki/etcd/peer.crt"],
    ["peer-client-cert-auth", "true"],
    ["peer-key-file", "/etc/kubernetes/pki/etcd/peer.key"],
    ["peer-trusted-ca-file", "/etc/kubernetes/pki/etcd/ca.crt"],
    ["snapshot-count", "10000"],
    ["trusted-ca-file", "/etc/kubernetes/pki/etcd/ca.crt"],
  ],
};

const IMAGES: Record<ControlPlaneComponent, string> = {
  "kube-apiserver": `registry.k8s.io/kube-apiserver:${K8S_VERSION}`,
  "kube-controller-manager": `registry.k8s.io/kube-controller-manager:${K8S_VERSION}`,
  "kube-scheduler": `registry.k8s.io/kube-scheduler:${K8S_VERSION}`,
  etcd: "registry.k8s.io/etcd:3.5.15-0",
};

interface Vol {
  name: string;
  hostPath: string;
  mountPath: string;
  type: string;
  readOnly?: boolean;
}

const VOLUMES: Record<ControlPlaneComponent, Vol[]> = {
  "kube-apiserver": [
    { name: "ca-certs", hostPath: "/etc/ssl/certs", mountPath: "/etc/ssl/certs", type: "DirectoryOrCreate", readOnly: true },
    { name: "etc-ca-certificates", hostPath: "/etc/ca-certificates", mountPath: "/etc/ca-certificates", type: "DirectoryOrCreate", readOnly: true },
    { name: "k8s-certs", hostPath: "/etc/kubernetes/pki", mountPath: "/etc/kubernetes/pki", type: "DirectoryOrCreate", readOnly: true },
    { name: "usr-local-share-ca-certificates", hostPath: "/usr/local/share/ca-certificates", mountPath: "/usr/local/share/ca-certificates", type: "DirectoryOrCreate", readOnly: true },
    { name: "usr-share-ca-certificates", hostPath: "/usr/share/ca-certificates", mountPath: "/usr/share/ca-certificates", type: "DirectoryOrCreate", readOnly: true },
  ],
  "kube-controller-manager": [
    { name: "ca-certs", hostPath: "/etc/ssl/certs", mountPath: "/etc/ssl/certs", type: "DirectoryOrCreate", readOnly: true },
    { name: "flexvolume-dir", hostPath: "/usr/libexec/kubernetes/kubelet-plugins/volume/exec", mountPath: "/usr/libexec/kubernetes/kubelet-plugins/volume/exec", type: "DirectoryOrCreate" },
    { name: "k8s-certs", hostPath: "/etc/kubernetes/pki", mountPath: "/etc/kubernetes/pki", type: "DirectoryOrCreate", readOnly: true },
    { name: "kubeconfig", hostPath: "/etc/kubernetes/controller-manager.conf", mountPath: "/etc/kubernetes/controller-manager.conf", type: "FileOrCreate", readOnly: true },
  ],
  "kube-scheduler": [{ name: "kubeconfig", hostPath: "/etc/kubernetes/scheduler.conf", mountPath: "/etc/kubernetes/scheduler.conf", type: "FileOrCreate", readOnly: true }],
  etcd: [
    { name: "etcd-certs", hostPath: "/etc/kubernetes/pki/etcd", mountPath: "/etc/kubernetes/pki/etcd", type: "DirectoryOrCreate" },
    { name: "etcd-data", hostPath: "/var/lib/etcd", mountPath: "/var/lib/etcd", type: "DirectoryOrCreate" },
  ],
};

const PROBE_PORT: Record<ControlPlaneComponent, { port: number; path: string; scheme: string; host: string }> = {
  "kube-apiserver": { port: 6443, path: "/livez", scheme: "HTTPS", host: NODE_IP },
  "kube-controller-manager": { port: 10257, path: "/healthz", scheme: "HTTPS", host: "127.0.0.1" },
  "kube-scheduler": { port: 10259, path: "/healthz", scheme: "HTTPS", host: "127.0.0.1" },
  etcd: { port: 2381, path: "/livez", scheme: "HTTP", host: "127.0.0.1" },
};

export function applyFlagPatch(flags: FlagList, patch?: FlagPatch): FlagList {
  if (!patch) return flags;
  let out = flags.filter(([k]) => !(patch.remove ?? []).includes(k));
  for (const [k, v] of Object.entries(patch.set ?? {})) {
    const idx = out.findIndex(([key]) => key === k);
    if (idx >= 0) out[idx] = [k, v];
    else out = [...out, [k, v]].sort((a, b) => a[0].localeCompare(b[0])) as FlagList;
  }
  return out;
}

export function renderStaticPod(component: ControlPlaneComponent, flags: FlagList): string {
  const vols = VOLUMES[component];
  const probe = PROBE_PORT[component];
  const command = [component, ...flags.map(([k, v]) => (v === "" ? `--${k}` : `--${k}=${v}`))];
  const pod = {
    apiVersion: "v1",
    kind: "Pod",
    metadata: {
      ...(component === "kube-apiserver" ? { annotations: { "kubeadm.kubernetes.io/kube-apiserver.advertise-address.endpoint": `${NODE_IP}:6443` } } : {}),
      ...(component === "etcd" ? { annotations: { "kubeadm.kubernetes.io/etcd.advertise-client-urls": `https://${NODE_IP}:2379` } } : {}),
      labels: { component, tier: "control-plane" },
      name: component,
      namespace: "kube-system",
    },
    spec: {
      containers: [
        {
          command,
          image: IMAGES[component],
          imagePullPolicy: "IfNotPresent",
          livenessProbe: {
            failureThreshold: 8,
            httpGet: { host: probe.host, path: probe.path, port: probe.port, scheme: probe.scheme },
            initialDelaySeconds: 10,
            periodSeconds: 10,
            timeoutSeconds: 15,
          },
          name: component,
          resources: { requests: { cpu: component === "kube-apiserver" ? "250m" : component === "kube-controller-manager" ? "200m" : "100m" } },
          volumeMounts: vols.map((v) => ({ mountPath: v.mountPath, name: v.name, ...(v.readOnly ? { readOnly: true } : {}) })),
        },
      ],
      hostNetwork: true,
      priority: 2000001000,
      priorityClassName: "system-node-critical",
      securityContext: { seccompProfile: { type: "RuntimeDefault" } },
      volumes: vols.map((v) => ({ hostPath: { path: v.hostPath, type: v.type }, name: v.name })),
    },
    status: {},
  };
  return toYaml(pod);
}

export const MANIFEST_PATH: Record<ControlPlaneComponent, string> = {
  "kube-apiserver": "/etc/kubernetes/manifests/kube-apiserver.yaml",
  "kube-controller-manager": "/etc/kubernetes/manifests/kube-controller-manager.yaml",
  "kube-scheduler": "/etc/kubernetes/manifests/kube-scheduler.yaml",
  etcd: "/etc/kubernetes/manifests/etcd.yaml",
};

export const COMPONENTS: ControlPlaneComponent[] = ["etcd", "kube-apiserver", "kube-controller-manager", "kube-scheduler"];

export interface ParsedStaticPod {
  ok: boolean;
  error?: string;
  doc?: Record<string, unknown>;
  flags: Map<string, string>;
  /** All flag occurrences in order (duplicates retained). */
  flagList: FlagList;
  mounts: { name: string; mountPath: string; readOnly?: boolean }[];
  volumes: { name: string; hostPath?: { path: string; type?: string } }[];
}

export function parseStaticPod(content: string): ParsedStaticPod {
  const empty: ParsedStaticPod = { ok: false, flags: new Map(), flagList: [], mounts: [], volumes: [] };
  let doc: unknown;
  try {
    doc = YAML.parse(content);
  } catch (e) {
    return { ...empty, error: `yaml: ${(e as Error).message.split("\n")[0]}` };
  }
  if (!doc || typeof doc !== "object") return { ...empty, error: "manifest is empty" };
  const d = doc as Record<string, unknown>;
  const spec = d.spec as Record<string, unknown> | undefined;
  const container = (spec?.containers as Record<string, unknown>[] | undefined)?.[0];
  if (d.kind !== "Pod" || !container) return { ...empty, error: "manifest is not a Pod with containers" };
  const command = ((container.command as unknown[]) ?? []).map(String);
  const args = ((container.args as unknown[]) ?? []).map(String);
  const flagList: FlagList = [];
  for (const c of [...command.slice(1), ...args]) {
    const m = c.match(/^--([^=]+)(?:=(.*))?$/);
    if (m) flagList.push([m[1], m[2] ?? ""]);
  }
  const flags = new Map<string, string>();
  for (const [k, v] of flagList) flags.set(k, v);
  return {
    ok: true,
    doc: d,
    flags,
    flagList,
    mounts: ((container.volumeMounts as ParsedStaticPod["mounts"]) ?? []).filter(Boolean),
    volumes: ((spec?.volumes as ParsedStaticPod["volumes"]) ?? []).filter(Boolean),
  };
}

/** Flags whose values are host file paths that the component must be able to read. */
export const FILE_FLAGS: Record<ControlPlaneComponent, string[]> = {
  "kube-apiserver": [
    "client-ca-file",
    "etcd-cafile",
    "etcd-certfile",
    "etcd-keyfile",
    "kubelet-client-certificate",
    "kubelet-client-key",
    "kubelet-certificate-authority",
    "proxy-client-cert-file",
    "proxy-client-key-file",
    "requestheader-client-ca-file",
    "service-account-key-file",
    "service-account-signing-key-file",
    "tls-cert-file",
    "tls-private-key-file",
    "encryption-provider-config",
    "audit-policy-file",
    "admission-control-config-file",
    "authorization-config",
    "oidc-ca-file",
    "token-auth-file",
  ],
  "kube-controller-manager": ["authentication-kubeconfig", "authorization-kubeconfig", "client-ca-file", "cluster-signing-cert-file", "cluster-signing-key-file", "kubeconfig", "requestheader-client-ca-file", "root-ca-file", "service-account-private-key-file"],
  "kube-scheduler": ["authentication-kubeconfig", "authorization-kubeconfig", "kubeconfig"],
  etcd: ["cert-file", "key-file", "peer-cert-file", "peer-key-file", "peer-trusted-ca-file", "trusted-ca-file"],
};

export const BOOL_FLAGS = new Set([
  "allow-privileged",
  "anonymous-auth",
  "enable-bootstrap-token-auth",
  "profiling",
  "allocate-node-cidrs",
  "leader-elect",
  "use-service-account-credentials",
  "client-cert-auth",
  "peer-client-cert-auth",
  "auto-tls",
  "peer-auto-tls",
  "service-account-lookup",
  "experimental-initial-corrupt-check",
  "enable-aggregator-routing",
  "audit-log-compress",
]);

/** Known flags per component; anything else makes the binary exit with "unknown flag". */
export const KNOWN_FLAGS: Record<ControlPlaneComponent, Set<string>> = {
  "kube-apiserver": new Set([
    ...DEFAULT_FLAGS["kube-apiserver"].map(([k]) => k),
    "service-node-port-range",
    "anonymous-auth",
    "profiling",
    "kubelet-certificate-authority",
    "encryption-provider-config",
    "encryption-provider-config-automatic-reload",
    "audit-policy-file",
    "audit-log-path",
    "audit-log-maxage",
    "audit-log-maxbackup",
    "audit-log-maxsize",
    "audit-log-format",
    "audit-log-mode",
    "audit-log-compress",
    "audit-webhook-config-file",
    "admission-control-config-file",
    "disable-admission-plugins",
    "authorization-config",
    "authentication-config",
    "service-account-lookup",
    "service-account-extend-token-expiration",
    "service-account-max-token-expiration",
    "request-timeout",
    "tls-min-version",
    "tls-cipher-suites",
    "oidc-issuer-url",
    "oidc-client-id",
    "oidc-ca-file",
    "token-auth-file",
    "feature-gates",
    "runtime-config",
    "v",
    "bind-address",
    "enable-aggregator-routing",
    "event-ttl",
    "max-requests-inflight",
    "api-audiences",
    "egress-selector-config-file",
    "goaway-chance",
    "strict-transport-security-directives",
  ]),
  "kube-controller-manager": new Set([
    ...DEFAULT_FLAGS["kube-controller-manager"].map(([k]) => k),
    "profiling",
    "terminated-pod-gc-threshold",
    "feature-gates",
    "v",
    "node-cidr-mask-size",
    "tls-min-version",
    "rotate-server-certificates",
  ]),
  "kube-scheduler": new Set([...DEFAULT_FLAGS["kube-scheduler"].map(([k]) => k), "profiling", "config", "feature-gates", "v", "tls-min-version"]),
  etcd: new Set([...DEFAULT_FLAGS.etcd.map(([k]) => k), "auto-tls", "peer-auto-tls", "cipher-suites", "tls-min-version", "log-level", "experimental-compact-hash-check-enabled"]),
};
