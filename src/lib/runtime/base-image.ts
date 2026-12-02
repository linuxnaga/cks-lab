/**
 * The default node image every lab starts from: a kubeadm control plane node
 * running Kubernetes v1.31 with containerd, Falco and AppArmor installed.
 */
import { seedHostFiles } from "./host-files";
import YAML from "yaml";
import type { ControlPlaneComponent, LabSetup } from "../types";
import { Vfs } from "./vfs";
import { COMPONENTS, DEFAULT_FLAGS, K8S_VERSION, MANIFEST_PATH, NODE_IP, WORKER_IP, applyFlagPatch, renderStaticPod } from "./control-plane";
import { makeCert, makeKey, sha256, sha512, toBase64 } from "./crypto";
import { deepMerge, toYaml } from "./k8s";

export const DEFAULT_KUBELET_CONFIG: Record<string, unknown> = {
  apiVersion: "kubelet.config.k8s.io/v1beta1",
  kind: "KubeletConfiguration",
  authentication: {
    anonymous: { enabled: false },
    webhook: { cacheTTL: "0s", enabled: true },
    x509: { clientCAFile: "/etc/kubernetes/pki/ca.crt" },
  },
  authorization: { mode: "Webhook", webhook: { cacheAuthorizedTTL: "0s", cacheUnauthorizedTTL: "0s" } },
  cgroupDriver: "systemd",
  clusterDNS: ["10.96.0.10"],
  clusterDomain: "cluster.local",
  containerRuntimeEndpoint: "",
  cpuManagerReconcilePeriod: "0s",
  evictionPressureTransitionPeriod: "0s",
  fileCheckFrequency: "0s",
  healthzBindAddress: "127.0.0.1",
  healthzPort: 10248,
  httpCheckFrequency: "0s",
  imageMaximumGCAge: "0s",
  imageMinimumGCAge: "0s",
  logging: { flushFrequency: 0, options: { json: { infoBufferSize: "0" }, text: { infoBufferSize: "0" } }, verbosity: 0 },
  memorySwap: {},
  nodeStatusReportFrequency: "0s",
  nodeStatusUpdateFrequency: "0s",
  resolvConf: "/run/systemd/resolve/resolv.conf",
  rotateCertificates: true,
  runtimeRequestTimeout: "0s",
  shutdownGracePeriod: "0s",
  shutdownGracePeriodCriticalPods: "0s",
  staticPodPath: "/etc/kubernetes/manifests",
  streamingConnectionIdleTimeout: "0s",
  syncFrequency: "0s",
  volumeStatsAggPeriod: "0s",
};

export const BINARIES: Record<string, string> = {
  "/usr/bin/kubectl": `kubectl ${K8S_VERSION} linux/amd64 go1.22.8`,
  "/usr/bin/kubelet": `kubelet ${K8S_VERSION} linux/amd64 go1.22.8`,
  "/usr/bin/kubeadm": `kubeadm ${K8S_VERSION} linux/amd64 go1.22.8`,
  "/usr/local/bin/kube-bench": "kube-bench v0.8.0 linux/amd64",
  "/usr/local/bin/trivy": "trivy 0.56.2 linux/amd64",
  "/usr/bin/falco": "falco 0.39.1 linux/amd64",
  "/usr/bin/crictl": "crictl v1.31.1 linux/amd64",
  "/usr/bin/containerd": "containerd v1.7.22 linux/amd64",
  "/usr/sbin/runc": "runc 1.1.14",
  "/usr/sbin/apparmor_parser": "apparmor_parser 3.0.4",
  "/usr/bin/openssl": "OpenSSL 3.0.2 15 Mar 2022",
};

/** Simulated ELF bytes for a binary: stable so published checksums can be precomputed. */
export function binaryContent(label: string): string {
  return `\u007fELF\u0002\u0001\u0001 ${label} build:${sha256(label).slice(0, 24)}\n`;
}

function kubeconfig(user: string, keyId: string, subject: string): string {
  return toYaml({
    apiVersion: "v1",
    kind: "Config",
    clusters: [{ cluster: { "certificate-authority-data": toBase64(makeCert({ subject: "/CN=kubernetes", days: 3650, keyId: "ca", isCA: true })), server: `https://${NODE_IP}:6443` }, name: "kubernetes" }],
    contexts: [{ context: { cluster: "kubernetes", user }, name: `${user}@kubernetes` }],
    "current-context": `${user}@kubernetes`,
    preferences: {},
    users: [{ name: user, user: { "client-certificate-data": toBase64(makeCert({ subject, issuer: "/CN=kubernetes", days: 365, keyId })), "client-key-data": toBase64(makeKey(keyId)) } }],
  });
}

const FALCO_YAML = `# Falco main configuration (excerpt)
rules_files:
  - /etc/falco/falco_rules.yaml
  - /etc/falco/falco_rules.local.yaml
  - /etc/falco/rules.d

time_format_iso_8601: false
json_output: false
log_stderr: true
log_syslog: true
log_level: info
priority: debug

file_output:
  enabled: false
  keep_alive: false
  filename: /var/log/falco/events.log

stdout_output:
  enabled: true

syslog_output:
  enabled: true
`;

const FALCO_RULES = `# Falco default rules (abridged for the simulator)
- macro: spawned_process
  condition: (evt.type in (execve, execveat) and evt.dir=<)

- macro: container
  condition: (container.id != host)

- macro: open_write
  condition: (evt.type in (open,openat,openat2) and evt.is_open_write=true and fd.typechar='f' and fd.num>=0)

- macro: open_read
  condition: (evt.type in (open,openat,openat2) and evt.is_open_read=true and fd.typechar='f' and fd.num>=0)

- list: shell_binaries
  items: [ash, bash, csh, ksh, sh, tcsh, zsh, dash]

- macro: shell_procs
  condition: (proc.name in (shell_binaries))

- list: sensitive_file_names
  items: [/etc/shadow, /etc/sudoers, /etc/pam.conf, /etc/security/pwquality.conf]

- macro: sensitive_files
  condition: (fd.name in (sensitive_file_names) or fd.directory in (/etc/sudoers.d, /etc/pam.d))

- rule: Terminal shell in container
  desc: A shell was used as the entrypoint/exec point into a container with an attached terminal.
  condition: >
    spawned_process and container
    and shell_procs and proc.tty != 0
  output: >
    A shell was spawned in a container with an attached terminal (evt_type=%evt.type user=%user.name user_uid=%user.uid
    process=%proc.name proc_exepath=%proc.exepath parent=%proc.pname command=%proc.cmdline terminal=%proc.tty
    container_id=%container.id container_name=%container.name image=%container.image.repository k8s_ns=%k8s.ns.name k8s_pod=%k8s.pod.name)
  priority: NOTICE
  tags: [maturity_stable, container, shell, mitre_execution, T1059]

- rule: Read sensitive file untrusted
  desc: An attempt to read any sensitive file (e.g. files containing user/password/authentication information).
  condition: >
    open_read and sensitive_files and proc.name != sshd
  output: >
    Sensitive file opened for reading by non-trusted program (file=%fd.name process=%proc.name command=%proc.cmdline
    container_id=%container.id image=%container.image.repository k8s_ns=%k8s.ns.name k8s_pod=%k8s.pod.name)
  priority: WARNING
  tags: [maturity_stable, host, container, filesystem, mitre_credential_access, T1555]

- rule: Write below etc
  desc: An attempt to write to any file below /etc
  condition: open_write and container and fd.name startswith /etc
  output: >
    File below /etc opened for writing (file=%fd.name process=%proc.name command=%proc.cmdline container_id=%container.id
    image=%container.image.repository k8s_ns=%k8s.ns.name k8s_pod=%k8s.pod.name)
  priority: ERROR
  tags: [maturity_incubating, host, container, filesystem, mitre_persistence, T1098]
`;

const FALCO_LOCAL = `# Your custom rules!
#
# Rules in this file are loaded after /etc/falco/falco_rules.yaml.
# To override a default rule, redefine it here with the same name and
# "override:" or "append:" semantics.
`;

const APPARMOR_TUNABLES = `# ------------------------------------------------------------------
#    Copyright (C) 2006-2009 Novell/SUSE
# ------------------------------------------------------------------
# vim:syntax=apparmor

#include <tunables/home>
#include <tunables/multiarch>
#include <tunables/proc>
#include <tunables/alias>
#include <tunables/kernelvars>
`;

const APPARMOR_BASE = `# vim:syntax=apparmor
  # (Note that the ldd profile has inlined this file; if you make
  # modifications here, please consider including them in the ldd
  # profile as well.)
  /dev/null rw,
  /dev/random r,
  /dev/urandom r,
  /etc/ld.so.cache r,
  /etc/locale.alias r,
  /etc/localtime r,
`;

const APPARMOR_NGINX = `#include <tunables/global>

profile k8s-apparmor-example-deny-write flags=(attach_disconnected) {
  #include <abstractions/base>

  file,

  # Deny all file writes.
  deny /** w,
}
`;

const CONTAINERD_CONFIG = `version = 2

[plugins]
  [plugins."io.containerd.grpc.v1.cri"]
    sandbox_image = "registry.k8s.io/pause:3.10"
    [plugins."io.containerd.grpc.v1.cri".containerd]
      default_runtime_name = "runc"
      [plugins."io.containerd.grpc.v1.cri".containerd.runtimes]
        [plugins."io.containerd.grpc.v1.cri".containerd.runtimes.runc]
          runtime_type = "io.containerd.runc.v2"
          [plugins."io.containerd.grpc.v1.cri".containerd.runtimes.runc.options]
            SystemdCgroup = true
        [plugins."io.containerd.grpc.v1.cri".containerd.runtimes.runsc]
          runtime_type = "io.containerd.runsc.v1"
`;

const KUBEADM_DROPIN = `# Note: This dropin only works with kubeadm and kubelet v1.11+
[Service]
Environment="KUBELET_KUBECONFIG_ARGS=--bootstrap-kubeconfig=/etc/kubernetes/bootstrap-kubelet.conf --kubeconfig=/etc/kubernetes/kubelet.conf"
Environment="KUBELET_CONFIG_ARGS=--config=/var/lib/kubelet/config.yaml"
# This is a file that "kubeadm init" and "kubeadm join" generates at runtime, populating the KUBELET_KUBEADM_ARGS variable dynamically
EnvironmentFile=-/var/lib/kubelet/kubeadm-flags.env
# This is a file that the user can use for overrides of the kubelet args as a last resort. Preferably, the user should use
# the .NodeRegistration.KubeletExtraArgs object in the configuration files instead. KUBELET_EXTRA_ARGS should be sourced from this file.
EnvironmentFile=-/etc/default/kubelet
ExecStart=
ExecStart=/usr/bin/kubelet $KUBELET_KUBECONFIG_ARGS $KUBELET_CONFIG_ARGS $KUBELET_KUBEADM_ARGS $KUBELET_EXTRA_ARGS
`;

const SECCOMP_AUDIT = JSON.stringify({ defaultAction: "SCMP_ACT_LOG" }, null, 2) + "\n";
const SECCOMP_VIOLATION = JSON.stringify({ defaultAction: "SCMP_ACT_ERRNO" }, null, 2) + "\n";
const SECCOMP_FINE = JSON.stringify(
  {
    defaultAction: "SCMP_ACT_ERRNO",
    architectures: ["SCMP_ARCH_X86_64", "SCMP_ARCH_X86", "SCMP_ARCH_X32"],
    syscalls: [
      {
        names: ["accept4", "epoll_wait", "pselect6", "futex", "madvise", "epoll_ctl", "getsockname", "setsockopt", "vfork", "mmap", "read", "write", "close", "arch_prctl", "sched_getaffinity", "munmap", "brk", "rt_sigaction", "rt_sigprocmask", "sigaltstack", "gettid", "clone", "bind", "socket", "openat", "readlinkat", "exit_group", "epoll_create1", "listen", "rt_sigreturn", "sched_yield", "clock_gettime", "connect", "dup2", "epoll_pwait", "execve", "exit", "fcntl", "getpid", "getuid", "ioctl", "mprotect", "nanosleep", "open", "poll", "recvfrom", "sendto", "set_tid_address", "setitimer", "writev"],
        action: "SCMP_ACT_ALLOW",
      },
    ],
  },
  null,
  2,
) + "\n";

/** Kubernetes objects present in every lab. */
export const BASE_RESOURCES = `
apiVersion: v1
kind: Namespace
metadata:
  name: default
---
apiVersion: v1
kind: Namespace
metadata:
  name: kube-system
---
apiVersion: v1
kind: Namespace
metadata:
  name: kube-public
---
apiVersion: v1
kind: Namespace
metadata:
  name: kube-node-lease
---
apiVersion: v1
kind: Namespace
metadata:
  name: ingress-nginx
  labels:
    app.kubernetes.io/name: ingress-nginx
---
apiVersion: v1
kind: Node
metadata:
  name: controlplane
  labels:
    kubernetes.io/hostname: controlplane
    kubernetes.io/os: linux
    node-role.kubernetes.io/control-plane: ""
spec:
  podCIDR: 10.244.0.0/24
  taints:
  - effect: NoSchedule
    key: node-role.kubernetes.io/control-plane
status:
  addresses:
  - address: ${NODE_IP}
    type: InternalIP
  - address: controlplane
    type: Hostname
  nodeInfo:
    kubeletVersion: ${K8S_VERSION}
    containerRuntimeVersion: containerd://1.7.22
    osImage: Ubuntu 22.04.4 LTS
    kernelVersion: 5.15.0-122-generic
---
apiVersion: v1
kind: Node
metadata:
  name: node01
  labels:
    kubernetes.io/hostname: node01
    kubernetes.io/os: linux
spec:
  podCIDR: 10.244.1.0/24
status:
  addresses:
  - address: ${WORKER_IP}
    type: InternalIP
  - address: node01
    type: Hostname
  nodeInfo:
    kubeletVersion: ${K8S_VERSION}
    containerRuntimeVersion: containerd://1.7.22
    osImage: Ubuntu 22.04.4 LTS
    kernelVersion: 5.15.0-122-generic
---
apiVersion: v1
kind: Service
metadata:
  name: kubernetes
  namespace: default
  labels:
    component: apiserver
    provider: kubernetes
spec:
  clusterIP: 10.96.0.1
  ports:
  - name: https
    port: 443
    protocol: TCP
    targetPort: 6443
---
apiVersion: v1
kind: Service
metadata:
  name: kube-dns
  namespace: kube-system
  labels:
    k8s-app: kube-dns
spec:
  clusterIP: 10.96.0.10
  selector:
    k8s-app: kube-dns
  ports:
  - name: dns
    port: 53
    protocol: UDP
    targetPort: 53
  - name: dns-tcp
    port: 53
    protocol: TCP
    targetPort: 53
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: coredns
  namespace: kube-system
  labels:
    k8s-app: kube-dns
spec:
  replicas: 2
  selector:
    matchLabels:
      k8s-app: kube-dns
  template:
    metadata:
      labels:
        k8s-app: kube-dns
    spec:
      priorityClassName: system-cluster-critical
      serviceAccountName: coredns
      containers:
      - name: coredns
        image: registry.k8s.io/coredns/coredns:v1.11.3
        ports:
        - containerPort: 53
          name: dns
          protocol: UDP
        - containerPort: 53
          name: dns-tcp
          protocol: TCP
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: coredns
  namespace: kube-system
---
apiVersion: apps/v1
kind: DaemonSet
metadata:
  name: kube-proxy
  namespace: kube-system
  labels:
    k8s-app: kube-proxy
spec:
  selector:
    matchLabels:
      k8s-app: kube-proxy
  template:
    metadata:
      labels:
        k8s-app: kube-proxy
    spec:
      hostNetwork: true
      priorityClassName: system-node-critical
      tolerations:
      - operator: Exists
      containers:
      - name: kube-proxy
        image: registry.k8s.io/kube-proxy:${K8S_VERSION}
        securityContext:
          privileged: true
---
apiVersion: networking.k8s.io/v1
kind: IngressClass
metadata:
  name: nginx
  annotations:
    ingressclass.kubernetes.io/is-default-class: "true"
spec:
  controller: k8s.io/ingress-nginx
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: ingress-nginx-controller
  namespace: ingress-nginx
  labels:
    app.kubernetes.io/name: ingress-nginx
    app.kubernetes.io/component: controller
spec:
  replicas: 1
  selector:
    matchLabels:
      app.kubernetes.io/name: ingress-nginx
      app.kubernetes.io/component: controller
  template:
    metadata:
      labels:
        app.kubernetes.io/name: ingress-nginx
        app.kubernetes.io/component: controller
    spec:
      containers:
      - name: controller
        image: registry.k8s.io/ingress-nginx/controller:v1.11.2
        ports:
        - containerPort: 80
          name: http
        - containerPort: 443
          name: https
---
apiVersion: v1
kind: Service
metadata:
  name: ingress-nginx-controller
  namespace: ingress-nginx
spec:
  type: NodePort
  clusterIP: 10.96.120.50
  selector:
    app.kubernetes.io/name: ingress-nginx
    app.kubernetes.io/component: controller
  ports:
  - name: http
    port: 80
    targetPort: 80
    nodePort: 30080
  - name: https
    port: 443
    targetPort: 443
    nodePort: 30443
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: cluster-admin
  labels:
    kubernetes.io/bootstrapping: rbac-defaults
rules:
- apiGroups: ["*"]
  resources: ["*"]
  verbs: ["*"]
- nonResourceURLs: ["*"]
  verbs: ["*"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: admin
  labels:
    kubernetes.io/bootstrapping: rbac-defaults
rules:
- apiGroups: ["", "apps", "batch", "networking.k8s.io", "rbac.authorization.k8s.io", "policy", "autoscaling"]
  resources: ["*"]
  verbs: ["create", "delete", "deletecollection", "get", "list", "patch", "update", "watch"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: edit
  labels:
    kubernetes.io/bootstrapping: rbac-defaults
rules:
- apiGroups: ["", "apps", "batch", "networking.k8s.io", "policy", "autoscaling"]
  resources: ["pods", "pods/exec", "pods/log", "services", "configmaps", "secrets", "deployments", "replicasets", "statefulsets", "daemonsets", "jobs", "cronjobs", "ingresses", "networkpolicies", "persistentvolumeclaims", "serviceaccounts"]
  verbs: ["create", "delete", "deletecollection", "get", "list", "patch", "update", "watch"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: view
  labels:
    kubernetes.io/bootstrapping: rbac-defaults
rules:
- apiGroups: ["", "apps", "batch", "networking.k8s.io", "policy", "autoscaling"]
  resources: ["pods", "pods/log", "services", "configmaps", "deployments", "replicasets", "statefulsets", "daemonsets", "jobs", "cronjobs", "ingresses", "networkpolicies", "persistentvolumeclaims", "serviceaccounts", "endpoints", "namespaces"]
  verbs: ["get", "list", "watch"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: cluster-admin
  labels:
    kubernetes.io/bootstrapping: rbac-defaults
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: cluster-admin
subjects:
- apiGroup: rbac.authorization.k8s.io
  kind: Group
  name: system:masters
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: kubeadm:cluster-admins
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: cluster-admin
subjects:
- apiGroup: rbac.authorization.k8s.io
  kind: Group
  name: kubeadm:cluster-admins
`;

export interface BaseNode {
  vfs: Vfs;
  resources: string[];
  kubeletConfig: Record<string, unknown>;
  apparmorLoaded: Record<string, "enforce" | "complain">;
}

/** Resolves `{{sha512:/path}}` / `{{sha256:/path}}` / `{{sha512text:...}}` templates against the VFS. */
export function renderTemplates(content: string, vfs: Vfs): string {
  return content
    .replace(/\{\{(sha256|sha512):([^}]+)\}\}/g, (_m, algo: string, path: string) => {
      const target = path.trim();
      const data = vfs.isFile(target) ? vfs.read(target) : binaryContent(target);
      return algo === "sha256" ? sha256(data) : sha512(data);
    })
    .replace(/\{\{binary:([^}]+)\}\}/g, (_m, label: string) => binaryContent(label.trim()))
    .replace(/\{\{cert:([^}]+)\}\}/g, (_m, spec: string) => {
      // {{cert:CN=foo;days=365;key=foo;issuer=CN=kubernetes;san=a,b}}
      const opts = Object.fromEntries(spec.split(";").map((kv) => {
        const i = kv.indexOf("=");
        return [kv.slice(0, i).trim(), kv.slice(i + 1).trim()];
      }));
      return makeCert({
        subject: `/CN=${opts.CN}${opts.O ? `/O=${opts.O}` : ""}`,
        issuer: opts.issuer ? `/${opts.issuer}` : undefined,
        days: Number(opts.days ?? 365),
        keyId: opts.key ?? opts.CN,
        sans: opts.san ? opts.san.split(",") : undefined,
        notBeforeOffsetDays: opts.offset ? Number(opts.offset) : undefined,
      }).trimEnd();
    })
    .replace(/\{\{key:([^}]+)\}\}/g, (_m, keyId: string) => makeKey(keyId.trim()).trimEnd());
}

/** Profiles the distribution loads at boot (their sources live outside /etc/apparmor.d in the simulator). */
export const BASE_APPARMOR_PROFILES: Record<string, "enforce" | "complain"> = {
  "/usr/bin/man": "enforce",
  "/usr/sbin/chronyd": "enforce",
  "/usr/sbin/tcpdump": "enforce",
  "cri-containerd.apparmor.d": "enforce",
  lsb_release: "enforce",
  nvidia_modprobe: "enforce",
};

export function buildBaseNode(setup: LabSetup = {}): BaseNode {
  const vfs = new Vfs(undefined, () => Date.UTC(2026, 0, 15, 9, 0, 0));
  const dirs: [string, string?, string?][] = [
    ["/root", "700"],
    ["/home/candidate", "755", "candidate:candidate"],
    ["/tmp", "777"],
    ["/opt"],
    ["/opt/course"],
    ["/etc/ssl/certs"],
    ["/etc/ca-certificates"],
    ["/usr/share/ca-certificates"],
    ["/usr/local/share/ca-certificates"],
    ["/etc/kubernetes/manifests", "700"],
    ["/etc/kubernetes/pki/etcd"],
    ["/etc/apparmor.d/tunables"],
    ["/etc/apparmor.d/abstractions"],
    ["/etc/falco/rules.d"],
    ["/var/lib/etcd", "700"],
    ["/var/lib/kubelet/seccomp/profiles"],
    ["/var/log/pods"],
    ["/var/log/containers"],
    ["/var/log/falco"],
    ["/etc/systemd/system/kubelet.service.d"],
    ["/etc/default"],
    ["/usr/local/bin"],
    ["/usr/bin"],
    ["/usr/sbin"],
    ["/etc/containerd"],
  ];
  for (const [d, mode, owner] of dirs) vfs.mkdirp(d, mode ?? "755", owner ?? "root:root");

  // PKI
  const caSubject = "/CN=kubernetes";
  const pki: [string, string, string][] = [
    ["ca", "/CN=kubernetes", caSubject],
    ["apiserver", "/CN=kube-apiserver", caSubject],
    ["apiserver-kubelet-client", "/O=kubeadm:cluster-admins/CN=kube-apiserver-kubelet-client", caSubject],
    ["apiserver-etcd-client", "/CN=kube-apiserver-etcd-client", "/CN=etcd-ca"],
    ["front-proxy-ca", "/CN=front-proxy-ca", "/CN=front-proxy-ca"],
    ["front-proxy-client", "/CN=front-proxy-client", "/CN=front-proxy-ca"],
  ];
  for (const [name, subject, issuer] of pki) {
    const isCA = name.endsWith("ca");
    vfs.put(
      `/etc/kubernetes/pki/${name}.crt`,
      makeCert({ subject, issuer, days: isCA ? 3650 : 365, keyId: name, isCA, sans: name === "apiserver" ? ["DNS:controlplane", "DNS:kubernetes", "DNS:kubernetes.default", "DNS:kubernetes.default.svc", "DNS:kubernetes.default.svc.cluster.local", "IP Address:10.96.0.1", `IP Address:${NODE_IP}`] : undefined }),
      "644",
    );
    vfs.put(`/etc/kubernetes/pki/${name}.key`, makeKey(name), "600");
  }
  for (const name of ["ca", "server", "peer", "healthcheck-client"]) {
    vfs.put(`/etc/kubernetes/pki/etcd/${name}.crt`, makeCert({ subject: name === "ca" ? "/CN=etcd-ca" : `/CN=${name === "healthcheck-client" ? "kube-etcd-healthcheck-client" : "controlplane"}`, issuer: "/CN=etcd-ca", days: name === "ca" ? 3650 : 365, keyId: `etcd-${name}`, isCA: name === "ca" }), "644");
    vfs.put(`/etc/kubernetes/pki/etcd/${name}.key`, makeKey(`etcd-${name}`), "600");
  }
  vfs.put("/etc/kubernetes/pki/sa.key", makeKey("sa"), "600");
  vfs.put("/etc/kubernetes/pki/sa.pub", "-----BEGIN PUBLIC KEY-----\n" + toBase64("sa-public-key").padEnd(64, "A") + "\n-----END PUBLIC KEY-----\n", "644");

  // kubeconfigs
  vfs.put("/etc/kubernetes/admin.conf", kubeconfig("kubernetes-admin", "admin", "/O=kubeadm:cluster-admins/CN=kubernetes-admin"), "600");
  vfs.put("/etc/kubernetes/super-admin.conf", kubeconfig("kubernetes-super-admin", "super-admin", "/O=system:masters/CN=kubernetes-super-admin"), "600");
  vfs.put("/etc/kubernetes/controller-manager.conf", kubeconfig("system:kube-controller-manager", "kcm", "/CN=system:kube-controller-manager"), "600");
  vfs.put("/etc/kubernetes/scheduler.conf", kubeconfig("system:kube-scheduler", "sched", "/CN=system:kube-scheduler"), "600");
  vfs.put("/etc/kubernetes/kubelet.conf", kubeconfig("system:node:controlplane", "kubelet", "/O=system:nodes/CN=system:node:controlplane"), "600");
  vfs.put("/root/.kube/config", vfs.read("/etc/kubernetes/admin.conf"), "600");

  // Control plane static pods
  for (const c of COMPONENTS) {
    const flags = applyFlagPatch(DEFAULT_FLAGS[c].map(([k, v]) => [k, v] as [string, string]), setup.controlPlaneFlags?.[c as ControlPlaneComponent]);
    vfs.put(MANIFEST_PATH[c], renderStaticPod(c, flags), "600");
  }

  // Kubelet
  const kubeletConfig = deepMerge(DEFAULT_KUBELET_CONFIG, setup.kubeletConfig ?? {});
  vfs.put("/var/lib/kubelet/config.yaml", toYaml(kubeletConfig), "644");
  vfs.put("/var/lib/kubelet/kubeadm-flags.env", 'KUBELET_KUBEADM_ARGS="--container-runtime-endpoint=unix:///var/run/containerd/containerd.sock --pod-infra-container-image=registry.k8s.io/pause:3.10"\n', "644");
  vfs.put("/etc/systemd/system/kubelet.service.d/10-kubeadm.conf", KUBEADM_DROPIN, "644");
  vfs.put("/etc/default/kubelet", "KUBELET_EXTRA_ARGS=\n", "644");
  vfs.put("/var/lib/kubelet/seccomp/profiles/audit.json", SECCOMP_AUDIT);
  vfs.put("/var/lib/kubelet/seccomp/profiles/violation.json", SECCOMP_VIOLATION);
  vfs.put("/var/lib/kubelet/seccomp/profiles/fine-grained.json", SECCOMP_FINE);
  vfs.put("/etc/containerd/config.toml", CONTAINERD_CONFIG);

  // Falco & AppArmor
  vfs.put("/etc/falco/falco.yaml", FALCO_YAML);
  vfs.put("/etc/falco/falco_rules.yaml", FALCO_RULES);
  vfs.put("/etc/falco/falco_rules.local.yaml", FALCO_LOCAL);
  vfs.put("/etc/apparmor.d/tunables/global", APPARMOR_TUNABLES);
  vfs.put("/etc/apparmor.d/abstractions/base", APPARMOR_BASE);
  vfs.put("/etc/apparmor.d/k8s-apparmor-example-deny-write", APPARMOR_NGINX);

  // Binaries
  for (const [path, label] of Object.entries(BINARIES)) vfs.put(path, binaryContent(label), "755");

  // Misc host files
  vfs.put("/etc/hostname", `${setup.hostname ?? "controlplane"}\n`);
  vfs.put("/etc/hosts", `127.0.0.1 localhost\n${NODE_IP} controlplane\n${WORKER_IP} node01\n`);
  vfs.put("/etc/os-release", 'PRETTY_NAME="Ubuntu 22.04.4 LTS"\nNAME="Ubuntu"\nVERSION_ID="22.04"\nVERSION="22.04.4 LTS (Jammy Jellyfish)"\nID=ubuntu\n');
  seedHostFiles(vfs, binaryContent);
  vfs.put("/var/lib/etcd/member/snap/db", "etcd-bbolt-database\n", "600");
  vfs.put("/var/log/syslog", "");
  vfs.put("/root/.bashrc", "alias k=kubectl\nexport do=\"--dry-run=client -o yaml\"\nsource <(kubectl completion bash)\ncomplete -o default -F __start_kubectl k\n");

  // Lab overlay
  for (const path of setup.removeFiles ?? []) if (vfs.exists(path)) vfs.remove(path, true);
  for (const f of setup.files ?? []) {
    const content = renderTemplates(f.content, vfs);
    if (f.path.endsWith("/")) vfs.mkdirp(f.path, f.mode ?? "755", f.owner ?? "root:root");
    else vfs.put(f.path, content, f.mode ?? "644", f.owner ?? "root:root");
  }

  for (const c of setup.chmod ?? []) {
    if (!vfs.exists(c.path)) vfs.mkdirp(c.path);
    if (c.mode) vfs.chmod(c.path, c.mode);
    if (c.owner) vfs.chown(c.path, c.owner);
  }

  const apparmorLoaded: Record<string, "enforce" | "complain"> = { ...BASE_APPARMOR_PROFILES };
  for (const p of setup.apparmorLoaded ?? []) {
    const file = vfs.walk("/etc/apparmor.d").find((f) => vfs.isFile(f) && new RegExp(`^\\s*(profile\\s+)?${p.replace(/[.*+?^${}()|[\]\\/]/g, "\\$&")}\\s.*flags=\\([^)]*complain`, "m").test(vfs.read(f)));
    apparmorLoaded[p] = file ? "complain" : "enforce";
  }

  return { vfs, resources: [BASE_RESOURCES, ...(setup.resources ?? [])], kubeletConfig, apparmorLoaded };
}
