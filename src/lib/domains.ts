import type { CertId, Domain, DomainId } from "./types";

/** The six CKS domains (Kubernetes v1.31 curriculum). */
export const CKS_DOMAINS: Domain[] = [
  {
    cert: "cks",
    id: 1,
    slug: "cluster-setup",
    name: "Cluster Setup",
    weight: 15,
    plannedLabs: 30,
    labRange: [1, 30],
    color: "#38bdf8",
    skills: [
      { id: "netpol", name: "Network Policies", description: "Default-deny, namespace isolation and egress control.", tags: ["networkpolicy"] },
      { id: "cis", name: "CIS Benchmark", description: "Audit and remediate with kube-bench.", tags: ["kube-bench", "cis"] },
      { id: "ingress-tls", name: "Ingress TLS", description: "Terminate TLS with certificates stored as Secrets.", tags: ["tls"] },
      { id: "metadata", name: "Metadata Protection", description: "Block access to cloud instance metadata endpoints.", tags: ["metadata"] },
      { id: "binaries", name: "Binary Verification", description: "Verify platform binaries against published checksums.", tags: ["binaries"] },
      { id: "dashboard", name: "GUI Hardening", description: "Restrict the Kubernetes Dashboard and exposed UIs.", tags: ["dashboard"] },
    ],
  },
  {
    cert: "cks",
    id: 2,
    slug: "cluster-hardening",
    name: "Cluster Hardening",
    weight: 15,
    plannedLabs: 30,
    labRange: [31, 60],
    color: "#a78bfa",
    skills: [
      { id: "rbac", name: "RBAC", description: "Least-privilege Roles and bindings.", tags: ["rbac"] },
      { id: "serviceaccounts", name: "ServiceAccounts", description: "Token automount and scoped identities.", tags: ["serviceaccount"] },
      { id: "apiserver", name: "API Server Flags", description: "Harden the kube-apiserver configuration.", tags: ["apiserver"] },
      { id: "audit", name: "Audit Logging", description: "Audit policies, stages and log backends.", tags: ["audit"] },
      { id: "etcd", name: "Etcd Encryption", description: "Encrypt Secrets at rest.", tags: ["etcd", "encryption"] },
      { id: "upgrade", name: "Upgrades", description: "Keep the cluster on supported versions.", tags: ["upgrade"] },
    ],
  },
  {
    cert: "cks",
    id: 3,
    slug: "system-hardening",
    name: "System Hardening",
    weight: 15,
    plannedLabs: 30,
    labRange: [61, 90],
    color: "#34d399",
    skills: [
      { id: "apparmor", name: "AppArmor", description: "Load and attach AppArmor profiles.", tags: ["apparmor"] },
      { id: "seccomp", name: "Seccomp", description: "Restrict syscalls with seccomp profiles.", tags: ["seccomp"] },
      { id: "sysctl", name: "Kernel Tuning", description: "Safe sysctls and kernel parameters.", tags: ["sysctl"] },
      { id: "footprint", name: "OS Footprint", description: "Remove packages, services and open ports.", tags: ["footprint"] },
      { id: "iam", name: "Host IAM", description: "Least privilege on the node.", tags: ["iam"] },
    ],
  },
  {
    cert: "cks",
    id: 4,
    slug: "microservice-vulnerabilities",
    name: "Minimize Microservice Vulnerabilities",
    weight: 20,
    plannedLabs: 40,
    labRange: [91, 130],
    color: "#fbbf24",
    skills: [
      { id: "pss", name: "Pod Security Standards", description: "Enforce baseline/restricted via namespace labels.", tags: ["pss"] },
      { id: "securitycontext", name: "SecurityContext", description: "Non-root, read-only rootfs, dropped capabilities.", tags: ["securitycontext"] },
      { id: "secrets", name: "Secrets", description: "Handle Secrets safely.", tags: ["secrets"] },
      { id: "sandbox", name: "Sandboxed Runtimes", description: "gVisor and Kata via RuntimeClass.", tags: ["runtimeclass", "gvisor"] },
      { id: "mtls", name: "mTLS", description: "Pod-to-pod encryption.", tags: ["mtls"] },
    ],
  },
  {
    cert: "cks",
    id: 5,
    slug: "supply-chain-security",
    name: "Supply Chain Security",
    weight: 20,
    plannedLabs: 40,
    labRange: [131, 170],
    color: "#f472b6",
    skills: [
      { id: "trivy", name: "Image Scanning", description: "Find CVEs with Trivy.", tags: ["trivy"] },
      { id: "imagepolicy", name: "ImagePolicyWebhook", description: "Admission control for images.", tags: ["imagepolicywebhook", "admission"] },
      { id: "signing", name: "Image Signing", description: "Sign and verify with cosign.", tags: ["cosign"] },
      { id: "static-analysis", name: "Static Analysis", description: "Kubesec and manifest linting.", tags: ["kubesec"] },
      { id: "sbom", name: "SBOMs", description: "Generate and inspect SBOMs.", tags: ["sbom"] },
    ],
  },
  {
    cert: "cks",
    id: 6,
    slug: "runtime-security",
    name: "Monitoring, Logging and Runtime Security",
    weight: 15,
    plannedLabs: 30,
    labRange: [171, 200],
    color: "#f87171",
    skills: [
      { id: "falco", name: "Falco Rules", description: "Detect threats with custom Falco rules.", tags: ["falco"] },
      { id: "immutability", name: "Immutability", description: "Immutable containers at runtime.", tags: ["immutability"] },
      { id: "forensics", name: "Forensics", description: "Investigate behaviour with logs and crictl.", tags: ["forensics", "crictl"] },
      { id: "audit-analysis", name: "Audit Analysis", description: "Trace actions in audit logs.", tags: ["audit-analysis"] },
    ],
  },
];


/** The five CKA domains (current curriculum, Kubernetes v1.31+). */
export const CKA_DOMAINS: Domain[] = [
  {
    cert: "cka",
    id: 1,
    slug: "cluster-architecture",
    name: "Cluster Architecture, Installation & Configuration",
    weight: 25,
    plannedLabs: 50,
    color: "#38bdf8",
    skills: [
      { id: "rbac", name: "RBAC", description: "Roles, bindings and ServiceAccounts for people and workloads.", tags: ["rbac", "serviceaccount"] },
      { id: "users", name: "Users & Certificates", description: "Onboard users with CSRs and kubeconfig contexts.", tags: ["csr", "kubeconfig"] },
      { id: "kubeadm", name: "kubeadm Lifecycle", description: "Install, join and upgrade clusters with kubeadm.", tags: ["kubeadm", "upgrade"] },
      { id: "etcd", name: "etcd Backup & Restore", description: "Snapshot and restore the cluster datastore.", tags: ["etcd", "backup"] },
      { id: "templating", name: "Kustomize & Helm", description: "Install and customise components with Kustomize and Helm.", tags: ["kustomize", "helm"] },
      { id: "extensions", name: "Extensions", description: "CRDs, operators and the CNI, CSI and CRI interfaces.", tags: ["crd", "operator", "cni"] },
    ],
  },
  {
    cert: "cka",
    id: 2,
    slug: "workloads-scheduling",
    name: "Workloads & Scheduling",
    weight: 15,
    plannedLabs: 30,
    color: "#a78bfa",
    skills: [
      { id: "deployments", name: "Deployments & Rollouts", description: "Rolling updates, rollbacks and update strategies.", tags: ["deployment", "rollout"] },
      { id: "config", name: "ConfigMaps & Secrets", description: "Configure applications from the API.", tags: ["configmap", "secret"] },
      { id: "scaling", name: "Autoscaling", description: "Scale workloads manually and with the HPA.", tags: ["scaling", "hpa"] },
      { id: "scheduling", name: "Scheduling", description: "Node selectors, affinity, taints and tolerations.", tags: ["scheduling", "taints", "affinity"] },
      { id: "resources", name: "Resource Management", description: "Requests, limits and node capacity.", tags: ["resources"] },
    ],
  },
  {
    cert: "cka",
    id: 3,
    slug: "services-networking",
    name: "Services & Networking",
    weight: 20,
    plannedLabs: 40,
    color: "#34d399",
    skills: [
      { id: "services", name: "Services", description: "ClusterIP, NodePort and endpoints.", tags: ["service"] },
      { id: "ingress", name: "Ingress & Gateway API", description: "Route HTTP traffic into the cluster.", tags: ["ingress", "gateway-api"] },
      { id: "netpol", name: "Network Policies", description: "Define and enforce pod-to-pod traffic rules.", tags: ["networkpolicy"] },
      { id: "dns", name: "CoreDNS", description: "Service and pod DNS records.", tags: ["dns", "coredns"] },
    ],
  },
  {
    cert: "cka",
    id: 4,
    slug: "storage",
    name: "Storage",
    weight: 10,
    plannedLabs: 20,
    color: "#fbbf24",
    skills: [
      { id: "pv", name: "Volumes & Claims", description: "PersistentVolumes, claims, access modes and reclaim policies.", tags: ["pv", "pvc"] },
      { id: "storageclass", name: "StorageClasses", description: "Dynamic provisioning and default classes.", tags: ["storageclass"] },
    ],
  },
  {
    cert: "cka",
    id: 5,
    slug: "troubleshooting",
    name: "Troubleshooting",
    weight: 30,
    plannedLabs: 60,
    color: "#f87171",
    skills: [
      { id: "control-plane", name: "Control Plane", description: "Repair broken control plane components.", tags: ["control-plane"] },
      { id: "nodes", name: "Nodes & Kubelet", description: "Bring NotReady nodes back.", tags: ["kubelet", "node"] },
      { id: "apps", name: "Application Failures", description: "CrashLoopBackOff, Pending and image errors.", tags: ["crashloop", "pending", "app-failure"] },
      { id: "networking", name: "Service Networking", description: "Endpoints, selectors and ports.", tags: ["service-troubleshooting"] },
      { id: "monitoring", name: "Monitoring & Logs", description: "Resource usage, events and container logs.", tags: ["metrics", "logs"] },
    ],
  },
];

/** The five CKAD domains (current curriculum, Kubernetes v1.31+). */
export const CKAD_DOMAINS: Domain[] = [
  {
    cert: "ckad",
    id: 1,
    slug: "application-design-build",
    name: "Application Design and Build",
    weight: 20,
    plannedLabs: 40,
    color: "#38bdf8",
    skills: [
      { id: "jobs", name: "Jobs & CronJobs", description: "Run-to-completion and scheduled workloads.", tags: ["job", "cronjob"] },
      { id: "multi-container", name: "Multi-container Pods", description: "Sidecars, init containers and adapters.", tags: ["sidecar", "init-container"] },
      { id: "volumes", name: "Volumes", description: "Ephemeral and persistent storage for apps.", tags: ["volumes", "pvc"] },
      { id: "images", name: "Container Images", description: "Build and modify images.", tags: ["image", "dockerfile"] },
    ],
  },
  {
    cert: "ckad",
    id: 2,
    slug: "application-deployment",
    name: "Application Deployment",
    weight: 20,
    plannedLabs: 40,
    color: "#a78bfa",
    skills: [
      { id: "rollouts", name: "Rolling Updates", description: "Update, pause and roll back Deployments.", tags: ["rollout"] },
      { id: "strategies", name: "Deployment Strategies", description: "Blue/green and canary releases.", tags: ["blue-green", "canary"] },
      { id: "packaging", name: "Kustomize & Helm", description: "Package and customise application manifests.", tags: ["kustomize", "helm"] },
    ],
  },
  {
    cert: "ckad",
    id: 3,
    slug: "observability-maintenance",
    name: "Application Observability and Maintenance",
    weight: 15,
    plannedLabs: 30,
    color: "#34d399",
    skills: [
      { id: "probes", name: "Probes & Health Checks", description: "Liveness, readiness and startup probes.", tags: ["probes"] },
      { id: "debugging", name: "Debugging", description: "Logs, events and failing containers.", tags: ["logs", "debugging"] },
      { id: "deprecations", name: "API Deprecations", description: "Migrate manifests off removed API versions.", tags: ["deprecation"] },
      { id: "monitoring", name: "Monitoring", description: "Resource usage with the metrics API.", tags: ["metrics"] },
    ],
  },
  {
    cert: "ckad",
    id: 4,
    slug: "environment-configuration-security",
    name: "Application Environment, Configuration and Security",
    weight: 25,
    plannedLabs: 50,
    color: "#fbbf24",
    skills: [
      { id: "configmaps", name: "ConfigMaps", description: "Inject configuration as env vars and files.", tags: ["configmap"] },
      { id: "secrets", name: "Secrets", description: "Supply credentials to applications.", tags: ["secret"] },
      { id: "securitycontext", name: "SecurityContext", description: "Users, groups, capabilities and privilege escalation.", tags: ["securitycontext"] },
      { id: "resources", name: "Requests, Limits & Quotas", description: "Fit workloads into namespace quotas.", tags: ["resources", "quota"] },
      { id: "identity", name: "ServiceAccounts & RBAC", description: "Workload identity and API permissions.", tags: ["serviceaccount", "rbac"] },
    ],
  },
  {
    cert: "ckad",
    id: 5,
    slug: "services-networking",
    name: "Services and Networking",
    weight: 20,
    plannedLabs: 40,
    color: "#f472b6",
    skills: [
      { id: "services", name: "Services", description: "Expose applications inside and outside the cluster.", tags: ["service"] },
      { id: "ingress", name: "Ingress", description: "HTTP routing by host and path.", tags: ["ingress"] },
      { id: "netpol", name: "Network Policies", description: "Control traffic to and from applications.", tags: ["networkpolicy"] },
    ],
  },
];

export const DOMAINS_BY_CERT: Record<CertId, Domain[]> = { cks: CKS_DOMAINS, cka: CKA_DOMAINS, ckad: CKAD_DOMAINS };

export function domainsFor(cert: CertId): Domain[] {
  return DOMAINS_BY_CERT[cert];
}

export function getDomain(cert: CertId, id: DomainId): Domain {
  const d = DOMAINS_BY_CERT[cert].find((x) => x.id === id);
  if (!d) throw new Error(`Unknown ${cert} domain ${id}`);
  return d;
}

export function plannedLabsFor(cert: CertId): number {
  return DOMAINS_BY_CERT[cert].reduce((n, d) => n + d.plannedLabs, 0);
}
