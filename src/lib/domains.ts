import type { Domain, DomainId } from "./types";

export const DOMAINS: Domain[] = [
  {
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

export function getDomain(id: DomainId): Domain {
  const d = DOMAINS.find((x) => x.id === id);
  if (!d) throw new Error(`Unknown domain ${id}`);
  return d;
}

export const TOTAL_PLANNED_LABS = DOMAINS.reduce((n, d) => n + d.plannedLabs, 0);
