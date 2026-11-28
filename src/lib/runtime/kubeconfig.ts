/** kubeconfig files: parsing, `kubectl config` mutations and the identity a context authenticates as. */
import YAML from "yaml";
import type { MockRuntime } from "./runtime";
import { decodePem, fromBase64 } from "./crypto";
import { toYaml } from "./k8s";

type Spec = Record<string, unknown>;

export interface Kubeconfig {
  apiVersion: string;
  kind: string;
  clusters: { name: string; cluster: Spec }[];
  contexts: { name: string; context: { cluster?: string; user?: string; namespace?: string } }[];
  "current-context": string;
  preferences?: Spec;
  users: { name: string; user: Spec }[];
}

export interface Identity {
  user: string;
  groups: string[];
  /** Cluster administrators skip the simulated authorizer entirely. */
  admin: boolean;
  namespace?: string;
}

export function kubeconfigPath(rt: MockRuntime, flag?: string): string {
  const p = flag || rt.state.env.KUBECONFIG || "/root/.kube/config";
  return p.split(":")[0];
}

export function loadKubeconfig(rt: MockRuntime, path: string): Kubeconfig {
  const empty: Kubeconfig = { apiVersion: "v1", kind: "Config", clusters: [], contexts: [], "current-context": "", preferences: {}, users: [] };
  if (!rt.vfs.isFile(path)) return empty;
  try {
    const doc = (YAML.parse(rt.vfs.read(path)) ?? {}) as Partial<Kubeconfig>;
    return { ...empty, ...doc, clusters: doc.clusters ?? [], contexts: doc.contexts ?? [], users: doc.users ?? [], "current-context": doc["current-context"] ?? "" };
  } catch {
    return empty;
  }
}

export function saveKubeconfig(rt: MockRuntime, path: string, cfg: Kubeconfig): void {
  rt.vfs.write(path, toYaml(cfg), { mode: rt.vfs.stat(path)?.mode ?? "600" });
}

function subjectParts(subject: string): { cn?: string; o: string[] } {
  const out: { cn?: string; o: string[] } = { o: [] };
  for (const part of subject.split("/").filter(Boolean)) {
    const [k, ...v] = part.split("=");
    if (k === "CN") out.cn = v.join("=");
    if (k === "O") out.o.push(v.join("="));
  }
  return out;
}

function readData(rt: MockRuntime, user: Spec, dataKey: string, fileKey: string): string | undefined {
  if (typeof user[dataKey] === "string") {
    try {
      return fromBase64(String(user[dataKey]));
    } catch {
      return undefined;
    }
  }
  const f = user[fileKey];
  if (typeof f === "string") return rt.vfs.isFile(f) ? rt.vfs.read(f) : undefined;
  return undefined;
}

const UNAUTHORIZED = "error: You must be logged in to the server (Unauthorized)";

/** Resolves who a kubectl invocation authenticates as. */
export function resolveIdentity(rt: MockRuntime, opts: { kubeconfig?: string; context?: string; user?: string }): Identity | { error: string } {
  const path = kubeconfigPath(rt, opts.kubeconfig);
  if (!rt.vfs.isFile(path)) {
    if (opts.kubeconfig) return { error: `error: stat ${path}: no such file or directory` };
    return { error: "The connection to the server localhost:8080 was refused - did you specify the right host or port?" };
  }
  const cfg = loadKubeconfig(rt, path);
  const ctxName = opts.context || cfg["current-context"];
  const context = cfg.contexts.find((c) => c.name === ctxName);
  if (!context && !opts.user) return { error: ctxName ? `error: context "${ctxName}" does not exist` : "error: current-context is not set" };
  const userName = opts.user || context?.context.user;
  const entry = cfg.users.find((u) => u.name === userName);
  if (!entry) return { error: UNAUTHORIZED.replace("(Unauthorized)", `(Unauthorized): user "${userName ?? ""}" not found in kubeconfig`) };
  const u = entry.user ?? {};
  const namespace = context?.context.namespace;
  if (typeof u.token === "string" || typeof u.tokenFile === "string") {
    const token = typeof u.token === "string" ? u.token : rt.vfs.isFile(String(u.tokenFile)) ? rt.vfs.read(String(u.tokenFile)).trim() : "";
    try {
      const payload = JSON.parse(fromBase64(token.split(".")[1].replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(token.split(".")[1].length / 4) * 4, "="))) as { sub?: string; exp?: number };
      const m = payload.sub?.match(/^system:serviceaccount:([^:]+):(.+)$/);
      if (!m || !rt.cluster.get("ServiceAccount", m[2], m[1])) return { error: UNAUTHORIZED };
      if (payload.exp && payload.exp * 1000 < rt.clock()) return { error: UNAUTHORIZED };
      return { user: payload.sub!, groups: [], admin: false, namespace };
    } catch {
      return { error: UNAUTHORIZED };
    }
  }
  const certPem = readData(rt, u, "client-certificate-data", "client-certificate");
  const keyPem = readData(rt, u, "client-key-data", "client-key");
  if (!certPem || !keyPem) return { error: UNAUTHORIZED };
  const cert = decodePem(certPem);
  const key = decodePem(keyPem);
  if (cert?.kind !== "cert") return { error: "error: tls: failed to find any PEM data in certificate input" };
  if (key?.kind !== "key") return { error: "error: tls: failed to find any PEM data in key input" };
  if (cert.keyId !== key.keyId) return { error: "error: tls: private key does not match public key" };
  const ca = rt.vfs.isFile("/etc/kubernetes/pki/ca.crt") ? decodePem(rt.vfs.read("/etc/kubernetes/pki/ca.crt")) : null;
  if (ca?.kind === "cert" && cert.issuer !== ca.subject) return { error: UNAUTHORIZED };
  const { cn, o } = subjectParts(cert.subject);
  if (!cn) return { error: UNAUTHORIZED };
  const admin = cn === "kubernetes-admin" || cn === "kubernetes-super-admin" || o.includes("system:masters");
  return { user: cn, groups: o, admin, namespace };
}
