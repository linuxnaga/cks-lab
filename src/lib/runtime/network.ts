/**
 * NetworkPolicy evaluation following the Kubernetes semantics:
 *  - A pod is isolated for ingress/egress if any policy selects it with that policyType.
 *  - Traffic is allowed if any selecting policy has a rule whose peers AND ports match.
 *  - Both the egress side of the source and the ingress side of the destination must allow it.
 */
import type { Cluster } from "./cluster";
import { type K8sObject, cidrContains, matchesSelector, type LabelSelector, ipToInt } from "./k8s";

type Spec = Record<string, unknown>;

export interface Endpoint {
  kind: "pod" | "external";
  ip: string;
  pod?: K8sObject;
}

export interface ConnectivityResult {
  allowed: boolean;
  reason: string;
}

function policyTypes(np: K8sObject): string[] {
  const spec = np.spec as Spec;
  const types = spec.policyTypes as string[] | undefined;
  if (types && types.length) return types;
  const t = ["Ingress"];
  if (spec.egress) t.push("Egress");
  return t;
}

function selecting(cluster: Cluster, pod: K8sObject, direction: "Ingress" | "Egress"): K8sObject[] {
  return cluster
    .list("NetworkPolicy", pod.metadata.namespace)
    .filter((np) => policyTypes(np).includes(direction) && matchesSelector(pod.metadata.labels, (np.spec as Spec).podSelector as LabelSelector));
}

function peerMatches(cluster: Cluster, peer: Spec, policyNs: string, other: Endpoint): boolean {
  if (peer.ipBlock) {
    const ib = peer.ipBlock as { cidr: string; except?: string[] };
    if (!cidrContains(ib.cidr, other.ip)) return false;
    return !(ib.except ?? []).some((ex) => cidrContains(ex, other.ip));
  }
  if (other.kind !== "pod" || !other.pod) return false;
  const podSel = peer.podSelector as LabelSelector | undefined;
  const nsSel = peer.namespaceSelector as LabelSelector | undefined;
  const otherNs = other.pod.metadata.namespace!;
  if (nsSel === undefined && podSel === undefined) return true;
  if (nsSel !== undefined) {
    if (!matchesSelector(cluster.namespaceLabels(otherNs), nsSel)) return false;
  } else if (otherNs !== policyNs) {
    return false;
  }
  if (podSel !== undefined && !matchesSelector(other.pod.metadata.labels, podSel)) return false;
  return true;
}

function namedPort(pod: K8sObject | undefined, name: string): number | undefined {
  if (!pod) return undefined;
  for (const c of ((pod.spec as Spec).containers as Spec[]) ?? []) {
    for (const p of (c.ports as Spec[]) ?? []) if (p.name === name) return Number(p.containerPort);
  }
  return undefined;
}

function portMatches(ports: Spec[] | undefined, port: number, protocol: string, dstPod: K8sObject | undefined): boolean {
  if (!ports || ports.length === 0) return true;
  return ports.some((p) => {
    const proto = (p.protocol as string | undefined) ?? "TCP";
    if (proto !== protocol) return false;
    if (p.port === undefined) return true;
    let start: number | undefined;
    if (typeof p.port === "number" || /^\d+$/.test(String(p.port))) start = Number(p.port);
    else start = namedPort(dstPod, String(p.port));
    if (start === undefined) return false;
    const end = p.endPort !== undefined ? Number(p.endPort) : start;
    return port >= start && port <= end;
  });
}

function allowedBy(cluster: Cluster, policies: K8sObject[], direction: "Ingress" | "Egress", other: Endpoint, port: number, protocol: string, dstPod: K8sObject | undefined): K8sObject | undefined {
  for (const np of policies) {
    const spec = np.spec as Spec;
    const rules = (direction === "Ingress" ? spec.ingress : spec.egress) as Spec[] | undefined;
    for (const rule of rules ?? []) {
      const peers = (direction === "Ingress" ? rule.from : rule.to) as Spec[] | undefined;
      const peerOk = !peers || peers.length === 0 || peers.some((peer) => peerMatches(cluster, peer, np.metadata.namespace!, other));
      if (peerOk && portMatches(rule.ports as Spec[] | undefined, port, protocol, dstPod)) return np;
    }
  }
  return undefined;
}

export function evaluateConnectivity(cluster: Cluster, src: K8sObject, dst: Endpoint, port: number, protocol = "TCP"): ConnectivityResult {
  const srcEp: Endpoint = { kind: "pod", ip: String(((src as Spec).status as Spec | undefined)?.podIP ?? ""), pod: src };
  const hostNet = (p: K8sObject) => Boolean((p.spec as Spec).hostNetwork);
  if (!hostNet(src)) {
    const egress = selecting(cluster, src, "Egress");
    if (egress.length) {
      const ok = allowedBy(cluster, egress, "Egress", dst, port, protocol, dst.pod);
      if (!ok) return { allowed: false, reason: `egress from ${src.metadata.namespace}/${src.metadata.name} denied by NetworkPolicy ${egress.map((e) => e.metadata.name).join(", ")}` };
    }
  }
  if (dst.kind === "pod" && dst.pod && !hostNet(dst.pod)) {
    const ingress = selecting(cluster, dst.pod, "Ingress");
    if (ingress.length) {
      const ok = allowedBy(cluster, ingress, "Ingress", srcEp, port, protocol, dst.pod);
      if (!ok) return { allowed: false, reason: `ingress to ${dst.pod.metadata.namespace}/${dst.pod.metadata.name} denied by NetworkPolicy ${ingress.map((e) => e.metadata.name).join(", ")}` };
    }
  }
  return { allowed: true, reason: "allowed" };
}

/** Whether a pod can resolve cluster DNS (egress to kube-dns on UDP 53). */
export function canResolveDns(cluster: Cluster, src: K8sObject): boolean {
  const policy = (src.spec as Spec).dnsPolicy;
  // "None" without a cluster nameserver, and "Default" (the node's resolv.conf), can't resolve cluster names.
  if (policy === "None") return ((((src.spec as Spec).dnsConfig as Spec | undefined)?.nameservers as string[] | undefined) ?? []).includes("10.96.0.10");
  if (policy === "Default" && !(src.spec as Spec).hostNetwork) return false;
  const dnsPods = cluster.podsMatching("kube-system", { "k8s-app": "kube-dns" });
  return dnsPods.some((dns) => evaluateConnectivity(cluster, src, { kind: "pod", ip: String(((dns as Spec).status as Spec).podIP), pod: dns }, 53, "UDP").allowed);
}

export interface ResolvedTarget {
  endpoints: Endpoint[];
  /** Port to test against the endpoints after Service targetPort translation. */
  port: number;
  needsDns: boolean;
  display: string;
  service?: K8sObject;
  error?: string;
}

export const EXTERNAL_HOSTS: Record<string, string> = {
  "metadata.google.internal": "169.254.169.254",
  "example.com": "93.184.215.14",
  "www.example.com": "93.184.215.14",
  "google.com": "142.250.74.46",
  "www.google.com": "142.250.74.46",
  "github.com": "140.82.121.4",
  "registry-1.docker.io": "54.236.113.205",
};

/**
 * Resolves a host (pod IP, service DNS name, cluster IP, external name) from the
 * point of view of a pod in `fromNs`.
 */
export function resolveTarget(cluster: Cluster, host: string, port: number, fromNs: string): ResolvedTarget {
  const pods = cluster.list("Pod", null);
  const nodePort = nodePortTarget(cluster, host, port);
  if (nodePort) return nodePort;
  if (ipToInt(host) !== null) {
    const pod = pods.find((p) => ((p as Spec).status as Spec | undefined)?.podIP === host && !(p.spec as Spec).hostNetwork);
    if (pod) return { endpoints: [{ kind: "pod", ip: host, pod }], port, needsDns: false, display: host };
    const svc = cluster.list("Service", null).find((s) => (s.spec as Spec).clusterIP === host);
    if (svc) return serviceTarget(cluster, svc, port, false, host);
    return { endpoints: [{ kind: "external", ip: host }], port, needsDns: false, display: host };
  }
  const parts = host.replace(/\.$/, "").split(".");
  const answer = dnsLookup(cluster, host, fromNs);
  const answeredSvc = answer && !answer.cname ? cluster.list("Service", null).find((s) => `${s.metadata.name}.${s.metadata.namespace}.svc.cluster.local` === answer.name) : undefined;
  if (answer?.cname) {
    const ip = answer.addresses[0];
    return ip ? { endpoints: [{ kind: "external", ip }], port, needsDns: true, display: host } : { endpoints: [], port, needsDns: true, display: host, error: `Could not resolve host: ${host}` };
  }
  if (answer && !answeredSvc && answer.name.endsWith(".svc.cluster.local")) {
    // A pod behind a headless Service, addressed by hostname.
    const pod = pods.find((p) => podIpOf(p) === answer.addresses[0]);
    if (pod) return { endpoints: [{ kind: "pod", ip: answer.addresses[0], pod }], port, needsDns: true, display: host };
  }
  if (answeredSvc && (answeredSvc.spec as Spec).clusterIP === "None") {
    // Headless: the name resolves straight to pod IPs and clients connect on the port they asked for.
    const backs = answer!.addresses.map((ip) => pods.find((p) => podIpOf(p) === ip)).filter((p): p is K8sObject => !!p);
    if (!backs.length) return { endpoints: [], port, needsDns: true, display: host, service: answeredSvc, error: `Could not resolve host: ${host}` };
    return { endpoints: backs.map((pod) => ({ kind: "pod" as const, ip: podIpOf(pod)!, pod })), port, needsDns: true, display: host, service: answeredSvc };
  }
  // <svc>.<ns>.svc.cluster.local | <svc>.<ns>.svc | <svc>.<ns> | <svc>
  if (parts.length === 1 || (parts.length >= 2 && cluster.get("Namespace", parts[1]) && (parts.length === 2 || parts[2] === "svc"))) {
    const ns = parts.length === 1 ? fromNs : parts[1];
    const svc = cluster.get("Service", parts[0], ns);
    if (svc) return serviceTarget(cluster, svc, port, true, host);
    // pod DNS: 10-244-1-5.ns.pod
    if (parts.length >= 3 && parts[2] === "pod") {
      const ip = parts[0].replace(/-/g, ".");
      return { ...resolveTarget(cluster, ip, port, fromNs), needsDns: true, display: host };
    }
    if (parts.length <= 2 || parts[2] === "svc") return { endpoints: [], port, needsDns: true, display: host, error: `Could not resolve host: ${host}` };
  }
  const ext = EXTERNAL_HOSTS[host];
  if (ext) return { endpoints: [{ kind: "external", ip: ext }], port, needsDns: true, display: host };
  return { endpoints: [], port, needsDns: true, display: host, error: `Could not resolve host: ${host}` };
}

export interface DnsAnswer {
  /** Fully qualified name that answered. */
  name: string;
  addresses: string[];
  /** ExternalName services answer with a CNAME. */
  cname?: string;
}

function podIpOf(p: K8sObject): string | undefined {
  return (((p as Spec).status as Spec | undefined)?.podIP as string | undefined) ?? undefined;
}

/** Pods that a headless Service publishes under `<hostname>.<service>`. */
function subdomainPod(cluster: Cluster, hostname: string, svc: K8sObject): K8sObject | undefined {
  return cluster.list("Pod", svc.metadata.namespace!).find((p) => {
    const spec = p.spec as Spec;
    return (spec.hostname ?? p.metadata.name) === hostname && spec.subdomain === svc.metadata.name;
  });
}

/** What CoreDNS answers for `host` when asked from a pod in `fromNs` (search path `<ns>.svc.cluster.local`). */
export function dnsLookup(cluster: Cluster, host: string, fromNs: string): DnsAnswer | undefined {
  const name = host.replace(/\.$/, "").replace(/\.cluster\.local$/, "");
  const parts = name.split(".");
  if (parts[parts.length - 1] === "svc") parts.pop();
  const nsOk = (n: string | undefined) => !!n && !!cluster.get("Namespace", n);
  const svcAnswer = (svc: K8sObject): DnsAnswer => {
    const spec = svc.spec as Spec;
    const fqdn = `${svc.metadata.name}.${svc.metadata.namespace}.svc.cluster.local`;
    if (spec.type === "ExternalName") {
      const target = String(spec.externalName ?? "");
      const ext = EXTERNAL_HOSTS[target];
      return { name: fqdn, cname: target, addresses: ext ? [ext] : [] };
    }
    if (spec.clusterIP === "None") {
      const selector = spec.selector as Record<string, string> | undefined;
      const backs = selector ? cluster.podsMatching(svc.metadata.namespace!, { matchLabels: selector }).filter(isReady) : [];
      return { name: fqdn, addresses: backs.map(podIpOf).filter((x): x is string => !!x) };
    }
    return { name: fqdn, addresses: [String(spec.clusterIP)] };
  };
  // <svc> | <svc>.<ns>
  if (parts.length === 1 || (parts.length === 2 && nsOk(parts[1]))) {
    const svc = cluster.get("Service", parts[0], parts[1] ?? fromNs);
    if (svc) return svcAnswer(svc);
  }
  // <pod-hostname>.<headless-svc>[.<ns>]
  if (parts.length === 2 || (parts.length === 3 && nsOk(parts[2]))) {
    const ns = parts[2] ?? fromNs;
    const svc = cluster.get("Service", parts[1], ns);
    if (svc && (svc.spec as Spec).clusterIP === "None") {
      const pod = subdomainPod(cluster, parts[0], svc);
      const ip = pod && podIpOf(pod);
      if (ip) return { name: `${parts[0]}.${svc.metadata.name}.${ns}.svc.cluster.local`, addresses: [ip] };
    }
  }
  // <a-b-c-d>.<ns>.pod
  if (parts.length === 3 && parts[2] === "pod" && nsOk(parts[1])) return { name: `${name}.cluster.local`, addresses: [parts[0].replace(/-/g, ".")] };
  const ext = EXTERNAL_HOSTS[host.replace(/\.$/, "")];
  if (ext) return { name: host, addresses: [ext] };
  return undefined;
}

/** A node address (IP or hostname) and a port allocated to a NodePort/LoadBalancer Service. */
function nodePortTarget(cluster: Cluster, host: string, port: number): ResolvedTarget | undefined {
  const nodes = cluster.list("Node");
  const isNode = host === "localhost" || host === "127.0.0.1" || nodes.some((n) => n.metadata.name === host || (((n as Spec).status as Spec | undefined)?.addresses as Spec[] | undefined)?.some((a) => a.address === host));
  if (!isNode || port < 30000 || port > 32767) return undefined;
  for (const svc of cluster.list("Service", null)) {
    const spec = svc.spec as Spec;
    if (spec.type !== "NodePort" && spec.type !== "LoadBalancer") continue;
    const sp = ((spec.ports as Spec[]) ?? []).find((p) => Number(p.nodePort) === port);
    if (sp) return { ...serviceTarget(cluster, svc, Number(sp.port), false, host), display: host };
  }
  return { endpoints: [], port, needsDns: false, display: host, error: `Failed to connect to ${host} port ${port}: Connection refused` };
}

function isReady(p: K8sObject): boolean {
  const st = (p as Spec).status as Spec | undefined;
  if (st?.phase !== "Running") return false;
  const conds = st.conditions as Spec[] | undefined;
  // Pods without conditions (seeded fixtures) count as ready.
  return !conds || conds.some((c) => c.type === "Ready" && c.status === "True");
}

function serviceTarget(cluster: Cluster, svc: K8sObject, port: number, needsDns: boolean, display: string): ResolvedTarget {
  const spec = svc.spec as Spec;
  const ports = (spec.ports as Spec[]) ?? [];
  const sp = ports.find((p) => Number(p.port) === port);
  if (!sp) return { endpoints: [], port, needsDns, display, service: svc, error: `Failed to connect to ${display} port ${port}: Connection refused` };
  const selector = spec.selector as Record<string, string> | undefined;
  const backends = selector ? cluster.podsMatching(svc.metadata.namespace!, { matchLabels: selector }).filter(isReady) : [];
  let target = sp.targetPort ?? sp.port;
  let targetPort = Number(target);
  if (Number.isNaN(targetPort) && backends[0]) {
    target = namedPort(backends[0], String(target)) ?? port;
    targetPort = Number(target);
  }
  if (svc.metadata.name === "kubernetes" && svc.metadata.namespace === "default") {
    return { endpoints: [{ kind: "external", ip: "172.30.1.2" }], port: 6443, needsDns, display, service: svc };
  }
  if (!selector) {
    // No selector: endpoints are whatever EndpointSlices (or a legacy Endpoints object) the user published.
    const pods = cluster.list("Pod", null);
    const manual: Endpoint[] = [];
    let manualPort = targetPort;
    const add = (ip: string) => {
      const pod = pods.find((p) => podIpOf(p) === ip && !(p.spec as Spec).hostNetwork);
      manual.push(pod ? { kind: "pod", ip, pod } : { kind: "external", ip });
    };
    for (const es of cluster.list("EndpointSlice", svc.metadata.namespace!).filter((e) => e.metadata.labels?.["kubernetes.io/service-name"] === svc.metadata.name)) {
      const ports = ((es as Spec).ports as Spec[] | undefined) ?? [];
      const mp = ports.find((p) => (p.name ?? "") === (sp.name ?? "")) ?? (ports.length === 1 && !sp.name ? ports[0] : undefined);
      if (!mp) continue;
      manualPort = Number(mp.port);
      for (const e of ((es as Spec).endpoints as Spec[] | undefined) ?? []) if ((e.conditions as Spec | undefined)?.ready !== false) for (const ip of (e.addresses as string[] | undefined) ?? []) add(ip);
    }
    const ep = cluster.get("Endpoints", svc.metadata.name, svc.metadata.namespace);
    if (!manual.length && ep && ep.metadata.annotations?.["cks.lab/managed"] !== "true") {
      for (const sub of ((ep as Spec).subsets as Spec[] | undefined) ?? []) {
        const ports = (sub.ports as Spec[] | undefined) ?? [];
        const mp = ports.find((p) => (p.name ?? "") === (sp.name ?? "")) ?? (ports.length === 1 ? ports[0] : undefined);
        if (!mp) continue;
        manualPort = Number(mp.port);
        for (const a of (sub.addresses as Spec[] | undefined) ?? []) add(String(a.ip));
      }
    }
    if (manual.length) return { endpoints: manual, port: manualPort, needsDns, display, service: svc };
  }
  if (!backends.length) return { endpoints: [], port: targetPort, needsDns, display, service: svc, error: `Failed to connect to ${display} port ${port}: Connection refused` };
  return {
    endpoints: backends.map((pod) => ({ kind: "pod" as const, ip: String(((pod as Spec).status as Spec).podIP), pod })),
    port: targetPort,
    needsDns,
    display,
    service: svc,
  };
}

/** Whether a destination pod actually listens on a port (declared containerPort or well-known image port). */
export function podListens(pod: K8sObject, port: number): boolean {
  const containers = ((pod.spec as Spec).containers as Spec[]) ?? [];
  const declared = containers.flatMap((c) => ((c.ports as Spec[]) ?? []).map((p) => Number(p.containerPort)));
  if (declared.includes(port)) return true;
  const images = containers.map((c) => String(c.image ?? ""));
  const implicit: [RegExp, number[]][] = [
    [/nginx-unprivileged/, [8080]],
    [/(^|\/)(nginx|httpd|apache)(?!.*unprivileged)/, [80]],
    [/redis/, [6379]],
    [/postgres/, [5432]],
    [/mysql|mariadb/, [3306]],
    [/dashboard/, [8443, 9090]],
    [/coredns/, [53]],
  ];
  return images.some((img) => implicit.some(([re, ports]) => re.test(img) && ports.includes(port)));
}
