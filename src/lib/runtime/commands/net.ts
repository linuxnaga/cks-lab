/** curl / wget / nc from the node or from inside a pod (kubectl exec). */
import type { MockRuntime } from "../runtime";
import type { CmdResult } from "../shell";
import { resolveKind, type K8sObject } from "../k8s";
import { authorizationDenies, mtlsRejects } from "../mesh";
import { canResolveDns, evaluateConnectivity, podListens, resolveTarget } from "../network";
import { decodePem, formatSubject } from "../crypto";
import { fromBase64 } from "../crypto";
import { parseArgs } from "./util";
import { NODE_IP } from "../control-plane";
import { GATEWAY_IP, routeThroughGateway } from "../gateway";

type Spec = Record<string, unknown>;

const METADATA: Record<string, string> = {
  "/": "1.0\n2009-04-04\nlatest\n",
  "/latest": "dynamic\nmeta-data\nuser-data\n",
  "/latest/meta-data": "ami-id\nhostname\ninstance-id\ninstance-type\nlocal-ipv4\niam/\n",
  "/latest/meta-data/": "ami-id\nhostname\ninstance-id\ninstance-type\nlocal-ipv4\niam/\n",
  "/latest/meta-data/hostname": "ip-172-30-1-2.eu-west-1.compute.internal",
  "/latest/meta-data/instance-id": "i-0b22a22eec53b9321",
  "/latest/meta-data/local-ipv4": NODE_IP,
  "/latest/meta-data/iam/security-credentials/": "cks-node-role",
  "/latest/meta-data/iam/security-credentials/cks-node-role": JSON.stringify({ Code: "Success", Type: "AWS-HMAC", AccessKeyId: "ASIAEXAMPLEKEY7DEMO", SecretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", Token: "IQoJb3JpZ2luX2VjEXAMPLETOKEN", Expiration: "2026-01-15T15:00:00Z" }, null, 2),
  "/computeMetadata/v1/instance/service-accounts/default/token": JSON.stringify({ access_token: "ya29.c.EXAMPLE-TOKEN", expires_in: 3599, token_type: "Bearer" }),
};

function httpBody(pod: K8sObject | undefined, path: string): string {
  if (!pod) return "";
  const custom = pod.metadata.annotations?.["cks.lab/http-response"];
  if (custom) return custom.endsWith("\n") ? custom : custom + "\n";
  const image = String((((pod.spec as Spec).containers as Spec[])?.[0]?.image) ?? "");
  if (/nginx/.test(image)) {
    return `<!DOCTYPE html>\n<html>\n<head>\n<title>Welcome to nginx!</title>\n</head>\n<body>\n<h1>Welcome to nginx!</h1>\n<p>If you see this page, the nginx web server is successfully installed and\nworking. Further configuration is required.</p>\n</body>\n</html>\n`;
  }
  if (/httpd|apache/.test(image)) return "<html><body><h1>It works!</h1></body></html>\n";
  if (/dashboard/.test(image)) return '<!doctype html><html lang="en"><head><title>Kubernetes Dashboard</title></head><body><kd-root></kd-root></body></html>\n';
  return `${pod.metadata.name} says hello from ${path}\n`;
}

export interface Source {
  pod?: K8sObject; // undefined = the controlplane host
}

interface ParsedUrl {
  scheme: string;
  host: string;
  port: number;
  path: string;
}

function parseUrl(raw: string): ParsedUrl | null {
  const m = raw.match(/^(?:(https?):\/\/)?([^/:?#]+)(?::(\d+))?([^?#]*)?/);
  if (!m) return null;
  const scheme = m[1] ?? "http";
  return { scheme, host: m[2], port: m[3] ? Number(m[3]) : scheme === "https" ? 443 : 80, path: m[4] || "/" };
}

type Probe =
  | { ok: true; body: string; status: number; headers?: string; tlsSubject?: string; tlsIssuer?: string; selfSigned?: boolean; ip: string }
  | { ok: false; kind: "dns" | "timeout" | "refused" | "reset"; ip?: string; message?: string };

function ingressProbe(rt: MockRuntime, url: ParsedUrl): Probe | null {
  const ings = rt.cluster.list("Ingress", null);
  for (const ing of ings) {
    const spec = ing.spec as Spec;
    const rules = (spec.rules as Spec[]) ?? [];
    const rule = rules.find((r) => r.host === url.host);
    if (!rule) continue;
    const tls = ((spec.tls as Spec[]) ?? []).find((t) => ((t.hosts as string[]) ?? []).includes(url.host));
    const ns = ing.metadata.namespace!;
    const paths = ((rule.http as Spec | undefined)?.paths as Spec[]) ?? [];
    const match = paths
      .filter((p) => (p.pathType === "Exact" ? url.path === p.path : url.path.startsWith(String(p.path ?? "/"))))
      .sort((a, b) => String(b.path).length - String(a.path).length)[0];
    const sslRedirect = ing.metadata.annotations?.["nginx.ingress.kubernetes.io/ssl-redirect"] !== "false";
    if (url.scheme === "http" && tls && sslRedirect) {
      return { ok: true, status: 308, body: `<html>\n<head><title>308 Permanent Redirect</title></head>\n<body>\n<center><h1>308 Permanent Redirect</h1></center>\n<hr><center>nginx</center>\n</body>\n</html>\n`, headers: `HTTP/1.1 308 Permanent Redirect\nLocation: https://${url.host}${url.path}\n`, ip: NODE_IP };
    }
    let subject = "/O=Acme Co/CN=Kubernetes Ingress Controller Fake Certificate";
    let issuer = subject;
    if (url.scheme === "https" && tls?.secretName) {
      const sec = rt.cluster.get("Secret", String(tls.secretName), ns) as (K8sObject & { data?: Record<string, string> }) | undefined;
      const crt = sec?.data?.["tls.crt"];
      if (crt) {
        try {
          const meta = decodePem(fromBase64(crt));
          if (meta?.kind === "cert") {
            subject = meta.subject;
            issuer = meta.issuer;
          }
        } catch {
          /* fall back to fake cert */
        }
      }
    }
    const svc = ((match?.backend as Spec | undefined)?.service ?? (!match ? (spec.defaultBackend as Spec | undefined)?.service : undefined)) as Spec | undefined;
    if (!svc) return { ok: true, status: 404, body: "<html><head><title>404 Not Found</title></head><body><center><h1>404 Not Found</h1></center><hr><center>nginx</center></body></html>\n", ip: NODE_IP, tlsSubject: subject, tlsIssuer: issuer, selfSigned: subject === issuer };
    const portRef = (svc.port ?? {}) as Spec;
    const named = portRef.name !== undefined ? ((((rt.cluster.get("Service", String(svc.name), ns)?.spec as Spec | undefined)?.ports as Spec[] | undefined) ?? []).find((p) => p.name === portRef.name)) : undefined;
    const port = Number(named?.port ?? portRef.number ?? 80);
    const target = resolveTarget(rt.cluster, String(svc.name), port, ns);
    if (!target.endpoints.length) return { ok: true, status: 503, body: "<html><head><title>503 Service Temporarily Unavailable</title></head><body><center><h1>503 Service Temporarily Unavailable</h1></center><hr><center>nginx</center></body></html>\n", ip: NODE_IP, tlsSubject: subject, tlsIssuer: issuer, selfSigned: subject === issuer };
    return { ok: true, status: 200, body: httpBody(target.endpoints[0].pod, url.path), ip: NODE_IP, tlsSubject: subject, tlsIssuer: issuer, selfSigned: subject === issuer };
  }
  return null;
}

function tlsOf(rt: MockRuntime, ref: { name: string; namespace: string } | undefined): { tlsSubject?: string; tlsIssuer?: string; selfSigned?: boolean } {
  if (!ref) return {};
  const sec = rt.cluster.get("Secret", ref.name, ref.namespace) as (K8sObject & { data?: Record<string, string> }) | undefined;
  const crt = sec?.data?.["tls.crt"];
  if (!crt) return {};
  try {
    const meta = decodePem(fromBase64(crt));
    if (meta?.kind === "cert") return { tlsSubject: meta.subject, tlsIssuer: meta.issuer, selfSigned: meta.subject === meta.issuer };
  } catch {
    /* unreadable certificate */
  }
  return {};
}

/** A request to the Gateway API data plane: the Gateway address, or a listener/route hostname. */
function gatewayProbe(rt: MockRuntime, url: ParsedUrl, headers: Record<string, string>, method: string, resolved?: string): Probe | null {
  if (!rt.cluster.list("Gateway", null).length) return null;
  const viaAddress = url.host === GATEWAY_IP || resolved === GATEWAY_IP;
  const host = (headers.host ?? url.host).split(":")[0];
  const m = routeThroughGateway(rt.cluster, { host, port: url.port, path: url.path, scheme: url.scheme, headers, method, viaAddress });
  const page0 = `<html>\n<head><title>404 Not Found</title></head>\n<body>\n<center><h1>404 Not Found</h1></center>\n<hr><center>nginx</center>\n</body>\n</html>\n`;
  if (!m) return viaAddress ? { ok: true, status: 404, body: page0, headers: "HTTP/1.1 404 Not Found\n", ip: GATEWAY_IP } : null;
  const tls = url.scheme === "https" ? tlsOf(rt, m.certificate) : {};
  const page = (code: number, text: string) => `<html>\r\n<head><title>${code} ${text}</title></head>\r\n<body>\r\n<center><h1>${code} ${text}</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n`.replace(/\r\n/g, "\n");
  if (m.headers) return { ok: true, status: m.status, body: page(m.status, m.status === 301 ? "Moved Permanently" : "Found"), headers: m.headers, ip: GATEWAY_IP, ...tls };
  if (!m.service) return { ok: true, status: m.status, body: m.status === 404 ? page(404, "Not Found") : page(500, "Internal Server Error"), headers: `HTTP/1.1 ${m.status} ${m.status === 404 ? "Not Found" : "Internal Server Error"}\n`, ip: GATEWAY_IP, ...tls };
  const target = resolveTarget(rt.cluster, m.service.name, m.service.port, m.service.namespace);
  const ep = target.endpoints.find((e) => e.pod && podListens(e.pod, target.port));
  if (!ep) return { ok: true, status: 503, body: page(503, "Service Temporarily Unavailable"), headers: "HTTP/1.1 503 Service Temporarily Unavailable\n", ip: GATEWAY_IP, ...tls };
  return { ok: true, status: 200, body: httpBody(ep.pod, m.path), headers: `HTTP/1.1 200 OK\nServer: nginx\nX-Backend: ${m.service.name}\n`, ip: GATEWAY_IP, ...tls };
}

function resolveTargetRt(rt: MockRuntime, host: string, port: number, ns: string) {
  return resolveTarget(rt.cluster, host, port, ns);
}

export function probe(rt: MockRuntime, src: Source, url: ParsedUrl, protocol = "TCP", method = "GET", headers: Record<string, string> = {}, resolved?: string): Probe {
  const fromNs = src.pod?.metadata.namespace ?? "default";
  if (url.scheme !== "tcp") {
    const gw = gatewayProbe(rt, url, headers, method, resolved);
    if (gw) return gw;
  }
  if (!src.pod) {
    const ing = ingressProbe(rt, url);
    if (ing) return ing;
  }
  const target = resolveTargetRt(rt, url.host, url.port, fromNs);
  if (src.pod && target.needsDns && !canResolveDns(rt.cluster, src.pod)) return { ok: false, kind: "dns" };
  if (!src.pod && target.needsDns && target.service === undefined && !target.endpoints.length) return { ok: false, kind: "dns" };
  if (target.error && !target.endpoints.length) {
    if (target.error.startsWith("Could not resolve")) return { ok: false, kind: "dns" };
    return { ok: false, kind: "refused", ip: String((target.service?.spec as Spec | undefined)?.clusterIP ?? url.host) };
  }
  const ep = target.endpoints[0];
  if (src.pod) {
    const res = evaluateConnectivity(rt.cluster, src.pod, ep, target.port, protocol);
    if (!res.allowed) return { ok: false, kind: "timeout", ip: ep.ip, message: res.reason };
  }
  if (ep.kind === "external") {
    if (ep.ip === "169.254.169.254") {
      const body = METADATA[url.path] ?? METADATA[url.path.replace(/\/$/, "")];
      return body !== undefined ? { ok: true, status: 200, body: body.endsWith("\n") ? body : body + "\n", ip: ep.ip } : { ok: true, status: 404, body: "404 - Not Found\n", ip: ep.ip };
    }
    if (ep.ip === NODE_IP && target.port === 6443) return apiServerResponse(rt, url.path, ep.ip);
    return { ok: true, status: 200, body: `<!doctype html><html><head><title>${url.host}</title></head><body>${url.host}</body></html>\n`, ip: ep.ip };
  }
  if (ep.pod && !podListens(ep.pod, target.port)) return { ok: false, kind: "refused", ip: ep.ip };
  if (ep.pod && mtlsRejects(rt.cluster, src.pod, ep.pod, target.port)) return { ok: false, kind: "reset", ip: ep.ip, message: "plaintext rejected by STRICT mTLS" };
  if (ep.pod && url.scheme !== "tcp" && authorizationDenies(rt.cluster, src.pod, ep.pod, { method, path: url.path.split("?")[0] || "/", port: target.port })) {
    return { ok: true, status: 403, body: "RBAC: access denied", headers: "HTTP/1.1 403 Forbidden\ncontent-length: 19\ncontent-type: text/plain\nserver: istio-envoy\n", ip: ep.ip };
  }
  return { ok: true, status: 200, body: httpBody(ep.pod, url.path), ip: ep.ip };
}

/** Response of the API server to an unauthenticated (anonymous) HTTPS request. */
function apiServerResponse(rt: MockRuntime, path: string, ip: string): Probe {
  const flags = rt.apiServerFlags();
  const status = (code: number, reason: string, message: string) => JSON.stringify({ kind: "Status", apiVersion: "v1", metadata: {}, status: "Failure", message, reason, code }, null, 2) + "\n";
  if (flags.get("anonymous-auth") === "false") return { ok: true, status: 401, body: status(401, "Unauthorized", "Unauthorized"), ip };
  const p = path || "/";
  if (["/healthz", "/livez", "/readyz", "/version"].includes(p)) {
    return { ok: true, status: 200, body: p === "/version" ? JSON.stringify({ major: "1", minor: "31", gitVersion: rt.apiServerVersion(), platform: "linux/amd64" }, null, 2) + "\n" : "ok\n", ip };
  }
  const modes = (flags.get("authorization-mode") ?? "AlwaysAllow").split(",");
  const allowAll = modes.includes("AlwaysAllow");
  const resource = p.match(/^\/api\/v1\/(?:namespaces\/([^/]+)\/)?([a-z]+)(?:\/([^/?]+))?/);
  if (resource) {
    const [, ns, plural, name] = resource;
    const res = rt.authorize("system:anonymous", name ? "get" : "list", plural, ns, name);
    if (!res.allowed) return { ok: true, status: 403, body: status(403, "Forbidden", `${plural}${name ? ` "${name}"` : ""} is forbidden: User "system:anonymous" cannot ${name ? "get" : "list"} resource "${plural}" in API group ""${ns ? ` in the namespace "${ns}"` : " at the cluster scope"}`), ip };
    const items = rt.cluster.list(resolveKind(plural)?.kind ?? "", ns ?? null).filter((o) => !name || o.metadata.name === name);
    return { ok: true, status: 200, body: JSON.stringify(name ? items[0] ?? {} : { kind: "List", apiVersion: "v1", items: items.map((o) => ({ metadata: { name: o.metadata.name, namespace: o.metadata.namespace } })) }, null, 2) + "\n", ip };
  }
  if (allowAll) return { ok: true, status: 200, body: JSON.stringify({ paths: ["/api", "/api/v1", "/apis", "/healthz", "/livez", "/metrics", "/readyz", "/version"] }, null, 2) + "\n", ip };
  return { ok: true, status: 403, body: status(403, "Forbidden", `forbidden: User "system:anonymous" cannot get path "${p}"`), ip };
}

export function curl(rt: MockRuntime, argv: string[], src: Source): CmdResult {
  const a = parseArgs(argv.slice(1), { bool: ["s", "k", "v", "I", "i", "L", "f", "S", "insecure", "silent", "verbose", "head", "include", "fail"], string: ["m", "max-time", "connect-timeout", "o", "H", "X", "d", "resolve", "cacert", "cert", "key", "w", "u"] });
  const raw = a.positional[0];
  if (!raw) return { stderr: "curl: try 'curl --help' or 'curl --manual' for more information\n", code: 2 };
  const url = parseUrl(raw);
  if (!url) return { stderr: `curl: (3) URL rejected: Malformed input to a URL function\n`, code: 3 };
  const timeout = Number(a.flags.m ?? a.flags["max-time"] ?? a.flags["connect-timeout"] ?? 0);
  const method = String(a.flags.X ?? (a.flags.d !== undefined ? "POST" : a.flags.I || a.flags.head ? "HEAD" : "GET")).toUpperCase();
  const headers: Record<string, string> = {};
  argv.forEach((x, i) => {
    const v = x === "-H" || x === "--header" ? argv[i + 1] : x.startsWith("--header=") ? x.slice(9) : undefined;
    const m = v?.match(/^([^:]+):\s*(.*)$/);
    if (m) headers[m[1].trim().toLowerCase()] = m[2].trim();
  });
  const resolveFlag = typeof a.flags.resolve === "string" ? a.flags.resolve.split(":") : [];
  const resolved = resolveFlag.length >= 3 && resolveFlag[0] === url.host ? resolveFlag.slice(2).join(":") : undefined;
  const res = probe(rt, src, url, "TCP", method, headers, resolved);
  const silent = !!(a.flags.s || a.flags.silent) && !a.flags.S;
  if (!res.ok) {
    if (res.kind === "dns") return { stderr: silent ? "" : `curl: (6) Could not resolve host: ${url.host}\n`, code: 6 };
    if (res.kind === "refused") return { stderr: silent ? "" : `curl: (7) Failed to connect to ${url.host} port ${url.port} after 2 ms: Couldn't connect to server\n`, code: 7 };
    if (res.kind === "reset") return { stderr: silent ? "" : "curl: (56) Recv failure: Connection reset by peer\n", code: 56 };
    const ms = timeout ? timeout * 1000 + 1 : 130_001;
    return { stderr: silent ? "" : `curl: (28) Failed to connect to ${url.host} port ${url.port} after ${ms} ms: ${timeout ? "Timeout was reached" : "Connection timed out"}\n`, code: 28 };
  }
  let out = "";
  if (a.flags.v || a.flags.verbose) {
    out += `*   Trying ${res.ip}:${url.port}...\n* Connected to ${url.host} (${res.ip}) port ${url.port}\n`;
    if (url.scheme === "https" && res.tlsSubject) out += `* SSL connection using TLSv1.3 / TLS_AES_256_GCM_SHA384\n* Server certificate:\n*  subject: ${formatSubject(res.tlsSubject)}\n*  issuer: ${formatSubject(res.tlsIssuer ?? res.tlsSubject)}\n`;
  }
  if (url.scheme === "https" && res.selfSigned && !(a.flags.k || a.flags.insecure) && !a.flags.cacert) {
    return { stdout: out, stderr: "curl: (60) SSL certificate problem: self-signed certificate\nMore details here: https://curl.se/docs/sslcerts.html\n", code: 60 };
  }
  if (a.flags.I || a.flags.head) return { stdout: out + (res.headers ?? `HTTP/1.1 ${res.status} ${res.status === 200 ? "OK" : ""}\nServer: nginx\n`) + "\n", code: 0 };
  if (a.flags.i || a.flags.include) out += (res.headers ?? `HTTP/1.1 ${res.status} OK\n`) + "\n";
  if (typeof a.flags.w === "string" && a.flags.w.includes("http_code")) return { stdout: (a.flags.o === "/dev/null" ? "" : res.body) + String(res.status) + (a.flags.w.includes("\\n") ? "\n" : ""), code: 0 };
  if ((a.flags.f || a.flags.fail) && res.status >= 400) return { stderr: `curl: (22) The requested URL returned error: ${res.status}\n`, code: 22 };
  if (typeof a.flags.o === "string" && a.flags.o !== "/dev/null" && !src.pod) {
    rt.vfs.write(a.flags.o.startsWith("/") ? a.flags.o : `${rt.state.cwd}/${a.flags.o}`, res.body);
    return { stdout: out, code: 0 };
  }
  return { stdout: out + (a.flags.o === "/dev/null" ? "" : res.body), code: 0 };
}

export function wget(rt: MockRuntime, argv: string[], src: Source): CmdResult {
  const args = argv.slice(1).map((x) => (x === "-qO-" ? "-q" : x)).flatMap((x) => (x === "-O-" ? ["-O", "-"] : [x]));
  const a = parseArgs(args, { bool: ["q", "spider", "S", "no-check-certificate"], string: ["O", "T", "timeout", "t"] });
  const raw = a.positional[0];
  if (!raw) return { stderr: "BusyBox v1.36.1 multi-call binary.\n\nUsage: wget [-cqS] [--spider] [-O FILE] [-T SEC] URL...\n", code: 1 };
  const url = parseUrl(raw);
  if (!url) return { stderr: `wget: bad address '${raw}'\n`, code: 1 };
  const res = probe(rt, src, url);
  if (!res.ok) {
    if (res.kind === "dns") return { stderr: `wget: bad address '${url.host}${url.port !== 80 && url.port !== 443 ? ":" + url.port : ""}'\n`, code: 1 };
    if (res.kind === "reset") return { stderr: `Connecting to ${url.host}${url.port !== 80 ? ":" + url.port : ""} (${res.ip ?? url.host}:${url.port})\nwget: error getting response: Connection reset by peer\n`, code: 1 };
    if (res.kind === "refused") return { stderr: `Connecting to ${url.host}${url.port !== 80 ? ":" + url.port : ""} (${res.ip ?? url.host}:${url.port})\nwget: can't connect to remote host (${res.ip ?? url.host}): Connection refused\n`, code: 1 };
    return { stderr: `Connecting to ${url.host}${url.port !== 80 ? ":" + url.port : ""} (${res.ip ?? url.host}:${url.port})\nwget: download timed out\n`, code: 1 };
  }
  const header = a.flags.q ? "" : `Connecting to ${url.host} (${res.ip}:${url.port})\n`;
  if (res.status >= 400) return { stderr: `${header}wget: server returned error: HTTP/1.1 ${res.status} ${res.status === 403 ? "Forbidden" : res.status === 404 ? "Not Found" : res.status === 401 ? "Unauthorized" : "Error"}\n`, code: 1 };
  if (a.flags.spider) return { stderr: header + (a.flags.q ? "" : "remote file exists\n"), code: 0 };
  if (a.flags.O === "-" || a.flags.q) return { stdout: res.body, stderr: header, code: 0 };
  if (!src.pod) rt.vfs.write(`${rt.state.cwd}/index.html`, res.body);
  return { stderr: header + "saving to 'index.html'\nindex.html           100% |********************************|   615  0:00:00 ETA\n'index.html' saved\n", code: 0 };
}

export function nc(rt: MockRuntime, argv: string[], src: Source): CmdResult {
  const a = parseArgs(argv.slice(1), { bool: ["z", "v", "u", "n"], string: ["w"] });
  const [host, portStr] = a.positional;
  if (!host || !portStr) return { stderr: "usage: nc [-46CDdFhklNnrStUuvZz] [-w timeout] [destination] [port]\n", code: 1 };
  const port = Number(portStr);
  const res = probe(rt, src, { scheme: "tcp", host, port, path: "/" }, a.flags.u ? "UDP" : "TCP");
  if (res.ok || res.kind === "reset") return { stderr: a.flags.v ? `${host} (${res.ok ? res.ip : res.ip ?? host}:${port}) open\n` : "", code: 0 };
  if (res.kind === "dns") return { stderr: `nc: bad address '${host}'\n`, code: 1 };
  if (res.kind === "refused") return { stderr: a.flags.v ? `nc: ${host} (${res.ip}:${port}): Connection refused\n` : "", code: 1 };
  return { stderr: a.flags.v || a.flags.w ? `nc: ${host} (${res.ip}:${port}): Operation timed out\n` : "", code: 1 };
}
