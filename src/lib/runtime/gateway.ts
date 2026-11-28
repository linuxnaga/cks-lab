/**
 * Gateway API (gateway.networking.k8s.io/v1): GatewayClass, Gateway and HTTPRoute status,
 * and how a request from the node is routed through a Gateway listener to a backend Service.
 */
import type { Cluster } from "./cluster";
import { matchesSelector, type K8sObject, type LabelSelector } from "./k8s";

type Spec = Record<string, unknown>;

/** Controllers that run in the simulated cluster (a GatewayClass naming another stays unaccepted). */
export const GATEWAY_CONTROLLERS = ["gateway.nginx.org/nginx-gateway-controller", "gateway.envoyproxy.io/gatewayclass-controller", "projectcontour.io/gateway-controller"];

export const GATEWAY_IP = "172.30.1.240";

function cond(type: string, ok: boolean, reason: string, message: string, generation = 1): Spec {
  return { type, status: ok ? "True" : "False", reason, message, observedGeneration: generation, lastTransitionTime: "2026-01-15T10:00:00Z" };
}

function classAccepted(cluster: Cluster, name: string): boolean {
  const gc = cluster.get("GatewayClass", name);
  return !!gc && GATEWAY_CONTROLLERS.includes(String((gc.spec as Spec | undefined)?.controllerName ?? ""));
}

interface Listener {
  name: string;
  port: number;
  protocol: string;
  hostname?: string;
  allowedRoutes?: Spec;
  tls?: Spec;
}

function listeners(gw: K8sObject): Listener[] {
  return (((gw.spec as Spec | undefined)?.listeners as Spec[] | undefined) ?? []).map((l) => ({ name: String(l.name), port: Number(l.port), protocol: String(l.protocol ?? "HTTP"), hostname: l.hostname as string | undefined, allowedRoutes: l.allowedRoutes as Spec | undefined, tls: l.tls as Spec | undefined }));
}

function hostMatches(pattern: string | undefined, host: string): boolean {
  if (!pattern) return true;
  if (pattern.startsWith("*.")) return host.endsWith(pattern.slice(1)) && host.split(".").length > pattern.split(".").length - 1;
  return pattern === host;
}

/** Whether a listener accepts routes from the route's namespace. */
function namespaceAllowed(cluster: Cluster, gw: K8sObject, l: Listener, routeNs: string): boolean {
  const ns = ((l.allowedRoutes?.namespaces as Spec | undefined) ?? {}) as Spec;
  const from = String(ns.from ?? "Same");
  if (from === "All") return true;
  if (from === "Same") return routeNs === gw.metadata.namespace;
  if (from === "Selector") return matchesSelector(cluster.namespaceLabels(routeNs), ns.selector as LabelSelector | undefined);
  return false;
}

interface ParentRef {
  name: string;
  namespace?: string;
  sectionName?: string;
  port?: number;
}

function parentRefs(route: K8sObject): ParentRef[] {
  return (((route.spec as Spec | undefined)?.parentRefs as Spec[] | undefined) ?? []).map((p) => ({ name: String(p.name), namespace: p.namespace as string | undefined, sectionName: p.sectionName as string | undefined, port: p.port === undefined ? undefined : Number(p.port) }));
}

/** Listeners of the parent Gateway that this route attaches to. */
function attachedListeners(cluster: Cluster, route: K8sObject, ref: ParentRef): { gw?: K8sObject; listeners: Listener[]; reason?: string } {
  const gw = cluster.get("Gateway", ref.name, ref.namespace ?? route.metadata.namespace);
  if (!gw) return { listeners: [], reason: "NoMatchingParent" };
  const hosts = ((route.spec as Spec).hostnames as string[] | undefined) ?? [];
  const ls = listeners(gw).filter((l) => (!ref.sectionName || l.name === ref.sectionName) && (ref.port === undefined || l.port === ref.port) && (l.protocol === "HTTP" || l.protocol === "HTTPS"));
  if (!ls.length) return { gw, listeners: [], reason: "NoMatchingParent" };
  const allowed = ls.filter((l) => namespaceAllowed(cluster, gw, l, route.metadata.namespace!));
  if (!allowed.length) return { gw, listeners: [], reason: "NotAllowedByListeners" };
  const hostOk = allowed.filter((l) => !hosts.length || !l.hostname || hosts.some((h) => hostMatches(l.hostname, h) || hostMatches(h, l.hostname!)));
  if (!hostOk.length) return { gw, listeners: [], reason: "NoMatchingListenerHostname" };
  return { gw, listeners: hostOk };
}

function backendRefs(rule: Spec): Spec[] {
  return ((rule.backendRefs as Spec[] | undefined) ?? []);
}

/** Whether a backend in another namespace is allowed by a ReferenceGrant there. */
function referenceAllowed(cluster: Cluster, fromNs: string, toNs: string, kind: string): boolean {
  if (fromNs === toNs) return true;
  return cluster.list("ReferenceGrant", toNs).some((g) => {
    const sp = g.spec as Spec;
    const from = ((sp.from as Spec[] | undefined) ?? []).some((f) => f.kind === "HTTPRoute" && f.namespace === fromNs);
    const to = ((sp.to as Spec[] | undefined) ?? []).some((t) => (t.kind ?? "Service") === kind);
    return from && to;
  });
}

export function reconcileGateways(cluster: Cluster): void {
  for (const gc of cluster.list("GatewayClass")) {
    const ok = GATEWAY_CONTROLLERS.includes(String((gc.spec as Spec | undefined)?.controllerName ?? ""));
    (gc as Spec).status = { conditions: [ok ? cond("Accepted", true, "Accepted", "GatewayClass is accepted") : cond("Accepted", false, "Pending", "Waiting for controller")] };
  }
  for (const gw of cluster.list("Gateway", null)) {
    const cls = String((gw.spec as Spec | undefined)?.gatewayClassName ?? "");
    const ok = classAccepted(cluster, cls);
    const ls = listeners(gw);
    const routes = cluster.list("HTTPRoute", null);
    (gw as Spec).status = ok
      ? {
          addresses: [{ type: "IPAddress", value: GATEWAY_IP }],
          conditions: [cond("Accepted", true, "Accepted", "Gateway is accepted"), cond("Programmed", true, "Programmed", "Gateway is programmed")],
          listeners: ls.map((l) => {
            const certs = ((l.tls?.certificateRefs as Spec[] | undefined) ?? []);
            const missing = l.protocol === "HTTPS" && (!certs.length || certs.some((c) => !cluster.get("Secret", String(c.name), String(c.namespace ?? gw.metadata.namespace))));
            const attached = routes.filter((r) => parentRefs(r).some((p) => p.name === gw.metadata.name && (p.namespace ?? r.metadata.namespace) === gw.metadata.namespace && attachedListeners(cluster, r, p).listeners.some((x) => x.name === l.name))).length;
            return {
              name: l.name,
              attachedRoutes: attached,
              supportedKinds: [{ group: "gateway.networking.k8s.io", kind: "HTTPRoute" }],
              conditions: missing
                ? [cond("Accepted", true, "Accepted", "Listener is accepted"), cond("ResolvedRefs", false, "InvalidCertificateRef", "certificateRefs could not be resolved"), cond("Programmed", false, "Invalid", "Listener is invalid")]
                : [cond("Accepted", true, "Accepted", "Listener is accepted"), cond("ResolvedRefs", true, "ResolvedRefs", "All references are resolved"), cond("Programmed", true, "Programmed", "Listener is programmed")],
            };
          }),
        }
      : { conditions: [cond("Accepted", false, cluster.get("GatewayClass", cls) ? "Pending" : "NoResources", cluster.get("GatewayClass", cls) ? "Waiting for controller" : `GatewayClass "${cls}" not found`), cond("Programmed", false, "Pending", "Waiting for controller")] };
  }
  for (const route of cluster.list("HTTPRoute", null)) {
    const ns = route.metadata.namespace!;
    const rules = (((route.spec as Spec).rules as Spec[] | undefined) ?? []);
    const unresolved = rules.flatMap(backendRefs).find((b) => {
      const bns = String(b.namespace ?? ns);
      return !cluster.get("Service", String(b.name), bns) || !referenceAllowed(cluster, ns, bns, String(b.kind ?? "Service"));
    });
    const refused = unresolved && !referenceAllowed(cluster, ns, String(unresolved.namespace ?? ns), String(unresolved.kind ?? "Service"));
    (route as Spec).status = {
      parents: parentRefs(route).map((p) => {
        const att = attachedListeners(cluster, route, p);
        const accepted = !!att.gw && att.listeners.length > 0 && classAccepted(cluster, String((att.gw.spec as Spec).gatewayClassName ?? ""));
        return {
          parentRef: { group: "gateway.networking.k8s.io", kind: "Gateway", name: p.name, ...(p.namespace ? { namespace: p.namespace } : {}), ...(p.sectionName ? { sectionName: p.sectionName } : {}) },
          controllerName: att.gw ? String((cluster.get("GatewayClass", String((att.gw.spec as Spec).gatewayClassName ?? ""))?.spec as Spec | undefined)?.controllerName ?? "") : "",
          conditions: [
            accepted ? cond("Accepted", true, "Accepted", "The route is accepted") : cond("Accepted", false, att.reason ?? "NoMatchingParent", att.reason === "NotAllowedByListeners" ? "No listener allows routes from this namespace" : att.reason === "NoMatchingListenerHostname" ? "No listener hostname matches the route's hostnames" : "No matching parent Gateway or listener"),
            unresolved ? cond("ResolvedRefs", false, refused ? "RefNotPermitted" : "BackendNotFound", refused ? `Backend ref to Service ${unresolved.namespace}/${unresolved.name} not permitted by any ReferenceGrant` : `Service "${unresolved.name}" not found`) : cond("ResolvedRefs", true, "ResolvedRefs", "All references are resolved"),
          ],
        };
      }),
    };
  }
}

export interface GatewayMatch {
  status: number;
  /** Backend Service to forward to. */
  service?: { name: string; namespace: string; port: number };
  /** Path after URLRewrite. */
  path: string;
  headers?: string;
  /** TLS certificate Secret for HTTPS listeners. */
  certificate?: { name: string; namespace: string };
}

function pathMatches(m: Spec | undefined, path: string): { ok: boolean; len: number; exact: boolean } {
  const pm = (m?.path ?? { type: "PathPrefix", value: "/" }) as Spec;
  const type = String(pm.type ?? "PathPrefix");
  const value = String(pm.value ?? "/");
  if (type === "Exact") return { ok: path === value, len: value.length, exact: true };
  if (type === "RegularExpression") return { ok: new RegExp(`^${value}`).test(path), len: value.length, exact: false };
  const v = value.replace(/\/$/, "");
  return { ok: v === "" || path === v || path.startsWith(`${v}/`), len: value.length, exact: false };
}

function headersMatch(m: Spec | undefined, headers: Record<string, string>): boolean {
  return (((m?.headers as Spec[] | undefined) ?? [])).every((h) => {
    const got = headers[String(h.name).toLowerCase()];
    return String(h.type ?? "Exact") === "RegularExpression" ? got !== undefined && new RegExp(String(h.value)).test(got) : got === String(h.value);
  });
}

/** Routes a request that reached the Gateway address (or a listener hostname) on `port`. */
export function routeThroughGateway(cluster: Cluster, req: { host: string; port: number; path: string; scheme: string; headers: Record<string, string>; method: string; viaAddress: boolean }): GatewayMatch | undefined {
  const candidates: { route: K8sObject; gw: K8sObject; listener: Listener; rule: Spec; match?: Spec; score: [number, number, number] }[] = [];
  let listenerSeen = false;
  for (const gw of cluster.list("Gateway", null)) {
    if (!classAccepted(cluster, String((gw.spec as Spec | undefined)?.gatewayClassName ?? ""))) continue;
    for (const route of cluster.list("HTTPRoute", null)) {
      const hosts = ((route.spec as Spec).hostnames as string[] | undefined) ?? [];
      for (const ref of parentRefs(route)) {
        if (ref.name !== gw.metadata.name || (ref.namespace ?? route.metadata.namespace) !== gw.metadata.namespace) continue;
        const att = attachedListeners(cluster, route, ref);
        for (const l of att.listeners) {
          if (l.port !== req.port || (l.protocol === "HTTPS") !== (req.scheme === "https")) continue;
          if (!hostMatches(l.hostname, req.host)) continue;
          if (hosts.length && !hosts.some((h) => hostMatches(h, req.host))) continue;
          if (!hosts.length && !l.hostname && !req.viaAddress) continue;
          listenerSeen = true;
          for (const rule of (((route.spec as Spec).rules as Spec[] | undefined) ?? [{}])) {
            const matches = ((rule.matches as Spec[] | undefined) ?? [undefined as unknown as Spec]);
            for (const m of matches) {
              const p = pathMatches(m, req.path);
              if (!p.ok || !headersMatch(m, req.headers)) continue;
              if (m?.method && String(m.method) !== req.method) continue;
              candidates.push({ route, gw, listener: l, rule, match: m, score: [p.exact ? 1 : 0, p.len, ((m?.headers as unknown[] | undefined) ?? []).length] });
            }
          }
        }
      }
    }
  }
  if (!candidates.length) return listenerSeen ? { status: 404, path: req.path } : undefined;
  candidates.sort((a, b) => b.score[0] - a.score[0] || b.score[1] - a.score[1] || b.score[2] - a.score[2]);
  const best = candidates[0];
  const certRef = ((best.listener.tls?.certificateRefs as Spec[] | undefined) ?? [])[0];
  const certificate = certRef ? { name: String(certRef.name), namespace: String(certRef.namespace ?? best.gw.metadata.namespace) } : undefined;
  const filters = ((best.rule.filters as Spec[] | undefined) ?? []);
  const redirect = filters.find((f) => f.type === "RequestRedirect")?.requestRedirect as Spec | undefined;
  if (redirect) {
    const scheme = String(redirect.scheme ?? req.scheme);
    const host = String(redirect.hostname ?? req.host);
    const port = redirect.port ? `:${redirect.port}` : "";
    const code = Number(redirect.statusCode ?? 302);
    return { status: code, path: req.path, headers: `HTTP/1.1 ${code} ${code === 301 ? "Moved Permanently" : "Found"}\nLocation: ${scheme}://${host}${port}${req.path}\n`, certificate };
  }
  let path = req.path;
  const rewrite = filters.find((f) => f.type === "URLRewrite")?.urlRewrite as Spec | undefined;
  const rp = rewrite?.path as Spec | undefined;
  if (rp?.type === "ReplaceFullPath") path = String(rp.replaceFullPath ?? "/");
  if (rp?.type === "ReplacePrefixMatch") {
    const prefix = String(((best.match?.path as Spec | undefined)?.value) ?? "/").replace(/\/$/, "");
    path = `${String(rp.replacePrefixMatch ?? "/").replace(/\/$/, "")}${req.path.slice(prefix.length)}` || "/";
  }
  const backends = backendRefs(best.rule).filter((b) => Number(b.weight ?? 1) > 0);
  if (!backends.length) return { status: 500, path, certificate };
  // Weighted backends: the request goes to the heaviest one (ties: the first listed).
  const pick = [...backends].sort((a, b) => Number(b.weight ?? 1) - Number(a.weight ?? 1))[0];
  const ns = String(pick.namespace ?? best.route.metadata.namespace);
  if (!cluster.get("Service", String(pick.name), ns) || !referenceAllowed(cluster, best.route.metadata.namespace!, ns, String(pick.kind ?? "Service"))) return { status: 500, path, certificate };
  return { status: 200, service: { name: String(pick.name), namespace: ns, port: Number(pick.port ?? 80) }, path, certificate };
}
