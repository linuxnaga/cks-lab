/** Tab completion for kubectl: subcommands, resource types, names, flags and files. */
import type { MockRuntime } from "../runtime";
import { allKinds, resolveKind } from "../k8s";

const SUBCOMMANDS = ["get", "describe", "apply", "create", "delete", "edit", "exec", "logs", "run", "expose", "label", "annotate", "patch", "replace", "auth", "scale", "set", "rollout", "explain", "version", "config", "cluster-info", "api-resources", "certificate", "top"];
const CREATE_SUBS = ["namespace", "secret", "serviceaccount", "configmap", "role", "clusterrole", "rolebinding", "clusterrolebinding", "deployment", "ingress", "service", "token"];
const FLAGS = ["--namespace", "--all-namespaces", "--output", "--selector", "--show-labels", "--dry-run=client", "--filename", "--image", "--labels", "--force", "--grace-period=0", "--overwrite", "--as", "--from-literal", "--from-file", "--cert", "--key", "--verb", "--resource", "--role", "--clusterrole", "--user", "--group", "--serviceaccount", "--port", "--replicas", "--rule", "--class", "--restart=Never", "-o", "-n", "-A", "-f", "-l"];

export function completeKubectl(rt: MockRuntime, words: string[], partial: string): string[] | null {
  if (partial.startsWith("-")) return FLAGS;
  const prev = words[words.length - 1];
  if (prev === "-n" || prev === "--namespace") return rt.cluster.list("Namespace").map((n) => n.metadata.name);
  if (prev === "-o" || prev === "--output") return ["yaml", "json", "wide", "name", "jsonpath="];
  if (prev === "-f" || prev === "--filename" || prev === "--cert" || prev === "--key" || prev === "--from-file") return null;
  const positional = words.filter((w, i) => !w.startsWith("-") && !["-n", "--namespace", "-o", "--output", "-l", "-f", "-c"].includes(words[i - 1] ?? ""));
  if (positional.length === 0) return SUBCOMMANDS;
  const sub = positional[0];
  const resourceTypes = allKinds().flatMap((k) => [k.plural, k.singular, ...k.short]);
  if (sub === "create" && positional.length === 1) return CREATE_SUBS;
  if (sub === "create" && positional[1] === "secret" && positional.length === 2) return ["generic", "tls", "docker-registry"];
  if (sub === "auth" && positional.length === 1) return ["can-i", "whoami"];
  if (sub === "rollout" && positional.length === 1) return ["restart", "status", "history"];
  if (sub === "config" && positional.length === 1) return ["view", "current-context", "get-contexts", "use-context"];
  if (["get", "describe", "delete", "edit", "label", "annotate", "patch", "explain", "scale"].includes(sub)) {
    if (positional.length === 1) {
      if (partial.includes("/")) {
        const [t] = partial.split("/");
        const info = resolveKind(t);
        if (!info) return [];
        return rt.cluster.list(info.kind, null).map((o) => `${t}/${o.metadata.name}`);
      }
      return resourceTypes;
    }
    const info = resolveKind(positional[1]);
    if (!info) return [];
    const nsIdx = words.findIndex((w) => w === "-n" || w === "--namespace");
    const ns = nsIdx >= 0 ? words[nsIdx + 1] : words.includes("-A") ? null : "default";
    const names = rt.cluster.list(info.kind, info.namespaced ? ns : null).map((o) => o.metadata.name);
    if (info.kind === "Pod" && (ns === "kube-system" || ns === null)) names.push(...rt.staticPods().map((p) => p.metadata.name));
    return names;
  }
  if (sub === "exec" || sub === "logs") {
    const nsIdx = words.findIndex((w) => w === "-n" || w === "--namespace");
    const ns = nsIdx >= 0 ? words[nsIdx + 1] : "default";
    return rt.cluster.list("Pod", ns).map((p) => p.metadata.name);
  }
  return null;
}
