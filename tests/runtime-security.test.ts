import { describe, expect, test } from "vitest";
import { MockRuntime } from "@/lib/runtime/runtime";
import { stripAnsi } from "@/lib/runtime/commands/util";

const clock = () => Date.UTC(2026, 0, 15, 10, 0, 0);
const run = (rt: MockRuntime, cmd: string) => stripAnsi(rt.exec(cmd).output);
const NS = "apiVersion: v1\nkind: Namespace\nmetadata:\n  name: shop";
const POD = (name: string, image = "nginx:1.27") => `apiVersion: v1\nkind: Pod\nmetadata:\n  name: ${name}\n  namespace: shop\nspec:\n  containers:\n  - name: app\n    image: ${image}\n`;

describe("Falco runtime events", () => {
  test("kubectl exec produces events that the running Falco reports", () => {
    const rt = MockRuntime.fromSetup({ resources: [NS, POD("web"), POD("cache", "redis:7.4-alpine")] }, clock);
    expect(run(rt, "journalctl -u falco")).not.toContain("shell was spawned");
    run(rt, "kubectl exec -it web -n shop -- bash");
    run(rt, "kubectl exec cache -n shop -- cat /etc/shadow");
    run(rt, "kubectl exec web -n shop -- sh -c 'echo pwned > /etc/motd'");
    const j = run(rt, "journalctl -u falco");
    expect(j).toContain("Notice A shell was spawned in a container with an attached terminal");
    expect(j).toMatch(/k8s_ns=shop k8s_pod=web/);
    expect(j).toContain("Warning Sensitive file opened for reading by non-trusted program (file=/etc/shadow process=cat");
    expect(j).toContain("Error File below /etc opened for writing (file=/etc/motd process=echo");
  });

  test("rule changes apply after a restart; exceptions, priority and JSON file output", () => {
    const rt = MockRuntime.fromSetup({ resources: [NS, POD("web"), POD("cache", "redis:7.4-alpine")] }, clock);
    run(rt, "kubectl exec cache -n shop -- cat /etc/shadow");
    run(rt, "kubectl exec web -n shop -- cat /etc/shadow");
    rt.vfs.write("/etc/falco/falco_rules.local.yaml", "- rule: Read sensitive file untrusted\n  exceptions:\n  - name: cache_reads\n    fields: [k8s.ns.name, k8s.pod.name]\n    values:\n    - [shop, cache]\n  override:\n    exceptions: append\n");
    expect(run(rt, "journalctl -u falco").match(/Sensitive file/g)?.length).toBe(2);
    run(rt, "systemctl restart falco");
    const j = run(rt, "journalctl -u falco");
    expect(j.match(/Sensitive file/g)?.length).toBe(1);
    expect(j).toContain("k8s_pod=web");
    rt.vfs.write("/etc/falco/falco.yaml", rt.vfs.read("/etc/falco/falco.yaml").replace("json_output: false", "json_output: true").replace("priority: debug", "priority: warning").replace("file_output:\n  enabled: false", "file_output:\n  enabled: true"));
    run(rt, "systemctl restart falco");
    run(rt, "kubectl exec -it web -n shop -- sh");
    const log = rt.vfs.read("/var/log/falco/events.log");
    expect(log).not.toContain("Terminal shell");
    const first = JSON.parse(log.trim().split("\n")[0]);
    expect(first.rule).toBe("Read sensitive file untrusted");
    expect(first.output_fields["k8s.pod.name"]).toBe("web");
    rt.vfs.write("/etc/falco/rules.d/bad.yaml", "- rule: Broken\n  desc: x\n  condition: spawned_process and not_a_macro\n  output: x\n  priority: WARNING\n");
    run(rt, "systemctl restart falco");
    expect(run(rt, "systemctl status falco")).toMatch(/failed|inactive/);
  });
});

describe("supply chain additions", () => {
  test("kube-linter reports default checks and honours config and annotations", () => {
    const rt = MockRuntime.fromSetup({}, clock);
    rt.vfs.put("/root/app.yaml", "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n  namespace: shop\nspec:\n  replicas: 2\n  selector:\n    matchLabels: {app: web}\n  template:\n    metadata:\n      labels: {app: web}\n    spec:\n      hostPID: true\n      containers:\n      - name: web\n        image: nginx\n        env:\n        - name: DB_PASSWORD\n          value: hunter2\n");
    const out = run(rt, "kube-linter lint /root/app.yaml");
    expect(out).toContain('/root/app.yaml: (object: shop/web apps/v1, Kind=Deployment) container "web" does not have a read-only root file system (check: no-read-only-root-fs');
    expect(out).toContain("object shares the host's process namespace (via hostPID=true).");
    expect(out).toContain('environment variable DB_PASSWORD in container "web" found');
    expect(out).toContain("object has 2 replicas but does not specify inter pod anti-affinity");
    expect(out).toMatch(/Error: found \d+ lint errors/);
    expect(rt.exec("kube-linter lint /root/app.yaml").code).toBe(1);
    rt.vfs.put("/root/.kube-linter.yaml", "checks:\n  doNotAutoAddDefaults: true\n  include: [host-pid, latest-tag]\n");
    const cfg = run(rt, "kube-linter lint --config /root/.kube-linter.yaml /root/app.yaml");
    expect(cfg).toContain("check: host-pid");
    expect(cfg).not.toContain("no-read-only-root-fs");
    rt.vfs.put("/root/ok.yaml", "apiVersion: v1\nkind: Pod\nmetadata:\n  name: ok\n  annotations:\n    ignore-check.kube-linter.io/latest-tag: \"pinned by CI\"\nspec:\n  containers:\n  - name: c\n    image: nginx\n");
    expect(run(rt, "kube-linter lint --config /root/.kube-linter.yaml /root/ok.yaml")).toContain("No lint errors found!");
  });

  test("trivy finds secrets baked into images", () => {
    const rt = MockRuntime.fromSetup({}, clock);
    const out = run(rt, "trivy image -q registry.corp.example.com/shop/frontend:1.3.9");
    expect(out).toContain("/usr/share/nginx/html/.env (secrets)");
    expect(out).toContain("CRITICAL: GitHub Personal Access Token (github-pat)");
    expect(run(rt, "trivy image -q --scanners secret registry.corp.example.com/tools/report:0.9.0")).toContain("Asymmetric Private Key");
    expect(run(rt, "trivy image -q --scanners secret registry.corp.example.com/shop/frontend:1.4.0")).not.toContain("secrets)");
    expect(rt.exec("trivy image -q --scanners secret --exit-code 1 registry.corp.example.com/shop/frontend:1.3.9").code).toBe(1);
  });

  test("cosign reads and creates keys in Kubernetes Secrets", () => {
    const rt = MockRuntime.fromSetup({ resources: ["apiVersion: v1\nkind: Namespace\nmetadata:\n  name: sigstore"] }, clock);
    expect(run(rt, "COSIGN_PASSWORD=pw cosign generate-key-pair k8s://sigstore/release-key")).toContain("Successfully created secret release-key in namespace sigstore");
    expect(rt.exec("cosign sign --key k8s://sigstore/release-key -y registry.corp.example.com/shop/api:3.2.1").code).toBe(0);
    expect(rt.exec("cosign verify --key k8s://sigstore/release-key registry.corp.example.com/shop/api:3.2.1").code).toBe(0);
    expect(run(rt, "cosign verify --key k8s://sigstore/missing registry.corp.example.com/shop/api:3.2.1")).toContain('secrets "missing" not found');
  });

  test("ValidatingAdmissionPolicy parameters from a namespaced ConfigMap", () => {
    const vap = "apiVersion: admissionregistration.k8s.io/v1\nkind: ValidatingAdmissionPolicy\nmetadata:\n  name: registries\nspec:\n  failurePolicy: Fail\n  paramKind:\n    apiVersion: v1\n    kind: ConfigMap\n  matchConstraints:\n    resourceRules:\n    - apiGroups: [\"\"]\n      apiVersions: [\"v1\"]\n      operations: [\"CREATE\"]\n      resources: [\"pods\"]\n  validations:\n  - expression: \"object.spec.containers.all(c, params.data.registries.split(',').exists(r, c.image.startsWith(r + '/')))\"\n    messageExpression: \"'allowed registries: ' + params.data.registries\"\n";
    const binding = "apiVersion: admissionregistration.k8s.io/v1\nkind: ValidatingAdmissionPolicyBinding\nmetadata:\n  name: registries\nspec:\n  policyName: registries\n  validationActions: [Deny]\n  paramRef:\n    name: allowed-registries\n    parameterNotFoundAction: Deny\n  matchResources:\n    namespaceSelector:\n      matchLabels:\n        registry-policy: enforced\n";
    const rt = MockRuntime.fromSetup({ resources: ["apiVersion: v1\nkind: Namespace\nmetadata:\n  name: a\n  labels:\n    registry-policy: enforced", "apiVersion: v1\nkind: Namespace\nmetadata:\n  name: b\n  labels:\n    registry-policy: enforced", "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: allowed-registries\n  namespace: a\ndata:\n  registries: registry.corp.example.com,docker.io/library", vap, binding] }, clock);
    expect(run(rt, "kubectl run t -n a --image=quay.io/x/y:1")).toContain("allowed registries: registry.corp.example.com,docker.io/library");
    expect(run(rt, "kubectl run t -n a --image=docker.io/library/nginx:1.27")).toContain("pod/t created");
    expect(run(rt, "kubectl run t -n b --image=docker.io/library/nginx:1.27")).toContain("no params found for policy binding with `Deny` parameterNotFoundAction");
  });
});

describe("shell and node forensics", () => {
  test("assignments earlier on a line are visible to later commands, also inside loops", () => {
    const rt = MockRuntime.fromSetup({}, clock);
    expect(run(rt, "for d in a b; do i=x$d; echo $i; done")).toBe("xa\nxb\n");
    expect(run(rt, "N=2; for c in a b; do [ \"$N\" = 2 ] && echo $c$N; done")).toBe("a2\nb2\n");
  });

  test("crictl inspect templates map host PIDs to pods", () => {
    const rt = MockRuntime.fromSetup({ resources: [NS, POD("web")] }, clock);
    const id = run(rt, "crictl ps -q --label io.kubernetes.pod.name=web").trim();
    const pid = run(rt, `crictl inspect --template '{{.info.pid}}' ${id}`).trim();
    expect(run(rt, "pgrep -af nginx")).toContain(`${pid} nginx: master process`);
    expect(run(rt, `crictl inspect -o go-template --template '{{.status.labels.io}}' ${id}`)).toContain("<no value>");
    expect(run(rt, "kubectl scale deploy/a deploy/b -n shop --replicas=0")).toContain("not found");
  });

  test("jq formats rows as TSV/CSV and falco --validate accepts overrides of default rules", () => {
    const rt = MockRuntime.fromSetup({}, clock);
    rt.vfs.put("/root/x.json", '{"a":"x","b":2,"c":null}\n');
    expect(run(rt, "jq -r '[.a, .b, .c] | @tsv' /root/x.json")).toBe("x\t2\t\n");
    expect(run(rt, "jq -r '[.a, .b] | @csv' /root/x.json")).toBe('"x",2\n');
    rt.vfs.write("/etc/falco/falco_rules.local.yaml", "- rule: Terminal shell in container\n  priority: WARNING\n  override:\n    priority: replace\n");
    expect(run(rt, "falco --validate /etc/falco/falco_rules.local.yaml")).toContain(": Ok");
  });
});
