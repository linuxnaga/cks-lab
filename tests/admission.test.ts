import { describe, expect, test } from "vitest";
import { MockRuntime } from "@/lib/runtime/runtime";
import { stripAnsi } from "@/lib/runtime/commands/util";

const clock = () => Date.UTC(2026, 0, 15, 10, 0, 0);
const run = (rt: MockRuntime, cmd: string) => stripAnsi(rt.exec(cmd).output);
const ns = (name: string, labels = "") => `apiVersion: v1\nkind: Namespace\nmetadata:\n  name: ${name}\n${labels ? `  labels:\n${labels}` : ""}`;
const pod = (name: string, namespace: string, container = "", labels = "") =>
  `apiVersion: v1\nkind: Pod\nmetadata:\n  name: ${name}\n  namespace: ${namespace}\n${labels ? `  labels:\n${labels}` : ""}spec:\n  containers:\n  - name: app\n    image: nginx:1.27\n${container}`;

const NO_PRIV = `apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: deny-privileged
spec:
  failurePolicy: Fail
  matchConstraints:
    resourceRules:
    - apiGroups: [""]
      apiVersions: ["v1"]
      operations: ["CREATE", "UPDATE"]
      resources: ["pods"]
  validations:
  - expression: "object.spec.containers.all(c, !has(c.securityContext) || !has(c.securityContext.privileged) || c.securityContext.privileged == false)"
    message: "privileged containers are not allowed"
`;
const binding = (actions: string, selector = "") => `apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicyBinding
metadata:
  name: deny-privileged-tenants
spec:
  policyName: deny-privileged
  validationActions: [${actions}]
${selector}`;

describe("ValidatingAdmissionPolicy", () => {
  test("a bound policy denies matching pods only in selected namespaces", () => {
    const rt = MockRuntime.fromSetup({ resources: [ns("team-a", "    tenant: \"true\"\n"), ns("ops")] }, clock);
    rt.vfs.put("/root/vap.yaml", NO_PRIV);
    rt.vfs.put("/root/b.yaml", binding("Deny", "  matchResources:\n    namespaceSelector:\n      matchLabels:\n        tenant: \"true\"\n"));
    rt.vfs.put("/root/priv-a.yaml", pod("p", "team-a", "    securityContext:\n      privileged: true\n"));
    rt.vfs.put("/root/priv-ops.yaml", pod("p", "ops", "    securityContext:\n      privileged: true\n"));
    expect(run(rt, "kubectl apply -f /root/vap.yaml")).toContain("validatingadmissionpolicy.admissionregistration.k8s.io/deny-privileged created");
    expect(run(rt, "kubectl apply -f /root/priv-a.yaml")).toContain("pod/p created");
    rt.exec("kubectl delete pod p -n team-a");
    rt.exec("kubectl apply -f /root/b.yaml");
    expect(run(rt, "kubectl apply -f /root/priv-a.yaml")).toContain(`pods "p" is forbidden: ValidatingAdmissionPolicy 'deny-privileged' with binding 'deny-privileged-tenants' denied request: privileged containers are not allowed`);
    expect(run(rt, "kubectl apply -f /root/priv-ops.yaml")).toContain("pod/p created");
    expect(run(rt, "kubectl get validatingadmissionpolicybinding")).toContain("deny-privileged");
  });

  test("Warn bindings only warn; expression errors fail closed", () => {
    const rt = MockRuntime.fromSetup({ resources: [ns("t")] }, clock);
    rt.vfs.put("/root/vap.yaml", NO_PRIV.replace("!has(c.securityContext) || !has(c.securityContext.privileged) || ", ""));
    rt.vfs.put("/root/b.yaml", binding("Warn"));
    rt.exec("kubectl apply -f /root/vap.yaml");
    rt.exec("kubectl apply -f /root/b.yaml");
    rt.vfs.put("/root/p.yaml", pod("plain", "t"));
    const out = run(rt, "kubectl apply -f /root/p.yaml");
    expect(out).toContain("Warning: Validation failed for ValidatingAdmissionPolicy 'deny-privileged' with binding 'deny-privileged-tenants': expression 'object.spec.containers.all(c, c.securityContext.privileged == false)' resulted in error: no such key: securityContext");
    expect(out).toContain("pod/plain created");
  });

  test("invalid CEL and Deny+Warn are rejected at creation; Deployments get FailedCreate", () => {
    const rt = MockRuntime.fromSetup({ resources: [ns("t")] }, clock);
    rt.vfs.put("/root/bad.yaml", NO_PRIV.replace("object.spec.containers.all(c,", "object.spec.containers.all(c"));
    expect(run(rt, "kubectl apply -f /root/bad.yaml")).toContain("compilation failed");
    rt.exec(`kubectl apply -f - <<'X'\n${NO_PRIV}X`);
    rt.vfs.put("/root/b.yaml", binding("Deny, Warn"));
    expect(run(rt, "kubectl apply -f /root/b.yaml")).toContain("must not contain both Deny and Warn");
    rt.vfs.put("/root/b.yaml", binding("Deny"));
    rt.exec("kubectl apply -f /root/b.yaml");
    rt.vfs.put("/root/d.yaml", "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n  namespace: t\nspec:\n  replicas: 1\n  selector:\n    matchLabels:\n      app: web\n  template:\n    metadata:\n      labels:\n        app: web\n    spec:\n      containers:\n      - name: web\n        image: nginx:1.27\n        securityContext:\n          privileged: true\n");
    rt.exec("kubectl apply -f /root/d.yaml");
    expect(run(rt, "kubectl get deploy web -n t")).toContain("0/1");
    expect(run(rt, "kubectl describe deploy web -n t")).toContain("ValidatingAdmissionPolicy 'deny-privileged'");
  });
});

describe("quotas and limit ranges", () => {
  test("LimitRange defaults satisfy a compute quota, and the quota caps pods", () => {
    const quota = "apiVersion: v1\nkind: ResourceQuota\nmetadata:\n  name: compute\n  namespace: t\nspec:\n  hard:\n    pods: \"2\"\n    requests.cpu: \"1\"\n    limits.memory: 1Gi\n";
    const lr = "apiVersion: v1\nkind: LimitRange\nmetadata:\n  name: defaults\n  namespace: t\nspec:\n  limits:\n  - type: Container\n    default:\n      cpu: 500m\n      memory: 256Mi\n    defaultRequest:\n      cpu: 250m\n      memory: 128Mi\n    max:\n      memory: 512Mi\n";
    const rt = MockRuntime.fromSetup({ resources: [ns("t"), quota] }, clock);
    rt.vfs.put("/root/a.yaml", pod("a", "t"));
    expect(run(rt, "kubectl apply -f /root/a.yaml")).toContain('pods "a" is forbidden: failed quota: compute: must specify limits.memory for: app; requests.cpu for: app');
    rt.vfs.put("/root/lr.yaml", lr);
    rt.exec("kubectl apply -f /root/lr.yaml");
    expect(run(rt, "kubectl apply -f /root/a.yaml")).toContain("pod/a created");
    expect(run(rt, "kubectl get pod a -n t -o jsonpath='{.spec.containers[0].resources.requests.cpu}'")).toBe("250m");
    rt.vfs.put("/root/b.yaml", pod("b", "t"));
    rt.vfs.put("/root/c.yaml", pod("c", "t"));
    rt.exec("kubectl apply -f /root/b.yaml");
    expect(run(rt, "kubectl apply -f /root/c.yaml")).toContain("exceeded quota: compute, requested: pods=1, used: pods=2, limited: pods=2");
    expect(run(rt, "kubectl get quota -n t")).toContain("pods: 2/2, requests.cpu: 500m/1");
    rt.vfs.put("/root/big.yaml", pod("big", "t", "    resources:\n      limits:\n        memory: 1Gi\n"));
    rt.exec("kubectl delete pod b -n t");
    expect(run(rt, "kubectl apply -f /root/big.yaml")).toContain("maximum memory usage per Container is 512Mi, but limit is 1Gi");
  });
});

describe("Istio AuthorizationPolicy", () => {
  const sa = (name: string, n: string) => `apiVersion: v1\nkind: ServiceAccount\nmetadata:\n  name: ${name}\n  namespace: ${n}\n`;
  const client = (name: string, n: string, account: string) => `apiVersion: v1\nkind: Pod\nmetadata:\n  name: ${name}\n  namespace: ${n}\nspec:\n  serviceAccountName: ${account}\n  containers:\n  - name: c\n    image: curlimages/curl:8.10.1\n    command: ["sleep", "3600"]\n`;
  const base = [ns("istio-system"), ns("shop", "    istio-injection: enabled\n"), sa("frontend", "shop"), sa("batch", "shop"),
    "apiVersion: v1\nkind: Service\nmetadata:\n  name: api\n  namespace: shop\nspec:\n  selector:\n    app: api\n  ports:\n  - port: 80\n"];
  test("allow-nothing, then allow one principal and method", () => {
    const rt = MockRuntime.fromSetup({ resources: base }, clock);
    for (const [f, y] of [["api", pod("api", "shop", "", "    app: api\n")], ["fe", client("fe", "shop", "frontend")], ["job", client("job", "shop", "batch")]]) {
      rt.vfs.put(`/root/${f}.yaml`, y);
      rt.exec(`kubectl apply -f /root/${f}.yaml`);
    }
    expect(run(rt, "kubectl exec -n shop job -- curl -s http://api")).toContain("Welcome to nginx");
    rt.vfs.put("/root/deny.yaml", "apiVersion: security.istio.io/v1\nkind: AuthorizationPolicy\nmetadata:\n  name: allow-nothing\n  namespace: shop\nspec: {}\n");
    rt.exec("kubectl apply -f /root/deny.yaml");
    expect(run(rt, "kubectl exec -n shop fe -- curl -s http://api")).toBe("RBAC: access denied");
    expect(run(rt, "kubectl exec -n shop fe -- curl -s -o /dev/null -w '%{http_code}' http://api")).toBe("403");
    rt.vfs.put("/root/allow.yaml", "apiVersion: security.istio.io/v1\nkind: AuthorizationPolicy\nmetadata:\n  name: api-from-frontend\n  namespace: shop\nspec:\n  selector:\n    matchLabels:\n      app: api\n  action: ALLOW\n  rules:\n  - from:\n    - source:\n        principals: [\"cluster.local/ns/shop/sa/frontend\"]\n    to:\n    - operation:\n        methods: [\"GET\"]\n");
    rt.exec("kubectl apply -f /root/allow.yaml");
    expect(run(rt, "kubectl exec -n shop fe -- curl -s http://api")).toContain("Welcome to nginx");
    expect(run(rt, "kubectl exec -n shop fe -- curl -s -X POST http://api")).toBe("RBAC: access denied");
    expect(run(rt, "kubectl exec -n shop job -- curl -s http://api")).toBe("RBAC: access denied");
    expect(run(rt, "kubectl get authorizationpolicy -n shop")).toContain("api-from-frontend   ALLOW");
  });
});

describe("supply chain tools", () => {
  test("ImagePolicyWebhook rejects latest tags once enabled and configured", () => {
    const rt = MockRuntime.fromSetup({ resources: [ns("t")] }, clock);
    rt.vfs.put("/etc/kubernetes/epconfig/admission.yaml", "apiVersion: apiserver.config.k8s.io/v1\nkind: AdmissionConfiguration\nplugins:\n- name: ImagePolicyWebhook\n  configuration:\n    imagePolicy:\n      kubeConfigFile: /etc/kubernetes/epconfig/kubeconfig.yaml\n      allowTTL: 50\n      denyTTL: 50\n      retryBackoff: 500\n      defaultAllow: false\n");
    rt.vfs.put("/etc/kubernetes/epconfig/kubeconfig.yaml", "apiVersion: v1\nkind: Config\nclusters:\n- name: bouncer\n  cluster:\n    server: https://image-bouncer-webhook:30080/image_policy\ncontexts:\n- name: bouncer\n  context:\n    cluster: bouncer\n    user: api-server\ncurrent-context: bouncer\nusers:\n- name: api-server\n  user: {}\n");
    const m = "/etc/kubernetes/manifests/kube-apiserver.yaml";
    let man = rt.vfs.read(m).replace("--enable-admission-plugins=NodeRestriction", "--enable-admission-plugins=NodeRestriction,ImagePolicyWebhook\n    - --admission-control-config-file=/etc/kubernetes/epconfig/admission.yaml");
    man = man.replace("    volumeMounts:\n", "    volumeMounts:\n    - mountPath: /etc/kubernetes/epconfig\n      name: epconfig\n      readOnly: true\n").replace("  volumes:\n", "  volumes:\n  - hostPath:\n      path: /etc/kubernetes/epconfig\n      type: DirectoryOrCreate\n    name: epconfig\n");
    rt.vfs.put(m, man);
    expect(rt.apiServerHealth().running).toBe(true);
    rt.vfs.put("/root/p.yaml", pod("p", "t").replace("nginx:1.27", "nginx"));
    expect(run(rt, "kubectl apply -f /root/p.yaml")).toContain("image policy webhook backend denied one or more images: Images using latest tag are not allowed");
    rt.vfs.put("/root/q.yaml", pod("q", "t"));
    expect(run(rt, "kubectl apply -f /root/q.yaml")).toContain("pod/q created");
    rt.vfs.put("/etc/kubernetes/epconfig/kubeconfig.yaml", rt.vfs.read("/etc/kubernetes/epconfig/kubeconfig.yaml").replace("image-bouncer-webhook:30080", "bouncer.invalid:8443"));
    rt.vfs.put("/root/r.yaml", pod("r", "t"));
    expect(run(rt, "kubectl apply -f /root/r.yaml")).toContain('Post "https://bouncer.invalid:8443/image_policy?timeout=30s"');
  });

  test("digests, SBOMs, kubesec and Dockerfile checks", () => {
    const rt = MockRuntime.fromSetup({ resources: [ns("t")] }, clock);
    rt.vfs.put("/root/p.yaml", pod("p", "t").replace("nginx:1.27", "nginx@sha256:04ba374043ccd2fc5c593885c0eacddebabd5ca375f9323666f28dfd5a9710e3"));
    rt.exec("kubectl apply -f /root/p.yaml");
    expect(run(rt, "kubectl get pod p -n t")).toContain("Running");
    expect(run(rt, "kubectl get pod p -n t -o jsonpath='{.status.containerStatuses[0].imageID}'")).toBe("docker.io/library/nginx@sha256:04ba374043ccd2fc5c593885c0eacddebabd5ca375f9323666f28dfd5a9710e3");
    rt.exec("trivy image --format spdx-json -o /root/sbom.json nginx:1.25");
    expect(rt.vfs.read("/root/sbom.json")).toContain('"name": "libc6"');
    expect(run(rt, "trivy sbom /root/sbom.json")).toContain("CVE-2024-33599");
    rt.vfs.put("/root/k.yaml", pod("k", "t", "    securityContext:\n      privileged: true\n"));
    expect(run(rt, "kubesec scan /root/k.yaml")).toContain('"message": "Failed with a score of -30 points"');
    rt.vfs.put("/root/app/Dockerfile", "FROM python:3.9\nENV DB_PASSWORD=hunter2\nRUN apt-get update && apt-get install -y curl\nADD . /app\nCMD [\"python\", \"/app/main.py\"]\n");
    const cfg = run(rt, "trivy config /root/app");
    expect(cfg).toContain("Dockerfile (dockerfile)");
    expect(cfg).toContain("AVD-DS-0002 (HIGH)");
    expect(cfg).not.toContain("AVD-DS-0001");
    expect(cfg).toContain("Possible exposure of secret env \"DB_PASSWORD\"");
  });
});
