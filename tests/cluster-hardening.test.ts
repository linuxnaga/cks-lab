import { describe, expect, test } from "vitest";
import { MockRuntime } from "@/lib/runtime/runtime";
import { stripAnsi } from "@/lib/runtime/commands/util";
import { auditLevelFor, parseAuditPolicy, type AuditPolicy } from "@/lib/runtime/audit";

const clock = () => Date.UTC(2026, 0, 15, 10, 0, 0);
const run = (rt: MockRuntime, cmd: string) => stripAnsi(rt.exec(cmd).output);
const ETCD = "etcdctl --cacert=/etc/kubernetes/pki/etcd/ca.crt --cert=/etc/kubernetes/pki/apiserver-etcd-client.crt --key=/etc/kubernetes/pki/apiserver-etcd-client.key";

describe("authorizer chain", () => {
  test("AlwaysAllow overrides RBAC, Node,RBAC does not", () => {
    const open = MockRuntime.fromSetup({ controlPlaneFlags: { "kube-apiserver": { set: { "authorization-mode": "AlwaysAllow" } } } }, clock);
    expect(run(open, "kubectl auth can-i delete nodes --as intern")).toBe("yes\n");
    const rbac = MockRuntime.fromSetup({}, clock);
    expect(run(rbac, "kubectl auth can-i delete nodes --as intern")).toBe("no\n");
  });

  test("anonymous requests hit RBAC as system:unauthenticated until anonymous auth is disabled", () => {
    const binding = `apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: public
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: view
subjects:
- apiGroup: rbac.authorization.k8s.io
  kind: Group
  name: system:unauthenticated
`;
    const rt = MockRuntime.fromSetup({ resources: [binding] }, clock);
    expect(run(rt, "curl -sk https://172.30.1.2:6443/api/v1/namespaces/default/pods")).toContain('"kind": "List"');
    expect(run(rt, "curl -sk https://172.30.1.2:6443/api/v1/namespaces/default/secrets")).toContain("Forbidden");
    rt.exec("sed -i '/--advertise-address=/a\\    - --anonymous-auth=false' /etc/kubernetes/manifests/kube-apiserver.yaml");
    expect(rt.apiServerHealth().running).toBe(true);
    expect(run(rt, "curl -sk https://172.30.1.2:6443/api/v1/namespaces/default/pods")).toContain("Unauthorized");
  });
});

describe("users, certificates and kubeconfig", () => {
  test("a CSR-issued certificate authenticates as CN with O as groups", () => {
    const rt = MockRuntime.fromSetup({ resources: ["apiVersion: v1\nkind: Namespace\nmetadata:\n  name: dev\n"] }, clock);
    rt.exec("openssl genrsa -out /root/bob.key 2048");
    rt.exec("openssl req -new -key /root/bob.key -subj '/CN=bob/O=qa' -out /root/bob.csr");
    rt.exec("cat <<EOF > /root/csr.yaml\napiVersion: certificates.k8s.io/v1\nkind: CertificateSigningRequest\nmetadata:\n  name: bob\nspec:\n  request: $(base64 -w0 /root/bob.csr)\n  signerName: kubernetes.io/kube-apiserver-client\n  usages:\n  - client auth\nEOF");
    expect(run(rt, "kubectl apply -f /root/csr.yaml")).toContain("created");
    rt.exec("kubectl certificate approve bob");
    rt.exec("kubectl get csr bob -o jsonpath='{.status.certificate}' | base64 -d > /root/bob.crt");
    expect(run(rt, "openssl x509 -in /root/bob.crt -noout -subject -issuer")).toBe("subject=CN = bob, O = qa\nissuer=CN = kubernetes\n");
    rt.exec("kubectl config set-credentials bob --client-key=/root/bob.key --client-certificate=/root/bob.crt --embed-certs=true");
    rt.exec("kubectl config set-context bob --cluster=kubernetes --user=bob --namespace=dev");
    expect(run(rt, "kubectl --context bob auth whoami")).toMatch(/Username\s+bob\nGroups\s+\[qa system:authenticated\]/);
    expect(run(rt, "kubectl --context bob get pods")).toContain('User "bob" cannot list resource "pods"');
    rt.exec("kubectl create rolebinding qa-view -n dev --clusterrole=view --group=qa");
    expect(run(rt, "kubectl --context bob get pods")).toContain("No resources found in dev namespace");
    expect(run(rt, "kubectl --context bob get pods --as alice")).toContain("cannot impersonate");
    rt.exec("kubectl config use-context bob");
    expect(run(rt, "kubectl get nodes")).toContain("Forbidden");
  });
});

describe("etcd", () => {
  test("client certificate auth is enforced only when enabled", () => {
    const open = MockRuntime.fromSetup({ controlPlaneFlags: { etcd: { set: { "client-cert-auth": "false" } } } }, clock);
    expect(run(open, "etcdctl --cacert=/etc/kubernetes/pki/etcd/ca.crt endpoint health")).toContain("is healthy");
    const strict = MockRuntime.fromSetup({}, clock);
    expect(run(strict, "etcdctl --cacert=/etc/kubernetes/pki/etcd/ca.crt endpoint health")).toContain("bad certificate");
    expect(run(strict, "etcdctl --cacert=/etc/kubernetes/pki/ca.crt --cert=/etc/kubernetes/pki/apiserver-etcd-client.crt --key=/etc/kubernetes/pki/apiserver-etcd-client.key endpoint health")).toContain("unknown authority");
    expect(run(strict, "etcdctl --cacert=/etc/kubernetes/pki/etcd/ca.crt --cert=/etc/kubernetes/pki/apiserver.crt --key=/etc/kubernetes/pki/apiserver.key endpoint health")).toContain("bad certificate");
    expect(run(strict, `${ETCD} endpoint health`)).toContain("is healthy");
  });

  test("snapshots are written with mode 600 and can be inspected", () => {
    const rt = MockRuntime.fromSetup({}, clock);
    expect(run(rt, `${ETCD} snapshot save /root/s.db`)).toContain("Snapshot saved at /root/s.db");
    expect(rt.vfs.stat("/root/s.db")?.mode).toBe("600");
    expect(run(rt, "etcdutl snapshot status /root/s.db -w table")).toMatch(/HASH\s+REVISION\s+TOTAL KEYS/);
  });

  test("removing a key that still protects data makes Secrets unreadable", () => {
    const enc = (keys: string) => `apiVersion: apiserver.config.k8s.io/v1\nkind: EncryptionConfiguration\nresources:\n- resources:\n  - secrets\n  providers:\n  - aescbc:\n      keys:\n${keys}  - identity: {}\n`;
    const rt = MockRuntime.fromSetup({ controlPlaneFlags: { "kube-apiserver": { set: { "encryption-provider-config": "/etc/kubernetes/pki/enc.yaml" } } }, files: [{ path: "/etc/kubernetes/pki/enc.yaml", content: enc("      - name: key1\n        secret: a2V5MQ==\n") }], resources: ["apiVersion: v1\nkind: Secret\nmetadata:\n  name: s\n  namespace: default\nstringData:\n  a: b\n"] }, clock);
    expect(run(rt, `${ETCD} get /registry/secrets/default/s`)).toContain("k8s:enc:aescbc:v1:key1");
    rt.vfs.write("/etc/kubernetes/pki/enc.yaml", enc("      - name: key2\n        secret: a2V5Mg==\n"));
    expect(run(rt, "kubectl get secret s")).toContain("unable to transform key");
  });
});

describe("packages and kubeadm upgrades", () => {
  test("held packages, kubeadm version gate and kubelet version after restart", () => {
    const rt = MockRuntime.fromSetup({}, clock);
    expect(run(rt, "apt-get install -y kubeadm=1.31.4-1.1")).toContain("--allow-change-held-packages");
    expect(run(rt, "kubeadm upgrade apply v1.31.4 -y")).toContain("higher than the kubeadm version");
    rt.exec("apt-get install -y --allow-change-held-packages kubeadm=1.31.4-1.1");
    expect(run(rt, "kubeadm version")).toContain('GitVersion:"v1.31.4"');
    expect(run(rt, "kubeadm upgrade apply v1.31.4")).toContain("won't proceed");
    expect(run(rt, "kubeadm upgrade apply v1.31.4 -y")).toContain("SUCCESS!");
    expect(run(rt, "kubectl version")).toContain("Server Version: v1.31.4");
    expect(rt.apiServerHealth().running).toBe(true);
    rt.exec("apt-get install -y --allow-change-held-packages kubelet=1.31.4-1.1");
    expect(run(rt, "kubectl get node controlplane")).toContain("v1.31.2");
    rt.exec("systemctl restart kubelet");
    expect(run(rt, "kubectl get node controlplane")).toContain("v1.31.4");
    expect(run(rt, "kubeadm upgrade plan")).toContain("up-to-date");
  });

  test("drain requires --ignore-daemonsets and uncordon clears SchedulingDisabled", () => {
    const rt = MockRuntime.fromSetup({}, clock);
    expect(run(rt, "kubectl drain controlplane")).toContain("--ignore-daemonsets");
    expect(run(rt, "kubectl get node controlplane")).toContain("SchedulingDisabled");
    expect(run(rt, "kubectl drain controlplane --ignore-daemonsets")).toContain("drained");
    rt.exec("kubectl uncordon controlplane");
    expect(run(rt, "kubectl get node controlplane")).not.toContain("SchedulingDisabled");
  });

  test("lab setup can install or remove packages", () => {
    const rt = MockRuntime.fromSetup({ packages: { jq: "1.6-2.1ubuntu3", falco: null } }, clock);
    expect(run(rt, "dpkg -l jq")).toMatch(/^ii\s+jq\s+1\.6-2\.1ubuntu3/m);
    expect(run(rt, "dpkg -l falco")).toContain("no packages found");
    expect(rt.state.services.falco).toBeUndefined();
  });
});

describe("audit policy evaluation", () => {
  const policy = parseAuditPolicy(`apiVersion: audit.k8s.io/v1
kind: Policy
rules:
- level: None
  users: ["system:kube-proxy"]
- level: Metadata
  resources:
  - group: ""
    resources: ["secrets"]
- level: RequestResponse
  verbs: ["delete"]
  namespaces: ["prod"]
  resources:
  - group: "apps"
    resources: ["deployments"]
- level: Request
  resources:
  - group: ""
    resources: ["pods/exec"]
`) as AuditPolicy;

  test("first matching rule wins", () => {
    expect(auditLevelFor(policy, { user: "system:kube-proxy", verb: "get", resource: "secrets" }).level).toBe("None");
    expect(auditLevelFor(policy, { user: "jane", verb: "get", resource: "secrets", namespace: "prod" }).level).toBe("Metadata");
    expect(auditLevelFor(policy, { user: "jane", verb: "delete", resource: "deployments", group: "apps", namespace: "prod" }).level).toBe("RequestResponse");
    expect(auditLevelFor(policy, { user: "jane", verb: "delete", resource: "deployments", group: "apps", namespace: "dev" }).level).toBe("None");
    expect(auditLevelFor(policy, { user: "jane", verb: "create", resource: "pods/exec", namespace: "dev" }).level).toBe("Request");
  });

  test("the API server refuses invalid policies", () => {
    const rt = MockRuntime.fromSetup({
      controlPlaneFlags: { "kube-apiserver": { set: { "audit-policy-file": "/etc/kubernetes/pki/audit.yaml" } } },
      files: [{ path: "/etc/kubernetes/pki/audit.yaml", content: "apiVersion: audit.k8s.io/v1beta1\nkind: Policy\nrules:\n- level: Metadata\n" }],
    }, clock);
    expect(rt.apiServerHealth().error).toContain('no kind "Policy" is registered for version "audit.k8s.io/v1beta1"');
  });
});
