import { describe, expect, test } from "vitest";
import { MockRuntime } from "@/lib/runtime/runtime";
import { stripAnsi } from "@/lib/runtime/commands/util";
import { blobSignature, cosignPublicKey, RELEASE_KEY_ID } from "@/lib/runtime/sigstore";
import { encodePem, sha256 } from "@/lib/runtime/crypto";

const clock = () => Date.UTC(2026, 0, 15, 10, 0, 0);
const run = (rt: MockRuntime, cmd: string) => stripAnsi(rt.exec(cmd).output);
const code = (rt: MockRuntime, cmd: string) => rt.exec(cmd).code;

describe("cosign", () => {
  test("generate-key-pair, sign and verify an image with the key pair", () => {
    const rt = MockRuntime.fromSetup({}, clock);
    run(rt, "export COSIGN_PASSWORD=s3cret");
    expect(run(rt, "cosign generate-key-pair")).toContain("Public key written to cosign.pub");
    const img = "registry.corp.example.com/shop/api:3.2.1";
    expect(run(rt, `cosign verify --key cosign.pub ${img}`)).toContain("no matching signatures");
    expect(code(rt, `cosign sign --key cosign.key ${img}`)).toBe(1);
    const out = run(rt, `cosign sign --key cosign.key -y ${img}`);
    expect(out).toContain("uses a tag, not a digest");
    expect(out).toContain(`Pushing signature to: registry.corp.example.com/shop/api`);
    const v = run(rt, `cosign verify --key cosign.pub ${img}`);
    expect(v).toContain("The signatures were verified against the specified public key");
    expect(v).toContain('"docker-manifest-digest":"sha256:7a9c1e3b');
    expect(code(rt, "COSIGN_PASSWORD=wrong cosign sign --key cosign.key -y " + img)).toBe(1);
    expect(run(rt, "cosign sign --key cosign.key -y nginx:1.27")).toContain("UNAUTHORIZED");
  });

  test("verifies catalog signatures by release key and keyless identity", () => {
    const rt = MockRuntime.fromSetup({}, clock);
    rt.vfs.put("/root/release.pub", cosignPublicKey(RELEASE_KEY_ID));
    expect(code(rt, "cosign verify --key /root/release.pub registry.corp.example.com/shop/worker:1.9.3")).toBe(0);
    expect(run(rt, "cosign verify --key /root/release.pub registry.corp.example.com/shop/worker:2.0.0")).toContain("invalid signature");
    expect(run(rt, "cosign verify --key /root/release.pub nginx:1.27")).toContain("no signatures found");
    expect(run(rt, "cosign verify registry.k8s.io/kube-apiserver:v1.31.2")).toContain("--certificate-identity");
    expect(code(rt, "cosign verify registry.k8s.io/kube-apiserver:v1.31.2 --certificate-identity krel-trust@k8s-releng-prod.iam.gserviceaccount.com --certificate-oidc-issuer https://accounts.google.com")).toBe(0);
    expect(run(rt, "cosign verify registry.corp.example.com/mirror/kube-apiserver:v1.31.2 --certificate-identity krel-trust@k8s-releng-prod.iam.gserviceaccount.com --certificate-oidc-issuer https://accounts.google.com")).toContain("no signatures found");
    const re = "cosign verify registry.corp.example.com/shop/api:3.2.1 --certificate-identity-regexp '^https://ci.corp.example.com/pipelines/.*@refs/heads/main$' --certificate-oidc-issuer https://ci.corp.example.com";
    expect(run(rt, re)).toContain("none of the expected identities matched");
    expect(code(rt, re.replace("shop/api:3.2.1", "shop/frontend:1.4.0"))).toBe(0);
  });

  test("attest and verify-attestation with a predicate type", () => {
    const rt = MockRuntime.fromSetup({}, clock);
    run(rt, "COSIGN_PASSWORD= cosign generate-key-pair --output-key-prefix ci");
    rt.vfs.put("/root/sbom.json", '{"bomFormat":"CycloneDX","specVersion":"1.6"}');
    const img = "registry.corp.example.com/shop/frontend:1.4.0";
    expect(code(rt, `cosign attest --key ci.key --type cyclonedx --predicate sbom.json -y ${img}`)).toBe(0);
    expect(run(rt, `cosign verify-attestation --key ci.pub --type spdxjson ${img}`)).toContain("none of the attestations matched the predicate type");
    const out = run(rt, `cosign verify-attestation --key ci.pub --type cyclonedx ${img} 2>/dev/null | jq -r .payload | base64 -d | jq -r .predicateType`);
    expect(out.trim()).toBe("https://cyclonedx.org/bom");
    expect(run(rt, `cosign tree ${img}`)).toContain("Attestations for an image tag");
  });

  test("sign-blob and verify-blob with keys and certificates", () => {
    const rt = MockRuntime.fromSetup({}, clock);
    run(rt, "COSIGN_PASSWORD= cosign generate-key-pair");
    rt.vfs.put("/root/app.tar.gz", "release bits");
    expect(run(rt, "COSIGN_PASSWORD= cosign sign-blob --key cosign.key -y app.tar.gz --output-signature app.sig")).toContain("Wrote signature to file app.sig");
    expect(run(rt, "cosign verify-blob --key cosign.pub --signature app.sig app.tar.gz")).toContain("Verified OK");
    rt.vfs.put("/root/app.tar.gz", "tampered");
    expect(run(rt, "cosign verify-blob --key cosign.pub --signature app.sig app.tar.gz")).toContain("invalid signature");
    rt.vfs.put("/root/kubelet", "kubelet binary");
    rt.vfs.put("/root/kubelet.sig", blobSignature(sha256("kubelet binary"), "fulcio-1"));
    rt.vfs.put("/root/kubelet.cert", encodePem({ kind: "cert", subject: "", issuer: "/O=sigstore.dev/CN=sigstore-intermediate", notBefore: "", notAfter: "", serial: "1", keyId: "fulcio-1", sans: ["email:krel-staging@k8s-releng-prod.iam.gserviceaccount.com"], oidcIssuer: "https://accounts.google.com" }));
    const cmd = "cosign verify-blob kubelet --signature kubelet.sig --certificate kubelet.cert --certificate-identity krel-staging@k8s-releng-prod.iam.gserviceaccount.com --certificate-oidc-issuer https://accounts.google.com";
    expect(run(rt, cmd)).toContain("Verified OK");
    expect(run(rt, cmd.replace("krel-staging@", "someone@"))).toContain("none of the expected identities");
  });
});

describe("hadolint", () => {
  test("reports rules with line numbers, honours ignores and thresholds", () => {
    const rt = MockRuntime.fromSetup({}, clock);
    rt.vfs.put("/root/Dockerfile", "FROM ubuntu:latest\nRUN apt-get update && apt-get install -y curl\nADD app.py /app/\n# hadolint ignore=DL3013\nRUN pip install flask\nUSER root\nCMD python /app/app.py\n");
    const out = run(rt, "hadolint Dockerfile");
    expect(out).toContain("Dockerfile:1 DL3007 warning: Using latest");
    expect(out).toContain("Dockerfile:2 DL3008 warning");
    expect(out).toContain("Dockerfile:2 DL3015 info");
    expect(out).toContain("Dockerfile:2 DL3009 info");
    expect(out).toContain("Dockerfile:3 DL3020 error");
    expect(out).not.toContain("DL3013");
    expect(out).toContain("Dockerfile:5 DL3042");
    expect(out).toContain("Dockerfile:6 DL3002");
    expect(out).toContain("Dockerfile:7 DL3025");
    expect(code(rt, "hadolint Dockerfile")).toBe(1);
    expect(code(rt, "hadolint --failure-threshold error --ignore DL3020 Dockerfile")).toBe(0);
    rt.vfs.put("/root/Dockerfile", "FROM python:3.12-slim AS build\nRUN pip install --no-cache-dir flask==3.0.3\nFROM gcr.io/distroless/static-debian12:nonroot\nCOPY --from=build /usr/local /usr/local\nUSER 65532\nENTRYPOINT [\"/app\"]\n");
    expect(run(rt, "hadolint Dockerfile")).toBe("");
    expect(code(rt, "hadolint Dockerfile")).toBe(0);
  });
});

describe("trivy extras", () => {
  test(".trivyignore entries apply until they expire", () => {
    const rt = MockRuntime.fromSetup({}, clock);
    rt.vfs.put("/root/.trivyignore", "CVE-2023-45853 exp:2026-06-30\nCVE-2024-2961 exp:2025-12-31\n");
    const out = run(rt, "trivy image -q --severity HIGH,CRITICAL nginx:1.27");
    expect(out).not.toContain("CVE-2023-45853");
    expect(out).toContain("CVE-2024-2961");
    expect(code(rt, "trivy image -q --severity CRITICAL --exit-code 1 nginx:1.27")).toBe(0);
    expect(code(rt, "trivy image -q --severity HIGH --ignore-unfixed --exit-code 1 nginx:1.27")).toBe(1);
  });

  test("trivy k8s summarises workloads per namespace", () => {
    const rt = MockRuntime.fromSetup({ resources: ["apiVersion: v1\nkind: Namespace\nmetadata:\n  name: shop", "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n  namespace: shop\nspec:\n  replicas: 1\n  selector:\n    matchLabels: {app: web}\n  template:\n    metadata:\n      labels: {app: web}\n    spec:\n      containers:\n      - name: web\n        image: nginx:1.19\n"] }, clock);
    const out = run(rt, "trivy k8s --include-namespaces shop --report summary -q");
    expect(out).toContain("Workload Assessment");
    expect(out).toMatch(/│ shop\s+│ Deployment\/web\s+│\s+4 │\s+2 │\s+2 │\s+1 │/);
    const json = run(rt, "trivy k8s --include-namespaces shop --format json -q | jq -r '.Resources[].Results[].Vulnerabilities[]?.VulnerabilityID' | sort | head -1");
    expect(json.trim()).toBe("CVE-2011-3374");
  });
});

describe("AlwaysPullImages", () => {
  test("a cached private image runs without credentials until the plugin forces a pull", () => {
    const secret = Buffer.from(JSON.stringify({ auths: { "registry.corp.example.com": { username: "robot-k8s-pull", password: "Zq8u4Kp2vW7tR1xe" } } })).toString("base64");
    const rt = MockRuntime.fromSetup({ resources: ["apiVersion: v1\nkind: Namespace\nmetadata:\n  name: payments", "apiVersion: v1\nkind: Namespace\nmetadata:\n  name: sandbox", `apiVersion: v1\nkind: Secret\nmetadata:\n  name: corp-pull\n  namespace: payments\ntype: kubernetes.io/dockerconfigjson\ndata:\n  .dockerconfigjson: ${secret}`, "apiVersion: v1\nkind: Pod\nmetadata:\n  name: ledger\n  namespace: payments\nspec:\n  imagePullSecrets:\n  - name: corp-pull\n  containers:\n  - name: app\n    image: registry.corp.example.com/payments/ledger:2.4.1\n"] }, clock);
    const thief = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: thief\n  namespace: sandbox\nspec:\n  containers:\n  - name: app\n    image: registry.corp.example.com/payments/ledger:2.4.1\n";
    rt.vfs.put("/root/thief.yaml", thief);
    run(rt, "kubectl apply -f /root/thief.yaml");
    expect(run(rt, "kubectl get pod thief -n sandbox")).toContain("Running");
    run(rt, "kubectl delete pod thief -n sandbox");
    const m = "/etc/kubernetes/manifests/kube-apiserver.yaml";
    rt.vfs.write(m, rt.vfs.read(m).replace("--enable-admission-plugins=NodeRestriction", "--enable-admission-plugins=NodeRestriction,AlwaysPullImages"));
    run(rt, "kubectl apply -f /root/thief.yaml");
    expect(run(rt, "kubectl get pod thief -n sandbox -o jsonpath='{.spec.containers[0].imagePullPolicy}'")).toBe("Always");
    expect(run(rt, "kubectl get pod thief -n sandbox")).toContain("ImagePullBackOff");
    expect(run(rt, "kubectl get pod ledger -n payments")).toContain("Running");
  });
});
