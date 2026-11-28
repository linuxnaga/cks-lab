import { describe, expect, test } from "vitest";
import { MockRuntime } from "@/lib/runtime/runtime";
import { stripAnsi } from "@/lib/runtime/commands/util";
import { capDecode, capHex, DEFAULT_CAPS } from "@/lib/runtime/confinement";

const clock = () => Date.UTC(2026, 0, 15, 10, 0, 0);
const run = (rt: MockRuntime, cmd: string) => stripAnsi(rt.exec(cmd).output);
const ns = (name: string, labels = "") => `apiVersion: v1\nkind: Namespace\nmetadata:\n  name: ${name}\n${labels ? `  labels:\n${labels}` : ""}`;
const pod = (name: string, namespace: string, spec = "", container = "", image = "busybox:1.36") =>
  `apiVersion: v1\nkind: Pod\nmetadata:\n  name: ${name}\n  namespace: ${namespace}\nspec:\n${spec}  containers:\n  - name: app\n    image: ${image}\n    command: ["sleep", "3600"]\n${container}`;

describe("capabilities", () => {
  test("containerd's default set encodes to the well-known mask and decodes back", () => {
    expect(capHex(DEFAULT_CAPS)).toBe("00000000a80425fb");
    expect(capDecode("00000000a80425fb").sort()).toEqual([...DEFAULT_CAPS].sort());
  });

  test("/proc/1/status reflects drop, add, privileged and non-root", () => {
    const rt = MockRuntime.fromSetup({ resources: [ns("t"),
      pod("dflt", "t"),
      pod("min", "t", "", "    securityContext:\n      allowPrivilegeEscalation: false\n      capabilities:\n        drop: [\"ALL\"]\n        add: [\"NET_BIND_SERVICE\"]\n"),
      pod("priv", "t", "", "    securityContext:\n      privileged: true\n"),
      pod("user", "t", "  securityContext:\n    runAsUser: 1000\n")] }, clock);
    expect(run(rt, "kubectl exec -n t dflt -- cat /proc/1/status")).toMatch(/CapEff:\t00000000a80425fb[\s\S]*NoNewPrivs:\t0/);
    const min = run(rt, "kubectl exec -n t min -- cat /proc/1/status");
    expect(min).toContain("CapBnd:\t0000000000000400");
    expect(min).toContain("NoNewPrivs:\t1");
    expect(run(rt, "kubectl exec -n t priv -- cat /proc/1/status")).toContain("CapEff:\t000001ffffffffff");
    const user = run(rt, "kubectl exec -n t user -- cat /proc/1/status");
    expect(user).toContain("CapEff:\t0000000000000000");
    expect(user).toContain("CapBnd:\t00000000a80425fb");
    expect(run(rt, "kubectl exec -n t min -- ping -c 1 10.96.0.1")).toContain("permission denied");
    expect(run(rt, "kubectl exec -n t dflt -- ping -c 1 10.96.0.1")).toContain("1 packets received");
    expect(run(rt, "capsh --decode=0000000000000400")).toBe("0x0000000000000400=cap_net_bind_service\n");
  });

  test("allowPrivilegeEscalation=false cannot be combined with privileged", () => {
    const rt = MockRuntime.fromSetup({ resources: [ns("t")] }, clock);
    rt.vfs.put("/root/bad.yaml", pod("bad", "t", "", "    securityContext:\n      privileged: true\n      allowPrivilegeEscalation: false\n"));
    expect(run(rt, "kubectl apply -f /root/bad.yaml")).toContain("cannot set `allowPrivilegeEscalation` to false and `privileged` to true");
  });
});

describe("users and filesystems", () => {
  test("runAsNonRoot is checked against the image user by the kubelet", () => {
    const rt = MockRuntime.fromSetup({ resources: [ns("t"),
      pod("root-image", "t", "  securityContext:\n    runAsNonRoot: true\n", "", "nginx:1.27"),
      pod("explicit-root", "t", "  securityContext:\n    runAsNonRoot: true\n    runAsUser: 0\n"),
      pod("unpriv", "t", "  securityContext:\n    runAsNonRoot: true\n", "", "nginxinc/nginx-unprivileged:1.27"),
      pod("groups", "t", "  securityContext:\n    runAsUser: 1000\n    runAsGroup: 3000\n    fsGroup: 2000\n    supplementalGroups: [4000]\n")] }, clock);
    expect(run(rt, "kubectl describe pod root-image -n t")).toContain("container has runAsNonRoot and image will run as root");
    expect(run(rt, "kubectl get pod explicit-root -n t")).toContain("CreateContainerConfigError");
    expect(run(rt, "kubectl exec -n t unpriv -- id")).toContain("uid=101(nginx)");
    expect(run(rt, "kubectl exec -n t groups -- id")).toBe("uid=1000 gid=3000 groups=2000,4000\n");
  });

  test("nginx with a read-only root filesystem needs writable cache and run directories", () => {
    const vol = (paths: string[]) => `    volumeMounts:\n${paths.map((p, i) => `    - name: v${i}\n      mountPath: ${p}\n`).join("")}`;
    const vols = (n: number) => `  volumes:\n${Array.from({ length: n }, (_, i) => `  - name: v${i}\n    emptyDir: {}\n`).join("")}`;
    const ro = "    securityContext:\n      readOnlyRootFilesystem: true\n";
    const rt = MockRuntime.fromSetup({ resources: [ns("t"),
      pod("none", "t", "", ro, "nginx:1.27"),
      pod("cache-only", "t", vols(1), ro + vol(["/var/cache/nginx"]), "nginx:1.27"),
      pod("ok", "t", vols(2), ro + vol(["/var/cache/nginx", "/run"]), "nginx:1.27")] }, clock);
    expect(run(rt, "kubectl get pod none -n t")).toContain("CrashLoopBackOff");
    expect(run(rt, "kubectl logs cache-only -n t")).toContain('open() "/var/run/nginx.pid" failed (30: Read-only file system)');
    expect(run(rt, "kubectl get pod ok -n t")).toContain("Running");
  });

  test("hostPID exposes host processes", () => {
    const rt = MockRuntime.fromSetup({ resources: [ns("t"), pod("host", "t", "  hostPID: true\n"), pod("own", "t")] }, clock);
    expect(run(rt, "kubectl exec -n t host -- ps")).toContain("/usr/bin/kubelet");
    expect(run(rt, "kubectl exec -n t own -- ps")).not.toContain("kubelet");
  });
});

describe("Pod Security Admission", () => {
  test("restricted reports added capabilities and runAsUser=0", () => {
    const rt = MockRuntime.fromSetup({ resources: [ns("r", "    pod-security.kubernetes.io/enforce: restricted\n    pod-security.kubernetes.io/enforce-version: v1.31\n")] }, clock);
    rt.vfs.put("/root/p.yaml", pod("p", "r", "  securityContext:\n    runAsNonRoot: true\n    runAsUser: 0\n    seccompProfile:\n      type: RuntimeDefault\n", "    securityContext:\n      allowPrivilegeEscalation: false\n      capabilities:\n        drop: [\"ALL\"]\n        add: [\"SYS_TIME\"]\n"));
    const outp = run(rt, "kubectl apply -f /root/p.yaml");
    expect(outp).toContain('violates PodSecurity "restricted:v1.31"');
    expect(outp).toContain('must not include "SYS_TIME" in securityContext.capabilities.add');
    expect(outp).toContain("runAsUser=0 (pod must not set runAsUser=0)");
  });

  test("server dry run of a namespace label warns about existing pods without saving", () => {
    const rt = MockRuntime.fromSetup({ resources: [ns("t"), pod("hp", "t", "  hostPID: true\n")] }, clock);
    const res = run(rt, "kubectl label --dry-run=server --overwrite ns t pod-security.kubernetes.io/enforce=baseline");
    expect(res).toContain('existing pods in namespace "t" violate the new PodSecurity enforce level "baseline:latest"');
    expect(res).toContain("hp: host namespaces");
    expect(res).toContain("(server dry run)");
    expect(run(rt, "kubectl get ns t --show-labels")).not.toContain("enforce=baseline");
    expect(run(rt, "kubectl label ns t pod-security.kubernetes.io/enforce=strict")).toContain('must be one of privileged, baseline, restricted');
  });

  test("AdmissionConfiguration defaults apply to unlabelled namespaces, labels override, exemptions skip", () => {
    const cfg = "apiVersion: apiserver.config.k8s.io/v1\nkind: AdmissionConfiguration\nplugins:\n- name: PodSecurity\n  configuration:\n    apiVersion: pod-security.admission.config.k8s.io/v1\n    kind: PodSecurityConfiguration\n    defaults:\n      enforce: baseline\n    exemptions:\n      namespaces: [\"exempt\"]\n";
    const rt = MockRuntime.fromSetup({
      files: [{ path: "/etc/kubernetes/pki/pss.yaml", content: cfg }],
      controlPlaneFlags: { "kube-apiserver": { set: { "admission-control-config-file": "/etc/kubernetes/pki/pss.yaml" } } },
      resources: [ns("plain"), ns("exempt"), ns("open", "    pod-security.kubernetes.io/enforce: privileged\n")],
    }, clock);
    expect(rt.podSecurityDefaults()?.enforce).toBe("baseline");
    for (const n of ["plain", "exempt", "open"]) rt.vfs.put(`/root/${n}.yaml`, pod("hp", n, "  hostPID: true\n"));
    expect(run(rt, "kubectl apply -f /root/plain.yaml")).toContain('violates PodSecurity "baseline:latest"');
    expect(run(rt, "kubectl apply -f /root/exempt.yaml")).toContain("created");
    expect(run(rt, "kubectl apply -f /root/open.yaml")).toContain("created");
  });
});

describe("node hardening", () => {
  test("protectKernelDefaults stops the kubelet until the kernel matches", () => {
    const rt = MockRuntime.fromSetup({ files: [{ path: "/etc/sysctl.d/60-x.conf", content: "kernel.panic = 0\n" }] }, clock);
    rt.exec("echo 'protectKernelDefaults: true' >> /var/lib/kubelet/config.yaml");
    rt.exec("systemctl restart kubelet");
    expect(run(rt, "systemctl is-active kubelet")).toMatch(/^(inactive|failed|activating)/);
    expect(run(rt, "journalctl -u kubelet")).toContain("invalid kernel flag: kernel/panic, expected value: 10, actual value: 0");
    rt.exec("sysctl -w kernel.panic=10");
    rt.exec("systemctl restart kubelet");
    expect(run(rt, "systemctl is-active kubelet")).toMatch(/^active/);
    rt.exec("reboot");
    expect(run(rt, "systemctl is-active kubelet")).toMatch(/^(inactive|failed|activating)/);
  });

  test("find -exec, -nouser and symbolic -perm", () => {
    const rt = MockRuntime.fromSetup({ files: [{ path: "/opt/a.sh", content: "x", mode: "777" }, { path: "/opt/b", content: "y", owner: "1234:1234" }] }, clock);
    expect(run(rt, "find /opt -type f -perm -o+w")).toBe("/opt/a.sh\n");
    rt.exec("find /opt -type f -perm -0002 -exec chmod o-w {} \\;");
    expect(rt.vfs.stat("/opt/a.sh")!.mode).toBe("775");
    expect(run(rt, "find /opt -nouser")).toBe("/opt/b\n");
  });

  test("unprivileged user namespaces can be disabled for containers", () => {
    const rt = MockRuntime.fromSetup({ resources: [ns("t"), pod("u", "t", "  securityContext:\n    seccompProfile:\n      type: Unconfined\n")] }, clock);
    expect(run(rt, "kubectl exec -n t u -- unshare -r whoami")).toBe("root\n");
    rt.exec("sysctl -w kernel.unprivileged_userns_clone=0");
    expect(run(rt, "kubectl exec -n t u -- unshare -r whoami")).toContain("Operation not permitted");
  });
});
