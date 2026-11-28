import { describe, expect, test } from "vitest";
import { MockRuntime } from "@/lib/runtime/runtime";
import { stripAnsi } from "@/lib/runtime/commands/util";
import { apparmorAllows, apparmorGlob } from "@/lib/runtime/apparmor";
import { readSshdConfig, effectiveSshd } from "@/lib/runtime/sshd";

const clock = () => Date.UTC(2026, 0, 15, 10, 0, 0);
const run = (rt: MockRuntime, cmd: string) => stripAnsi(rt.exec(cmd).output);
const pod = (name: string, spec = "") => `apiVersion: v1\nkind: Pod\nmetadata:\n  name: ${name}\n  namespace: default\nspec:\n${spec}  containers:\n  - name: app\n    image: busybox:1.36\n    command: ["sleep", "3600"]\n`;

describe("AppArmor", () => {
  test("globs and deny precedence", () => {
    expect(apparmorGlob("/tmp/**").test("/tmp/a/b")).toBe(true);
    expect(apparmorGlob("/tmp/*").test("/tmp/a/b")).toBe(false);
    expect(apparmorGlob("/{etc,usr}/**").test("/usr/bin/x")).toBe(true);
    expect(apparmorAllows(["file", "deny /** w"], "/tmp/x", "w")).toBe(false);
    expect(apparmorAllows(["deny /** w", "/tmp/** rw"], "/tmp/x", "w")).toBe(false);
    expect(apparmorAllows(["/** r", "/tmp/** rw"], "/tmp/x", "w")).toBe(true);
    expect(apparmorAllows(["/** r", "/tmp/** rw"], "/etc/x", "w")).toBe(false);
  });

  test("pods wait for their profile, then writes are mediated; complain mode only logs", () => {
    const profile = "profile tmp-only flags=(attach_disconnected) {\n  /** r,\n  /tmp/** rw,\n}\n";
    const rt = MockRuntime.fromSetup({ files: [{ path: "/etc/apparmor.d/tmp-only", content: profile }], resources: [pod("web", "  securityContext:\n    appArmorProfile:\n      type: Localhost\n      localhostProfile: tmp-only\n")] }, clock);
    expect(run(rt, "kubectl get pod web")).toContain("CreateContainerError");
    rt.exec("apparmor_parser -r /etc/apparmor.d/tmp-only");
    expect(run(rt, "kubectl get pod web")).toContain("Running");
    expect(run(rt, "kubectl exec web -- touch /tmp/ok")).toBe("");
    expect(run(rt, "kubectl exec web -- touch /etc/no")).toContain("Permission denied");
    rt.exec("aa-complain /etc/apparmor.d/tmp-only");
    expect(rt.vfs.read("/etc/apparmor.d/tmp-only")).toContain("flags=(attach_disconnected,complain)");
    expect(run(rt, "kubectl exec web -- touch /etc/no")).toBe("");
  });

  test("profiles in /etc/apparmor.d come back after a reboot, others do not", () => {
    const rt = MockRuntime.fromSetup({ files: [{ path: "/root/p", content: "profile p {\n  file,\n}\n" }] }, clock);
    rt.exec("apparmor_parser -r /root/p");
    expect(rt.state.apparmor.p).toBe("enforce");
    rt.exec("reboot");
    expect(rt.state.apparmor.p).toBeUndefined();
    expect(rt.state.apparmor["k8s-apparmor-example-deny-write"]).toBe("enforce");
  });
});

describe("seccomp", () => {
  test("Localhost profiles return errors or kill, RuntimeDefault blocks unshare", () => {
    const profile = JSON.stringify({ defaultAction: "SCMP_ACT_ALLOW", syscalls: [{ names: ["fchmodat"], action: "SCMP_ACT_ERRNO" }, { names: ["unshare"], action: "SCMP_ACT_KILL_PROCESS" }] });
    const rt = MockRuntime.fromSetup({
      files: [{ path: "/var/lib/kubelet/seccomp/profiles/p.json", content: profile }],
      resources: [pod("local", "  securityContext:\n    seccompProfile:\n      type: Localhost\n      localhostProfile: profiles/p.json\n"), pod("rd", "  securityContext:\n    seccompProfile:\n      type: RuntimeDefault\n"), pod("open")],
    }, clock);
    expect(run(rt, "kubectl exec local -- chmod 700 /tmp")).toContain("Operation not permitted");
    const killed = rt.exec("kubectl exec local -- unshare -r whoami");
    expect(killed.code).toBe(159);
    expect(run(rt, "kubectl exec rd -- unshare -r whoami")).toContain("Operation not permitted");
    expect(run(rt, "kubectl exec open -- unshare -r whoami")).toBe("root\n");
  });

  test("a profile that blocks execve keeps the container from starting", () => {
    const rt = MockRuntime.fromSetup({ resources: [pod("strict", "  securityContext:\n    seccompProfile:\n      type: Localhost\n      localhostProfile: profiles/violation.json\n")] }, clock);
    expect(run(rt, "kubectl get pod strict")).toContain("CrashLoopBackOff");
  });

  test("seccompDefault applies to containers created after the kubelet restart", () => {
    const rt = MockRuntime.fromSetup({ resources: [pod("old")] }, clock);
    rt.exec("echo 'seccompDefault: true' >> /var/lib/kubelet/config.yaml");
    rt.exec("systemctl restart kubelet");
    expect(run(rt, "kubectl exec old -- unshare -r whoami")).toBe("root\n");
    rt.exec("kubectl get pod old -o yaml > /root/old.yaml");
    rt.exec("kubectl replace --force -f /root/old.yaml");
    expect(run(rt, "kubectl exec old -- unshare -r whoami")).toContain("Operation not permitted");
  });
});

describe("sysctl", () => {
  test("runtime changes are lost at reboot, files apply in lexical order", () => {
    const rt = MockRuntime.fromSetup({ files: [{ path: "/etc/sysctl.d/99-late.conf", content: "kernel.dmesg_restrict = 0\n" }] }, clock);
    rt.exec("sysctl -w kernel.kptr_restrict=2");
    expect(run(rt, "sysctl -n kernel.kptr_restrict")).toBe("2\n");
    rt.exec("echo 'kernel.dmesg_restrict = 1' > /etc/sysctl.d/90-early.conf");
    rt.exec("reboot");
    expect(run(rt, "sysctl -n kernel.kptr_restrict")).toBe("1\n");
    expect(run(rt, "sysctl -n kernel.dmesg_restrict")).toBe("0\n");
    expect(run(rt, "sysctl -w kernel.nope=1")).toContain("cannot stat /proc/sys/kernel/nope");
  });

  test("pods with unsafe sysctls are rejected unless the kubelet allows them", () => {
    const tuned = pod("tuned", "  securityContext:\n    sysctls:\n    - name: net.core.somaxconn\n      value: \"1024\"\n");
    const rt = MockRuntime.fromSetup({ resources: [tuned, pod("safe", "  securityContext:\n    sysctls:\n    - name: net.ipv4.ip_unprivileged_port_start\n      value: \"0\"\n")] }, clock);
    expect(run(rt, "kubectl get pod tuned")).toContain("SysctlForbidden");
    expect(run(rt, "kubectl get pod safe")).toContain("Running");
    const allowed = MockRuntime.fromSetup({ kubeletConfig: { allowedUnsafeSysctls: ["net.core.*"] }, resources: [tuned] }, clock);
    expect(run(allowed, "kubectl exec tuned -- sysctl -n net.core.somaxconn")).toBe("1024\n");
  });
});

describe("kernel modules", () => {
  test("install /bin/false blocks modprobe, blacklist alone does not, insmod bypasses both", () => {
    const rt = MockRuntime.fromSetup({ modules: ["dccp"], files: [{ path: "/etc/modprobe.d/x.conf", content: "blacklist sctp\ninstall dccp /bin/false\n" }, { path: "/etc/modprobe.d/ignored", content: "install rds /bin/false\n" }] }, clock);
    expect(run(rt, "rmmod overlay")).toContain("in use");
    rt.exec("modprobe -r dccp");
    expect(run(rt, "modprobe dccp")).toContain("could not insert 'dccp'");
    expect(run(rt, "modprobe -n -v dccp")).toBe("install /bin/false\n");
    rt.exec("modprobe sctp");
    rt.exec("modprobe rds");
    expect(run(rt, "lsmod")).toMatch(/^sctp\s/m);
    expect(run(rt, "lsmod")).toMatch(/^rds\s/m);
    rt.exec("insmod /lib/modules/5.15.0-122-generic/kernel/net/dccp/dccp.ko");
    expect(run(rt, "lsmod")).toMatch(/^dccp\s/m);
  });
});

describe("services and packages", () => {
  test("socket units reopen a stopped service until masked", () => {
    const rt = MockRuntime.fromSetup({ packages: { rpcbind: "1.2.6-2build1" } }, clock);
    expect(run(rt, "systemctl stop rpcbind")).toContain("can still be activated by");
    expect(run(rt, "ss -tlnp")).toContain('0.0.0.0:111');
    rt.exec("systemctl disable rpcbind");
    rt.exec("reboot");
    expect(run(rt, "systemctl is-active rpcbind")).toBe("active\n");
    rt.exec("systemctl disable --now rpcbind.socket rpcbind");
    rt.exec("systemctl mask rpcbind.socket rpcbind");
    rt.exec("reboot");
    expect(run(rt, "ss -tlnp")).not.toContain(":111 ");
    expect(run(rt, "systemctl start rpcbind")).toContain("masked");
  });

  test("apt remove leaves configuration (rc), purge deletes it", () => {
    const rt = MockRuntime.fromSetup({ packages: { vsftpd: "3.0.5-0ubuntu1.1" } }, clock);
    expect(run(rt, "ss -tlnp")).toContain(":21 ");
    rt.exec("apt-get remove -y vsftpd");
    expect(run(rt, "dpkg -l")).toMatch(/^rc\s+vsftpd/m);
    expect(run(rt, "ss -tlnp")).not.toContain(":21 ");
    rt.exec("apt-get purge -y vsftpd");
    expect(run(rt, "dpkg -l")).not.toContain("vsftpd");
    expect(rt.vfs.exists("/etc/vsftpd.conf")).toBe(false);
  });

  test("setuid bits are listed by find -perm and shown by ls", () => {
    const rt = MockRuntime.fromSetup({ chmod: [{ path: "/usr/bin/find", mode: "4755" }] }, clock);
    expect(run(rt, "find / -perm -4000 -type f")).toContain("/usr/bin/find\n");
    expect(run(rt, "ls -l /usr/bin/find")).toMatch(/^-rwsr-xr-x/);
    rt.exec("chmod u-s /usr/bin/find");
    expect(rt.vfs.stat("/usr/bin/find")?.mode).toBe("755");
  });
});

describe("accounts, sudo and ssh", () => {
  test("user lifecycle", () => {
    const rt = MockRuntime.fromSetup({}, clock);
    rt.exec("useradd -m -s /bin/bash -G sudo bob");
    expect(run(rt, "id bob")).toBe("uid=1001(bob) gid=1001(bob) groups=1001(bob),27(sudo)\n");
    rt.exec("usermod -L -e 1 bob");
    expect(run(rt, "passwd -S bob")).toMatch(/^bob L /);
    expect(run(rt, "su -c whoami bob")).toContain("Your account has expired");
    rt.exec("usermod -G '' bob");
    expect(run(rt, "groups bob")).toBe("bob : bob\n");
    rt.exec("userdel -r bob");
    expect(run(rt, "getent passwd bob")).toBe("");
    expect(rt.vfs.exists("/home/bob")).toBe(false);
  });

  test("sudoers: ignored file names, permissions and rule listing", () => {
    const rt = MockRuntime.fromSetup({ files: [{ path: "/etc/sudoers.d/ops.conf", content: "candidate ALL=(ALL) NOPASSWD: ALL\n", mode: "440" }, { path: "/etc/sudoers.d/bad", content: "candidate ALL=(ALL) NOPASSWD ALL\n", mode: "440" }] }, clock);
    expect(run(rt, "visudo -c")).toContain("/etc/sudoers.d/bad:1:1: syntax error");
    expect(run(rt, "sudo -l -U candidate")).toContain("syntax error");
    rt.exec("rm /etc/sudoers.d/bad");
    expect(run(rt, "sudo -l -U candidate")).toContain("(ALL : ALL) ALL");
    expect(run(rt, "sudo -l -U candidate")).not.toContain("NOPASSWD");
    rt.exec("mv /etc/sudoers.d/ops.conf /etc/sudoers.d/ops");
    expect(run(rt, "sudo -l -U candidate")).toContain("(ALL) NOPASSWD: ALL");
    rt.exec("chmod 644 /etc/sudoers.d/ops");
    expect(run(rt, "visudo -c")).toContain("bad permissions, should be mode 0440");
  });

  test("sshd: first value wins, drop-ins override, the daemon keeps what it loaded", () => {
    const rt = MockRuntime.fromSetup({ files: [{ path: "/etc/ssh/sshd_config.d/50-cloud-init.conf", content: "PasswordAuthentication yes\n" }] }, clock);
    rt.exec("echo 'PasswordAuthentication no' >> /etc/ssh/sshd_config");
    expect(effectiveSshd(readSshdConfig(rt.vfs)).passwordauthentication).toBe("yes");
    rt.exec("echo 'PasswordAuthentication no' > /etc/ssh/sshd_config.d/50-cloud-init.conf");
    expect(run(rt, "sshd -T")).toContain("\npasswordauthentication no\n");
    expect(run(rt, "ssh -o BatchMode=yes root@localhost")).toContain("Permission denied (publickey,password).");
    rt.exec("systemctl restart ssh");
    expect(run(rt, "ssh -o BatchMode=yes root@localhost")).toContain("Permission denied (publickey).");
    rt.exec("echo 'PermitRootLogn no' >> /etc/ssh/sshd_config");
    expect(rt.exec("sshd -t").code).toBe(255);
    expect(run(rt, "systemctl restart ssh")).toContain("failed");
    expect(run(rt, "ssh root@localhost")).toContain("Connection refused");
  });

  test("ufw rules, confirmation prompt and boot persistence", () => {
    const rt = MockRuntime.fromSetup({}, clock);
    expect(run(rt, "ufw allow 2379:2380")).toContain("Must specify 'tcp' or 'udp'");
    rt.exec("ufw allow proto tcp from 10.10.0.0/16 to any port 22");
    expect(run(rt, "ufw enable")).toContain("Aborted");
    expect(run(rt, "echo y | ufw enable")).toContain("Firewall is active");
    expect(run(rt, "ufw status")).toMatch(/^22\/tcp\s+ALLOW\s+10\.10\.0\.0\/16$/m);
    rt.exec("reboot");
    expect(run(rt, "ufw status")).toContain("Status: active");
    rt.exec("ufw disable");
    rt.exec("reboot");
    expect(run(rt, "ufw status")).toBe("Status: inactive\n");
  });
});
