/** kube-bench (CIS Kubernetes Benchmark v1.9 subset) evaluated against the live node state. */
import type { Command } from "../shell";
import type { MockRuntime } from "../runtime";
import type { ControlPlaneComponent } from "../../types";
import { MANIFEST_PATH, parseStaticPod } from "../control-plane";
import { fail, ok, parseArgs, C } from "./util";
import { queryOne } from "../k8s";

type Status = "PASS" | "FAIL" | "WARN";

interface BenchCheck {
  id: string;
  text: string;
  target: "master" | "etcd" | "node" | "controlplane" | "policies";
  section: string;
  scored: boolean;
  remediation: string;
  audit: (rt: MockRuntime) => boolean | null; // null = manual review -> WARN
}

export const SECTIONS: Record<string, string> = {
  "1": "Control Plane Security Configuration",
  "1.1": "Control Plane Node Configuration Files",
  "1.2": "API Server",
  "1.3": "Controller Manager",
  "1.4": "Scheduler",
  "2": "Etcd Node Configuration",
  "3": "Control Plane Configuration",
  "3.2": "Logging",
  "4": "Worker Node Security Configuration",
  "4.1": "Worker Node Configuration Files",
  "4.2": "Kubelet",
  "5": "Kubernetes Policies",
  "5.1": "RBAC and Service Accounts",
};

function flags(rt: MockRuntime, c: ControlPlaneComponent): Map<string, string> {
  const p = MANIFEST_PATH[c];
  if (!rt.vfs.isFile(p)) return new Map();
  return parseStaticPod(rt.vfs.read(p)).flags;
}

function modeAtMost(rt: MockRuntime, path: string, max: string): boolean | null {
  const n = rt.vfs.stat(path);
  if (!n) return true; // kube-bench passes when the file does not exist
  const m = n.mode.padStart(3, "0").slice(-3);
  return [0, 1, 2].every((i) => (Number(m[i]) & ~Number(max[i])) === 0);
}

function ownerIs(rt: MockRuntime, path: string, owner: string): boolean {
  const n = rt.vfs.stat(path);
  if (!n) return true;
  return n.owner === owner;
}

function kubeletCfg(rt: MockRuntime): Record<string, unknown> {
  const res = rt.readKubeletConfigFile();
  return res.config ?? {};
}

const fl = (c: ControlPlaneComponent, name: string) => (rt: MockRuntime) => flags(rt, c).get(name);
const flagEq = (c: ControlPlaneComponent, name: string, v: string, defaultOk = false) => (rt: MockRuntime) => {
  const val = fl(c, name)(rt);
  return val === undefined ? defaultOk : val === v;
};
const flagSet = (c: ControlPlaneComponent, ...names: string[]) => (rt: MockRuntime) => names.every((n) => !!fl(c, n)(rt));
const flagNum = (c: ControlPlaneComponent, name: string, min: number) => (rt: MockRuntime) => Number(fl(c, name)(rt) ?? -1) >= min;

const apiFile = MANIFEST_PATH["kube-apiserver"];
const kcmFile = MANIFEST_PATH["kube-controller-manager"];
const schedFile = MANIFEST_PATH["kube-scheduler"];
const etcdFile = MANIFEST_PATH.etcd;

const editApi = (param: string) => `Edit the API server pod specification file ${apiFile}\non the control plane node and set the below parameter.\n${param}`;
const editKcm = (param: string) => `Edit the Controller Manager pod specification file ${kcmFile}\non the control plane node and set the below parameter.\n${param}`;
const editSched = (param: string) => `Edit the Scheduler pod specification file ${schedFile}\non the control plane node and set the below parameter.\n${param}`;
const editEtcd = (param: string) => `Edit the etcd pod specification file ${etcdFile}\non the master node and set the below parameter.\n${param}`;
const editKubelet = (param: string) => `If using a Kubelet config file, edit the file to set ${param}.\nIf using command line arguments, edit the kubelet service file\n/etc/systemd/system/kubelet.service.d/10-kubeadm.conf on each worker node.\nBased on your system, restart the kubelet service. For example,\nsystemctl daemon-reload\nsystemctl restart kubelet.service`;

export const CHECKS: BenchCheck[] = [
  { id: "1.1.1", section: "1.1", target: "master", scored: true, text: "Ensure that the API server pod specification file permissions are set to 600 or more restrictive (Automated)", remediation: `Run the below command (based on the file location on your system) on the\ncontrol plane node.\nFor example, chmod 600 ${apiFile}`, audit: (rt) => modeAtMost(rt, apiFile, "600") },
  { id: "1.1.2", section: "1.1", target: "master", scored: true, text: "Ensure that the API server pod specification file ownership is set to root:root (Automated)", remediation: `Run the below command (based on the file location on your system) on the control plane node.\nFor example, chown root:root ${apiFile}`, audit: (rt) => ownerIs(rt, apiFile, "root:root") },
  { id: "1.1.3", section: "1.1", target: "master", scored: true, text: "Ensure that the controller manager pod specification file permissions are set to 600 or more restrictive (Automated)", remediation: `Run the below command (based on the file location on your system) on the control plane node.\nFor example, chmod 600 ${kcmFile}`, audit: (rt) => modeAtMost(rt, kcmFile, "600") },
  { id: "1.1.4", section: "1.1", target: "master", scored: true, text: "Ensure that the controller manager pod specification file ownership is set to root:root (Automated)", remediation: `chown root:root ${kcmFile}`, audit: (rt) => ownerIs(rt, kcmFile, "root:root") },
  { id: "1.1.5", section: "1.1", target: "master", scored: true, text: "Ensure that the scheduler pod specification file permissions are set to 600 or more restrictive (Automated)", remediation: `Run the below command (based on the file location on your system) on the control plane node.\nFor example, chmod 600 ${schedFile}`, audit: (rt) => modeAtMost(rt, schedFile, "600") },
  { id: "1.1.6", section: "1.1", target: "master", scored: true, text: "Ensure that the scheduler pod specification file ownership is set to root:root (Automated)", remediation: `chown root:root ${schedFile}`, audit: (rt) => ownerIs(rt, schedFile, "root:root") },
  { id: "1.1.7", section: "1.1", target: "master", scored: true, text: "Ensure that the etcd pod specification file permissions are set to 600 or more restrictive (Automated)", remediation: `Run the below command (based on the file location on your system) on the control plane node.\nFor example,\nchmod 600 ${etcdFile}`, audit: (rt) => modeAtMost(rt, etcdFile, "600") },
  { id: "1.1.8", section: "1.1", target: "master", scored: true, text: "Ensure that the etcd pod specification file ownership is set to root:root (Automated)", remediation: `chown root:root ${etcdFile}`, audit: (rt) => ownerIs(rt, etcdFile, "root:root") },
  { id: "1.1.11", section: "1.1", target: "master", scored: true, text: "Ensure that the etcd data directory permissions are set to 700 or more restrictive (Automated)", remediation: "On the etcd server node, get the etcd data directory, passed as an argument --data-dir,\nfrom the command 'ps -ef | grep etcd'.\nRun the below command (based on the etcd data directory found above). For example,\nchmod 700 /var/lib/etcd", audit: (rt) => modeAtMost(rt, fl("etcd", "data-dir")(rt) ?? "/var/lib/etcd", "700") },
  { id: "1.1.12", section: "1.1", target: "master", scored: true, text: "Ensure that the etcd data directory ownership is set to etcd:etcd (Automated)", remediation: "On the etcd server node, get the etcd data directory, passed as an argument --data-dir,\nfrom the command 'ps -ef | grep etcd'.\nRun the below command (based on the etcd data directory found above).\nFor example, chown etcd:etcd /var/lib/etcd", audit: (rt) => ownerIs(rt, fl("etcd", "data-dir")(rt) ?? "/var/lib/etcd", "etcd:etcd") },
  { id: "1.1.13", section: "1.1", target: "master", scored: true, text: "Ensure that the default administrative credential file permissions are set to 600 (Automated)", remediation: "Run the below command (based on the file location on your system) on the control plane node.\nFor example, chmod 600 /etc/kubernetes/admin.conf\nOn Kubernetes 1.29+ the super-admin.conf file should also be modified, if present.\nFor example, chmod 600 /etc/kubernetes/super-admin.conf", audit: (rt) => !!modeAtMost(rt, "/etc/kubernetes/admin.conf", "600") && !!modeAtMost(rt, "/etc/kubernetes/super-admin.conf", "600") },
  { id: "1.1.14", section: "1.1", target: "master", scored: true, text: "Ensure that the default administrative credential file ownership is set to root:root (Automated)", remediation: "chown root:root /etc/kubernetes/admin.conf", audit: (rt) => ownerIs(rt, "/etc/kubernetes/admin.conf", "root:root") },
  { id: "1.1.15", section: "1.1", target: "master", scored: true, text: "Ensure that the scheduler.conf file permissions are set to 600 or more restrictive (Automated)", remediation: "chmod 600 /etc/kubernetes/scheduler.conf", audit: (rt) => modeAtMost(rt, "/etc/kubernetes/scheduler.conf", "600") },
  { id: "1.1.17", section: "1.1", target: "master", scored: true, text: "Ensure that the controller-manager.conf file permissions are set to 600 or more restrictive (Automated)", remediation: "chmod 600 /etc/kubernetes/controller-manager.conf", audit: (rt) => modeAtMost(rt, "/etc/kubernetes/controller-manager.conf", "600") },
  { id: "1.1.19", section: "1.1", target: "master", scored: true, text: "Ensure that the Kubernetes PKI directory and file ownership is set to root:root (Automated)", remediation: "chown -R root:root /etc/kubernetes/pki/", audit: (rt) => [ "/etc/kubernetes/pki", ...rt.vfs.walk("/etc/kubernetes/pki")].every((p) => ownerIs(rt, p, "root:root")) },
  { id: "1.1.21", section: "1.1", target: "master", scored: false, text: "Ensure that the Kubernetes PKI key file permissions are set to 600 (Manual)", remediation: "chmod -R 600 /etc/kubernetes/pki/*.key", audit: (rt) => rt.vfs.list("/etc/kubernetes/pki").filter((f) => f.endsWith(".key")).every((f) => !!modeAtMost(rt, `/etc/kubernetes/pki/${f}`, "600")) },
  { id: "1.2.1", section: "1.2", target: "master", scored: true, text: "Ensure that the --anonymous-auth argument is set to false (Manual)", remediation: editApi("--anonymous-auth=false"), audit: flagEq("kube-apiserver", "anonymous-auth", "false") },
  { id: "1.2.2", section: "1.2", target: "master", scored: true, text: "Ensure that the --token-auth-file parameter is not set (Automated)", remediation: "Follow the documentation and configure alternate mechanisms for authentication. Then,\nedit the API server pod specification file " + apiFile + "\non the control plane node and remove the --token-auth-file=<filename> parameter.", audit: (rt) => !fl("kube-apiserver", "token-auth-file")(rt) },
  { id: "1.2.4", section: "1.2", target: "master", scored: true, text: "Ensure that the --kubelet-client-certificate and --kubelet-client-key arguments are set as appropriate (Automated)", remediation: editApi("--kubelet-client-certificate=<path/to/client-certificate-file>\n--kubelet-client-key=<path/to/client-key-file>"), audit: flagSet("kube-apiserver", "kubelet-client-certificate", "kubelet-client-key") },
  { id: "1.2.5", section: "1.2", target: "master", scored: true, text: "Ensure that the --kubelet-certificate-authority argument is set as appropriate (Automated)", remediation: "Follow the Kubernetes documentation and setup the TLS connection between\nthe apiserver and kubelets. Then, edit the API server pod specification file\n" + apiFile + " on the control plane node and set the\n--kubelet-certificate-authority parameter to the path to the cert file for the certificate authority.\n--kubelet-certificate-authority=<ca-string>", audit: flagSet("kube-apiserver", "kubelet-certificate-authority") },
  { id: "1.2.6", section: "1.2", target: "master", scored: true, text: "Ensure that the --authorization-mode argument is not set to AlwaysAllow (Automated)", remediation: editApi("--authorization-mode to values other than AlwaysAllow.\nOne such example could be as below.\n--authorization-mode=RBAC"), audit: (rt) => !(fl("kube-apiserver", "authorization-mode")(rt) ?? "AlwaysAllow").split(",").includes("AlwaysAllow") },
  { id: "1.2.7", section: "1.2", target: "master", scored: true, text: "Ensure that the --authorization-mode argument includes Node (Automated)", remediation: editApi("--authorization-mode parameter to a value that includes Node.\n--authorization-mode=Node,RBAC"), audit: (rt) => (fl("kube-apiserver", "authorization-mode")(rt) ?? "").split(",").includes("Node") },
  { id: "1.2.8", section: "1.2", target: "master", scored: true, text: "Ensure that the --authorization-mode argument includes RBAC (Automated)", remediation: editApi("--authorization-mode parameter to a value that includes RBAC,\nfor example `--authorization-mode=Node,RBAC`."), audit: (rt) => (fl("kube-apiserver", "authorization-mode")(rt) ?? "").split(",").includes("RBAC") },
  { id: "1.2.10", section: "1.2", target: "master", scored: true, text: "Ensure that the admission control plugin AlwaysAdmit is not set (Automated)", remediation: editApi("Remove AlwaysAdmit from --enable-admission-plugins."), audit: (rt) => !(fl("kube-apiserver", "enable-admission-plugins")(rt) ?? "").split(",").includes("AlwaysAdmit") },
  { id: "1.2.11", section: "1.2", target: "master", scored: false, text: "Ensure that the admission control plugin AlwaysPullImages is set (Manual)", remediation: editApi("--enable-admission-plugins parameter to include AlwaysPullImages.\n--enable-admission-plugins=...,AlwaysPullImages,..."), audit: (rt) => ((fl("kube-apiserver", "enable-admission-plugins")(rt) ?? "").split(",").includes("AlwaysPullImages") ? true : null) },
  { id: "1.2.13", section: "1.2", target: "master", scored: true, text: "Ensure that the admission control plugin ServiceAccount is set (Automated)", remediation: editApi("Ensure that the --disable-admission-plugins parameter does not include ServiceAccount."), audit: (rt) => !(fl("kube-apiserver", "disable-admission-plugins")(rt) ?? "").split(",").includes("ServiceAccount") },
  { id: "1.2.14", section: "1.2", target: "master", scored: true, text: "Ensure that the admission control plugin NamespaceLifecycle is set (Automated)", remediation: editApi("Ensure that the --disable-admission-plugins parameter does not include NamespaceLifecycle."), audit: (rt) => !(fl("kube-apiserver", "disable-admission-plugins")(rt) ?? "").split(",").includes("NamespaceLifecycle") },
  { id: "1.2.15", section: "1.2", target: "master", scored: true, text: "Ensure that the admission control plugin NodeRestriction is set (Automated)", remediation: "Follow the Kubernetes documentation and configure NodeRestriction plug-in on kubelets.\nThen, edit the API server pod specification file " + apiFile + "\non the control plane node and set the --enable-admission-plugins parameter to a\nvalue that includes NodeRestriction.\n--enable-admission-plugins=...,NodeRestriction,...", audit: (rt) => (fl("kube-apiserver", "enable-admission-plugins")(rt) ?? "").split(",").includes("NodeRestriction") },
  { id: "1.2.16", section: "1.2", target: "master", scored: true, text: "Ensure that the --profiling argument is set to false (Automated)", remediation: editApi("--profiling=false"), audit: flagEq("kube-apiserver", "profiling", "false") },
  { id: "1.2.17", section: "1.2", target: "master", scored: true, text: "Ensure that the --audit-log-path argument is set (Automated)", remediation: editApi("--audit-log-path parameter to a suitable path and\nfile where you would like audit logs to be written, for example,\n--audit-log-path=/var/log/apiserver/audit.log"), audit: flagSet("kube-apiserver", "audit-log-path") },
  { id: "1.2.18", section: "1.2", target: "master", scored: true, text: "Ensure that the --audit-log-maxage argument is set to 30 or as appropriate (Automated)", remediation: editApi("--audit-log-maxage parameter to 30\nor as an appropriate number of days, for example,\n--audit-log-maxage=30"), audit: flagNum("kube-apiserver", "audit-log-maxage", 30) },
  { id: "1.2.19", section: "1.2", target: "master", scored: true, text: "Ensure that the --audit-log-maxbackup argument is set to 10 or as appropriate (Automated)", remediation: editApi("--audit-log-maxbackup parameter to 10 or to an appropriate\nvalue. For example,\n--audit-log-maxbackup=10"), audit: flagNum("kube-apiserver", "audit-log-maxbackup", 10) },
  { id: "1.2.20", section: "1.2", target: "master", scored: true, text: "Ensure that the --audit-log-maxsize argument is set to 100 or as appropriate (Automated)", remediation: editApi("--audit-log-maxsize parameter to an appropriate size in MB.\nFor example, to set it as 100 MB, --audit-log-maxsize=100"), audit: flagNum("kube-apiserver", "audit-log-maxsize", 100) },
  { id: "1.2.22", section: "1.2", target: "master", scored: true, text: "Ensure that the --service-account-lookup argument is set to true (Automated)", remediation: editApi("--service-account-lookup=true\nAlternatively, you can delete the --service-account-lookup parameter from this file so\nthat the default takes effect."), audit: flagEq("kube-apiserver", "service-account-lookup", "true", true) },
  { id: "1.2.23", section: "1.2", target: "master", scored: true, text: "Ensure that the --service-account-key-file argument is set as appropriate (Automated)", remediation: editApi("--service-account-key-file parameter\nto the public key file for service accounts. For example,\n--service-account-key-file=<filename>"), audit: flagSet("kube-apiserver", "service-account-key-file") },
  { id: "1.2.24", section: "1.2", target: "master", scored: true, text: "Ensure that the --etcd-certfile and --etcd-keyfile arguments are set as appropriate (Automated)", remediation: editApi("--etcd-certfile=</path/to/client-certificate-file>\n--etcd-keyfile=</path/to/client-key-file>"), audit: flagSet("kube-apiserver", "etcd-certfile", "etcd-keyfile") },
  { id: "1.2.25", section: "1.2", target: "master", scored: true, text: "Ensure that the --tls-cert-file and --tls-private-key-file arguments are set as appropriate (Automated)", remediation: editApi("--tls-cert-file=</path/to/tls-certificate-file>\n--tls-private-key-file=</path/to/tls-key-file>"), audit: flagSet("kube-apiserver", "tls-cert-file", "tls-private-key-file") },
  { id: "1.2.26", section: "1.2", target: "master", scored: true, text: "Ensure that the --client-ca-file argument is set as appropriate (Automated)", remediation: editApi("--client-ca-file=<path/to/client-ca-file>"), audit: flagSet("kube-apiserver", "client-ca-file") },
  { id: "1.2.27", section: "1.2", target: "master", scored: true, text: "Ensure that the --etcd-cafile argument is set as appropriate (Automated)", remediation: editApi("--etcd-cafile=<path/to/ca-file>"), audit: flagSet("kube-apiserver", "etcd-cafile") },
  { id: "1.2.28", section: "1.2", target: "master", scored: false, text: "Ensure that the --encryption-provider-config argument is set as appropriate (Manual)", remediation: "Follow the Kubernetes documentation and configure a EncryptionConfig file.\nThen, edit the API server pod specification file " + apiFile + "\non the control plane node and set the --encryption-provider-config parameter to the path of that file.\nFor example, --encryption-provider-config=</path/to/EncryptionConfig/File>", audit: (rt) => (fl("kube-apiserver", "encryption-provider-config")(rt) ? true : null) },
  { id: "1.3.2", section: "1.3", target: "master", scored: true, text: "Ensure that the --profiling argument is set to false (Automated)", remediation: editKcm("--profiling=false"), audit: flagEq("kube-controller-manager", "profiling", "false") },
  { id: "1.3.3", section: "1.3", target: "master", scored: true, text: "Ensure that the --use-service-account-credentials argument is set to true (Automated)", remediation: editKcm("--use-service-account-credentials=true"), audit: flagEq("kube-controller-manager", "use-service-account-credentials", "true") },
  { id: "1.3.4", section: "1.3", target: "master", scored: true, text: "Ensure that the --service-account-private-key-file argument is set as appropriate (Automated)", remediation: editKcm("--service-account-private-key-file=<filename>"), audit: flagSet("kube-controller-manager", "service-account-private-key-file") },
  { id: "1.3.5", section: "1.3", target: "master", scored: true, text: "Ensure that the --root-ca-file argument is set as appropriate (Automated)", remediation: editKcm("--root-ca-file=<path/to/file>"), audit: flagSet("kube-controller-manager", "root-ca-file") },
  { id: "1.3.7", section: "1.3", target: "master", scored: true, text: "Ensure that the --bind-address argument is set to 127.0.0.1 (Automated)", remediation: editKcm("--bind-address=127.0.0.1"), audit: flagEq("kube-controller-manager", "bind-address", "127.0.0.1") },
  { id: "1.4.1", section: "1.4", target: "master", scored: true, text: "Ensure that the --profiling argument is set to false (Automated)", remediation: editSched("--profiling=false"), audit: flagEq("kube-scheduler", "profiling", "false") },
  { id: "1.4.2", section: "1.4", target: "master", scored: true, text: "Ensure that the --bind-address argument is set to 127.0.0.1 (Automated)", remediation: editSched("--bind-address=127.0.0.1"), audit: flagEq("kube-scheduler", "bind-address", "127.0.0.1") },
  { id: "2.1", section: "2", target: "etcd", scored: true, text: "Ensure that the --cert-file and --key-file arguments are set as appropriate (Automated)", remediation: editEtcd("--cert-file=</path/to/ca-file>\n--key-file=</path/to/key-file>"), audit: flagSet("etcd", "cert-file", "key-file") },
  { id: "2.2", section: "2", target: "etcd", scored: true, text: "Ensure that the --client-cert-auth argument is set to true (Automated)", remediation: editEtcd("--client-cert-auth=\"true\""), audit: flagEq("etcd", "client-cert-auth", "true") },
  { id: "2.3", section: "2", target: "etcd", scored: true, text: "Ensure that the --auto-tls argument is not set to true (Automated)", remediation: editEtcd("Either remove the --auto-tls parameter or set it to false.\n--auto-tls=false"), audit: (rt) => fl("etcd", "auto-tls")(rt) !== "true" && fl("etcd", "auto-tls")(rt) !== "" },
  { id: "2.4", section: "2", target: "etcd", scored: true, text: "Ensure that the --peer-cert-file and --peer-key-file arguments are set as appropriate (Automated)", remediation: editEtcd("--peer-client-file=</path/to/peer-cert-file>\n--peer-key-file=</path/to/peer-key-file>"), audit: flagSet("etcd", "peer-cert-file", "peer-key-file") },
  { id: "2.5", section: "2", target: "etcd", scored: true, text: "Ensure that the --peer-client-cert-auth argument is set to true (Automated)", remediation: editEtcd("--peer-client-cert-auth=true"), audit: flagEq("etcd", "peer-client-cert-auth", "true") },
  { id: "2.6", section: "2", target: "etcd", scored: true, text: "Ensure that the --peer-auto-tls argument is not set to true (Automated)", remediation: editEtcd("Either remove the --peer-auto-tls parameter or set it to false.\n--peer-auto-tls=false"), audit: (rt) => fl("etcd", "peer-auto-tls")(rt) !== "true" && fl("etcd", "peer-auto-tls")(rt) !== "" },
  { id: "3.2.1", section: "3.2", target: "controlplane", scored: false, text: "Ensure that a minimal audit policy is created (Manual)", remediation: "Create an audit policy file for your cluster.", audit: (rt) => (fl("kube-apiserver", "audit-policy-file")(rt) ? true : null) },
  { id: "4.1.1", section: "4.1", target: "node", scored: true, text: "Ensure that the kubelet service file permissions are set to 600 or more restrictive (Automated)", remediation: "Run the below command (based on the file location on your system) on the each worker node.\nFor example, chmod 600 /etc/systemd/system/kubelet.service.d/10-kubeadm.conf", audit: (rt) => modeAtMost(rt, "/etc/systemd/system/kubelet.service.d/10-kubeadm.conf", "600") },
  { id: "4.1.2", section: "4.1", target: "node", scored: true, text: "Ensure that the kubelet service file ownership is set to root:root (Automated)", remediation: "chown root:root /etc/systemd/system/kubelet.service.d/10-kubeadm.conf", audit: (rt) => ownerIs(rt, "/etc/systemd/system/kubelet.service.d/10-kubeadm.conf", "root:root") },
  { id: "4.1.5", section: "4.1", target: "node", scored: true, text: "Ensure that the --kubeconfig kubelet.conf file permissions are set to 600 or more restrictive (Automated)", remediation: "chmod 600 /etc/kubernetes/kubelet.conf", audit: (rt) => modeAtMost(rt, "/etc/kubernetes/kubelet.conf", "600") },
  { id: "4.1.6", section: "4.1", target: "node", scored: true, text: "Ensure that the --kubeconfig kubelet.conf file ownership is set to root:root (Automated)", remediation: "chown root:root /etc/kubernetes/kubelet.conf", audit: (rt) => ownerIs(rt, "/etc/kubernetes/kubelet.conf", "root:root") },
  { id: "4.1.9", section: "4.1", target: "node", scored: true, text: "If the kubelet config.yaml configuration file is being used validate permissions set to 600 or more restrictive (Automated)", remediation: "Run the following command (using the config file location identified in the Audit step)\nchmod 600 /var/lib/kubelet/config.yaml", audit: (rt) => modeAtMost(rt, "/var/lib/kubelet/config.yaml", "600") },
  { id: "4.1.10", section: "4.1", target: "node", scored: true, text: "If the kubelet config.yaml configuration file is being used validate file ownership is set to root:root (Automated)", remediation: "chown root:root /var/lib/kubelet/config.yaml", audit: (rt) => ownerIs(rt, "/var/lib/kubelet/config.yaml", "root:root") },
  { id: "4.2.1", section: "4.2", target: "node", scored: true, text: "Ensure that the --anonymous-auth argument is set to false (Automated)", remediation: editKubelet("`authentication: anonymous: enabled` to `false`"), audit: (rt) => queryOne(kubeletCfg(rt), "authentication.anonymous.enabled") === false },
  { id: "4.2.2", section: "4.2", target: "node", scored: true, text: "Ensure that the --authorization-mode argument is not set to AlwaysAllow (Automated)", remediation: editKubelet("`authorization.mode` to Webhook"), audit: (rt) => (queryOne(kubeletCfg(rt), "authorization.mode") ?? "AlwaysAllow") !== "AlwaysAllow" },
  { id: "4.2.3", section: "4.2", target: "node", scored: true, text: "Ensure that the --client-ca-file argument is set as appropriate (Automated)", remediation: editKubelet("`authentication.x509.clientCAFile` to the location of the client CA file"), audit: (rt) => !!queryOne(kubeletCfg(rt), "authentication.x509.clientCAFile") },
  { id: "4.2.4", section: "4.2", target: "node", scored: false, text: "Verify that the --read-only-port argument is set to 0 (Manual)", remediation: editKubelet("`readOnlyPort` to 0"), audit: (rt) => Number(queryOne(kubeletCfg(rt), "readOnlyPort") ?? 0) === 0 },
  { id: "4.2.5", section: "4.2", target: "node", scored: false, text: "Ensure that the --streaming-connection-idle-timeout argument is not set to 0 (Manual)", remediation: editKubelet("`streamingConnectionIdleTimeout` to a value other than 0"), audit: (rt) => (String(queryOne(kubeletCfg(rt), "streamingConnectionIdleTimeout") ?? "4h") !== "0" ? true : null) },
  { id: "4.2.6", section: "4.2", target: "node", scored: true, text: "Ensure that the --protect-kernel-defaults argument is set to true (Automated)", remediation: editKubelet("`protectKernelDefaults` to `true`"), audit: (rt) => queryOne(kubeletCfg(rt), "protectKernelDefaults") === true },
  { id: "4.2.7", section: "4.2", target: "node", scored: true, text: "Ensure that the --make-iptables-util-chains argument is set to true (Automated)", remediation: editKubelet("`makeIPTablesUtilChains` to `true`"), audit: (rt) => queryOne(kubeletCfg(rt), "makeIPTablesUtilChains") !== false },
  { id: "4.2.10", section: "4.2", target: "node", scored: true, text: "Ensure that the --rotate-certificates argument is not set to false (Automated)", remediation: editKubelet("`rotateCertificates` to `true` or remove it"), audit: (rt) => queryOne(kubeletCfg(rt), "rotateCertificates") !== false },
  { id: "4.2.11", section: "4.2", target: "node", scored: false, text: "Verify that the RotateKubeletServerCertificate argument is set to true (Manual)", remediation: editKubelet("`featureGates.RotateKubeletServerCertificate` to `true`"), audit: (rt) => (queryOne(kubeletCfg(rt), "featureGates.RotateKubeletServerCertificate") === false ? false : null) },
  { id: "5.1.1", section: "5.1", target: "policies", scored: false, text: "Ensure that the cluster-admin role is only used where required (Manual)", remediation: "Identify all clusterrolebindings to the cluster-admin role. Check if they are used and\nif they need this role or if they could use a role with fewer privileges.", audit: () => null },
  { id: "5.1.6", section: "5.1", target: "policies", scored: false, text: "Ensure that Service Account Tokens are only mounted where necessary (Manual)", remediation: "Modify the definition of ServiceAccounts and Pods which do not need to mount service\naccount tokens to disable it, with `automountServiceAccountToken: false`.", audit: () => null },
];

const TARGET_TITLES: Record<string, [string, string]> = {
  master: ["1", "Control Plane Security Configuration"],
  etcd: ["2", "Etcd Node Configuration"],
  controlplane: ["3", "Control Plane Configuration"],
  node: ["4", "Worker Node Security Configuration"],
  policies: ["5", "Kubernetes Policies"],
};

export function runBench(rt: MockRuntime, targets: string[], only?: string[]): { results: { check: BenchCheck; status: Status }[] } {
  const results = CHECKS.filter((c) => targets.includes(c.target) && (!only || only.some((o) => c.id === o || c.id.startsWith(o + ".")))).map((check) => {
    const r = check.audit(rt);
    const status: Status = r === null ? "WARN" : r ? "PASS" : check.scored ? "FAIL" : "WARN";
    return { check, status };
  });
  return { results };
}

export const kubeBench: Command = (ctx) => {
  const args = ctx.argv.slice(1).filter((x) => x !== "run");
  if (args[0] === "version" || args.includes("--version")) return ok("0.8.0\n");
  const a = parseArgs(args, { bool: ["noremediations", "nosummary", "nototals", "json", "scored", "unscored", "include-test-output"], string: ["targets", "check", "benchmark", "version", "config-dir", "outputfile", "group"] });
  const targets = String(a.flags.targets ?? "master,etcd,controlplane,node,policies").split(",").map((t) => t.trim());
  const bad = targets.find((t) => !TARGET_TITLES[t]);
  if (bad) return fail(`The specified --targets "${bad}" are not configured for the CIS Benchmark cis-1.9\nValid targets [master etcd controlplane node policies]`);
  const only = a.flags.check ? String(a.flags.check).split(",").map((x) => x.trim()) : a.flags.group ? String(a.flags.group).split(",") : undefined;
  const { results } = runBench(ctx.rt, targets, only);
  if (a.flags.json) {
    return ok(JSON.stringify({ Controls: targets.map((t) => ({ id: TARGET_TITLES[t][0], text: TARGET_TITLES[t][1], node_type: t, tests: results.filter((r) => r.check.target === t).map((r) => ({ test_number: r.check.id, test_desc: r.check.text, status: r.status, remediation: r.check.remediation, scored: r.check.scored })) })) }, null, 2) + "\n");
  }
  const color = (s: Status) => (s === "PASS" ? C.green(`[${s}]`) : s === "FAIL" ? C.red(`[${s}]`) : C.yellow(`[${s}]`));
  let out = "";
  let totals = { PASS: 0, FAIL: 0, WARN: 0 };
  for (const t of targets) {
    const rs = results.filter((r) => r.check.target === t);
    if (!rs.length) continue;
    const [num, title] = TARGET_TITLES[t];
    out += `${C.blue("[INFO]")} ${num} ${title}\n`;
    let lastSection = "";
    for (const r of rs) {
      if (r.check.section !== lastSection && r.check.section.includes(".")) {
        out += `${C.blue("[INFO]")} ${r.check.section} ${SECTIONS[r.check.section] ?? ""}\n`;
        lastSection = r.check.section;
      }
      out += `${color(r.status)} ${r.check.id} ${r.check.text}\n`;
    }
    const failing = rs.filter((r) => r.status !== "PASS");
    if (!a.flags.noremediations && failing.length) {
      out += `\n== Remediations ${t} ==\n`;
      for (const r of failing) out += `${r.check.id} ${r.check.remediation}\n\n`;
    }
    const s = { PASS: rs.filter((r) => r.status === "PASS").length, FAIL: rs.filter((r) => r.status === "FAIL").length, WARN: rs.filter((r) => r.status === "WARN").length };
    totals = { PASS: totals.PASS + s.PASS, FAIL: totals.FAIL + s.FAIL, WARN: totals.WARN + s.WARN };
    if (!a.flags.nosummary) out += `\n== Summary ${t} ==\n${s.PASS} checks PASS\n${s.FAIL} checks FAIL\n${s.WARN} checks WARN\n0 checks INFO\n\n`;
  }
  if (!a.flags.nototals && targets.length > 1) out += `== Summary total ==\n${totals.PASS} checks PASS\n${totals.FAIL} checks FAIL\n${totals.WARN} checks WARN\n0 checks INFO\n\n`;
  if (!results.length) return fail(`No checks matched ${a.flags.check ?? ""}`);
  if (a.flags.outputfile) {
    ctx.rt.vfs.write(String(a.flags.outputfile).startsWith("/") ? String(a.flags.outputfile) : `${ctx.rt.state.cwd}/${a.flags.outputfile}`, out.replace(/\x1b\[[0-9;]*m/g, ""));
    return ok();
  }
  return ok(out);
};
