# Kube Cert Lab

A gamified training platform for the three Kubernetes certifications: **CKA** (Certified Kubernetes Administrator), **CKAD** (Certified Kubernetes Application Developer) and **CKS** (Certified Kubernetes Security Specialist). Pick a track in the sidebar; labs, flashcards, the exam simulator, the skill tree and the dashboard all follow the active track, while XP, levels, streaks and badges are shared. It combines:

- **Lab Arena**: hands-on scenarios in a simulated kubeadm cluster that runs entirely in the browser. You get a real terminal (Xterm.js) and a vi/nano editor, and an automatic verifier checks your work.
- **Flashcards**: spaced repetition with the SM-2 algorithm (Again / Hard / Good / Easy).
- **Exam Simulator**: a timed 120-minute exam mode and an untimed practice mode with explanations for every option.
- **Gamification**: XP, levels, five ranks (Pod Rookie → Node Hardener → Cluster Defender → SecOps Architect → CKS Grandmaster), 19 badges (including per-track and "Kubestronaut" for passing all three exam simulations), hints that cost XP, daily streaks and a skill tree per track built from the official curriculum domains.

Everything runs client-side. Progress is stored in LocalStorage, and in-progress lab environments are stored in IndexedDB so you can close the tab and resume later. A Prisma/PostgreSQL schema is included for future account sync.

## Quick start

```bash
npm install
npm run dev          # http://localhost:3000
npm test             # unit tests + every lab's reference solution
npm run typecheck
npm run build && npm start
```

Requires Node.js 20.9 or newer.

## Tech stack

Next.js 16 (App Router), React 19, TypeScript, Tailwind CSS 4, shadcn/ui-style components (Radix), Lucide icons, Framer Motion, Xterm.js, `yaml`, Vitest.

## Project layout

```
src/
  app/                      Routes: / (dashboard), /labs, /labs/[id], /flashcards, /exam, /skills
  components/
    ui/                     Button, Card, Badge, Progress, Tabs, Dialog
    layout/app-shell.tsx    Sidebar with level, rank, streak and XP bar
    lab/                    LabArena, Terminal (xterm line editor), EditorPane (vi/nano), LabList
    flashcards/             FlashcardDeck (3D flip, SM-2 grading, keyboard shortcuts)
    exam/                   ExamSimulator (exam + practice modes, results breakdown)
    skills/                 SkillTree
    gamification/           XP bar, toasts, level-up modal, badge icons
  data/
    labs/labs-001-020.json  CKS lab batches (20 labs per file: labs-001-020, labs-021-040, ...)
    flashcards/flashcards.json, questions/questions.json   CKS cards and questions
    cka/labs/labs-001-020.json ... labs-181-200.json, cka/flashcards.json, cka/questions.json
    ckad/labs/labs-001-020.json ... labs-181-200.json, ckad/flashcards.json, ckad/questions.json
  lib/
    types.ts                Lab, Check, Flashcard, Question, UserProgress, ...
    certs.ts                The three tracks (name, exam length, pass mark, colours, id prefixes)
    domains.ts              Curriculum domains per track: weights, planned lab counts and skills
    content/                Content registry and load-time validation
    srs/sm2.ts              SM-2 scheduler
    gamification/           XP formulas, ranks, badges and the pure progress engine
    runtime/                The simulated Kubernetes node and cluster (see below)
    verify/engine.ts        Objective checks against the live runtime
    storage/                LocalStorage progress store, IndexedDB lab snapshots
    store/progress-context  React context that wires it all together
prisma/schema.prisma        PostgreSQL schema for server-side persistence
tests/                      Vitest suites
```

## The lab runtime

`src/lib/runtime` is a deterministic, serialisable simulation of a kubeadm control plane node (`controlplane`, Kubernetes v1.31) plus a worker (`node01`).

- **Filesystem**: an in-memory VFS with modes and owners. It is seeded with `/etc/kubernetes/manifests`, `/etc/kubernetes/pki` (simulated PEM certificates and keys), kubeconfigs, `/var/lib/kubelet/config.yaml`, `/etc/falco`, `/etc/apparmor.d`, `/var/lib/etcd`, seccomp profiles and the Kubernetes binaries.
- **Control plane**: static pod manifests are parsed on every change. An unknown flag, an invalid boolean, a missing or unmounted file, or broken YAML takes the component down exactly like the real kubelet would. While the API server is down, kubectl answers `connection refused` and `crictl ps -a` shows the crashed container.
- **Cluster API**: objects with validation, Pod Security Admission, RBAC behind the API server's `--authorization-mode` chain (Node, RBAC, AlwaysAllow, AlwaysDeny), NetworkPolicy evaluation (pod/namespace selectors, ipBlock, ports, named ports, DNS), Services, Ingress with TLS, Secrets with encryption-at-rest tracking (a Secret written with a key that is no longer configured becomes unreadable), Deployments/ReplicaSets/DaemonSets reconciling to pods, RuntimeClass, and pod sysctls (unsafe sysctls are rejected with `SysctlForbidden` unless the kubelet's `allowedUnsafeSysctls` lists them).
- **Container confinement**: `kubectl exec` runs under the container's AppArmor profile (deny rules win, anything not allowed is denied, complain mode only logs) and seccomp profile (`Localhost` JSON profiles return `EPERM` or kill with exit code 159, `RuntimeDefault` blocks `unshare`, `mount` and friends, and the kubelet's `seccompDefault` applies to containers created after it is enabled). A pod whose profile is not loaded stays in `CreateContainerError` and starts once it is.
- **Workload security**: Pod Security Admission per namespace (labels with `-version` pins) or cluster-wide from the API server's `--admission-control-config-file` (`PodSecurityConfiguration` defaults and exemptions). `kubectl label --dry-run=server` on a namespace lists existing pods that would violate a new enforce level. Inside containers, `/proc/1/status` shows the real capability sets (containerd defaults, `drop`/`add`, privileged, non-root), `NoNewPrivs` and seccomp mode, `/proc/1/attr/current` shows the AppArmor profile, `ping`/`chown` need their capabilities, `id` reflects `runAsUser`/`runAsGroup`/`fsGroup`, `ps` shows host processes with `hostPID`, and the kubelet enforces `runAsNonRoot` against the image user. nginx with `readOnlyRootFilesystem` crash-loops until its cache and pid directories are writable. `capsh --decode` decodes capability masks on the node.
- **Secrets, sandboxes and mesh**: Secrets and ConfigMaps honour `immutable`, project single keys with `items` and file modes (YAML `0400` is read as octal, as in kubectl), and reach containers through volumes, `env`, `envFrom` and key references. Secret and ConfigMap mounts are read-only. Images from the private `registry.corp.example.com` need an `imagePullSecrets` entry on the pod or its ServiceAccount. RuntimeClass handlers must be registered in `/etc/containerd/config.toml` and loaded with `systemctl restart containerd`; gVisor (`runsc`) and Kata pods show their own kernel in `uname` and `dmesg`. With `istio-system` present, labelled namespaces get an `istio-proxy` sidecar on new pods, and `PeerAuthentication` (workload, namespace, mesh-wide and `portLevelMtls`) decides whether plaintext clients are reset.
- **Admission and tenancy**: `ValidatingAdmissionPolicy` and bindings run real CEL (`has()`, macros, `variables`, `messageExpression`, `matchConditions`) with `Deny`, `Warn` and `Audit`, including `FailedCreate` events when controllers are denied. `ResourceQuota` and `LimitRange` default, cap and count pods. Istio `AuthorizationPolicy` (ALLOW and DENY, principals, namespaces, methods, paths, ports) answers `403 RBAC: access denied`.
- **Supply chain**: `trivy image` (table, JSON, SPDX and CycloneDX SBOMs), `trivy sbom`, `trivy config` for manifests and Dockerfiles, `trivy fs --scanners secret`, `kubesec scan` and `jq`. Images can be pinned by digest (pods report `imageID`, `crictl images --digests`), and the API server's `ImagePolicyWebhook` plugin calls an image policy service with fail-open or fail-closed behaviour. `cosign` signs and verifies images, blobs and in-toto attestations with key pairs or keyless identities (Fulcio certificates, identity regexps), `hadolint` lints Dockerfiles with `.hadolint.yaml` support, `trivy k8s` summarises a live cluster, `.trivyignore` entries expire with `exp:`, and `AlwaysPullImages` stops pods from reusing cached private images without credentials. `kube-linter` checks manifests with `.kube-linter.yaml` and ignore annotations, `trivy image` also finds secrets baked into layers, cosign reads keys from Kubernetes Secrets (`k8s://ns/name`), and ValidatingAdmissionPolicies support `paramKind`/`paramRef` parameters.
- **Runtime security**: `kubectl exec` emits syscall events (process starts with or without a TTY, file reads and writes) that Falco evaluates against the loaded rules. Falco supports macros, lists, exceptions, `override`/`append`, priority thresholds, JSON output and file output, reloads only on restart, and fails to start on invalid rule files. `ps`, `pgrep` and `crictl inspect` (including `--template`) map host processes back to containers and pods.
- **Host hardening**: `sysctl` (runtime values, `-p`, `--system` in lexical file order), kernel modules (`lsmod`, `modprobe` honouring `install`/`blacklist` in `/etc/modprobe.d/*.conf`, `rmmod`, `insmod`), `ufw`, local accounts (`useradd`, `usermod`, `userdel`, `gpasswd`, `passwd`, `chage`, `getent`, `id`), sudo (`sudo -l -U`, `visudo -c` with the `sudoers.d` naming and permission rules), `sshd -T`/`-t` with include and first-value-wins semantics, systemd socket activation and masking, and setuid/setgid bits.
- **Reboot**: `reboot` throws away everything that only lived at runtime and reloads kernel parameters, modules, AppArmor profiles from `/etc/apparmor.d`, enabled services and the firewall from disk, so labs can check that a fix is persistent.
- **Identity**: kubectl authenticates with the current kubeconfig context. Client certificates map CN to the user and O to groups, ServiceAccount tokens map to their ServiceAccount, `--as` requires `impersonate` for non-admins, and CertificateSigningRequests are signed by the cluster CA on `kubectl certificate approve`. Anonymous `curl` requests to the API server are authorized as `system:anonymous` unless `--anonymous-auth=false`.
- **Scheduling**: a real filter pipeline (unschedulable, taints/tolerations, `nodeSelector` and node affinity with all operators, CPU/memory/pod capacity against node allocatable, pod (anti-)affinity, volume node affinity) with `FailedScheduling` messages in the scheduler's format, `PreferNoSchedule` and preferred affinity scoring, `NoExecute` eviction and `kubectl taint`. When kube-scheduler is down, new pods stay Pending without events; when kube-controller-manager is down, nothing reconciles.
- **Workloads**: RollingUpdate honours `maxSurge`/`maxUnavailable` (a stuck rollout reports `ProgressDeadlineExceeded`), `Recreate`, `paused`, revisions with `kubernetes.io/change-cause`, `kubectl rollout history|undo --to-revision|pause|resume|status`, Jobs (completions, parallelism, backoffLimit, TTL), CronJobs (`concurrencyPolicy`, history limits, `kubectl create job --from=cronjob/x`), HPAs (`kubectl autoscale`, utilization from metrics-server) and Endpoints. Containers really run their command: unknown commands exit 127, short scripts complete, probes (`httpGet`, `tcpSocket`, `exec`, `grpc`) restart or un-ready containers, init containers block on missing dependencies (`Init:0/1`), native sidecars (`restartPolicy: Always`) count in READY, missing Secrets/ConfigMaps give `CreateContainerConfigError`, and non-existent image tags give `ImagePullBackOff`.
- **Storage**: PersistentVolumes and claims bind by class, access mode and capacity; the default StorageClass is applied by admission; `WaitForFirstConsumer` provisions a volume (`pvc-<uid>`) on the node the pod lands on; reclaim policies, PVC protection and volume expansion behave as in Kubernetes.
- **Services and observability**: ClusterIP and NodePort allocation (`http://node01:30200` from the node), endpoints only for Ready pods, named target ports, Ingress host and path routing, `kubectl get events`, `kubectl logs` with the container's own output (`--previous`, `-c`, `--tail`), `kubectl top pod|node` when metrics-server runs, Kustomize (`kubectl kustomize`, `apply -k`: resources, namespace, name prefix/suffix, labels, annotations, images, replicas, strategic-merge and JSON patches, ConfigMap/Secret generators with hash suffixes) and strategic-merge `kubectl patch`.
- **Packages**: `apt`/`apt-get`/`apt-cache`/`apt-mark`/`dpkg` manage a package database with holds; `kubeadm upgrade plan|apply` rewrites the control plane images and the kubelet reports its new version after a restart. `kubectl drain`/`cordon`/`uncordon` mark nodes unschedulable.
- **etcd**: `etcdctl` enforces mutual TLS when `--client-cert-auth=true` (the CA and client certificate must be issued by the etcd CA), `snapshot save` writes a 0600 file, and `etcdutl snapshot status|restore` inspect and restore it.
- **Shell**: pipes, `&&`, `||`, `;`, redirects, heredocs (expanded unless the delimiter is quoted), `for` loops, variables, `$( )`, globs, aliases (`k=kubectl`, `$do`), history and tab completion.
- **Commands**: `kubectl` (get, describe, apply/create/delete with `-f` or `-k`, edit, patch, label, annotate, run, expose, exec, logs, auth can-i/whoami, config, certificate approve, create job/cronjob/pdb/priorityclass/quota, autoscale, top, taint, cordon/drain/uncordon, rollout, set image/env/resources/serviceaccount, scale, kustomize and more), `kube-bench` (CIS 1.9 subset evaluated against live state), `trivy`, `falco`, `apparmor_parser`, `aa-status`, `aa-enforce`, `aa-complain`, `openssl`, `sysctl`, `modprobe`, `ufw`, `useradd`, `visudo`, `sshd`, `crictl`, `systemctl`, `journalctl`, `etcdctl`, `etcdutl`, `kubeadm`, `apt`, `dpkg`, `curl`, `wget`, `nc`, `ss`, `ps`, `sha256sum`, `sha512sum`, `vi`, `nano` and the usual coreutils (`cat`, `grep`, `sed`, `awk`, `find`, ...).

`systemctl restart kubelet` reloads the kubelet configuration, so labs can check the file and the running config separately.

## Authoring labs

Labs are JSON. Every lab has a `setup` (files, removed files, chmod/chown, Kubernetes manifests, control plane flag patches, kubelet config overrides, loaded AppArmor profiles, installed or removed packages, extra services, kernel parameters and modules, the initial ufw state, Falco events), `objectives` made of machine-checked `checks`, XP-priced `hints`, a reference `solution` and an `explanation`.

Check types: `fileExists`, `fileContains`, `fileMode`, `fileOwner`, `yamlPath`, `staticPodFlag`, `resourceExists`, `resourceField`, `connectivity`, `commandOutput`, `historyMatches`, `kubeletLoaded`, `apparmorLoaded`, `serviceRestarted`, `apiServerHealthy`, `rbacCan` (optionally with `groups` and a resource `name`) `auditLevel` (the level the API server's audit policy assigns to a request) and `podCount` (pods matching a selector in a namespace, Running and Ready by default, optionally on one node, with `min`/`max`). `resourceField` and `yamlPath` take a query such as `spec.egress[*].to[*].ipBlock.except` plus a comparator (`equals`, `notEquals`, `contains`, `notContains`, `matches`, `exists`, `absent`, `includes`, `gte`, `lte`).

A `commandOutput` check runs in a throwaway copy of the lab, so `reboot >/dev/null; sysctl -n kernel.kptr_restrict` verifies that a setting survives a reboot without rebooting the learner's node.

File content can use templates that are rendered at setup time: `{{cert:CN=shop.example.com;days=365;key=shop}}`, `{{key:shop}}`, `{{binary:<label>}}`, `{{sha256:<path or label>}}` and `{{sha512:<path or label>}}`.

To add a batch, drop the file into the track's folder (`src/data/labs/` for CKS, `src/data/cka/labs/`, `src/data/ckad/labs/`) and add it to `LAB_BATCHES` in `src/lib/content/index.ts`. Lab ids are `lab-NNN` (CKS), `cka-NNN` and `ckad-NNN`, numbered from 1 within each track. `tests/labs.test.ts` then checks every lab: the initial state must fail verification, and running the reference solution through the runtime must pass every objective.

## Gamification rules

| Activity | XP |
| --- | --- |
| Lab (easy / medium / hard / expert) | 100 / 200 / 350 / 500, +20% under half the time limit, +10% within the limit, 10% on replays |
| Flashcard review (again / hard / good / easy) | 2 / 5 / 8 / 10 |
| Practice or exam question | 15 correct, 2 attempted |
| Passing the exam simulation (CKA/CKAD 66%+, CKS 67%+) | +250 |
| Daily streak | 20 + 10 per streak day (max 90) |
| Badges | 50 to 1,000 each |

Levels follow `50 · L · (L − 1)` XP. Ranks unlock at 0, 2,000, 7,500, 20,000 and 45,000 XP. Hints spend from your spendable XP balance; your lifetime XP, level and rank never go down.

## Content roadmap

Each track has 200 labs split by the curriculum weights; every CKA and CKAD batch of 20 follows the weights exactly (a test enforces it), so each domain gets the same share across all ten batches.

### CKA (2025 curriculum): 200 labs available

| Domain | Weight | Labs per batch of 20 | Labs in total |
| --- | --- | --- | --- |
| 1 Cluster Architecture, Installation & Configuration | 25% | 5 | 50 |
| 2 Workloads & Scheduling | 15% | 3 | 30 |
| 3 Services & Networking | 20% | 4 | 40 |
| 4 Storage | 10% | 2 | 20 |
| 5 Troubleshooting | 30% | 6 | 60 |

Within each batch `cka-NN1`–`NN5` are domain 1, then 3 labs of domain 2, 4 of domain 3, 2 of domain 4 and 6 of domain 5 (for example cka-181–185, 186–188, 189–192, 193–194, 195–200).

### CKAD: 200 labs available

| Domain | Weight | Labs per batch of 20 | Labs in total |
| --- | --- | --- | --- |
| 1 Application Design and Build | 20% | 4 | 40 |
| 2 Application Deployment | 20% | 4 | 40 |
| 3 Application Observability and Maintenance | 15% | 3 | 30 |
| 4 Application Environment, Configuration and Security | 25% | 5 | 50 |
| 5 Services and Networking | 20% | 4 | 40 |

Within each batch the order is 4, 4, 3, 5 and 4 labs per domain (for example ckad-181–184, 185–188, 189–191, 192–196, 197–200).

### CKS

| Domain | Weight | Planned labs | Available |
| --- | --- | --- | --- |
| 1 Cluster Setup | 15% | 001–030 | 001–030 |
| 2 Cluster Hardening | 15% | 031–060 | 031–060 |
| 3 System Hardening | 15% | 061–090 | 061–090 |
| 4 Minimize Microservice Vulnerabilities | 20% | 091–130 | 091–130 |
| 5 Supply Chain Security | 20% | 131–170 | 131–170 |
| 6 Monitoring, Logging and Runtime Security | 15% | 171–200 | 171–200 |

All manifests use current APIs (Kubernetes v1.30+): `networking.k8s.io/v1`, `securityContext.appArmorProfile` and Pod Security Admission labels. Deprecated beta APIs and PodSecurityPolicy are not used, except as the starting point of API-migration labs, whose checks require the current versions.
