/**
 * Core domain model for the Kubernetes certification learning platform (CKA, CKAD, CKS).
 *
 * Content (labs, flashcards, questions) is authored as JSON under `src/data`
 * and validated at load time against these shapes (see `src/lib/content`).
 */

// ---------------------------------------------------------------------------
// Certifications and their domains
// ---------------------------------------------------------------------------

export type CertId = "cks" | "cka" | "ckad";

/** Domain number within a certification (CKS has 6, CKA and CKAD have 5). */
export type DomainId = 1 | 2 | 3 | 4 | 5 | 6;

export interface Domain {
  cert: CertId;
  id: DomainId;
  slug: string;
  name: string;
  weight: number; // exam weight in percent
  /** Planned total number of labs for the domain (used for mastery %). */
  plannedLabs: number;
  /** Contiguous lab numbers of the domain, when the track numbers labs by domain (CKS). */
  labRange?: [number, number];
  color: string; // tailwind-friendly hex
  skills: SkillNode[];
}

export interface SkillNode {
  id: string;
  name: string;
  description: string;
  /** Lab/flashcard/question tags that count toward this skill. */
  tags: string[];
}

// ---------------------------------------------------------------------------
// Labs
// ---------------------------------------------------------------------------

export type Difficulty = "easy" | "medium" | "hard" | "expert";

export interface LabFile {
  path: string;
  content: string;
  /** Octal permission string, e.g. "644". Defaults to "644" (dirs "755"). */
  mode?: string;
  owner?: string; // "user:group", default "root:root"
}

export type ControlPlaneComponent =
  | "kube-apiserver"
  | "kube-controller-manager"
  | "kube-scheduler"
  | "etcd";

export interface FlagPatch {
  /** Flags to add or overwrite (value "" renders as a bare `--flag`). */
  set?: Record<string, string>;
  /** Flags to remove entirely. */
  remove?: string[];
}

export interface LabSetup {
  /** Files written on top of the base node image. */
  files?: LabFile[];
  /** Paths removed from the base image. */
  removeFiles?: string[];
  /** Permission / ownership changes applied after files are written. */
  chmod?: { path: string; mode?: string; owner?: string }[];
  /** Kubernetes manifests (multi-doc YAML allowed) applied to the mock cluster. */
  resources?: string[];
  /** Patch flags of control-plane static pod manifests. */
  controlPlaneFlags?: Partial<Record<ControlPlaneComponent, FlagPatch>>;
  /** Deep-merged into /var/lib/kubelet/config.yaml (and the loaded kubelet config). */
  kubeletConfig?: Record<string, unknown>;
  /** AppArmor profiles already loaded into the kernel. */
  apparmorLoaded?: string[];
  /** Initial working directory. */
  cwd?: string;
  /** Hostname shown in the prompt (default: controlplane). */
  hostname?: string;
  /** Extra systemd services present on the node (e.g. for footprint reduction labs). */
  services?: Record<string, { active: boolean; enabled?: boolean; masked?: boolean; port?: number; description?: string; command?: string }>;
  /** Debian packages to install at a given version, or remove (null). */
  packages?: Record<string, string | null>;
  /** Kernel parameters whose running value differs from what the files on disk would set at boot. */
  sysctls?: Record<string, string>;
  /** Initial ufw firewall state. */
  ufw?: { enabled?: boolean; incoming?: "allow" | "deny" | "reject"; outgoing?: "allow" | "deny" | "reject"; rules?: { action: "ALLOW" | "DENY" | "REJECT" | "LIMIT"; port: string; proto: "" | "tcp" | "udp"; from: string }[] };
  /** Extra kernel modules loaded when the lab starts. */
  modules?: string[];
  /** Shell commands run once the cluster is up (e.g. `helm install`), before the learner starts; not recorded in history. */
  commands?: string[];
  /** Simulated syscall events that the Falco engine evaluates rules against. */
  falcoEvents?: Record<string, string | number | boolean>[];
}

export type Comparator =
  | { equals: unknown }
  | { notEquals: unknown }
  | { contains: string }
  | { notContains: string }
  | { matches: string }
  | { exists: true }
  | { absent: true }
  | { includes: unknown } // array contains a deep-equal value
  | { gte: number }
  | { lte: number };

export type Check =
  | { type: "fileExists"; path: string; negate?: boolean }
  | { type: "fileContains"; path: string; pattern: string; flags?: string; negate?: boolean }
  | { type: "fileMode"; path: string; mode: string; atMost?: boolean }
  | { type: "fileOwner"; path: string; owner: string }
  | ({ type: "yamlPath"; path: string; query: string; doc?: number } & Comparator)
  | { type: "staticPodFlag"; component: ControlPlaneComponent; flag: string; value?: string; includes?: string; excludes?: string; absent?: boolean }
  | { type: "resourceExists"; kind: string; name: string; namespace?: string; negate?: boolean }
  | ({ type: "resourceField"; kind: string; name: string; namespace?: string; query: string } & Comparator)
  | { type: "connectivity"; from: { namespace: string; pod: string }; to: string; port: number; expect: "allow" | "deny" }
  | ({ type: "commandOutput"; command: string } & ({ contains: string } | { notContains: string } | { matches: string }))
  | { type: "historyMatches"; pattern: string }
  | ({ type: "kubeletLoaded"; query: string } & Comparator)
  | { type: "apparmorLoaded"; profile: string; mode?: "enforce" | "complain" }
  | { type: "serviceRestarted"; service: string }
  | { type: "apiServerHealthy" }
  | { type: "auditLevel"; user: string; groups?: string[]; verb: string; resource?: string; group?: string; namespace?: string; name?: string; path?: string; expect: "None" | "Metadata" | "Request" | "RequestResponse" }
  | { type: "rbacCan"; as: string; groups?: string[]; verb: string; resource: string; namespace?: string; name?: string; expect: boolean }
  /**
   * Pods matching a label selector (kubectl -l syntax) in a namespace. Counts pods that are Running
   * and Ready unless `phase` or `ready` say otherwise; `node` limits the count to one node.
   */
  | { type: "podCount"; namespace: string; selector?: string; phase?: string; ready?: boolean; node?: string; min?: number; max?: number };

export interface LabObjective {
  id: string;
  text: string;
  checks: Check[];
}

export interface LabHint {
  text: string;
  /** XP spent to reveal this hint. */
  cost: number;
}

export interface Lab {
  id: string; // "lab-001" (CKS), "cka-001", "ckad-001"
  cert: CertId;
  number: number;
  title: string;
  domain: DomainId;
  difficulty: Difficulty;
  xp: number;
  timeLimitMinutes: number;
  tags: string[];
  /** Short one-line summary for cards. */
  summary: string;
  /** Exam-style task statement. Supports `inline code` and line breaks. */
  scenario: string;
  setup: LabSetup;
  objectives: LabObjective[];
  hints: LabHint[];
  /** Reference solution: shell commands executed in order (heredocs allowed). */
  solution: string[];
  /** Why the fix matters; shown after completion. */
  explanation: string;
  references?: string[];
}

// ---------------------------------------------------------------------------
// Flashcards
// ---------------------------------------------------------------------------

export interface Flashcard {
  id: string;
  cert: CertId;
  domain: DomainId;
  tags: string[];
  front: string;
  back: string;
  /** Optional code shown on the back (manifest paths, flags, commands). */
  code?: string;
}

export type ReviewGrade = "again" | "hard" | "good" | "easy";

export interface SrsState {
  cardId: string;
  easeFactor: number; // >= 1.3
  interval: number; // days
  repetitions: number;
  dueAt: number; // epoch ms
  lastReviewedAt?: number;
  lapses: number;
}

// ---------------------------------------------------------------------------
// Exam questions
// ---------------------------------------------------------------------------

export interface QuestionOption {
  id: string; // "a" | "b" | ...
  text: string;
  /** Why this option is right or wrong. */
  explanation: string;
}

export interface Question {
  id: string;
  cert: CertId;
  domain: DomainId;
  difficulty: Difficulty;
  tags: string[];
  scenario: string;
  snippet?: { language: "yaml" | "bash" | "json" | "log" | "text"; code: string };
  prompt: string;
  options: QuestionOption[];
  correct: string;
  explanation: string;
}

// ---------------------------------------------------------------------------
// User progress & gamification
// ---------------------------------------------------------------------------

export type RankId = "pod-rookie" | "node-hardener" | "cluster-defender" | "secops-architect" | "cks-grandmaster";

export interface Rank {
  id: RankId;
  name: string;
  minXp: number;
  color: string;
  description: string;
}

export interface LabProgress {
  labId: string;
  status: "not-started" | "in-progress" | "completed";
  attempts: number;
  hintsRevealed: number;
  xpSpentOnHints: number;
  bestTimeSeconds?: number;
  completedAt?: number;
  objectivesPassed: string[];
}

export interface ExamResult {
  id: string;
  /** Track the exam belongs to (results saved before tracks existed are CKS). */
  cert?: CertId;
  mode: "exam" | "practice";
  domain?: DomainId;
  startedAt: number;
  finishedAt: number;
  total: number;
  correct: number;
  scorePercent: number;
  passed: boolean;
  answers: Record<string, string>;
}

export interface XpEvent {
  id: string;
  at: number;
  amount: number; // negative for spending
  reason: string;
  source: "lab" | "hint" | "flashcard" | "quiz" | "exam" | "streak" | "badge";
}

export interface UserProgress {
  version: 1;
  displayName: string;
  /** Certification track shown in the UI (defaults to CKS). */
  activeCert?: CertId;
  totalXp: number; // lifetime earned (drives level/rank)
  spendableXp: number; // earned minus spent on hints
  streak: { current: number; longest: number; lastActiveDay?: string };
  labs: Record<string, LabProgress>;
  srs: Record<string, SrsState>;
  flashcardReviews: number;
  questionStats: Record<string, { attempts: number; correct: number }>;
  exams: ExamResult[];
  badges: Record<string, number>; // badgeId -> unlockedAt
  xpLog: XpEvent[];
  createdAt: number;
}

export interface BadgeDefinition {
  id: string;
  name: string;
  description: string;
  icon: string; // lucide icon name
  tier: "bronze" | "silver" | "gold" | "platinum";
  xpReward: number;
  isUnlocked: (p: UserProgress, ctx: BadgeContext) => boolean;
}

export interface BadgeContext {
  labs: Lab[];
  lastLab?: { lab: Lab; seconds: number; hintsUsed: number };
}
