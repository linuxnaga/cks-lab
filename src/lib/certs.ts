/**
 * The certification tracks the platform teaches. Every lab, flashcard and exam question
 * belongs to one track, and the UI shows the track the learner has selected.
 */
import type { CertId } from "./types";

export interface Certification {
  id: CertId;
  code: string;
  name: string;
  tagline: string;
  /** Exam length in minutes. */
  examMinutes: number;
  /** Minimum score to pass, in percent. */
  passPercent: number;
  color: string;
  /** Prefix of lab ids, e.g. "cka-" for cka-001. */
  labPrefix: string;
  /** Prefix of flashcard ids. */
  flashcardPrefix: string;
  /** Prefix of question ids. */
  questionPrefix: string;
  description: string;
}

export const CERTS: Certification[] = [
  {
    id: "cka",
    code: "CKA",
    name: "Certified Kubernetes Administrator",
    tagline: "Cluster Administrator",
    examMinutes: 120,
    passPercent: 66,
    color: "#38bdf8",
    labPrefix: "cka-",
    flashcardPrefix: "cka-fc-",
    questionPrefix: "cka-q-",
    description: "Install, configure, operate and troubleshoot production Kubernetes clusters.",
  },
  {
    id: "ckad",
    code: "CKAD",
    name: "Certified Kubernetes Application Developer",
    tagline: "Application Developer",
    examMinutes: 120,
    passPercent: 66,
    color: "#a78bfa",
    labPrefix: "ckad-",
    flashcardPrefix: "ckad-fc-",
    questionPrefix: "ckad-q-",
    description: "Design, build, configure and expose cloud-native applications on Kubernetes.",
  },
  {
    id: "cks",
    code: "CKS",
    name: "Certified Kubernetes Security Specialist",
    tagline: "Security Specialist",
    examMinutes: 120,
    passPercent: 67,
    color: "#34d399",
    labPrefix: "lab-",
    flashcardPrefix: "fc-",
    questionPrefix: "q-",
    description: "Secure container-based applications and Kubernetes platforms during build, deployment and runtime.",
  },
];

export const CERT_IDS: CertId[] = CERTS.map((c) => c.id);

export const DEFAULT_CERT: CertId = "cks";

export function getCert(id: CertId): Certification {
  const c = CERTS.find((x) => x.id === id);
  if (!c) throw new Error(`Unknown certification ${id}`);
  return c;
}

export function isCertId(v: unknown): v is CertId {
  return typeof v === "string" && (CERT_IDS as string[]).includes(v);
}
