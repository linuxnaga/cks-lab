/**
 * Content registry for every certification track. Labs come in JSON batches of 20; add new
 * batches to the track's list below. CKS content predates tracks and has no `cert` field,
 * so it is tagged on load.
 */
import type { CertId, DomainId, Flashcard, Lab, Question } from "../types";
import { validateFlashcard, validateLab, validateQuestion } from "./validate";
import labs001 from "@/data/labs/labs-001-020.json";
import labs021 from "@/data/labs/labs-021-040.json";
import labs041 from "@/data/labs/labs-041-060.json";
import labs061 from "@/data/labs/labs-061-080.json";
import labs081 from "@/data/labs/labs-081-100.json";
import labs101 from "@/data/labs/labs-101-120.json";
import labs121 from "@/data/labs/labs-121-140.json";
import labs141 from "@/data/labs/labs-141-160.json";
import labs161 from "@/data/labs/labs-161-180.json";
import labs181 from "@/data/labs/labs-181-200.json";
import flashcardData from "@/data/flashcards/flashcards.json";
import questionData from "@/data/questions/questions.json";
import ckaLabs001 from "@/data/cka/labs/labs-001-020.json";
import ckaLabs021 from "@/data/cka/labs/labs-021-040.json";
import ckaLabs041 from "@/data/cka/labs/labs-041-060.json";
import ckaLabs061 from "@/data/cka/labs/labs-061-080.json";
import ckaLabs081 from "@/data/cka/labs/labs-081-100.json";
import ckaLabs101 from "@/data/cka/labs/labs-101-120.json";
import ckaLabs121 from "@/data/cka/labs/labs-121-140.json";
import ckaLabs141 from "@/data/cka/labs/labs-141-160.json";
import ckaLabs161 from "@/data/cka/labs/labs-161-180.json";
import ckaLabs181 from "@/data/cka/labs/labs-181-200.json";
import ckaFlashcards from "@/data/cka/flashcards.json";
import ckaQuestions from "@/data/cka/questions.json";
import ckadLabs001 from "@/data/ckad/labs/labs-001-020.json";
import ckadLabs021 from "@/data/ckad/labs/labs-021-040.json";
import ckadLabs041 from "@/data/ckad/labs/labs-041-060.json";
import ckadLabs061 from "@/data/ckad/labs/labs-061-080.json";
import ckadLabs081 from "@/data/ckad/labs/labs-081-100.json";
import ckadLabs101 from "@/data/ckad/labs/labs-101-120.json";
import ckadLabs121 from "@/data/ckad/labs/labs-121-140.json";
import ckadLabs141 from "@/data/ckad/labs/labs-141-160.json";
import ckadLabs161 from "@/data/ckad/labs/labs-161-180.json";
import ckadLabs181 from "@/data/ckad/labs/labs-181-200.json";
import ckadFlashcards from "@/data/ckad/flashcards.json";
import ckadQuestions from "@/data/ckad/questions.json";

const LAB_BATCHES: Record<CertId, unknown[][]> = {
  cks: [labs001, labs021, labs041, labs061, labs081, labs101, labs121, labs141, labs161, labs181],
  cka: [ckaLabs001, ckaLabs021, ckaLabs041, ckaLabs061, ckaLabs081, ckaLabs101, ckaLabs121, ckaLabs141, ckaLabs161, ckaLabs181],
  ckad: [ckadLabs001, ckadLabs021, ckadLabs041, ckadLabs061, ckadLabs081, ckadLabs101, ckadLabs121, ckadLabs141, ckadLabs161, ckadLabs181],
};
const FLASHCARD_DATA: Record<CertId, unknown[]> = { cks: flashcardData, cka: ckaFlashcards, ckad: ckadFlashcards };
const QUESTION_DATA: Record<CertId, unknown[]> = { cks: questionData, cka: ckaQuestions, ckad: ckadQuestions };

const TRACKS: CertId[] = ["cks", "cka", "ckad"];

function tag<T>(cert: CertId, raw: unknown): T {
  return { cert, ...(raw as object) } as T;
}

const LABS_BY_CERT = Object.fromEntries(
  TRACKS.map((cert) => [cert, LAB_BATCHES[cert].flat().map((l) => validateLab(tag<Lab>(cert, l))).sort((a, b) => a.number - b.number)]),
) as Record<CertId, Lab[]>;
const FLASHCARDS_BY_CERT = Object.fromEntries(TRACKS.map((cert) => [cert, FLASHCARD_DATA[cert].map((c) => validateFlashcard(tag<Flashcard>(cert, c)))])) as Record<CertId, Flashcard[]>;
const QUESTIONS_BY_CERT = Object.fromEntries(TRACKS.map((cert) => [cert, QUESTION_DATA[cert].map((q) => validateQuestion(tag<Question>(cert, q)))])) as Record<CertId, Question[]>;

/** Every lab of every track. */
export const LABS: Lab[] = TRACKS.flatMap((c) => LABS_BY_CERT[c]);
export const FLASHCARDS: Flashcard[] = TRACKS.flatMap((c) => FLASHCARDS_BY_CERT[c]);
export const QUESTIONS: Question[] = TRACKS.flatMap((c) => QUESTIONS_BY_CERT[c]);

export function labsFor(cert: CertId): Lab[] {
  return LABS_BY_CERT[cert];
}

export function flashcardsFor(cert: CertId): Flashcard[] {
  return FLASHCARDS_BY_CERT[cert];
}

export function questionsFor(cert: CertId): Question[] {
  return QUESTIONS_BY_CERT[cert];
}

export function getLab(id: string): Lab | undefined {
  return LABS.find((l) => l.id === id);
}

export function labsByDomain(cert: CertId, domain: DomainId): Lab[] {
  return LABS_BY_CERT[cert].filter((l) => l.domain === domain);
}

/** The next lab in the same track. */
export function nextLab(id: string): Lab | undefined {
  const lab = getLab(id);
  if (!lab) return undefined;
  const list = LABS_BY_CERT[lab.cert];
  return list[list.indexOf(lab) + 1];
}
