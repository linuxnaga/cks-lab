/**
 * Content registry. Each lab batch is a JSON file of 20 labs; add new batches to LAB_BATCHES.
 */
import type { DomainId, Flashcard, Lab, Question } from "../types";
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

const LAB_BATCHES: unknown[][] = [labs001 as unknown[], labs021 as unknown[], labs041 as unknown[], labs061 as unknown[], labs081 as unknown[], labs101 as unknown[], labs121 as unknown[], labs141 as unknown[], labs161 as unknown[], labs181 as unknown[]];

export const LABS: Lab[] = LAB_BATCHES.flat().map((l) => validateLab(l as Lab)).sort((a, b) => a.number - b.number);
export const FLASHCARDS: Flashcard[] = (flashcardData as unknown[]).map((c) => validateFlashcard(c as Flashcard));
export const QUESTIONS: Question[] = (questionData as unknown[]).map((q) => validateQuestion(q as Question));

export function getLab(id: string): Lab | undefined {
  return LABS.find((l) => l.id === id);
}

export function labsByDomain(domain: DomainId): Lab[] {
  return LABS.filter((l) => l.domain === domain);
}

export function nextLab(id: string): Lab | undefined {
  const idx = LABS.findIndex((l) => l.id === id);
  return idx >= 0 ? LABS[idx + 1] : undefined;
}
