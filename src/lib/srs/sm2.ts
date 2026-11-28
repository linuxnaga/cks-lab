import type { ReviewGrade, SrsState } from "../types";

/**
 * SM-2 spaced repetition (Wozniak, 1990) with the common four-button mapping.
 *
 *   Again -> q=1 (lapse: repetitions reset, interval 1 day... shown again in 10 min)
 *   Hard  -> q=3
 *   Good  -> q=4
 *   Easy  -> q=5
 *
 * EF' = EF + (0.1 - (5 - q) * (0.08 + (5 - q) * 0.02)), clamped to >= 1.3.
 * Intervals: rep 1 -> 1 day, rep 2 -> 6 days, then round(prev * EF).
 * "Hard" uses a reduced multiplier (1.2) and "Easy" a bonus (1.3) on top of EF.
 */

export const DAY_MS = 86_400_000;
export const RELEARN_MS = 10 * 60_000;
export const MIN_EASE = 1.3;
export const DEFAULT_EASE = 2.5;

export const GRADE_QUALITY: Record<ReviewGrade, number> = { again: 1, hard: 3, good: 4, easy: 5 };

export function newSrsState(cardId: string, now: number = Date.now()): SrsState {
  return { cardId, easeFactor: DEFAULT_EASE, interval: 0, repetitions: 0, dueAt: now, lapses: 0 };
}

export function nextEase(ease: number, quality: number): number {
  const q = Math.max(0, Math.min(5, quality));
  const ef = ease + (0.1 - (5 - q) * (0.08 + (5 - q) * 0.02));
  return Math.max(MIN_EASE, Math.round(ef * 1000) / 1000);
}

export function review(state: SrsState, grade: ReviewGrade, now: number = Date.now()): SrsState {
  const q = GRADE_QUALITY[grade];
  const easeFactor = nextEase(state.easeFactor, q);

  if (q < 3) {
    return {
      ...state,
      easeFactor,
      repetitions: 0,
      interval: 0,
      lapses: state.lapses + 1,
      lastReviewedAt: now,
      dueAt: now + RELEARN_MS,
    };
  }

  const repetitions = state.repetitions + 1;
  let interval: number;
  if (repetitions === 1) {
    interval = grade === "easy" ? 4 : 1;
  } else if (repetitions === 2) {
    interval = grade === "hard" ? 3 : grade === "easy" ? 8 : 6;
  } else {
    const base = Math.max(1, state.interval);
    const modifier = grade === "hard" ? 1.2 : grade === "easy" ? easeFactor * 1.3 : easeFactor;
    interval = Math.max(base + 1, Math.round(base * modifier));
  }

  return {
    ...state,
    easeFactor,
    repetitions,
    interval,
    lastReviewedAt: now,
    dueAt: now + interval * DAY_MS,
  };
}

/** Human readable preview of the interval each button would schedule. */
export function previewIntervals(state: SrsState, now: number = Date.now()): Record<ReviewGrade, string> {
  const out = {} as Record<ReviewGrade, string>;
  (["again", "hard", "good", "easy"] as ReviewGrade[]).forEach((g) => {
    const next = review(state, g, now);
    const ms = next.dueAt - now;
    out[g] = ms < DAY_MS ? `${Math.round(ms / 60_000)}m` : `${Math.round(ms / DAY_MS)}d`;
  });
  return out;
}

export function isDue(state: SrsState | undefined, now: number = Date.now()): boolean {
  return !state || state.dueAt <= now;
}

/** A card counts as "mastered" once it is scheduled at least 21 days out. */
export function isMastered(state: SrsState | undefined): boolean {
  return !!state && state.interval >= 21;
}
