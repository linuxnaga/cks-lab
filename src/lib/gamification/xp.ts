import type { Difficulty, ReviewGrade } from "../types";

export const LAB_XP: Record<Difficulty, number> = { easy: 100, medium: 200, hard: 350, expert: 500 };

export const FLASHCARD_XP: Record<ReviewGrade, number> = { again: 2, hard: 5, good: 8, easy: 10 };

export const QUIZ_CORRECT_XP = 15;
export const QUIZ_ATTEMPT_XP = 2;
export const EXAM_PASS_BONUS = 250;
export const EXAM_PASS_PERCENT = 67;

/** Daily streak bonus grows with the streak and caps at 7 days. */
export function streakBonus(streak: number): number {
  return 20 + Math.min(streak, 7) * 10;
}

/**
 * Lab reward. Time bonus: up to +20% when finished in under half the time limit.
 * A lab is never worth less than 25% of its base XP once completed.
 */
export function labReward(baseXp: number, seconds: number, timeLimitMinutes: number, firstCompletion: boolean): number {
  if (!firstCompletion) return Math.round(baseXp * 0.1);
  const limit = timeLimitMinutes * 60;
  let bonus = 0;
  if (seconds <= limit / 2) bonus = 0.2;
  else if (seconds <= limit) bonus = 0.1;
  return Math.max(Math.round(baseXp * 0.25), Math.round(baseXp * (1 + bonus)));
}

/**
 * Levels use a gentle quadratic curve: XP required to reach level L is 50 * L * (L - 1).
 * Level 2 = 100 XP, level 5 = 1,000 XP, level 10 = 4,500 XP, level 30 = 43,500 XP.
 */
export function xpForLevel(level: number): number {
  return 50 * level * (level - 1);
}

export function levelForXp(xp: number): number {
  // Solve 50L^2 - 50L - xp = 0
  const l = Math.floor((1 + Math.sqrt(1 + (4 * Math.max(0, xp)) / 50)) / 2);
  return Math.max(1, l);
}

export function levelProgress(xp: number): { level: number; current: number; needed: number; percent: number } {
  const level = levelForXp(xp);
  const floor = xpForLevel(level);
  const ceil = xpForLevel(level + 1);
  const current = xp - floor;
  const needed = ceil - floor;
  return { level, current, needed, percent: (current / needed) * 100 };
}
