/**
 * Pure state transitions for UserProgress. The React store dispatches these and
 * collects the resulting "effects" (XP toasts, level-ups, badges) for the UI.
 */
import type { BadgeDefinition, DomainId, ExamResult, Lab, LabProgress, ReviewGrade, UserProgress, XpEvent } from "../types";
import { dayKey, daysBetween, uid } from "../utils";
import { BADGES, newlyUnlockedBadges } from "./badges";
import { EXAM_PASS_BONUS, FLASHCARD_XP, QUIZ_ATTEMPT_XP, QUIZ_CORRECT_XP, labReward, levelForXp, streakBonus } from "./xp";
import { rankForXp } from "./ranks";
import { newSrsState, review } from "../srs/sm2";

export interface Effects {
  xpGained: number;
  levelUp?: { from: number; to: number };
  rankUp?: { from: string; to: string };
  badges: BadgeDefinition[];
  messages: string[];
}

export interface Transition {
  progress: UserProgress;
  effects: Effects;
}

export function createProgress(now: number = Date.now()): UserProgress {
  return {
    version: 1,
    displayName: "Cadet",
    totalXp: 0,
    spendableXp: 0,
    streak: { current: 0, longest: 0 },
    labs: {},
    srs: {},
    flashcardReviews: 0,
    questionStats: {},
    exams: [],
    badges: {},
    xpLog: [],
    createdAt: now,
    activeCert: "cks",
  };
}

const MAX_LOG = 200;

function emptyEffects(): Effects {
  return { xpGained: 0, badges: [], messages: [] };
}

function grant(p: UserProgress, amount: number, reason: string, source: XpEvent["source"], now: number): UserProgress {
  const event: XpEvent = { id: uid("xp"), at: now, amount, reason, source };
  const earned = Math.max(0, amount);
  return {
    ...p,
    totalXp: p.totalXp + earned,
    spendableXp: Math.max(0, p.spendableXp + amount),
    xpLog: [event, ...p.xpLog].slice(0, MAX_LOG),
  };
}

/** Wraps a mutation: applies streak tick, badge unlocks and level/rank-up detection. */
function finalize(before: UserProgress, after: UserProgress, effects: Effects, labs: Lab[], now: number, lastLab?: { lab: Lab; seconds: number; hintsUsed: number }): Transition {
  let p = touchStreak(after, now, effects);
  // Badges can cascade (e.g. a badge reward pushes you to level 10).
  for (let i = 0; i < 3; i++) {
    const unlocked = newlyUnlockedBadges(p, { labs, lastLab });
    if (!unlocked.length) break;
    for (const b of unlocked) {
      p = { ...p, badges: { ...p.badges, [b.id]: now } };
      p = grant(p, b.xpReward, `Badge: ${b.name}`, "badge", now);
      effects.xpGained += b.xpReward;
      effects.badges.push(b);
    }
  }
  const lvBefore = levelForXp(before.totalXp);
  const lvAfter = levelForXp(p.totalXp);
  if (lvAfter > lvBefore) effects.levelUp = { from: lvBefore, to: lvAfter };
  const rBefore = rankForXp(before.totalXp);
  const rAfter = rankForXp(p.totalXp);
  if (rAfter.id !== rBefore.id) effects.rankUp = { from: rBefore.name, to: rAfter.name };
  return { progress: p, effects };
}

/** Records activity for today and pays a streak bonus on the first activity of the day. */
export function touchStreak(p: UserProgress, now: number, effects?: Effects): UserProgress {
  const today = dayKey(new Date(now));
  const last = p.streak.lastActiveDay;
  if (last === today) return p;
  let current = 1;
  if (last) {
    const gap = daysBetween(last, today);
    current = gap === 1 ? p.streak.current + 1 : 1;
  }
  const streak = { current, longest: Math.max(p.streak.longest, current), lastActiveDay: today };
  let next: UserProgress = { ...p, streak };
  const bonus = streakBonus(current);
  next = grant(next, bonus, `Daily streak day ${current}`, "streak", now);
  if (effects) {
    effects.xpGained += bonus;
    effects.messages.push(`Day ${current} streak! +${bonus} XP`);
  }
  return next;
}

function labEntry(p: UserProgress, labId: string): LabProgress {
  return p.labs[labId] ?? { labId, status: "not-started", attempts: 0, hintsRevealed: 0, xpSpentOnHints: 0, objectivesPassed: [] };
}

export function startLab(p: UserProgress, lab: Lab): UserProgress {
  const entry = labEntry(p, lab.id);
  if (entry.status !== "not-started") return p;
  return { ...p, labs: { ...p.labs, [lab.id]: { ...entry, status: "in-progress" } } };
}

export function canAffordHint(p: UserProgress, lab: Lab, index: number): boolean {
  const hint = lab.hints[index];
  return !!hint && p.spendableXp >= hint.cost;
}

export function revealHint(p: UserProgress, lab: Lab, index: number, now: number = Date.now()): Transition {
  const entry = labEntry(p, lab.id);
  const effects = emptyEffects();
  if (index !== entry.hintsRevealed || index >= lab.hints.length) return { progress: p, effects };
  const cost = lab.hints[index].cost;
  if (p.spendableXp < cost) {
    effects.messages.push(`Not enough XP. Hint costs ${cost} XP.`);
    return { progress: p, effects };
  }
  let next = grant(p, -cost, `Hint ${index + 1} for ${lab.title}`, "hint", now);
  next = {
    ...next,
    labs: { ...next.labs, [lab.id]: { ...entry, status: entry.status === "completed" ? "completed" : "in-progress", hintsRevealed: entry.hintsRevealed + 1, xpSpentOnHints: entry.xpSpentOnHints + cost } },
  };
  effects.xpGained = -cost;
  return { progress: next, effects };
}

export function recordVerifyAttempt(p: UserProgress, lab: Lab, passedObjectives: string[]): UserProgress {
  const entry = labEntry(p, lab.id);
  return {
    ...p,
    labs: {
      ...p.labs,
      [lab.id]: {
        ...entry,
        status: entry.status === "completed" ? "completed" : "in-progress",
        attempts: entry.attempts + 1,
        objectivesPassed: entry.status === "completed" ? entry.objectivesPassed : passedObjectives,
      },
    },
  };
}

export function completeLab(p: UserProgress, lab: Lab, seconds: number, labs: Lab[], now: number = Date.now()): Transition {
  const before = p;
  const entry = labEntry(p, lab.id);
  const first = entry.status !== "completed";
  const reward = labReward(lab.xp, seconds, lab.timeLimitMinutes, first);
  const effects = emptyEffects();
  let next = grant(p, reward, `${first ? "Completed" : "Replayed"} ${lab.title}`, "lab", now);
  next = {
    ...next,
    labs: {
      ...next.labs,
      [lab.id]: {
        ...entry,
        status: "completed",
        attempts: entry.attempts,
        completedAt: entry.completedAt ?? now,
        bestTimeSeconds: entry.bestTimeSeconds === undefined ? seconds : Math.min(entry.bestTimeSeconds, seconds),
        objectivesPassed: lab.objectives.map((o) => o.id),
      },
    },
  };
  effects.xpGained += reward;
  effects.messages.push(`${lab.title} ${first ? "completed" : "replayed"}! +${reward} XP`);
  return finalize(before, next, effects, labs, now, { lab, seconds, hintsUsed: entry.hintsRevealed });
}

export function reviewFlashcard(p: UserProgress, cardId: string, grade: ReviewGrade, labs: Lab[], now: number = Date.now()): Transition {
  const before = p;
  const effects = emptyEffects();
  const state = p.srs[cardId] ?? newSrsState(cardId, now);
  let next: UserProgress = { ...p, srs: { ...p.srs, [cardId]: review(state, grade, now) }, flashcardReviews: p.flashcardReviews + 1 };
  const xp = FLASHCARD_XP[grade];
  next = grant(next, xp, `Flashcard review (${grade})`, "flashcard", now);
  effects.xpGained += xp;
  return finalize(before, next, effects, labs, now);
}

export function answerQuestion(p: UserProgress, questionId: string, correct: boolean, labs: Lab[], now: number = Date.now()): Transition {
  const before = p;
  const effects = emptyEffects();
  const stat = p.questionStats[questionId] ?? { attempts: 0, correct: 0 };
  let next: UserProgress = {
    ...p,
    questionStats: { ...p.questionStats, [questionId]: { attempts: stat.attempts + 1, correct: stat.correct + (correct ? 1 : 0) } },
  };
  const xp = correct ? QUIZ_CORRECT_XP : QUIZ_ATTEMPT_XP;
  next = grant(next, xp, correct ? "Correct answer" : "Question attempted", "quiz", now);
  effects.xpGained += xp;
  return finalize(before, next, effects, labs, now);
}

export function recordExam(p: UserProgress, result: ExamResult, labs: Lab[], now: number = Date.now()): Transition {
  const before = p;
  const effects = emptyEffects();
  let next: UserProgress = { ...p, exams: [result, ...p.exams].slice(0, 50) };
  // Per-question XP and stats are recorded through answerQuestion(); the exam adds the pass bonus.
  if (result.mode === "exam" && result.passed) {
    next = grant(next, EXAM_PASS_BONUS, `Passed exam simulation (${result.scorePercent}%)`, "exam", now);
    effects.xpGained += EXAM_PASS_BONUS;
  }
  effects.messages.push(result.passed ? `Passed with ${result.scorePercent}%!` : `Scored ${result.scorePercent}%`);
  return finalize(before, next, effects, labs, now);
}

export interface DomainMastery {
  domain: DomainId;
  labsCompleted: number;
  labsAvailable: number;
  labPercent: number;
  flashcardPercent: number;
  quizPercent: number;
  mastery: number; // 0..100
}

export function computeMastery(
  p: UserProgress,
  domain: DomainId,
  plannedLabs: number,
  labs: Lab[],
  cardIdsByDomain: string[],
  questionIdsByDomain: string[],
): DomainMastery {
  const domainLabs = labs.filter((l) => l.domain === domain);
  const done = domainLabs.filter((l) => p.labs[l.id]?.status === "completed").length;
  const labPercent = plannedLabs ? (done / plannedLabs) * 100 : 0;
  const cardsReviewed = cardIdsByDomain.map((id) => p.srs[id]).filter(Boolean);
  const flashcardPercent = cardIdsByDomain.length
    ? (cardsReviewed.reduce((s, st) => s + Math.min(1, st!.interval / 21), 0) / cardIdsByDomain.length) * 100
    : 0;
  let attempts = 0;
  let correct = 0;
  for (const id of questionIdsByDomain) {
    const s = p.questionStats[id];
    if (s) {
      attempts += s.attempts;
      correct += s.correct;
    }
  }
  const coverage = questionIdsByDomain.length ? questionIdsByDomain.filter((id) => p.questionStats[id]).length / questionIdsByDomain.length : 0;
  const quizPercent = attempts ? (correct / attempts) * coverage * 100 : 0;
  const mastery = Math.round(labPercent * 0.6 + flashcardPercent * 0.2 + quizPercent * 0.2);
  return { domain, labsCompleted: done, labsAvailable: domainLabs.length, labPercent, flashcardPercent, quizPercent, mastery };
}

export { BADGES };
