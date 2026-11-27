import { describe, expect, test } from "vitest";
import labs001 from "@/data/labs/labs-001-020.json";
import type { ExamResult, Lab } from "@/lib/types";
import { RANKS, rankForXp, rankProgress } from "@/lib/gamification/ranks";
import { labReward, levelForXp, levelProgress, streakBonus, xpForLevel } from "@/lib/gamification/xp";
import { answerQuestion, canAffordHint, completeLab, computeMastery, createProgress, recordExam, revealHint, reviewFlashcard, startLab, touchStreak } from "@/lib/gamification/engine";

const LABS = labs001 as unknown as Lab[];
const T0 = Date.UTC(2026, 0, 10, 12);

describe("levels and ranks", () => {
  test("level curve", () => {
    expect(xpForLevel(1)).toBe(0);
    expect(xpForLevel(2)).toBe(100);
    expect(levelForXp(0)).toBe(1);
    expect(levelForXp(99)).toBe(1);
    expect(levelForXp(100)).toBe(2);
    expect(levelForXp(4500)).toBe(10);
    const p = levelProgress(150);
    expect(p).toMatchObject({ level: 2, current: 50, needed: 200 });
  });

  test("ranks in order", () => {
    expect(RANKS.map((r) => r.name)).toEqual(["Pod Rookie", "Node Hardener", "Cluster Defender", "SecOps Architect", "CKS Grandmaster"]);
    expect(rankForXp(1999).id).toBe("pod-rookie");
    expect(rankForXp(2000).id).toBe("node-hardener");
    expect(rankForXp(99999).id).toBe("cks-grandmaster");
    expect(rankProgress(1000).percent).toBe(50);
    expect(rankProgress(50000).percent).toBe(100);
  });

  test("lab reward bonuses", () => {
    expect(labReward(200, 60, 10, true)).toBe(240);
    expect(labReward(200, 500, 10, true)).toBe(220);
    expect(labReward(200, 5000, 10, true)).toBe(200);
    expect(labReward(200, 60, 10, false)).toBe(20);
    expect(streakBonus(1)).toBe(30);
    expect(streakBonus(30)).toBe(90);
  });

  test("every lab is worth 100-500 XP", () => {
    for (const l of LABS) expect(l.xp).toBeGreaterThanOrEqual(100), expect(l.xp).toBeLessThanOrEqual(500);
  });
});

describe("progress engine", () => {
  test("completing a lab grants XP, the first-lab badge and stays immutable", () => {
    const p0 = startLab(createProgress(T0), LABS[0]);
    const { progress, effects } = completeLab(p0, LABS[0], 120, LABS, T0);
    expect(p0.totalXp).toBe(0);
    expect(progress.labs[LABS[0].id].status).toBe("completed");
    expect(effects.xpGained).toBeGreaterThanOrEqual(LABS[0].xp);
    expect(progress.totalXp).toBe(progress.xpLog.reduce((s, e) => s + e.amount, 0));
    expect(effects.badges.length).toBeGreaterThan(0);
    const replay = completeLab(progress, LABS[0], 100, LABS, T0 + 1000);
    expect(replay.effects.xpGained).toBe(Math.round(LABS[0].xp * 0.1));
    expect(replay.progress.labs[LABS[0].id].bestTimeSeconds).toBe(100);
  });

  test("hints cost spendable XP and must be revealed in order", () => {
    let p = completeLab(createProgress(T0), LABS[0], 60, LABS, T0).progress;
    const lab = LABS[1];
    expect(canAffordHint(p, lab, 0)).toBe(true);
    const skipped = revealHint(p, lab, 1, T0);
    expect(skipped.progress).toBe(p);
    const before = p.spendableXp;
    p = revealHint(p, lab, 0, T0).progress;
    expect(p.spendableXp).toBe(before - lab.hints[0].cost);
    expect(p.labs[lab.id].hintsRevealed).toBe(1);
    expect(canAffordHint(createProgress(T0), lab, 0)).toBe(false);
  });

  test("flashcards, questions and exams grant XP", () => {
    let p = createProgress(T0);
    p = reviewFlashcard(p, "fc-001", "good", LABS, T0).progress;
    expect(p.srs["fc-001"].interval).toBe(1);
    expect(p.flashcardReviews).toBe(1);
    p = answerQuestion(p, "q-001", true, LABS, T0).progress;
    expect(p.questionStats["q-001"]).toEqual({ attempts: 1, correct: 1 });
    const exam: ExamResult = { id: "e1", mode: "exam", startedAt: T0, finishedAt: T0 + 1000, total: 10, correct: 8, scorePercent: 80, passed: true, answers: {} };
    const t = recordExam(p, exam, LABS, T0);
    const badgeXp = t.effects.badges.reduce((s, b) => s + b.xpReward, 0);
    expect(t.effects.xpGained).toBe(250 + badgeXp);
    expect(t.progress.exams[0].id).toBe("e1");
  });

  test("streak increments on consecutive days and resets after a gap", () => {
    let p = touchStreak(createProgress(T0), T0);
    expect(p.streak.current).toBe(1);
    p = touchStreak(p, T0 + 86_400_000);
    expect(p.streak.current).toBe(2);
    p = touchStreak(p, T0 + 4 * 86_400_000);
    expect(p.streak.current).toBe(1);
    expect(p.streak.longest).toBe(2);
  });

  test("domain mastery weights labs, flashcards and quiz", () => {
    let p = createProgress(T0);
    for (const l of LABS.slice(0, 15)) p = completeLab(p, l, 60, LABS, T0).progress;
    const m = computeMastery(p, 1, 30, LABS, [], []);
    expect(m.labPercent).toBe(50);
    expect(m.mastery).toBe(30);
  });
});
