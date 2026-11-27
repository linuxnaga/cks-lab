import type { BadgeDefinition, BadgeContext, UserProgress } from "../types";
import { levelForXp } from "./xp";
import { isMastered } from "../srs/sm2";

const completedLabs = (p: UserProgress) => Object.values(p.labs).filter((l) => l.status === "completed");

function domainComplete(p: UserProgress, ctx: BadgeContext, domain: number): boolean {
  const labs = ctx.labs.filter((l) => l.domain === domain);
  return labs.length > 0 && labs.every((l) => p.labs[l.id]?.status === "completed");
}

export const BADGES: BadgeDefinition[] = [
  { id: "first-blood", name: "First Blood", description: "Complete your first lab.", icon: "Sword", tier: "bronze", xpReward: 50,
    isUnlocked: (p) => completedLabs(p).length >= 1 },
  { id: "lab-rat", name: "Lab Rat", description: "Complete 5 labs.", icon: "FlaskConical", tier: "bronze", xpReward: 100,
    isUnlocked: (p) => completedLabs(p).length >= 5 },
  { id: "lab-veteran", name: "Lab Veteran", description: "Complete 20 labs.", icon: "Medal", tier: "silver", xpReward: 300,
    isUnlocked: (p) => completedLabs(p).length >= 20 },
  { id: "centurion", name: "Centurion", description: "Complete 100 labs.", icon: "Crown", tier: "gold", xpReward: 1000,
    isUnlocked: (p) => completedLabs(p).length >= 100 },
  { id: "no-hints", name: "Unassisted", description: "Finish a lab without revealing any hints.", icon: "EyeOff", tier: "silver", xpReward: 75,
    isUnlocked: (_p, ctx) => !!ctx.lastLab && ctx.lastLab.hintsUsed === 0 },
  { id: "speed-demon", name: "Speed Demon", description: "Finish a lab in under a third of its time limit.", icon: "Zap", tier: "silver", xpReward: 100,
    isUnlocked: (_p, ctx) => !!ctx.lastLab && ctx.lastLab.seconds <= (ctx.lastLab.lab.timeLimitMinutes * 60) / 3 },
  { id: "network-warden", name: "Network Warden", description: "Complete every Cluster Setup lab available.", icon: "Network", tier: "gold", xpReward: 500,
    isUnlocked: (p, ctx) => domainComplete(p, ctx, 1) },
  { id: "streak-3", name: "Warming Up", description: "Keep a 3 day streak.", icon: "Flame", tier: "bronze", xpReward: 50,
    isUnlocked: (p) => p.streak.longest >= 3 },
  { id: "streak-7", name: "On Fire", description: "Keep a 7 day streak.", icon: "Flame", tier: "silver", xpReward: 150,
    isUnlocked: (p) => p.streak.longest >= 7 },
  { id: "streak-30", name: "Unstoppable", description: "Keep a 30 day streak.", icon: "Flame", tier: "gold", xpReward: 750,
    isUnlocked: (p) => p.streak.longest >= 30 },
  { id: "card-shark", name: "Card Shark", description: "Review 50 flashcards.", icon: "Layers", tier: "bronze", xpReward: 75,
    isUnlocked: (p) => p.flashcardReviews >= 50 },
  { id: "memory-palace", name: "Memory Palace", description: "Master 20 flashcards (21+ day interval).", icon: "Brain", tier: "gold", xpReward: 400,
    isUnlocked: (p) => Object.values(p.srs).filter(isMastered).length >= 20 },
  { id: "exam-ready", name: "Exam Ready", description: "Pass a timed exam simulation.", icon: "GraduationCap", tier: "gold", xpReward: 300,
    isUnlocked: (p) => p.exams.some((e) => e.mode === "exam" && e.passed) },
  { id: "perfectionist", name: "Perfectionist", description: "Score 100% on a timed exam.", icon: "Target", tier: "platinum", xpReward: 600,
    isUnlocked: (p) => p.exams.some((e) => e.mode === "exam" && e.scorePercent === 100) },
  { id: "level-10", name: "Double Digits", description: "Reach level 10.", icon: "TrendingUp", tier: "silver", xpReward: 200,
    isUnlocked: (p) => levelForXp(p.totalXp) >= 10 },
];

export const BADGE_TIER_COLOR: Record<BadgeDefinition["tier"], string> = {
  bronze: "#cd7f32",
  silver: "#cbd5e1",
  gold: "#fbbf24",
  platinum: "#a5f3fc",
};

export function newlyUnlockedBadges(p: UserProgress, ctx: BadgeContext): BadgeDefinition[] {
  return BADGES.filter((b) => !p.badges[b.id] && b.isUnlocked(p, ctx));
}
