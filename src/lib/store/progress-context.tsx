"use client";
/**
 * Client-side progress store: wraps the pure gamification engine, persists to LocalStorage
 * and turns engine effects (XP, level-ups, badges) into UI notifications.
 */
import * as React from "react";
import type { CertId, ExamResult, Lab, ReviewGrade, UserProgress } from "../types";
import { DEFAULT_CERT } from "../certs";
import * as engine from "../gamification/engine";
import type { Effects, Transition } from "../gamification/engine";
import { LABS } from "../content";
import { createProgress } from "../gamification/engine";
import { importProgress, loadProgress, resetProgress, saveProgress } from "../storage/progress-store";
import { clearLabSnapshots } from "../storage/lab-snapshots";
import { uid } from "../utils";

export interface Toast {
  id: string;
  kind: "xp" | "badge" | "info" | "spend";
  title: string;
  description?: string;
  amount?: number;
  icon?: string;
}

export interface Celebration {
  id: string;
  level?: { from: number; to: number };
  rank?: { from: string; to: string };
}

interface ProgressContextValue {
  progress: UserProgress;
  /** The certification track the learner is working on. */
  cert: CertId;
  setCert(cert: CertId): void;
  hydrated: boolean;
  toasts: Toast[];
  celebration: Celebration | null;
  /** While true, level/rank celebrations wait (e.g. behind the lab success dialog). */
  celebrationHeld: boolean;
  holdCelebrations(hold: boolean): void;
  dismissToast(id: string): void;
  dismissCelebration(): void;
  startLab(lab: Lab): void;
  recordVerify(lab: Lab, passedObjectives: string[]): void;
  completeLab(lab: Lab, seconds: number): Effects;
  revealHint(lab: Lab, index: number): boolean;
  reviewFlashcard(cardId: string, grade: ReviewGrade): void;
  answerQuestion(questionId: string, correct: boolean, opts?: { silent?: boolean }): void;
  recordExam(result: ExamResult): Effects;
  setDisplayName(name: string): void;
  reset(): void;
  importJson(json: string): void;
}

const Ctx = React.createContext<ProgressContextValue | null>(null);

export function ProgressProvider({ children }: { children: React.ReactNode }) {
  // Start from a deterministic empty state so server and first client render match.
  const [progress, setProgress] = React.useState<UserProgress>(() => createProgress(0));
  const [hydrated, setHydrated] = React.useState(false);
  const [toasts, setToasts] = React.useState<Toast[]>([]);
  const [celebration, setCelebration] = React.useState<Celebration | null>(null);
  const [celebrationHeld, holdCelebrations] = React.useState(false);
  const ref = React.useRef(progress);

  React.useEffect(() => {
    const loaded = loadProgress();
    ref.current = loaded;
    setProgress(loaded);
    setHydrated(true);
  }, []);

  React.useEffect(() => {
    if (hydrated) saveProgress(progress);
  }, [progress, hydrated]);

  const pushToast = React.useCallback((t: Omit<Toast, "id">) => {
    const id = uid("toast");
    setToasts((ts) => [...ts.slice(-4), { ...t, id }]);
    window.setTimeout(() => setToasts((ts) => ts.filter((x) => x.id !== id)), 4200);
  }, []);

  const commit = React.useCallback(
    (t: Transition, opts: { toast?: string; silent?: boolean } = {}): Effects => {
      ref.current = t.progress;
      setProgress(t.progress);
      const e = t.effects;
      if (!opts.silent && e.xpGained > 0) {
        const badgeXp = e.badges.reduce((s, b) => s + b.xpReward, 0);
        const base = e.xpGained - badgeXp;
        if (base > 0) pushToast({ kind: "xp", title: opts.toast ?? e.messages[0] ?? "XP earned", amount: base });
      }
      for (const b of e.badges) pushToast({ kind: "badge", title: `Badge unlocked: ${b.name}`, description: b.description, amount: b.xpReward, icon: b.icon });
      if (e.levelUp || e.rankUp) setCelebration({ id: uid("cel"), level: e.levelUp, rank: e.rankUp });
      return e;
    },
    [pushToast],
  );

  const value = React.useMemo<ProgressContextValue>(
    () => ({
      progress,
      cert: progress.activeCert ?? DEFAULT_CERT,
      setCert: (cert) => {
        if (ref.current.activeCert === cert) return;
        const next = { ...ref.current, activeCert: cert };
        ref.current = next;
        setProgress(next);
      },
      hydrated,
      toasts,
      celebration,
      celebrationHeld,
      holdCelebrations,
      dismissToast: (id) => setToasts((ts) => ts.filter((x) => x.id !== id)),
      dismissCelebration: () => setCelebration(null),
      startLab: (lab) => {
        const next = engine.startLab(ref.current, lab);
        if (next !== ref.current) {
          ref.current = next;
          setProgress(next);
        }
      },
      recordVerify: (lab, passed) => {
        const next = engine.recordVerifyAttempt(ref.current, lab, passed);
        ref.current = next;
        setProgress(next);
      },
      completeLab: (lab, seconds) => commit(engine.completeLab(ref.current, lab, seconds, LABS, Date.now()), { toast: `${lab.title} complete` }),
      revealHint: (lab, index) => {
        if (!engine.canAffordHint(ref.current, lab, index)) return false;
        const t = engine.revealHint(ref.current, lab, index, Date.now());
        if (t.progress === ref.current) return false;
        commit(t);
        pushToast({ kind: "spend", title: "Hint unlocked", amount: -lab.hints[index].cost });
        return true;
      },
      reviewFlashcard: (cardId, grade) => {
        commit(engine.reviewFlashcard(ref.current, cardId, grade, LABS, Date.now()), { silent: true });
      },
      answerQuestion: (questionId, correct, opts) => {
        commit(engine.answerQuestion(ref.current, questionId, correct, LABS, Date.now()), { silent: opts?.silent ?? !correct, toast: "Correct answer" });
      },
      recordExam: (result) => commit(engine.recordExam(ref.current, result, LABS, Date.now()), { toast: "Exam finished" }),
      setDisplayName: (name) => {
        const next = { ...ref.current, displayName: name.trim().slice(0, 40) || "Cadet" };
        ref.current = next;
        setProgress(next);
      },
      reset: () => {
        const fresh = resetProgress();
        void clearLabSnapshots();
        ref.current = fresh;
        setProgress(fresh);
        pushToast({ kind: "info", title: "Progress reset" });
      },
      importJson: (json) => {
        const p = importProgress(json);
        ref.current = p;
        setProgress(p);
        pushToast({ kind: "info", title: "Progress imported" });
      },
    }),
    [progress, hydrated, toasts, celebration, celebrationHeld, commit, pushToast],
  );

  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useProgress(): ProgressContextValue {
  const v = React.useContext(Ctx);
  if (!v) throw new Error("useProgress must be used inside <ProgressProvider>");
  return v;
}
