/**
 * LocalStorage persistence for UserProgress. Small, synchronous and versioned so a future
 * schema change can migrate old saves instead of wiping them.
 */
import type { UserProgress } from "../types";
import { createProgress } from "../gamification/engine";
import { DEFAULT_CERT, isCertId } from "../certs";

export const PROGRESS_KEY = "cks-lab:progress:v1";

export interface KeyValueStorage {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
  removeItem(key: string): void;
}

function storage(): KeyValueStorage | null {
  if (typeof window === "undefined") return null;
  try {
    return window.localStorage;
  } catch {
    return null; // Safari private mode or disabled storage
  }
}

/** Fills in fields added after a save was written and rejects data that is not a progress object. */
export function migrateProgress(raw: unknown): UserProgress | null {
  if (!raw || typeof raw !== "object") return null;
  const r = raw as Partial<UserProgress>;
  if (r.version !== 1 || typeof r.totalXp !== "number") return null;
  const base = createProgress(r.createdAt ?? Date.now());
  return {
    ...base,
    ...r,
    streak: { ...base.streak, ...(r.streak ?? {}) },
    labs: r.labs ?? {},
    srs: r.srs ?? {},
    questionStats: r.questionStats ?? {},
    exams: r.exams ?? [],
    badges: r.badges ?? {},
    xpLog: (r.xpLog ?? []).slice(-500),
    activeCert: isCertId(r.activeCert) ? r.activeCert : DEFAULT_CERT,
  } as UserProgress;
}

export function loadProgress(store: KeyValueStorage | null = storage()): UserProgress {
  if (!store) return createProgress();
  const text = store.getItem(PROGRESS_KEY);
  if (!text) return createProgress();
  try {
    return migrateProgress(JSON.parse(text)) ?? createProgress();
  } catch {
    return createProgress();
  }
}

export function saveProgress(p: UserProgress, store: KeyValueStorage | null = storage()): void {
  if (!store) return;
  const trimmed: UserProgress = { ...p, xpLog: p.xpLog.slice(-500) };
  try {
    store.setItem(PROGRESS_KEY, JSON.stringify(trimmed));
  } catch {
    // Quota exceeded: drop the XP log, which is the only unbounded field.
    store.setItem(PROGRESS_KEY, JSON.stringify({ ...trimmed, xpLog: [] }));
  }
}

export function resetProgress(store: KeyValueStorage | null = storage()): UserProgress {
  store?.removeItem(PROGRESS_KEY);
  return createProgress();
}

export function exportProgress(p: UserProgress): string {
  return JSON.stringify(p, null, 2);
}

export function importProgress(json: string): UserProgress {
  const p = migrateProgress(JSON.parse(json));
  if (!p) throw new Error("This file is not a Kubernetes Cert Lab progress export.");
  return p;
}
