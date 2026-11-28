import { describe, expect, test } from "vitest";
import { DAY_MS, MIN_EASE, RELEARN_MS, isDue, isMastered, newSrsState, nextEase, previewIntervals, review } from "@/lib/srs/sm2";

const T0 = Date.UTC(2026, 0, 1);

describe("SM-2", () => {
  test("new cards are due immediately with the default ease", () => {
    const s = newSrsState("fc-001", T0);
    expect(s.easeFactor).toBe(2.5);
    expect(isDue(s, T0)).toBe(true);
  });

  test("good, good, good follows 1d, 6d, then interval x ease", () => {
    let s = review(newSrsState("c", T0), "good", T0);
    expect(s.interval).toBe(1);
    s = review(s, "good", s.dueAt);
    expect(s.interval).toBe(6);
    s = review(s, "good", s.dueAt);
    expect(s.interval).toBe(Math.round(6 * s.easeFactor));
    expect(s.repetitions).toBe(3);
  });

  test("again resets repetitions, counts a lapse and relearns in 10 minutes", () => {
    let s = review(review(newSrsState("c", T0), "good", T0), "good", T0 + DAY_MS);
    s = review(s, "again", T0 + 7 * DAY_MS);
    expect(s.repetitions).toBe(0);
    expect(s.interval).toBe(0);
    expect(s.lapses).toBe(1);
    expect(s.dueAt).toBe(T0 + 7 * DAY_MS + RELEARN_MS);
  });

  test("ease never drops below 1.3", () => {
    let ease = 2.5;
    for (let i = 0; i < 20; i++) ease = nextEase(ease, 1);
    expect(ease).toBe(MIN_EASE);
  });

  test("easy raises ease, hard lowers it", () => {
    expect(nextEase(2.5, 5)).toBeCloseTo(2.6);
    expect(nextEase(2.5, 3)).toBeCloseTo(2.36);
    expect(nextEase(2.5, 4)).toBeCloseTo(2.5);
  });

  test("easy schedules further out than good, good further than hard", () => {
    const s = review(review(newSrsState("c", T0), "good", T0), "good", T0 + DAY_MS);
    const easy = review(s, "easy", T0).interval;
    const good = review(s, "good", T0).interval;
    const hard = review(s, "hard", T0).interval;
    expect(easy).toBeGreaterThan(good);
    expect(good).toBeGreaterThan(hard);
  });

  test("preview labels and mastery threshold", () => {
    const p = previewIntervals(newSrsState("c", T0), T0);
    expect(p).toEqual({ again: "10m", hard: "1d", good: "1d", easy: "4d" });
    expect(isMastered({ ...newSrsState("c"), interval: 21 })).toBe(true);
    expect(isMastered({ ...newSrsState("c"), interval: 20 })).toBe(false);
  });
});
