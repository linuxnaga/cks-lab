import "fake-indexeddb/auto";
import { describe, expect, test } from "vitest";
import { createProgress, completeLab } from "@/lib/gamification/engine";
import { importProgress, exportProgress, loadProgress, saveProgress, type KeyValueStorage, PROGRESS_KEY } from "@/lib/storage/progress-store";
import { deleteLabSnapshot, listLabSnapshots, loadLabSnapshot, saveLabSnapshot } from "@/lib/storage/lab-snapshots";
import { MockRuntime } from "@/lib/runtime/runtime";
import labs001 from "@/data/labs/labs-001-020.json";
import type { Lab } from "@/lib/types";

const LABS = labs001 as unknown as Lab[];

function memory(): KeyValueStorage & { data: Map<string, string> } {
  const data = new Map<string, string>();
  return { data, getItem: (k) => data.get(k) ?? null, setItem: (k, v) => void data.set(k, v), removeItem: (k) => void data.delete(k) };
}

describe("progress store", () => {
  test("round-trips progress", () => {
    const s = memory();
    const p = completeLab(createProgress(1), LABS[0], 60, LABS, 2).progress;
    saveProgress(p, s);
    expect(loadProgress(s)).toEqual(p);
  });

  test("falls back to fresh progress on corrupt data", () => {
    const s = memory();
    s.setItem(PROGRESS_KEY, "{not json");
    expect(loadProgress(s).totalXp).toBe(0);
    s.setItem(PROGRESS_KEY, JSON.stringify({ version: 99 }));
    expect(loadProgress(s).totalXp).toBe(0);
  });

  test("import rejects foreign files and accepts exports", () => {
    expect(() => importProgress("{}")).toThrow();
    const p = createProgress(5);
    expect(importProgress(exportProgress(p))).toEqual(p);
  });
});

describe("lab snapshots (IndexedDB)", () => {
  test("save, load, list and delete", async () => {
    const rt = MockRuntime.fromSetup(LABS[0].setup);
    rt.exec("kubectl create ns persisted");
    await saveLabSnapshot({ labId: "lab-001", savedAt: 1, elapsedSeconds: 42, state: rt.snapshot() });
    const snap = await loadLabSnapshot("lab-001");
    expect(snap?.elapsedSeconds).toBe(42);
    const restored = MockRuntime.restore(snap!.state);
    expect(restored.exec("kubectl get ns persisted").output).toContain("persisted");
    expect(await listLabSnapshots()).toEqual(["lab-001"]);
    await deleteLabSnapshot("lab-001");
    expect(await loadLabSnapshot("lab-001")).toBeUndefined();
  });
});
