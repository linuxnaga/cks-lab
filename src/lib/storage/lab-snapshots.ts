/**
 * IndexedDB store for in-progress lab environments. A RuntimeState snapshot (virtual
 * filesystem + cluster objects) can be hundreds of KB, too big for localStorage, so each
 * lab's terminal session is saved here and restored when the user comes back.
 */
import type { RuntimeState } from "../runtime/runtime";

const DB_NAME = "cks-lab";
const DB_VERSION = 1;
const STORE = "lab-snapshots";

export interface LabSnapshot {
  labId: string;
  savedAt: number;
  elapsedSeconds: number;
  state: RuntimeState;
}

let dbPromise: Promise<IDBDatabase> | null = null;

function idb(): IDBFactory | null {
  return typeof indexedDB === "undefined" ? null : indexedDB;
}

function open(): Promise<IDBDatabase> {
  const factory = idb();
  if (!factory) return Promise.reject(new Error("IndexedDB is not available"));
  if (!dbPromise) {
    dbPromise = new Promise((resolve, reject) => {
      const req = factory.open(DB_NAME, DB_VERSION);
      req.onupgradeneeded = () => {
        const db = req.result;
        if (!db.objectStoreNames.contains(STORE)) db.createObjectStore(STORE, { keyPath: "labId" });
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => {
        dbPromise = null;
        reject(req.error);
      };
    });
  }
  return dbPromise;
}

function tx<T>(mode: IDBTransactionMode, fn: (store: IDBObjectStore) => IDBRequest<T>): Promise<T> {
  return open().then(
    (db) =>
      new Promise<T>((resolve, reject) => {
        const t = db.transaction(STORE, mode);
        const req = fn(t.objectStore(STORE));
        req.onsuccess = () => resolve(req.result);
        req.onerror = () => reject(req.error);
      }),
  );
}

export async function saveLabSnapshot(snapshot: LabSnapshot): Promise<void> {
  if (!idb()) return;
  await tx("readwrite", (s) => s.put(snapshot));
}

export async function loadLabSnapshot(labId: string): Promise<LabSnapshot | undefined> {
  if (!idb()) return undefined;
  try {
    return (await tx<LabSnapshot | undefined>("readonly", (s) => s.get(labId))) ?? undefined;
  } catch {
    return undefined;
  }
}

export async function deleteLabSnapshot(labId: string): Promise<void> {
  if (!idb()) return;
  await tx("readwrite", (s) => s.delete(labId));
}

export async function listLabSnapshots(): Promise<string[]> {
  if (!idb()) return [];
  return (await tx<IDBValidKey[]>("readonly", (s) => s.getAllKeys())).map(String);
}

export async function clearLabSnapshots(): Promise<void> {
  if (!idb()) return;
  await tx("readwrite", (s) => s.clear());
}
