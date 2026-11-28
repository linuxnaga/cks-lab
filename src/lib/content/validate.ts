/** Runtime validation for authored JSON content so malformed batches fail loudly. */
import type { Check, Flashcard, Lab, Question } from "../types";

const CHECK_TYPES: Check["type"][] = [
  "fileExists",
  "auditLevel",
  "fileContains",
  "fileMode",
  "fileOwner",
  "yamlPath",
  "staticPodFlag",
  "resourceExists",
  "resourceField",
  "connectivity",
  "commandOutput",
  "historyMatches",
  "kubeletLoaded",
  "apparmorLoaded",
  "serviceRestarted",
  "apiServerHealthy",
  "rbacCan",
];

export class ContentError extends Error {}

function req(cond: unknown, msg: string): void {
  if (!cond) throw new ContentError(msg);
}

export function validateLab(l: Lab): Lab {
  const at = `lab ${l?.id ?? "?"}`;
  req(/^lab-\d{3}$/.test(l.id), `${at}: id must look like lab-001`);
  req(Number(l.id.slice(4)) === l.number, `${at}: number does not match id`);
  req([1, 2, 3, 4, 5, 6].includes(l.domain), `${at}: invalid domain`);
  req(["easy", "medium", "hard", "expert"].includes(l.difficulty), `${at}: invalid difficulty`);
  req(l.xp >= 100 && l.xp <= 500, `${at}: xp must be 100-500`);
  req(l.title && l.scenario && l.summary && l.explanation, `${at}: title, summary, scenario and explanation are required`);
  req(Array.isArray(l.objectives) && l.objectives.length > 0, `${at}: at least one objective required`);
  for (const o of l.objectives) {
    req(o.id && o.text && o.checks.length, `${at}: objective ${o.id} needs text and checks`);
    for (const c of o.checks) req(CHECK_TYPES.includes(c.type), `${at}: objective ${o.id} has unknown check type ${c.type}`);
  }
  req(Array.isArray(l.hints) && l.hints.length > 0, `${at}: at least one hint required`);
  req(Array.isArray(l.solution) && l.solution.length > 0, `${at}: a reference solution is required`);
  return l;
}

export function validateFlashcard(c: Flashcard): Flashcard {
  req(/^fc-\d{3}$/.test(c.id), `flashcard ${c.id}: id must look like fc-001`);
  req(c.front && c.back, `flashcard ${c.id}: front and back are required`);
  req([1, 2, 3, 4, 5, 6].includes(c.domain), `flashcard ${c.id}: invalid domain`);
  return c;
}

export function validateQuestion(q: Question): Question {
  req(/^q-\d{3}$/.test(q.id), `question ${q.id}: id must look like q-001`);
  req(q.options.length >= 3, `question ${q.id}: needs at least 3 options`);
  req(q.options.some((o) => o.id === q.correct), `question ${q.id}: correct option ${q.correct} missing`);
  req(q.options.every((o) => o.explanation), `question ${q.id}: every option needs an explanation`);
  return q;
}
