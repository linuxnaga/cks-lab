/** Runtime validation for authored JSON content so malformed batches fail loudly. */
import type { Check, Flashcard, Lab, Question } from "../types";
import { getCert, isCertId } from "../certs";
import { domainsFor } from "../domains";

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
  "podCount",
];

export class ContentError extends Error {}

function req(cond: unknown, msg: string): void {
  if (!cond) throw new ContentError(msg);
}

export function validateLab(l: Lab): Lab {
  const at = `lab ${l?.id ?? "?"}`;
  req(isCertId(l.cert), `${at}: unknown certification ${l.cert}`);
  const prefix = getCert(l.cert).labPrefix;
  req(new RegExp(`^${prefix}\\d{3}$`).test(l.id), `${at}: id must look like ${prefix}001`);
  req(Number(l.id.slice(prefix.length)) === l.number, `${at}: number does not match id`);
  req(domainsFor(l.cert).some((d) => d.id === l.domain), `${at}: invalid domain`);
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
  req(isCertId(c.cert), `flashcard ${c.id}: unknown certification ${c.cert}`);
  const prefix = getCert(c.cert).flashcardPrefix;
  req(new RegExp(`^${prefix}\\d{3}$`).test(c.id), `flashcard ${c.id}: id must look like ${prefix}001`);
  req(c.front && c.back, `flashcard ${c.id}: front and back are required`);
  req(domainsFor(c.cert).some((d) => d.id === c.domain), `flashcard ${c.id}: invalid domain`);
  return c;
}

export function validateQuestion(q: Question): Question {
  req(isCertId(q.cert), `question ${q.id}: unknown certification ${q.cert}`);
  const prefix = getCert(q.cert).questionPrefix;
  req(new RegExp(`^${prefix}\\d{3}$`).test(q.id), `question ${q.id}: id must look like ${prefix}001`);
  req(domainsFor(q.cert).some((d) => d.id === q.domain), `question ${q.id}: invalid domain`);
  req(q.options.length >= 3, `question ${q.id}: needs at least 3 options`);
  req(q.options.some((o) => o.id === q.correct), `question ${q.id}: correct option ${q.correct} missing`);
  req(q.options.every((o) => o.explanation), `question ${q.id}: every option needs an explanation`);
  return q;
}
