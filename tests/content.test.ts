import { describe, expect, test } from "vitest";
import { FLASHCARDS, LABS, QUESTIONS, flashcardsFor, getLab, labsByDomain, labsFor, nextLab, questionsFor } from "@/lib/content";
import { CERTS } from "@/lib/certs";
import { domainsFor } from "@/lib/domains";

describe("content registry", () => {
  test("CKS sizes", () => {
    expect(labsFor("cks")).toHaveLength(200);
    expect(flashcardsFor("cks")).toHaveLength(30);
    expect(questionsFor("cks")).toHaveLength(20);
    expect(labsByDomain("cks", 1)).toHaveLength(30);
    expect(labsByDomain("cks", 2)).toHaveLength(30);
    expect(labsByDomain("cks", 3)).toHaveLength(30);
    expect(labsByDomain("cks", 4)).toHaveLength(40);
    expect(labsByDomain("cks", 5)).toHaveLength(40);
    expect(labsByDomain("cks", 6)).toHaveLength(30);
  });

  test("CKS labs sit in their domain's lab range", () => {
    for (const d of domainsFor("cks")) for (const l of labsByDomain("cks", d.id)) expect(l.number >= d.labRange![0] && l.number <= d.labRange![1], l.id).toBe(true);
  });

  test("CKA and CKAD sizes", () => {
    const labs = { cka: 200, ckad: 200 };
    for (const cert of ["cka", "ckad"] as const) {
      expect(labsFor(cert)).toHaveLength(labs[cert]);
      expect(flashcardsFor(cert)).toHaveLength(30);
      expect(questionsFor(cert)).toHaveLength(20);
    }
  });

  test("CKA and CKAD batches follow the exam weights", () => {
    // Every batch of 20 labs splits across domains in proportion to the curriculum weights.
    for (const cert of ["cka", "ckad"] as const) {
      const labs = labsFor(cert);
      for (let start = 0; start < labs.length; start += 20) {
        const batch = labs.slice(start, start + 20);
        if (batch.length < 20) continue;
        for (const d of domainsFor(cert)) expect(batch.filter((l) => l.domain === d.id).length, `${cert} batch ${start / 20 + 1} domain ${d.id}`).toBe((d.weight * 20) / 100);
      }
    }
  });

  test("every track has content in every domain and planned totals add up", () => {
    for (const c of CERTS) {
      const domains = domainsFor(c.id);
      expect(domains.reduce((n, d) => n + d.weight, 0)).toBe(100);
      for (const d of domains) {
        expect(flashcardsFor(c.id).some((f) => f.domain === d.id), `${c.id} D${d.id} flashcards`).toBe(true);
        expect(questionsFor(c.id).some((q) => q.domain === d.id), `${c.id} D${d.id} questions`).toBe(true);
        expect(labsFor(c.id).filter((l) => l.domain === d.id).length, `${c.id} D${d.id} labs vs planned`).toBe(d.plannedLabs);
      }
    }
  });

  test("labs are numbered from 1 within each track", () => {
    for (const c of CERTS) expect(labsFor(c.id).map((l) => l.number)).toEqual(labsFor(c.id).map((_, i) => i + 1));
  });

  test("lab titles are unique within a track", () => {
    for (const c of CERTS) expect(new Set(labsFor(c.id).map((l) => l.title)).size).toBe(labsFor(c.id).length);
  });

  test("ids are unique", () => {
    for (const list of [LABS, FLASHCARDS, QUESTIONS]) expect(new Set(list.map((x) => x.id)).size).toBe(list.length);
  });

  test("lookup helpers", () => {
    expect(getLab("lab-001")?.number).toBe(1);
    expect(nextLab("lab-001")?.id).toBe("lab-002");
    expect(nextLab("lab-020")?.id).toBe("lab-021");
    expect(nextLab(labsFor("cks")[199].id)).toBeUndefined();
    expect(getLab("cka-001")?.cert).toBe("cka");
    expect(nextLab("cka-001")?.id).toBe("cka-002");
    expect(nextLab("ckad-020")?.id).toBe("ckad-021");
    expect(nextLab(labsFor("ckad").at(-1)!.id)).toBeUndefined();
  });

  test("manifests use current API versions", () => {
    // API-deprecation labs start from legacy manifests on purpose; their checks require current versions.
    const migration = LABS.filter((l) => l.tags.includes("deprecation"));
    for (const lab of migration) expect(JSON.stringify(lab.objectives)).toMatch(/"query":"apiVersion"/);
    const json = JSON.stringify(LABS.filter((l) => !migration.includes(l)));
    // gateway.networking.k8s.io/v1beta1 is current for ReferenceGrant; only the old Ingress group is legacy.
    for (const legacy of [/extensions\/v1beta1/, /(?<!gateway\.)networking\.k8s\.io\/v1beta1/, /policy\/v1beta1/, /PodSecurityPolicy/]) expect(json).not.toMatch(legacy);
    for (const lab of migration) expect(lab.solution.join("\n")).not.toMatch(/^apiVersion: (batch\/v1beta1|policy\/v1beta1|autoscaling\/v2beta2)/m);
    // The deprecated AppArmor annotation only appears in migration labs, which require it to be removed.
    for (const lab of LABS.filter((l) => JSON.stringify(l).includes("apparmor.security.beta"))) {
      expect(lab.tags).toContain("migration");
      expect(JSON.stringify(lab.objectives)).toContain('"absent":true');
      expect(lab.solution.join("\n")).not.toContain("apparmor.security.beta");
    }
  });
});
