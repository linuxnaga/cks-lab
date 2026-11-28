import { describe, expect, test } from "vitest";
import { FLASHCARDS, LABS, QUESTIONS, getLab, labsByDomain, nextLab } from "@/lib/content";

describe("content registry", () => {
  test("seed sizes", () => {
    expect(LABS).toHaveLength(180);
    expect(FLASHCARDS).toHaveLength(30);
    expect(QUESTIONS).toHaveLength(20);
    expect(labsByDomain(1)).toHaveLength(30);
    expect(labsByDomain(2)).toHaveLength(30);
    expect(labsByDomain(3)).toHaveLength(30);
    expect(labsByDomain(4)).toHaveLength(40);
    expect(labsByDomain(5)).toHaveLength(40);
    expect(labsByDomain(6)).toHaveLength(10);
  });

  test("ids are unique", () => {
    for (const list of [LABS, FLASHCARDS, QUESTIONS]) expect(new Set(list.map((x) => x.id)).size).toBe(list.length);
  });

  test("lookup helpers", () => {
    expect(getLab("lab-001")?.number).toBe(1);
    expect(nextLab("lab-001")?.id).toBe("lab-002");
    expect(nextLab("lab-020")?.id).toBe("lab-021");
    expect(nextLab(LABS[LABS.length - 1].id)).toBeUndefined();
  });

  test("manifests use current API versions", () => {
    const json = JSON.stringify(LABS);
    for (const legacy of ["extensions/v1beta1", "networking.k8s.io/v1beta1", "policy/v1beta1", "PodSecurityPolicy"]) expect(json).not.toContain(legacy);
    // The deprecated AppArmor annotation only appears in migration labs, which require it to be removed.
    for (const lab of LABS.filter((l) => JSON.stringify(l).includes("apparmor.security.beta"))) {
      expect(lab.tags).toContain("migration");
      expect(JSON.stringify(lab.objectives)).toContain('"absent":true');
      expect(lab.solution.join("\n")).not.toContain("apparmor.security.beta");
    }
  });
});
