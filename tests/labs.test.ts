import { describe, expect, test } from "vitest";
import labs001 from "@/data/labs/labs-001-020.json";
import type { Lab } from "@/lib/types";
import { validateLab } from "@/lib/content/validate";
import { MockRuntime } from "@/lib/runtime/runtime";
import { verifyLab } from "@/lib/verify/engine";
import { stripAnsi } from "@/lib/runtime/commands/util";

const LABS = (labs001 as unknown as Lab[]).map(validateLab);
const clock = () => Date.UTC(2026, 0, 15, 10, 0, 0);

function failing(report: ReturnType<typeof verifyLab>): string {
  return report.objectives
    .flatMap((o) => o.results.filter((r) => !r.passed).map((r) => `  [${o.id}] ${r.message}`))
    .join("\n");
}

describe("lab content", () => {
  test("ids are unique and sequential", () => {
    expect(LABS.map((l) => l.number)).toEqual(LABS.map((_, i) => i + 1));
  });

  for (const lab of LABS) {
    describe(`${lab.id} ${lab.title}`, () => {
      test("initial state does not pass verification", () => {
        const rt = MockRuntime.fromSetup(lab.setup, clock);
        expect(verifyLab(rt, lab).passed).toBe(false);
      });

      test("the API server starts healthy (unless the lab breaks it on purpose)", () => {
        const rt = MockRuntime.fromSetup(lab.setup, clock);
        const unhealthy = !rt.apiServerHealth().running;
        if (unhealthy) expect(lab.tags.some((t) => ["troubleshooting", "apiserver"].includes(t))).toBe(true);
      });

      test("reference solution passes verification", () => {
        const rt = MockRuntime.fromSetup(lab.setup, clock);
        const transcript: string[] = [];
        for (const step of lab.solution) {
          const res = rt.exec(step);
          transcript.push(`$ ${step.split("\n")[0]}\n${stripAnsi(res.output).slice(0, 600)}`);
        }
        const report = verifyLab(rt, lab);
        expect(report.passed, `failing checks:\n${failing(report)}\n--- transcript ---\n${transcript.join("\n")}`).toBe(true);
        expect(report.score).toBe(100);
      });
    });
  }
});
