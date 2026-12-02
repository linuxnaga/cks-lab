"use client";
import Link from "next/link";
import { motion } from "framer-motion";
import { CheckCircle2, Lock, Sparkles } from "lucide-react";
import { domainsFor } from "@/lib/domains";
import { flashcardsFor, labsFor, questionsFor } from "@/lib/content";
import { getCert } from "@/lib/certs";
import { computeMastery } from "@/lib/gamification/engine";
import { useProgress } from "@/lib/store/progress-context";
import { Card } from "@/components/ui/card";
import { Progress } from "@/components/ui/progress";
import { cn } from "@/lib/utils";

export function SkillTree() {
  const { progress, cert } = useProgress();
  const track = getCert(cert);
  const LABS = labsFor(cert);
  const FLASHCARDS = flashcardsFor(cert);
  const QUESTIONS = questionsFor(cert);
  const DOMAINS = domainsFor(cert);

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight">
          Skill Tree <span style={{ color: track.color }}>· {track.code}</span>
        </h1>
        <p className="text-sm text-muted-foreground">Every lab you complete lights up the skills it trains. Master a skill by completing all of its labs.</p>
      </div>
      <div className="grid gap-5 md:grid-cols-2 xl:grid-cols-3">
        {DOMAINS.map((d, di) => {
          const m = computeMastery(
            progress,
            d.id,
            d.plannedLabs,
            LABS,
            FLASHCARDS.filter((c) => c.domain === d.id).map((c) => c.id),
            QUESTIONS.filter((q) => q.domain === d.id).map((q) => q.id),
          );
          return (
            <motion.div key={d.id} initial={{ opacity: 0, y: 10 }} animate={{ opacity: 1, y: 0 }} transition={{ delay: di * 0.05 }}>
              <Card className="h-full gap-4 overflow-hidden pt-0">
                <div className="space-y-2 border-b p-4" style={{ background: `linear-gradient(135deg, ${d.color}22, transparent)` }}>
                  <div className="flex items-center justify-between">
                    <span className="text-xs font-semibold tracking-wider uppercase" style={{ color: d.color }}>
                      Domain {d.id} · {d.weight}%
                    </span>
                    <span className="text-sm font-bold tabular-nums">{m.mastery}%</span>
                  </div>
                  <h2 className="font-semibold">{d.name}</h2>
                  <Progress value={m.mastery} indicatorStyle={{ background: d.color }} />
                </div>
                <div className="relative px-4 pb-2">
                  <div className="absolute top-0 bottom-6 left-[27px] w-px bg-border" aria-hidden />
                  <ul className="space-y-3">
                    {d.skills.map((s) => {
                      const labs = LABS.filter((l) => l.domain === d.id && l.tags.some((t) => s.tags.includes(t)));
                      const done = labs.filter((l) => progress.labs[l.id]?.status === "completed").length;
                      const state = !labs.length ? "soon" : done === labs.length ? "mastered" : done > 0 ? "active" : "locked";
                      const nextLab = labs.find((l) => progress.labs[l.id]?.status !== "completed");
                      return (
                        <li key={s.id} className="relative flex gap-3">
                          <div
                            className={cn("relative z-10 mt-0.5 flex size-6 shrink-0 items-center justify-center rounded-full border-2 bg-card", state === "soon" && "border-dashed")}
                            style={{ borderColor: state === "locked" || state === "soon" ? "var(--border)" : d.color, background: state === "mastered" ? d.color : undefined }}
                          >
                            {state === "mastered" ? <CheckCircle2 className="size-3.5 text-background" /> : state === "active" ? <Sparkles className="size-3" style={{ color: d.color }} /> : <Lock className="size-3 text-muted-foreground" />}
                          </div>
                          <div className="min-w-0 flex-1">
                            <div className="flex items-center justify-between gap-2">
                              <span className={cn("text-sm font-medium", state === "soon" && "text-muted-foreground")}>{s.name}</span>
                              <span className="text-xs tabular-nums text-muted-foreground">{labs.length ? `${done}/${labs.length}` : "soon"}</span>
                            </div>
                            <p className="text-xs text-muted-foreground">{s.description}</p>
                            {nextLab && (
                              <Link href={`/labs/${nextLab.id}`} className="mt-1 inline-block text-xs text-primary hover:underline">
                                Train: {nextLab.title}
                              </Link>
                            )}
                          </div>
                        </li>
                      );
                    })}
                  </ul>
                </div>
              </Card>
            </motion.div>
          );
        })}
      </div>
    </div>
  );
}
