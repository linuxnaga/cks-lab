"use client";
import Link from "next/link";
import * as React from "react";
import { AnimatePresence, motion } from "framer-motion";
import { ArrowLeft, ArrowRight, CheckCircle2, Circle, Clock, Eye, Lightbulb, Loader2, Lock, RotateCcw, ShieldCheck, XCircle } from "lucide-react";
import type { Lab } from "@/lib/types";
import { MockRuntime, type EditorSession } from "@/lib/runtime/runtime";
import { verifyLab, type VerifyReport } from "@/lib/verify/engine";
import { useProgress } from "@/lib/store/progress-context";
import { deleteLabSnapshot, loadLabSnapshot, saveLabSnapshot } from "@/lib/storage/lab-snapshots";
import { getDomain } from "@/lib/domains";
import { getCert } from "@/lib/certs";
import { getLab, nextLab } from "@/lib/content";
import { formatDuration, cn } from "@/lib/utils";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Markdown } from "@/components/markdown";
import { Terminal, type TerminalHandle } from "./terminal";
import { EditorPane } from "./editor-pane";

const BANNER = (lab: Lab, resumed: boolean) =>
  `\x1b[1;36m${getCert(lab.cert).code} Lab ${String(lab.number).padStart(3, "0")}\x1b[0m · ${lab.title}\n` +
  `\x1b[2mKubernetes v1.31 · controlplane + node01 · kubectl alias: k · tab completion enabled\x1b[0m\n` +
  (resumed ? `\x1b[33mResumed your previous session. Use "Reset lab" to start over.\x1b[0m\n` : "") +
  "\n";

export function LabArena({ labId }: { labId: string }) {
  const lab = getLab(labId) as Lab;
  const { progress, hydrated, startLab, recordVerify, completeLab, revealHint, holdCelebrations, cert, setCert } = useProgress();
  const entry = progress.labs[lab.id];
  const [rt, setRt] = React.useState<MockRuntime | null>(null);
  const [resumed, setResumed] = React.useState(false);
  const [editor, setEditor] = React.useState<EditorSession | null>(null);
  const [report, setReport] = React.useState<VerifyReport | null>(null);
  const [verifying, setVerifying] = React.useState(false);
  const [elapsed, setElapsed] = React.useState(0);
  const [success, setSuccess] = React.useState<{ xp: number; seconds: number } | null>(null);
  const [showSolution, setShowSolution] = React.useState(false);
  const [confirmReset, setConfirmReset] = React.useState(false);
  const termRef = React.useRef<TerminalHandle>(null);
  const elapsedRef = React.useRef(0);
  const saveTimer = React.useRef<number | undefined>(undefined);
  const domain = getDomain(lab.cert, lab.domain);
  const next = nextLab(lab.id);
  const completed = entry?.status === "completed";
  const hintsRevealed = entry?.hintsRevealed ?? 0;
  const solutionUnlocked = completed || hintsRevealed >= lab.hints.length || (entry?.attempts ?? 0) >= 3;

  // Boot (or resume) the simulated cluster on the client.
  React.useEffect(() => {
    let cancelled = false;
    (async () => {
      const snap = await loadLabSnapshot(lab.id);
      if (cancelled) return;
      if (snap) {
        setRt(MockRuntime.restore(snap.state));
        elapsedRef.current = snap.elapsedSeconds;
        setElapsed(snap.elapsedSeconds);
        setResumed(true);
      } else setRt(MockRuntime.fromSetup(lab.setup));
    })();
    return () => {
      cancelled = true;
    };
  }, [lab]);

  // Opening a lab from another track (e.g. a shared link) switches the track with it.
  React.useEffect(() => {
    if (hydrated && cert !== lab.cert) setCert(lab.cert);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [hydrated, lab.cert]);

  React.useEffect(() => {
    if (hydrated) startLab(lab);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [hydrated, lab.id]);

  // Timer pauses when the tab is hidden or the lab is solved.
  React.useEffect(() => {
    if (!rt || success) return;
    const id = window.setInterval(() => {
      if (document.visibilityState === "visible") {
        elapsedRef.current += 1;
        setElapsed(elapsedRef.current);
      }
    }, 1000);
    return () => window.clearInterval(id);
  }, [rt, success]);

  const persist = React.useCallback(() => {
    if (!rt) return;
    window.clearTimeout(saveTimer.current);
    saveTimer.current = window.setTimeout(() => {
      void saveLabSnapshot({ labId: lab.id, savedAt: Date.now(), elapsedSeconds: elapsedRef.current, state: rt.snapshot() });
    }, 400);
  }, [rt, lab.id]);

  React.useEffect(() => () => window.clearTimeout(saveTimer.current), []);

  const verify = React.useCallback(() => {
    if (!rt) return;
    setVerifying(true);
    // Let the spinner paint before running checks.
    window.setTimeout(() => {
      const r = verifyLab(rt, lab);
      setReport(r);
      setVerifying(false);
      recordVerify(
        lab,
        r.objectives.filter((o) => o.passed).map((o) => o.id),
      );
      if (r.passed) {
        const effects = completeLab(lab, elapsedRef.current);
        setSuccess({ xp: effects.xpGained, seconds: elapsedRef.current });
        void deleteLabSnapshot(lab.id);
      }
    }, 150);
  }, [rt, lab, recordVerify, completeLab]);

  const reset = () => {
    const fresh = MockRuntime.fromSetup(lab.setup);
    setRt(fresh);
    setEditor(null);
    setReport(null);
    setSuccess(null);
    setResumed(false);
    elapsedRef.current = 0;
    setElapsed(0);
    void deleteLabSnapshot(lab.id);
    setConfirmReset(false);
    requestAnimationFrame(() => termRef.current?.reset(BANNER(lab, false)));
  };

  const closeEditor = (output?: string) => {
    setEditor(null);
    requestAnimationFrame(() => termRef.current?.print(output ?? ""));
    persist();
  };

  React.useEffect(() => {
    holdCelebrations(!!success);
    return () => holdCelebrations(false);
  }, [success, holdCelebrations]);

  const limit = lab.timeLimitMinutes * 60;
  const over = elapsed > limit;
  const objectiveState = (id: string) => report?.objectives.find((o) => o.id === id);

  return (
    <div className="flex h-[calc(100dvh-3rem)] flex-col lg:h-dvh">
      <header className="flex flex-wrap items-center gap-3 border-b bg-card/60 px-4 py-2 backdrop-blur">
        <Button asChild variant="ghost" size="sm">
          <Link href="/labs">
            <ArrowLeft /> Labs
          </Link>
        </Button>
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-2 text-xs text-muted-foreground">
            <span style={{ color: domain.color }}>D{domain.id} {domain.name}</span>
            <span>·</span>
            <span>{getCert(lab.cert).code} Lab {String(lab.number).padStart(3, "0")}</span>
            {completed && (
              <Badge variant="success" className="ml-1">
                <CheckCircle2 /> Completed
              </Badge>
            )}
          </div>
          <h1 className="truncate font-semibold">{lab.title}</h1>
        </div>
        <Badge variant="secondary" className="capitalize">
          {lab.difficulty}
        </Badge>
        <Badge variant="xp">{lab.xp} XP</Badge>
        <div className={cn("flex items-center gap-1.5 rounded-md border px-2 py-1 font-mono text-sm tabular-nums", over ? "border-warning/50 text-warning" : "text-muted-foreground")} title={`Time limit ${lab.timeLimitMinutes} min. Finish in half the time for +20% XP.`}>
          <Clock className="size-3.5" />
          {formatDuration(elapsed)} / {formatDuration(limit)}
        </div>
        <Button variant="outline" size="sm" onClick={() => setConfirmReset(true)} disabled={!rt}>
          <RotateCcw /> Reset lab
        </Button>
        <Button size="sm" onClick={verify} disabled={!rt || verifying || !!editor}>
          {verifying ? <Loader2 className="animate-spin" /> : <ShieldCheck />} Verify
        </Button>
      </header>

      <div className="flex min-h-0 flex-1 flex-col lg:flex-row">
        <section className="flex max-h-[45dvh] min-h-0 flex-col border-b lg:max-h-none lg:w-[40%] lg:max-w-xl lg:border-r lg:border-b-0">
          <Tabs defaultValue="task" className="min-h-0 flex-1 gap-0">
            <div className="border-b px-4 py-2">
              <TabsList>
                <TabsTrigger value="task">Task</TabsTrigger>
                <TabsTrigger value="hints">
                  Hints {hintsRevealed}/{lab.hints.length}
                </TabsTrigger>
                <TabsTrigger value="solution">Solution</TabsTrigger>
              </TabsList>
            </div>
            <TabsContent value="task" className="min-h-0 overflow-y-auto p-4">
              <Markdown text={lab.scenario} />
              <h3 className="mt-6 mb-2 text-xs font-semibold tracking-wider text-muted-foreground uppercase">Objectives</h3>
              <ul className="space-y-2">
                {lab.objectives.map((o) => {
                  const st = objectiveState(o.id);
                  return (
                    <li key={o.id} className={cn("rounded-lg border p-3 text-sm transition-colors", st?.passed && "border-success/40 bg-success/5", st && !st.passed && "border-destructive/40 bg-destructive/5")}>
                      <div className="flex gap-2">
                        {st ? st.passed ? <CheckCircle2 className="mt-0.5 size-4 shrink-0 text-success" /> : <XCircle className="mt-0.5 size-4 shrink-0 text-destructive" /> : <Circle className="mt-0.5 size-4 shrink-0 text-muted-foreground" />}
                        <span>{o.text}</span>
                      </div>
                      {st && !st.passed && (
                        <ul className="mt-2 space-y-1 pl-6 font-mono text-xs text-muted-foreground">
                          {st.results
                            .filter((r) => !r.passed)
                            .map((r, i) => (
                              <li key={i}>✗ {r.message}</li>
                            ))}
                        </ul>
                      )}
                    </li>
                  );
                })}
              </ul>
              {report && !report.passed && (
                <p className="mt-3 text-xs text-muted-foreground">
                  {report.objectives.filter((o) => o.passed).length} of {report.objectives.length} objectives passing ({report.score}%). Verification is free, so check as often as you like.
                </p>
              )}
              {lab.tags.length > 0 && (
                <div className="mt-6 flex flex-wrap gap-1.5">
                  {lab.tags.map((t) => (
                    <Badge key={t} variant="outline">
                      {t}
                    </Badge>
                  ))}
                </div>
              )}
            </TabsContent>
            <TabsContent value="hints" className="min-h-0 space-y-3 overflow-y-auto p-4">
              <p className="text-xs text-muted-foreground">
                Hints cost spendable XP and unlock in order. You have <span className="font-semibold text-xp">{progress.spendableXp} XP</span> to spend.
              </p>
              {lab.hints.map((h, i) => {
                const revealed = i < hintsRevealed;
                const nextUp = i === hintsRevealed;
                const affordable = progress.spendableXp >= h.cost;
                return (
                  <div key={i} className={cn("rounded-lg border p-3 text-sm", revealed ? "bg-muted/40" : "bg-muted/10")}>
                    <div className="mb-1 flex items-center gap-2 text-xs font-medium text-muted-foreground">
                      <Lightbulb className={cn("size-3.5", revealed && "text-xp")} /> Hint {i + 1}
                    </div>
                    {revealed ? (
                      <Markdown text={h.text} />
                    ) : (
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-muted-foreground blur-[3px] select-none">This hint is still locked for now.</span>
                        <Button size="sm" variant="outline" disabled={!nextUp || !affordable} onClick={() => revealHint(lab, i)}>
                          <Lock /> {h.cost} XP
                        </Button>
                      </div>
                    )}
                  </div>
                );
              })}
              {progress.spendableXp < (lab.hints[hintsRevealed]?.cost ?? 0) && hintsRevealed < lab.hints.length && (
                <p className="text-xs text-muted-foreground">Not enough XP yet. Review flashcards or answer exam questions to earn some, or check the Solution tab after 3 verify attempts.</p>
              )}
            </TabsContent>
            <TabsContent value="solution" className="min-h-0 space-y-3 overflow-y-auto p-4">
              {solutionUnlocked ? (
                showSolution || completed ? (
                  <>
                    <h3 className="text-xs font-semibold tracking-wider text-muted-foreground uppercase">Reference solution</h3>
                    {lab.solution.map((s, i) => (
                      <pre key={i} className="overflow-x-auto rounded-md bg-terminal p-3 font-mono text-xs text-emerald-200">
                        <span className="text-muted-foreground select-none">$ </span>
                        {s}
                      </pre>
                    ))}
                    <h3 className="pt-2 text-xs font-semibold tracking-wider text-muted-foreground uppercase">Why it matters</h3>
                    <Markdown text={lab.explanation} />
                    {(lab.references ?? []).length > 0 && (
                      <ul className="space-y-1 text-xs">
                        {(lab.references ?? []).map((r) => (
                          <li key={r}>
                            <a href={r} target="_blank" rel="noreferrer" className="break-all text-primary hover:underline">
                              {r}
                            </a>
                          </li>
                        ))}
                      </ul>
                    )}
                  </>
                ) : (
                  <div className="space-y-3 rounded-lg border p-4 text-sm">
                    <p>Viewing the solution does not cost XP, but try one more time first. You learn more from a failed verify than from reading the answer.</p>
                    <Button variant="outline" onClick={() => setShowSolution(true)}>
                      <Eye /> Show solution
                    </Button>
                  </div>
                )
              ) : (
                <div className="flex items-start gap-3 rounded-lg border p-4 text-sm text-muted-foreground">
                  <Lock className="mt-0.5 size-4 shrink-0" />
                  <p>The solution unlocks after you complete the lab, reveal every hint, or verify 3 times ({entry?.attempts ?? 0}/3 so far).</p>
                </div>
              )}
            </TabsContent>
          </Tabs>
        </section>

        <section className="relative min-h-[320px] min-w-0 flex-1">
          {!rt ? (
            <div className="flex h-full items-center justify-center bg-[#0b0d14] text-sm text-muted-foreground">
              <Loader2 className="mr-2 size-4 animate-spin" /> Provisioning cluster…
            </div>
          ) : (
            <>
              <div className={cn("absolute inset-0", editor && "invisible")}>
                <Terminal ref={termRef} runtime={rt} banner={BANNER(lab, resumed)} paused={!!editor} onEditor={setEditor} onCommand={persist} />
              </div>
              {editor && (
                <div className="absolute inset-0">
                  <EditorPane
                    key={editor.path + editor.content.length}
                    session={editor}
                    onSave={(content) => {
                      const res = rt.saveEditor(editor, content);
                      if (!res.ok) return res.output.trim().split("\n")[0];
                      if (editor.kubectlEdit) {
                        closeEditor(res.output);
                        return null;
                      }
                      persist();
                      return null;
                    }}
                    onClose={() => closeEditor()}
                  />
                </div>
              )}
            </>
          )}
        </section>
      </div>

      <Dialog open={confirmReset} onOpenChange={setConfirmReset}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Reset this lab?</DialogTitle>
            <DialogDescription>The simulated cluster goes back to its starting state and the timer restarts. Your XP, hints and completion status are kept.</DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <Button variant="outline" onClick={() => setConfirmReset(false)}>
              Cancel
            </Button>
            <Button variant="destructive" onClick={reset}>
              Reset lab
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={!!success} onOpenChange={(o) => !o && setSuccess(null)}>
        <DialogContent className="text-center sm:max-w-md">
          <AnimatePresence>
            <motion.div initial={{ scale: 0.5, opacity: 0 }} animate={{ scale: 1, opacity: 1 }} transition={{ type: "spring", stiffness: 200, damping: 14 }} className="mx-auto flex size-16 items-center justify-center rounded-full bg-success/15">
              <ShieldCheck className="size-9 text-success" />
            </motion.div>
          </AnimatePresence>
          <DialogTitle className="text-center text-xl">Cluster secured!</DialogTitle>
          <DialogDescription className="text-center">
            All {lab.objectives.length} objectives passed in {formatDuration(success?.seconds ?? 0)}.
          </DialogDescription>
          <motion.div initial={{ y: 10, opacity: 0 }} animate={{ y: 0, opacity: 1 }} transition={{ delay: 0.25 }} className="text-3xl font-black text-xp">
            +{success?.xp ?? 0} XP
          </motion.div>
          <div className="rounded-lg border bg-muted/30 p-3 text-left">
            <Markdown text={lab.explanation} />
          </div>
          <DialogFooter className="sm:justify-center">
            <Button variant="outline" onClick={() => setSuccess(null)}>
              Stay here
            </Button>
            {next ? (
              <Button asChild>
                <Link href={`/labs/${next.id}`}>
                  Next lab <ArrowRight />
                </Link>
              </Button>
            ) : (
              <Button asChild>
                <Link href="/labs">All labs</Link>
              </Button>
            )}
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
