"use client";
import * as React from "react";
import { AnimatePresence, motion } from "framer-motion";
import { BookOpenCheck, Keyboard, RotateCw, Sparkles } from "lucide-react";
import type { DomainId, Flashcard, ReviewGrade } from "@/lib/types";
import { flashcardsFor } from "@/lib/content";
import { domainsFor, getDomain } from "@/lib/domains";
import { getCert } from "@/lib/certs";
import { useProgress } from "@/lib/store/progress-context";
import { isDue, isMastered, newSrsState, previewIntervals } from "@/lib/srs/sm2";
import { FLASHCARD_XP } from "@/lib/gamification/xp";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent } from "@/components/ui/card";
import { Progress } from "@/components/ui/progress";
import { Markdown } from "@/components/markdown";
import { cn } from "@/lib/utils";

const GRADES: { grade: ReviewGrade; label: string; key: string; className: string }[] = [
  { grade: "again", label: "Again", key: "1", className: "border-destructive/50 hover:bg-destructive/15 text-destructive" },
  { grade: "hard", label: "Hard", key: "2", className: "border-warning/50 hover:bg-warning/15 text-warning" },
  { grade: "good", label: "Good", key: "3", className: "border-primary/50 hover:bg-primary/15 text-primary" },
  { grade: "easy", label: "Easy", key: "4", className: "border-success/50 hover:bg-success/15 text-success" },
];

type Mode = "due" | "all";

export function FlashcardDeck() {
  const { progress, hydrated, reviewFlashcard, cert } = useProgress();
  const FLASHCARDS = flashcardsFor(cert);
  const DOMAINS = domainsFor(cert);
  const track = getCert(cert);
  const [domain, setDomain] = React.useState<DomainId | 0>(0);
  React.useEffect(() => setDomain(0), [cert]);
  const [mode, setMode] = React.useState<Mode>("due");
  const [queue, setQueue] = React.useState<string[]>([]);
  const [flipped, setFlipped] = React.useState(false);
  const [sessionStats, setSessionStats] = React.useState({ reviewed: 0, xp: 0 });
  const [now, setNow] = React.useState(0);

  const pool = React.useMemo(() => flashcardsFor(cert).filter((c) => !domain || c.domain === domain), [cert, domain]);

  const buildQueue = React.useCallback(() => {
    const t = Date.now();
    setNow(t);
    const cards = mode === "due" ? pool.filter((c) => isDue(progress.srs[c.id], t)) : [...pool];
    // Overdue first, then new cards, then by due date.
    cards.sort((a, b) => (progress.srs[a.id]?.dueAt ?? t) - (progress.srs[b.id]?.dueAt ?? t));
    setQueue(cards.map((c) => c.id));
    setFlipped(false);
    // progress.srs is read once per queue build on purpose; reviews update the queue directly.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [pool, mode, hydrated]);

  React.useEffect(() => {
    if (hydrated) buildQueue();
  }, [hydrated, buildQueue]);

  const card: Flashcard | undefined = FLASHCARDS.find((c) => c.id === queue[0]);
  const state = card ? (progress.srs[card.id] ?? newSrsState(card.id, now)) : undefined;
  const preview = state ? previewIntervals(state, now || Date.now()) : undefined;

  const grade = React.useCallback(
    (g: ReviewGrade) => {
      if (!card || !flipped) return;
      reviewFlashcard(card.id, g);
      setSessionStats((s) => ({ reviewed: s.reviewed + 1, xp: s.xp + FLASHCARD_XP[g] }));
      setFlipped(false);
      // "Again" re-queues the card a few positions later in the same session.
      setQueue((q) => {
        const rest = q.slice(1);
        if (g === "again") rest.splice(Math.min(3, rest.length), 0, card.id);
        return rest;
      });
    },
    [card, flipped, reviewFlashcard],
  );

  React.useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.target as HTMLElement)?.tagName === "INPUT") return;
      if (e.key === " " || e.key === "Enter") {
        e.preventDefault();
        setFlipped((f) => !f);
      }
      const g = GRADES.find((x) => x.key === e.key);
      if (g) grade(g.grade);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [grade]);

  const dueCount = hydrated ? pool.filter((c) => isDue(progress.srs[c.id], now || Date.now())).length : pool.length;
  const mastered = pool.filter((c) => isMastered(progress.srs[c.id])).length;
  const learning = pool.filter((c) => progress.srs[c.id] && !isMastered(progress.srs[c.id])).length;
  const d = card ? getDomain(card.cert, card.domain) : undefined;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight">
            Flashcards <span style={{ color: track.color }}>· {track.code}</span>
          </h1>
          <p className="text-sm text-muted-foreground">Spaced repetition (SM-2). Cards you find hard come back sooner; easy ones fade out for weeks.</p>
        </div>
        <div className="flex gap-2 text-xs">
          <Badge variant="secondary">{pool.length - mastered - learning} new</Badge>
          <Badge>{learning} learning</Badge>
          <Badge variant="success">{mastered} mastered</Badge>
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <div className="flex rounded-md bg-muted p-0.5 text-xs">
          {(["due", "all"] as Mode[]).map((m) => (
            <button key={m} onClick={() => setMode(m)} className={cn("rounded px-3 py-1", mode === m ? "bg-background text-foreground shadow-sm" : "text-muted-foreground")}>
              {m === "due" ? `Due (${dueCount})` : "Cram all"}
            </button>
          ))}
        </div>
        <select value={domain} onChange={(e) => setDomain(Number(e.target.value) as DomainId | 0)} className="rounded-md border bg-card px-2 py-1 text-xs">
          <option value={0}>All domains</option>
          {DOMAINS.map((dd) => (
            <option key={dd.id} value={dd.id}>
              D{dd.id} {dd.name} ({FLASHCARDS.filter((c) => c.domain === dd.id).length})
            </option>
          ))}
        </select>
        <span className="ml-auto text-xs text-muted-foreground">
          This session: {sessionStats.reviewed} reviewed · <span className="text-xp">+{sessionStats.xp} XP</span>
        </span>
      </div>

      {card && state ? (
        <div className="mx-auto max-w-2xl space-y-4">
          <Progress value={sessionStats.reviewed + queue.length ? (sessionStats.reviewed / (sessionStats.reviewed + queue.length)) * 100 : 0} />
          <div className="perspective cursor-pointer select-none" onClick={() => setFlipped((f) => !f)}>
            <motion.div className="preserve-3d relative min-h-[420px]" animate={{ rotateY: flipped ? 180 : 0 }} transition={{ duration: 0.5, type: "spring", stiffness: 120, damping: 18 }}>
              <Card className="backface-hidden absolute inset-0 justify-between border-t-4 p-6" style={{ borderTopColor: d?.color }}>
                <div className="flex items-center justify-between text-xs text-muted-foreground">
                  <span style={{ color: d?.color }}>
                    D{d?.id} {d?.name}
                  </span>
                  <span>{progress.srs[card.id] ? `interval ${state.interval}d · ease ${state.easeFactor.toFixed(2)}` : "new card"}</span>
                </div>
                <div className="flex flex-1 items-center justify-center py-6 text-center text-lg font-medium leading-relaxed">
                  <Markdown text={card.front} className="text-lg" />
                </div>
                <div className="flex items-center justify-center gap-2 text-xs text-muted-foreground">
                  <RotateCw className="size-3" /> Click or press Space to flip
                </div>
              </Card>
              <Card className="backface-hidden absolute inset-0 gap-3 overflow-y-auto p-6" style={{ transform: "rotateY(180deg)" }}>
                <div className="text-xs text-muted-foreground">Answer</div>
                <Markdown text={card.back} />
                {card.code && <pre className="overflow-x-auto rounded-md bg-terminal p-3 font-mono text-xs text-emerald-200">{card.code}</pre>}
                <div className="mt-auto flex flex-wrap gap-1">
                  {card.tags.map((t) => (
                    <Badge key={t} variant="outline">
                      {t}
                    </Badge>
                  ))}
                </div>
              </Card>
            </motion.div>
          </div>
          <AnimatePresence mode="wait">
            {flipped ? (
              <motion.div key="grades" initial={{ opacity: 0, y: 6 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0 }} className="grid grid-cols-4 gap-2">
                {GRADES.map((g) => (
                  <button key={g.grade} onClick={() => grade(g.grade)} className={cn("flex flex-col items-center rounded-lg border bg-card py-2 text-sm font-medium transition-colors", g.className)}>
                    {g.label}
                    <span className="text-[11px] font-normal opacity-70">
                      {preview?.[g.grade]} · +{FLASHCARD_XP[g.grade]} XP
                    </span>
                  </button>
                ))}
              </motion.div>
            ) : (
              <motion.div key="flip" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }}>
                <Button className="w-full" variant="secondary" onClick={() => setFlipped(true)}>
                  Show answer
                </Button>
              </motion.div>
            )}
          </AnimatePresence>
          <p className="flex items-center justify-center gap-1.5 text-xs text-muted-foreground">
            <Keyboard className="size-3.5" /> Space flips · 1 Again · 2 Hard · 3 Good · 4 Easy
          </p>
        </div>
      ) : (
        <Card className="mx-auto max-w-xl items-center py-12 text-center">
          <CardContent className="space-y-3">
            {sessionStats.reviewed ? <Sparkles className="mx-auto size-10 text-xp" /> : <BookOpenCheck className="mx-auto size-10 text-success" />}
            <h2 className="text-lg font-semibold">{sessionStats.reviewed ? "Session complete!" : "Nothing due right now"}</h2>
            <p className="text-sm text-muted-foreground">
              {sessionStats.reviewed ? `You reviewed ${sessionStats.reviewed} cards and earned ${sessionStats.xp} XP. ` : ""}
              Come back later for due cards, or cram the whole deck now.
            </p>
            <Button
              variant="outline"
              onClick={() => (mode === "all" ? buildQueue() : setMode("all"))}
            >
              Cram all {pool.length} cards
            </Button>
          </CardContent>
        </Card>
      )}
    </div>
  );
}
