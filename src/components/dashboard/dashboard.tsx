"use client";
import Link from "next/link";
import { motion } from "framer-motion";
import { ArrowRight, BookOpenCheck, Flame, FlaskConical, Lock, Timer, Trophy } from "lucide-react";
import { useProgress } from "@/lib/store/progress-context";
import { flashcardsFor, labsFor, questionsFor } from "@/lib/content";
import { domainsFor, plannedLabsFor } from "@/lib/domains";
import { CERTS, getCert } from "@/lib/certs";
import { BADGES, computeMastery } from "@/lib/gamification/engine";
import { BADGE_TIER_COLOR } from "@/lib/gamification/badges";
import { rankProgress, RANKS } from "@/lib/gamification/ranks";
import { isDue } from "@/lib/srs/sm2";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Progress } from "@/components/ui/progress";
import { XpBar } from "@/components/gamification/xp-bar";
import { BadgeIcon } from "@/components/gamification/icons";

export function Dashboard() {
  const { progress, hydrated, cert, setCert } = useProgress();
  const p = progress;
  const track = getCert(cert);
  const LABS = labsFor(cert);
  const FLASHCARDS = flashcardsFor(cert);
  const QUESTIONS = questionsFor(cert);
  const DOMAINS = domainsFor(cert);
  const completed = LABS.filter((l) => p.labs[l.id]?.status === "completed").length;
  const inProgress = LABS.find((l) => p.labs[l.id]?.status === "in-progress");
  const next = inProgress ?? LABS.find((l) => p.labs[l.id]?.status !== "completed");
  const now = hydrated ? Date.now() : 0;
  const due = FLASHCARDS.filter((c) => isDue(p.srs[c.id], now)).length;
  const bestExam = p.exams.filter((e) => e.mode === "exam" && (e.cert ?? "cks") === cert).reduce((m, e) => Math.max(m, e.scorePercent), 0);
  const rp = rankProgress(p.totalXp);

  const stats = [
    { label: "Labs completed", value: `${completed}/${LABS.length}`, sub: `${plannedLabsFor(cert)} planned`, icon: FlaskConical, color: "text-sky-400" },
    { label: "Cards due", value: String(due), sub: `${p.flashcardReviews} reviews total`, icon: BookOpenCheck, color: "text-emerald-400" },
    { label: "Day streak", value: String(p.streak.current), sub: `best ${p.streak.longest}`, icon: Flame, color: "text-orange-400" },
    { label: "Best exam", value: bestExam ? `${bestExam}%` : "–", sub: `${track.passPercent}% to pass`, icon: Timer, color: "text-violet-400" },
  ];

  return (
    <div className="space-y-6">
      <motion.div initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} className="grid gap-4 lg:grid-cols-3">
        <Card className="lg:col-span-2">
          <CardHeader>
            <CardDescription>Welcome back, {p.displayName}</CardDescription>
            <CardTitle className="text-2xl">
              <span style={{ color: rp.rank.color }}>{rp.rank.name}</span>
            </CardTitle>
            <p className="text-sm text-muted-foreground">{rp.rank.description}</p>
          </CardHeader>
          <CardContent className="space-y-4">
            <XpBar xp={p.totalXp} />
            <div className="flex items-center gap-1">
              {RANKS.map((r) => (
                <div key={r.id} className="flex-1">
                  <div className="h-1 rounded-full" style={{ background: p.totalXp >= r.minXp ? r.color : "var(--muted)" }} />
                  <div className="mt-1 hidden truncate text-[10px] text-muted-foreground sm:block">{r.name}</div>
                </div>
              ))}
            </div>
            {rp.next && (
              <p className="text-xs text-muted-foreground">
                {(rp.next.minXp - p.totalXp).toLocaleString()} XP to <span style={{ color: rp.next.color }}>{rp.next.name}</span>
              </p>
            )}
          </CardContent>
        </Card>
        <Card className="border-primary/30 bg-gradient-to-br from-primary/10 to-card">
          <CardHeader>
            <CardDescription>{inProgress ? "Continue where you left off" : "Next mission"}</CardDescription>
            <CardTitle className="leading-snug">{next ? next.title : "All available labs completed"}</CardTitle>
          </CardHeader>
          <CardContent className="space-y-4">
            {next ? (
              <>
                <p className="text-sm text-muted-foreground">{next.summary}</p>
                <div className="flex flex-wrap gap-2">
                  <Badge variant="outline">
                    {track.code} Lab {String(next.number).padStart(3, "0")}
                  </Badge>
                  <Badge variant="secondary" className="capitalize">
                    {next.difficulty}
                  </Badge>
                  <Badge variant="xp">{next.xp} XP</Badge>
                </div>
                <Button asChild className="w-full">
                  <Link href={`/labs/${next.id}`}>
                    Enter Lab Arena <ArrowRight />
                  </Link>
                </Button>
              </>
            ) : (
              <p className="text-sm text-muted-foreground">New lab batches unlock as content is added. Keep your flashcard streak alive meanwhile.</p>
            )}
          </CardContent>
        </Card>
      </motion.div>

      <div className="grid gap-3 sm:grid-cols-3">
        {CERTS.map((c) => {
          const labs = labsFor(c.id);
          const done = labs.filter((l) => p.labs[l.id]?.status === "completed").length;
          const active = hydrated && c.id === cert;
          return (
            <button
              key={c.id}
              onClick={() => setCert(c.id)}
              aria-pressed={active}
              className={`rounded-xl border p-4 text-left transition-colors ${active ? "bg-muted/60" : "bg-card/40 hover:bg-muted/30"}`}
              style={active ? { borderColor: c.color } : undefined}
            >
              <div className="flex items-center justify-between">
                <span className="text-lg font-bold" style={{ color: c.color }}>
                  {c.code}
                </span>
                <span className="text-xs tabular-nums text-muted-foreground">
                  {done}/{labs.length} labs
                </span>
              </div>
              <div className="text-sm font-medium">{c.name}</div>
              <p className="mt-1 line-clamp-2 text-xs text-muted-foreground">{c.description}</p>
              <Progress className="mt-3" value={labs.length ? (done / plannedLabsFor(c.id)) * 100 : 0} indicatorStyle={{ background: c.color }} />
            </button>
          );
        })}
      </div>

      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        {stats.map((s, i) => (
          <motion.div key={s.label} initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} transition={{ delay: 0.05 * i }}>
            <Card className="gap-2 py-4">
              <CardContent className="flex items-center gap-3">
                <s.icon className={`size-8 ${s.color}`} />
                <div>
                  <div className="text-2xl font-bold tabular-nums">{s.value}</div>
                  <div className="text-xs text-muted-foreground">
                    {s.label} · {s.sub}
                  </div>
                </div>
              </CardContent>
            </Card>
          </motion.div>
        ))}
      </div>

      <div className="grid gap-4 lg:grid-cols-5">
        <Card className="lg:col-span-3">
          <CardHeader>
            <CardTitle>Domain mastery</CardTitle>
            <CardDescription>Labs 60%, flashcards 20% and exam questions 20%, weighted by the official {track.code} curriculum.</CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            {DOMAINS.map((d) => {
              const m = computeMastery(
                p,
                d.id,
                d.plannedLabs,
                LABS,
                FLASHCARDS.filter((c) => c.domain === d.id).map((c) => c.id),
                QUESTIONS.filter((q) => q.domain === d.id).map((q) => q.id),
              );
              return (
                <div key={d.id} className="space-y-1.5">
                  <div className="flex items-center justify-between text-sm">
                    <span>
                      <span className="mr-2 text-xs text-muted-foreground">D{d.id}</span>
                      {d.name}
                      <span className="ml-2 text-xs text-muted-foreground">{d.weight}%</span>
                    </span>
                    <span className="tabular-nums text-muted-foreground">
                      {m.labsCompleted}/{d.plannedLabs} labs · <span className="font-semibold text-foreground">{m.mastery}%</span>
                    </span>
                  </div>
                  <Progress value={m.mastery} indicatorStyle={{ background: d.color }} />
                </div>
              );
            })}
          </CardContent>
        </Card>
        <Card className="lg:col-span-2">
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Trophy className="size-4 text-xp" /> Badges
            </CardTitle>
            <CardDescription>
              {Object.keys(p.badges).length} of {BADGES.length} unlocked
            </CardDescription>
          </CardHeader>
          <CardContent className="grid grid-cols-6 gap-2">
            {BADGES.map((b) => {
              const unlocked = !!p.badges[b.id];
              return (
                <div
                  key={b.id}
                  title={`${b.name}: ${b.description} (+${b.xpReward} XP)`}
                  className={`flex aspect-square items-center justify-center rounded-lg border ${unlocked ? "bg-muted" : "bg-muted/30 opacity-40"}`}
                  style={unlocked ? { borderColor: BADGE_TIER_COLOR[b.tier] } : undefined}
                >
                  {unlocked ? <BadgeIcon name={b.icon} className="size-5" /> : <Lock className="size-4 text-muted-foreground" />}
                </div>
              );
            })}
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>Recent activity</CardTitle>
        </CardHeader>
        <CardContent>
          {p.xpLog.length === 0 ? (
            <p className="text-sm text-muted-foreground">No activity yet. Start with {track.code} Lab 001 or review a few flashcards to earn your first XP.</p>
          ) : (
            <ul className="divide-y">
              {p.xpLog
                .slice(-8)
                .reverse()
                .map((e) => (
                  <li key={e.id} className="flex items-center justify-between py-2 text-sm">
                    <span className="truncate">
                      <Badge variant="outline" className="mr-2 capitalize">
                        {e.source}
                      </Badge>
                      {e.reason}
                    </span>
                    <span className={`tabular-nums font-semibold ${e.amount < 0 ? "text-warning" : "text-xp"}`}>
                      {e.amount > 0 ? "+" : ""}
                      {e.amount}
                    </span>
                  </li>
                ))}
            </ul>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
