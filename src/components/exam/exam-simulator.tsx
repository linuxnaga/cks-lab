"use client";
import * as React from "react";
import { motion } from "framer-motion";
import { AlertTriangle, CheckCircle2, ChevronLeft, ChevronRight, Clock, Flag, GraduationCap, History, Target, XCircle } from "lucide-react";
import type { CertId, DomainId, ExamResult, Question } from "@/lib/types";
import { questionsFor } from "@/lib/content";
import { domainsFor, getDomain } from "@/lib/domains";
import { getCert } from "@/lib/certs";
import { EXAM_PASS_BONUS, QUIZ_ATTEMPT_XP, QUIZ_CORRECT_XP } from "@/lib/gamification/xp";
import { useProgress } from "@/lib/store/progress-context";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Progress } from "@/components/ui/progress";
import { Markdown } from "@/components/markdown";
import { cn, formatDuration, uid } from "@/lib/utils";

interface Session {
  id: string;
  cert: CertId;
  mode: "exam" | "practice";
  domain?: DomainId;
  questions: Question[];
  answers: Record<string, string>;
  flagged: Record<string, boolean>;
  index: number;
  startedAt: number;
  deadline?: number;
  /** Practice mode: questions whose answer was checked. */
  checked: Record<string, boolean>;
}

function shuffle<T>(xs: T[]): T[] {
  const a = [...xs];
  for (let i = a.length - 1; i > 0; i--) {
    const j = Math.floor(Math.random() * (i + 1));
    [a[i], a[j]] = [a[j], a[i]];
  }
  return a;
}

export function ExamSimulator() {
  const { progress, recordExam, answerQuestion, cert } = useProgress();
  const track = getCert(cert);
  const QUESTIONS = questionsFor(cert);
  const DOMAINS = domainsFor(cert);
  const EXAM_MINUTES = track.examMinutes;
  const [session, setSession] = React.useState<Session | null>(null);
  const [result, setResult] = React.useState<{ result: ExamResult; session: Session; xp: number } | null>(null);
  const [practiceDomain, setPracticeDomain] = React.useState<DomainId | 0>(0);
  React.useEffect(() => setPracticeDomain(0), [cert]);
  const [now, setNow] = React.useState(Date.now());

  const finish = React.useCallback(
    (s: Session) => {
      const correct = s.questions.filter((q) => s.answers[q.id] === q.correct).length;
      const scorePercent = Math.round((correct / s.questions.length) * 100);
      const r: ExamResult = {
        id: s.id,
        cert: s.cert,
        mode: s.mode,
        domain: s.domain,
        startedAt: s.startedAt,
        finishedAt: Date.now(),
        total: s.questions.length,
        correct,
        scorePercent,
        passed: scorePercent >= getCert(s.cert).passPercent,
        answers: s.answers,
      };
      if (s.mode === "exam") for (const q of s.questions) if (s.answers[q.id]) answerQuestion(q.id, s.answers[q.id] === q.correct, { silent: true });
      const effects = recordExam(r);
      const answeredXp = s.mode === "exam" ? s.questions.reduce((sum, q) => sum + (!s.answers[q.id] ? 0 : s.answers[q.id] === q.correct ? QUIZ_CORRECT_XP : QUIZ_ATTEMPT_XP), 0) : 0;
      setResult({ result: r, session: s, xp: effects.xpGained + answeredXp });
      setSession(null);
    },
    [recordExam, answerQuestion],
  );

  React.useEffect(() => {
    if (!session?.deadline) return;
    const id = window.setInterval(() => {
      const t = Date.now();
      setNow(t);
      if (t >= session.deadline!) finish(session);
    }, 1000);
    return () => window.clearInterval(id);
  }, [session, finish]);

  const start = (mode: "exam" | "practice") => {
    const pool = mode === "practice" && practiceDomain ? QUESTIONS.filter((q) => q.domain === practiceDomain) : QUESTIONS;
    const t = Date.now();
    setNow(t);
    setResult(null);
    setSession({
      id: uid("exam"),
      cert,
      mode,
      domain: mode === "practice" && practiceDomain ? practiceDomain : undefined,
      questions: shuffle(pool),
      answers: {},
      flagged: {},
      checked: {},
      index: 0,
      startedAt: t,
      deadline: mode === "exam" ? t + EXAM_MINUTES * 60_000 : undefined,
    });
  };

  const history = progress.exams.filter((e) => (e.cert ?? "cks") === cert);

  if (session) return <Runner session={session} setSession={setSession} onFinish={finish} now={now} onCheck={(q, ok) => answerQuestion(q.id, ok)} />;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight">
          Exam Simulator <span style={{ color: track.color }}>· {track.code}</span>
        </h1>
        <p className="text-sm text-muted-foreground">
          Scenario-based questions modelled on the {track.code} curriculum. The real exam is {track.examMinutes / 60} hours, hands-on, with a {track.passPercent}% pass mark.
        </p>
      </div>

      {result && result.session.cert === cert && <Results data={result} onRetry={() => start(result.result.mode)} />}

      <div className="grid gap-4 md:grid-cols-2">
        <Card className="border-violet-500/30">
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <GraduationCap className="size-5 text-violet-400" /> Exam mode
            </CardTitle>
            <CardDescription>
              {QUESTIONS.length} questions across all domains, {EXAM_MINUTES} minute countdown, no feedback until you submit. Flag questions to revisit.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            <div className="flex flex-wrap gap-2 text-xs">
              <Badge variant="xp">+{QUIZ_CORRECT_XP} XP per correct answer</Badge>
              <Badge variant="xp">+{EXAM_PASS_BONUS} XP for passing</Badge>
            </div>
            <Button className="w-full" onClick={() => start("exam")} disabled={!QUESTIONS.length}>
              Start timed exam
            </Button>
          </CardContent>
        </Card>
        <Card className="border-sky-500/30">
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Target className="size-5 text-sky-400" /> Practice mode
            </CardTitle>
            <CardDescription>Untimed. Check each answer immediately and read why every option is right or wrong.</CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            <select value={practiceDomain} onChange={(e) => setPracticeDomain(Number(e.target.value) as DomainId | 0)} className="w-full rounded-md border bg-card px-3 py-2 text-sm">
              <option value={0}>All domains ({QUESTIONS.length})</option>
              {DOMAINS.map((d) => {
                const n = QUESTIONS.filter((q) => q.domain === d.id).length;
                return (
                  <option key={d.id} value={d.id} disabled={!n}>
                    D{d.id} {d.name} ({n})
                  </option>
                );
              })}
            </select>
            <Button className="w-full" variant="secondary" onClick={() => start("practice")} disabled={!QUESTIONS.length}>
              Start practice
            </Button>
          </CardContent>
        </Card>
      </div>

      {history.length > 0 && (
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <History className="size-4" /> History
            </CardTitle>
          </CardHeader>
          <CardContent>
            <ul className="divide-y text-sm">
              {history.slice(0, 10).map((e) => (
                <li key={e.id} className="flex items-center justify-between py-2">
                  <span className="flex items-center gap-2">
                    {e.passed ? <CheckCircle2 className="size-4 text-success" /> : <XCircle className="size-4 text-destructive" />}
                    <span className="capitalize">{e.mode}</span>
                    {e.domain && <span className="text-muted-foreground">· {getDomain(cert, e.domain).name}</span>}
                    <span className="text-xs text-muted-foreground">{new Date(e.finishedAt).toLocaleString()}</span>
                  </span>
                  <span className="tabular-nums">
                    {e.correct}/{e.total} · <span className="font-semibold">{e.scorePercent}%</span>
                  </span>
                </li>
              ))}
            </ul>
          </CardContent>
        </Card>
      )}
    </div>
  );
}

function Runner({ session, setSession, onFinish, now, onCheck }: { session: Session; setSession: React.Dispatch<React.SetStateAction<Session | null>>; onFinish(s: Session): void; now: number; onCheck(q: Question, ok: boolean): void }) {
  const q = session.questions[session.index];
  const chosen = session.answers[q.id];
  const checked = session.mode === "practice" && session.checked[q.id];
  const d = getDomain(q.cert, q.domain);
  const remaining = session.deadline ? Math.max(0, Math.round((session.deadline - now) / 1000)) : undefined;
  const answered = Object.keys(session.answers).length;
  const update = (patch: Partial<Session>) => setSession((s) => (s ? { ...s, ...patch } : s));
  const go = (i: number) => update({ index: Math.max(0, Math.min(session.questions.length - 1, i)) });

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-3">
        <Badge variant={session.mode === "exam" ? "default" : "secondary"} className="capitalize">
          {session.mode} mode
        </Badge>
        <span className="text-sm text-muted-foreground">
          Question {session.index + 1} of {session.questions.length} · {answered} answered
        </span>
        {remaining !== undefined && (
          <span className={cn("ml-auto flex items-center gap-1.5 rounded-md border px-2 py-1 font-mono text-sm tabular-nums", remaining < 600 && "border-warning/50 text-warning")}>
            <Clock className="size-3.5" /> {formatDuration(remaining)}
          </span>
        )}
        <Button size="sm" variant="outline" className={remaining === undefined ? "ml-auto" : ""} onClick={() => onFinish(session)}>
          {session.mode === "exam" ? "Submit exam" : "End practice"}
        </Button>
      </div>
      <Progress value={(answered / session.questions.length) * 100} />

      <div className="grid gap-4 lg:grid-cols-[1fr_220px]">
        <motion.div key={q.id} initial={{ opacity: 0, x: 12 }} animate={{ opacity: 1, x: 0 }}>
          <Card>
            <CardHeader>
              <div className="flex items-center gap-2 text-xs">
                <span style={{ color: d.color }}>
                  D{d.id} {d.name}
                </span>
                <Badge variant="outline" className="capitalize">
                  {q.difficulty}
                </Badge>
                <button onClick={() => update({ flagged: { ...session.flagged, [q.id]: !session.flagged[q.id] } })} className={cn("ml-auto flex items-center gap-1", session.flagged[q.id] ? "text-warning" : "text-muted-foreground hover:text-foreground")}>
                  <Flag className="size-3.5" /> {session.flagged[q.id] ? "Flagged" : "Flag"}
                </button>
              </div>
              <Markdown text={q.scenario} className="text-muted-foreground" />
              {q.snippet && <pre className="overflow-x-auto rounded-md bg-terminal p-3 font-mono text-xs text-emerald-200">{q.snippet.code}</pre>}
              <CardTitle className="pt-1 text-base leading-snug">
                <Markdown text={q.prompt} className="text-base" />
              </CardTitle>
            </CardHeader>
            <CardContent className="space-y-2">
              {q.options.map((o) => {
                const isChosen = chosen === o.id;
                const isCorrect = o.id === q.correct;
                return (
                  <button
                    key={o.id}
                    disabled={!!checked}
                    onClick={() => update({ answers: { ...session.answers, [q.id]: o.id } })}
                    className={cn(
                      "w-full rounded-lg border p-3 text-left text-sm transition-colors",
                      !checked && (isChosen ? "border-primary bg-primary/10" : "hover:bg-accent/50"),
                      checked && isCorrect && "border-success/60 bg-success/10",
                      checked && isChosen && !isCorrect && "border-destructive/60 bg-destructive/10",
                    )}
                  >
                    <div className="flex gap-3">
                      <span className="font-mono text-xs uppercase text-muted-foreground">{o.id}</span>
                      <div className="flex-1">
                        <Markdown text={o.text} />
                        {checked && (isChosen || isCorrect) && <p className="mt-1 text-xs text-muted-foreground">{o.explanation}</p>}
                      </div>
                      {checked && isCorrect && <CheckCircle2 className="size-4 text-success" />}
                      {checked && isChosen && !isCorrect && <XCircle className="size-4 text-destructive" />}
                    </div>
                  </button>
                );
              })}
              {checked && (
                <div className="rounded-lg border bg-muted/30 p-3 text-sm">
                  <Markdown text={q.explanation} />
                </div>
              )}
              <div className="flex items-center justify-between pt-2">
                <Button variant="ghost" size="sm" onClick={() => go(session.index - 1)} disabled={session.index === 0}>
                  <ChevronLeft /> Previous
                </Button>
                {session.mode === "practice" && !checked ? (
                  <Button
                    size="sm"
                    disabled={!chosen}
                    onClick={() => {
                      update({ checked: { ...session.checked, [q.id]: true } });
                      onCheck(q, chosen === q.correct);
                    }}
                  >
                    Check answer
                  </Button>
                ) : session.index === session.questions.length - 1 ? (
                  <Button size="sm" onClick={() => onFinish(session)}>
                    Finish
                  </Button>
                ) : (
                  <Button size="sm" onClick={() => go(session.index + 1)}>
                    Next <ChevronRight />
                  </Button>
                )}
              </div>
            </CardContent>
          </Card>
        </motion.div>
        <Card className="h-fit gap-3 py-4">
          <CardContent className="space-y-3">
            <div className="text-xs font-medium text-muted-foreground">Navigator</div>
            <div className="grid grid-cols-5 gap-1.5">
              {session.questions.map((qq, i) => {
                const a = session.answers[qq.id];
                const done = session.mode === "practice" ? session.checked[qq.id] : !!a;
                const right = session.mode === "practice" && done && a === qq.correct;
                const wrong = session.mode === "practice" && done && a !== qq.correct;
                return (
                  <button
                    key={qq.id}
                    onClick={() => go(i)}
                    className={cn(
                      "relative aspect-square rounded-md border text-xs tabular-nums",
                      i === session.index && "ring-2 ring-primary",
                      done && session.mode === "exam" && "bg-primary/20",
                      right && "bg-success/20",
                      wrong && "bg-destructive/20",
                    )}
                  >
                    {i + 1}
                    {session.flagged[qq.id] && <span className="absolute -top-1 -right-1 size-2 rounded-full bg-warning" />}
                  </button>
                );
              })}
            </div>
            {session.mode === "exam" && answered < session.questions.length && (
              <p className="flex items-start gap-1.5 text-xs text-muted-foreground">
                <AlertTriangle className="mt-0.5 size-3 shrink-0 text-warning" /> {session.questions.length - answered} unanswered. Unanswered questions count as wrong.
              </p>
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}

function Results({ data, onRetry }: { data: { result: ExamResult; session: Session; xp: number }; onRetry(): void }) {
  const { result, session, xp } = data;
  const byDomain = domainsFor(session.cert).map((d) => {
    const qs = session.questions.filter((q) => q.domain === d.id);
    return { d, total: qs.length, correct: qs.filter((q) => result.answers[q.id] === q.correct).length };
  }).filter((x) => x.total);
  const wrong = session.questions.filter((q) => result.answers[q.id] !== q.correct);

  return (
    <motion.div initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }}>
      <Card className={result.passed ? "border-success/40" : "border-destructive/40"}>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-xl">
            {result.passed ? <CheckCircle2 className="size-6 text-success" /> : <XCircle className="size-6 text-destructive" />}
            {result.mode === "exam" ? (result.passed ? "Passed" : "Not passed yet") : "Practice complete"}: {result.scorePercent}%
          </CardTitle>
          <CardDescription>
            {result.correct} of {result.total} correct in {formatDuration(Math.round((result.finishedAt - result.startedAt) / 1000))}. Pass mark {getCert(session.cert).passPercent}%.
            {xp > 0 && <span className="ml-1 font-semibold text-xp">+{xp} XP</span>}
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-5">
          <div className="space-y-2">
            {byDomain.map(({ d, total, correct }) => (
              <div key={d.id} className="space-y-1">
                <div className="flex justify-between text-xs">
                  <span>
                    D{d.id} {d.name}
                  </span>
                  <span className="tabular-nums text-muted-foreground">
                    {correct}/{total}
                  </span>
                </div>
                <Progress value={(correct / total) * 100} indicatorStyle={{ background: d.color }} />
              </div>
            ))}
          </div>
          {wrong.length > 0 && (
            <div className="space-y-2">
              <h3 className="text-sm font-semibold">Review your mistakes</h3>
              {wrong.map((q) => {
                const chosen = q.options.find((o) => o.id === result.answers[q.id]);
                const right = q.options.find((o) => o.id === q.correct)!;
                return (
                  <details key={q.id} className="rounded-lg border p-3 text-sm">
                    <summary className="cursor-pointer">
                      <Markdown text={q.prompt} className="inline" />
                    </summary>
                    <div className="mt-2 space-y-2 text-xs">
                      <p className="text-destructive">Your answer: {chosen ? `${chosen.text}. ${chosen.explanation}` : "not answered"}</p>
                      <p className="text-success">
                        Correct: {right.text}. {right.explanation}
                      </p>
                      <Markdown text={q.explanation} className="text-muted-foreground" />
                    </div>
                  </details>
                );
              })}
            </div>
          )}
          <Button onClick={onRetry} variant="outline">
            Try again
          </Button>
        </CardContent>
      </Card>
    </motion.div>
  );
}
