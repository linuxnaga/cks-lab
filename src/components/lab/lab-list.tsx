"use client";
import Link from "next/link";
import * as React from "react";
import { motion } from "framer-motion";
import { CheckCircle2, Clock, PlayCircle, Search } from "lucide-react";
import type { Difficulty, DomainId } from "@/lib/types";
import { labsFor } from "@/lib/content";
import { domainsFor, getDomain, plannedLabsFor } from "@/lib/domains";
import { getCert } from "@/lib/certs";
import { useProgress } from "@/lib/store/progress-context";
import { Card } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { cn } from "@/lib/utils";

const DIFFS: (Difficulty | "all")[] = ["all", "easy", "medium", "hard", "expert"];
const DIFF_COLOR: Record<Difficulty, string> = { easy: "text-emerald-400", medium: "text-sky-400", hard: "text-orange-400", expert: "text-rose-400" };

export function LabList() {
  const { progress, cert } = useProgress();
  const track = getCert(cert);
  const LABS = labsFor(cert);
  const DOMAINS = domainsFor(cert);
  const [domain, setDomain] = React.useState<DomainId | 0>(0);
  React.useEffect(() => setDomain(0), [cert]);
  const [diff, setDiff] = React.useState<Difficulty | "all">("all");
  const [q, setQ] = React.useState("");
  const labs = LABS.filter((l) => (!domain || l.domain === domain) && (diff === "all" || l.difficulty === diff) && (!q || `${l.title} ${l.summary} ${l.tags.join(" ")}`.toLowerCase().includes(q.toLowerCase())));
  const done = LABS.filter((l) => progress.labs[l.id]?.status === "completed").length;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight">
            Lab Arena <span style={{ color: track.color }}>· {track.code}</span>
          </h1>
          <p className="text-sm text-muted-foreground">
            {track.name} scenarios in a simulated kubeadm cluster. {done}/{LABS.length} completed, {plannedLabsFor(cert)} planned.
          </p>
        </div>
        <label className="flex items-center gap-2 rounded-md border bg-card px-3 py-1.5 text-sm">
          <Search className="size-4 text-muted-foreground" />
          <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search labs, tags…" className="w-48 bg-transparent outline-none" />
        </label>
      </div>
      <div className="flex flex-wrap gap-2">
        <button onClick={() => setDomain(0)} className={cn("rounded-full border px-3 py-1 text-xs", !domain ? "border-primary bg-primary/15 text-primary" : "text-muted-foreground hover:text-foreground")}>
          All domains
        </button>
        {DOMAINS.map((d) => {
          const count = LABS.filter((l) => l.domain === d.id).length;
          return (
            <button
              key={d.id}
              disabled={!count}
              onClick={() => setDomain(d.id)}
              className={cn("rounded-full border px-3 py-1 text-xs disabled:opacity-40", domain === d.id ? "bg-muted text-foreground" : "text-muted-foreground hover:text-foreground")}
              style={domain === d.id ? { borderColor: d.color } : undefined}
              title={count ? undefined : "Coming in a later content batch"}
            >
              D{d.id} {d.name} <span className="opacity-60">({count})</span>
            </button>
          );
        })}
      </div>
      <div className="flex gap-1">
        {DIFFS.map((d) => (
          <button key={d} onClick={() => setDiff(d)} className={cn("rounded-md px-2.5 py-1 text-xs capitalize", diff === d ? "bg-secondary text-foreground" : "text-muted-foreground hover:text-foreground")}>
            {d}
          </button>
        ))}
      </div>
      <div className="grid gap-3 md:grid-cols-2">
        {labs.map((l, i) => {
          const st = progress.labs[l.id]?.status ?? "not-started";
          const d = getDomain(l.cert, l.domain);
          return (
            <motion.div key={l.id} initial={{ opacity: 0, y: 6 }} animate={{ opacity: 1, y: 0 }} transition={{ delay: Math.min(i, 12) * 0.02 }}>
              <Link href={`/labs/${l.id}`}>
                <Card className={cn("group h-full gap-3 border-l-4 py-4 transition-colors hover:bg-accent/40", st === "completed" && "opacity-80")} style={{ borderLeftColor: d.color }}>
                  <div className="flex items-start gap-3 px-4">
                    <div className="pt-0.5">
                      {st === "completed" ? <CheckCircle2 className="size-5 text-success" /> : <PlayCircle className={cn("size-5", st === "in-progress" ? "text-primary" : "text-muted-foreground group-hover:text-primary")} />}
                    </div>
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-2 text-xs text-muted-foreground">
                        <span className="font-mono">{track.code} {String(l.number).padStart(3, "0")}</span>
                        <span className={cn("capitalize", DIFF_COLOR[l.difficulty])}>{l.difficulty}</span>
                        <span className="flex items-center gap-1">
                          <Clock className="size-3" />
                          {l.timeLimitMinutes}m
                        </span>
                        {st === "in-progress" && <Badge>In progress</Badge>}
                      </div>
                      <h3 className="mt-0.5 font-medium leading-snug">{l.title}</h3>
                      <p className="mt-1 line-clamp-2 text-sm text-muted-foreground">{l.summary}</p>
                    </div>
                    <Badge variant="xp">{l.xp} XP</Badge>
                  </div>
                </Card>
              </Link>
            </motion.div>
          );
        })}
      </div>
      {labs.length === 0 && <p className="text-sm text-muted-foreground">No labs match these filters.</p>}
    </div>
  );
}
