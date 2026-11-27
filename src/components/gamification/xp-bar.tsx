"use client";
import { motion } from "framer-motion";
import { levelProgress } from "@/lib/gamification/xp";
import { rankProgress } from "@/lib/gamification/ranks";
import { cn } from "@/lib/utils";

export function XpBar({ xp, compact, className }: { xp: number; compact?: boolean; className?: string }) {
  const lv = levelProgress(xp);
  const rank = rankProgress(xp).rank;
  return (
    <div className={cn("space-y-1.5", className)}>
      <div className="flex items-baseline justify-between text-xs">
        <span className="font-semibold" style={{ color: rank.color }}>
          Lv {lv.level} · {rank.name}
        </span>
        {!compact && (
          <span className="tabular-nums text-muted-foreground">
            {lv.current.toLocaleString()} / {lv.needed.toLocaleString()} XP
          </span>
        )}
      </div>
      <div className="h-2 overflow-hidden rounded-full bg-muted">
        <motion.div
          className="h-full rounded-full bg-gradient-to-r from-amber-300 via-xp to-orange-400"
          initial={false}
          animate={{ width: `${lv.percent}%` }}
          transition={{ type: "spring", stiffness: 80, damping: 18 }}
        />
      </div>
    </div>
  );
}
