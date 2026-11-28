"use client";
import { AnimatePresence, motion } from "framer-motion";
import { Coins, Crown, Info, Sparkles, X } from "lucide-react";
import { useProgress } from "@/lib/store/progress-context";
import { rankForXp } from "@/lib/gamification/ranks";
import { Dialog, DialogContent, DialogDescription, DialogTitle } from "@/components/ui/dialog";
import { Button } from "@/components/ui/button";
import { BadgeIcon } from "./icons";

export function XpToasts() {
  const { toasts, dismissToast } = useProgress();
  return (
    <div className="pointer-events-none fixed right-4 bottom-4 z-[60] flex w-80 flex-col gap-2" aria-live="polite">
      <AnimatePresence initial={false}>
        {toasts.map((t) => (
          <motion.div
            key={t.id}
            layout
            initial={{ opacity: 0, x: 60, scale: 0.95 }}
            animate={{ opacity: 1, x: 0, scale: 1 }}
            exit={{ opacity: 0, x: 60, transition: { duration: 0.2 } }}
            className="pointer-events-auto flex items-start gap-3 rounded-lg border bg-card/95 p-3 shadow-xl backdrop-blur"
          >
            <div className="mt-0.5 rounded-md bg-muted p-1.5">
              {t.kind === "badge" ? <BadgeIcon name={t.icon} className="size-4 text-xp" /> : t.kind === "spend" ? <Coins className="size-4 text-warning" /> : t.kind === "info" ? <Info className="size-4 text-primary" /> : <Sparkles className="size-4 text-xp" />}
            </div>
            <div className="min-w-0 flex-1">
              <p className="text-sm font-medium leading-tight">{t.title}</p>
              {t.description && <p className="mt-0.5 text-xs text-muted-foreground">{t.description}</p>}
            </div>
            {t.amount !== undefined && (
              <span className={`text-sm font-bold tabular-nums ${t.amount < 0 ? "text-warning" : "text-xp"}`}>
                {t.amount > 0 ? "+" : ""}
                {t.amount} XP
              </span>
            )}
            <button onClick={() => dismissToast(t.id)} className="text-muted-foreground hover:text-foreground" aria-label="Dismiss">
              <X className="size-3.5" />
            </button>
          </motion.div>
        ))}
      </AnimatePresence>
    </div>
  );
}

export function LevelUpModal() {
  const { celebration, celebrationHeld, dismissCelebration, progress } = useProgress();
  const rank = rankForXp(progress.totalXp);
  return (
    <Dialog open={!!celebration && !celebrationHeld} onOpenChange={(o) => !o && dismissCelebration()}>
      <DialogContent className="overflow-hidden text-center sm:max-w-sm" hideClose>
        <div className="pointer-events-none absolute inset-0">
          {Array.from({ length: 18 }).map((_, i) => (
            <motion.span
              key={`${celebration?.id}-${i}`}
              className="absolute size-1.5 rounded-full"
              style={{ left: `${(i * 37) % 100}%`, top: "60%", background: i % 3 === 0 ? rank.color : i % 3 === 1 ? "var(--xp)" : "var(--primary)" }}
              initial={{ y: 0, opacity: 1 }}
              animate={{ y: -220 - (i % 5) * 30, opacity: 0, x: ((i % 7) - 3) * 14 }}
              transition={{ duration: 1.6 + (i % 4) * 0.2, ease: "easeOut" }}
            />
          ))}
        </div>
        <motion.div initial={{ scale: 0.4, rotate: -12 }} animate={{ scale: 1, rotate: 0 }} transition={{ type: "spring", stiffness: 220, damping: 12 }} className="mx-auto flex size-20 items-center justify-center rounded-full border-2 bg-muted" style={{ borderColor: rank.color }}>
          {celebration?.rank ? <Crown className="size-9" style={{ color: rank.color }} /> : <span className="text-3xl font-black text-xp">{celebration?.level?.to}</span>}
        </motion.div>
        <DialogTitle className="text-center text-2xl">{celebration?.rank ? "Rank up!" : "Level up!"}</DialogTitle>
        <DialogDescription className="text-center">
          {celebration?.rank ? (
            <>
              You are now a <span className="font-semibold" style={{ color: rank.color }}>{celebration.rank.to}</span>. {rank.description}
            </>
          ) : (
            <>You reached level {celebration?.level?.to}. Keep the streak going.</>
          )}
        </DialogDescription>
        <Button onClick={dismissCelebration} className="mx-auto">
          Continue
        </Button>
      </DialogContent>
    </Dialog>
  );
}
