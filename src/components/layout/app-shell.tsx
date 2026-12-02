"use client";
import Link from "next/link";
import { usePathname } from "next/navigation";
import * as React from "react";
import { BookOpenCheck, Flame, GitBranch, LayoutDashboard, Menu, ShieldCheck, Terminal, Timer, X } from "lucide-react";
import { useProgress } from "@/lib/store/progress-context";
import { XpBar } from "@/components/gamification/xp-bar";
import { LevelUpModal, XpToasts } from "@/components/gamification/notifications";
import { cn } from "@/lib/utils";
import { getCert } from "@/lib/certs";
import { CertSwitcher } from "@/components/certs/cert-switcher";

const NAV = [
  { href: "/", label: "Dashboard", icon: LayoutDashboard },
  { href: "/labs", label: "Lab Arena", icon: Terminal },
  { href: "/flashcards", label: "Flashcards", icon: BookOpenCheck },
  { href: "/exam", label: "Exam Simulator", icon: Timer },
  { href: "/skills", label: "Skill Tree", icon: GitBranch },
];

export function AppShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const { progress, hydrated, cert } = useProgress();
  const track = getCert(cert);
  const [open, setOpen] = React.useState(false);
  const fullBleed = pathname.startsWith("/labs/");

  React.useEffect(() => setOpen(false), [pathname]);

  const sidebar = (
    <div className="flex h-full flex-col gap-6 p-4">
      <Link href="/" className="flex items-center gap-2 px-2">
        <div className="flex size-8 items-center justify-center rounded-lg bg-primary/15 text-primary">
          <ShieldCheck className="size-5" />
        </div>
        <div className="leading-tight">
          <div className="font-bold tracking-tight">Kube Cert Lab</div>
          <div className="text-[10px] uppercase tracking-widest text-muted-foreground" suppressHydrationWarning>
            {hydrated ? `${track.code} · ${track.tagline}` : "CKA · CKAD · CKS"}
          </div>
        </div>
      </Link>
      <CertSwitcher />
      <nav className="flex flex-col gap-1">
        {NAV.map(({ href, label, icon: Icon }) => {
          const active = href === "/" ? pathname === "/" : pathname.startsWith(href);
          return (
            <Link
              key={href}
              href={href}
              className={cn("flex items-center gap-3 rounded-md px-3 py-2 text-sm transition-colors", active ? "bg-primary/15 font-medium text-primary" : "text-muted-foreground hover:bg-accent hover:text-foreground")}
            >
              <Icon className="size-4" />
              {label}
            </Link>
          );
        })}
      </nav>
      <div className="mt-auto space-y-3 rounded-lg border bg-muted/40 p-3">
        <div className="flex items-center justify-between text-xs">
          <span className="truncate font-medium">{progress.displayName}</span>
          <span className="flex items-center gap-1 text-orange-400" title="Daily streak">
            <Flame className="size-3.5" />
            {hydrated ? progress.streak.current : 0}
          </span>
        </div>
        <XpBar xp={hydrated ? progress.totalXp : 0} compact />
        <div className="flex justify-between text-[11px] text-muted-foreground">
          <span>{(hydrated ? progress.totalXp : 0).toLocaleString()} XP total</span>
          <span title="Spendable on hints">{(hydrated ? progress.spendableXp : 0).toLocaleString()} to spend</span>
        </div>
      </div>
    </div>
  );

  return (
    <div className="flex min-h-dvh">
      <aside className="sticky top-0 hidden h-dvh w-60 shrink-0 border-r bg-card/40 backdrop-blur lg:block">{sidebar}</aside>
      {open && (
        <div className="fixed inset-0 z-40 lg:hidden">
          <div className="absolute inset-0 bg-black/60" onClick={() => setOpen(false)} />
          <aside className="absolute inset-y-0 left-0 w-64 border-r bg-card">{sidebar}</aside>
        </div>
      )}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 flex h-12 items-center gap-3 border-b bg-background/80 px-4 backdrop-blur lg:hidden">
          <button onClick={() => setOpen((o) => !o)} aria-label="Toggle navigation">
            {open ? <X className="size-5" /> : <Menu className="size-5" />}
          </button>
          <span className="font-semibold">Kube Cert Lab</span>
          {hydrated && (
            <span className="text-xs font-semibold" style={{ color: track.color }}>
              {track.code}
            </span>
          )}
          <XpBar xp={hydrated ? progress.totalXp : 0} compact className="ml-auto w-40" />
        </header>
        <main className={cn("flex-1", fullBleed ? "" : "mx-auto w-full max-w-6xl p-4 md:p-8")}>{children}</main>
      </div>
      <XpToasts />
      <LevelUpModal />
    </div>
  );
}
