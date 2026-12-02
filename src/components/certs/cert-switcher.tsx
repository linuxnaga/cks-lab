"use client";
import { useRouter, usePathname } from "next/navigation";
import { CERTS } from "@/lib/certs";
import { useProgress } from "@/lib/store/progress-context";
import { labsFor } from "@/lib/content";
import { cn } from "@/lib/utils";

/** Segmented control that switches the active certification track. */
export function CertSwitcher({ className }: { className?: string }) {
  const { cert, setCert, progress, hydrated } = useProgress();
  const router = useRouter();
  const pathname = usePathname();
  return (
    <div className={cn("space-y-1.5", className)}>
      <div className="px-1 text-[10px] uppercase tracking-widest text-muted-foreground">Certification</div>
      <div role="radiogroup" aria-label="Certification track" className="grid grid-cols-3 gap-1 rounded-lg border bg-muted/40 p-1">
        {CERTS.map((c) => {
          const active = hydrated && c.id === cert;
          const done = labsFor(c.id).filter((l) => progress.labs[l.id]?.status === "completed").length;
          return (
            <button
              key={c.id}
              role="radio"
              aria-checked={active}
              title={`${c.name}: ${done}/${labsFor(c.id).length} labs completed`}
              onClick={() => {
                setCert(c.id);
                // A lab belongs to one track: leave it when switching.
                if (pathname.startsWith("/labs/")) router.push("/labs");
              }}
              className={cn("rounded-md px-2 py-1.5 text-xs font-semibold transition-colors", active ? "bg-background shadow-sm" : "text-muted-foreground hover:text-foreground")}
              style={active ? { color: c.color } : undefined}
            >
              {c.code}
            </button>
          );
        })}
      </div>
    </div>
  );
}
