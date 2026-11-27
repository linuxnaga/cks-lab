import type { Rank } from "../types";

export const RANKS: Rank[] = [
  { id: "pod-rookie", name: "Pod Rookie", minXp: 0, color: "#94a3b8", description: "You can spell kubectl. The journey begins." },
  { id: "node-hardener", name: "Node Hardener", minXp: 2_000, color: "#38bdf8", description: "Nodes and control plane flags bend to your will." },
  { id: "cluster-defender", name: "Cluster Defender", minXp: 7_500, color: "#34d399", description: "Network policies, RBAC and audit logs are second nature." },
  { id: "secops-architect", name: "SecOps Architect", minXp: 20_000, color: "#a78bfa", description: "You design defence in depth across the supply chain." },
  { id: "cks-grandmaster", name: "CKS Grandmaster", minXp: 45_000, color: "#fbbf24", description: "Exam-ready. Runtime threats fear your Falco rules." },
];

export function rankForXp(xp: number): Rank {
  let current = RANKS[0];
  for (const r of RANKS) if (xp >= r.minXp) current = r;
  return current;
}

export function nextRank(xp: number): Rank | undefined {
  return RANKS.find((r) => r.minXp > xp);
}

export function rankProgress(xp: number): { rank: Rank; next?: Rank; percent: number } {
  const rank = rankForXp(xp);
  const next = nextRank(xp);
  if (!next) return { rank, percent: 100 };
  return { rank, next, percent: Math.min(100, ((xp - rank.minXp) / (next.minXp - rank.minXp)) * 100) };
}
