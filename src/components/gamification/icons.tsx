import { Brain, Crown, EyeOff, Flame, FlaskConical, GraduationCap, Layers, Layers3, Medal, Network, Orbit, Rocket, Server, Sword, Target, TrendingUp, Zap, Award, type LucideIcon } from "lucide-react";

const ICONS: Record<string, LucideIcon> = { Brain, Crown, EyeOff, Flame, FlaskConical, GraduationCap, Layers, Layers3, Medal, Network, Orbit, Rocket, Server, Sword, Target, TrendingUp, Zap };

export function BadgeIcon({ name, className }: { name?: string; className?: string }) {
  const Icon = (name && ICONS[name]) || Award;
  return <Icon className={className} />;
}
