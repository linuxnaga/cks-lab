import type { Metadata } from "next";
import { SkillTree } from "@/components/skills/skill-tree";

export const metadata: Metadata = { title: "Skill Tree" };

export default function SkillsPage() {
  return <SkillTree />;
}
