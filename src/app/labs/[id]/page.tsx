import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { LABS, getLab } from "@/lib/content";
import { LabArena } from "@/components/lab/lab-arena";

export function generateStaticParams() {
  return LABS.map((l) => ({ id: l.id }));
}

export async function generateMetadata({ params }: { params: Promise<{ id: string }> }): Promise<Metadata> {
  const { id } = await params;
  const lab = getLab(id);
  return { title: lab ? `${lab.cert.toUpperCase()} ${String(lab.number).padStart(3, "0")} ${lab.title}` : "Lab not found" };
}

export default async function LabPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const lab = getLab(id);
  if (!lab) notFound();
  return <LabArena key={lab.id} labId={lab.id} />;
}
