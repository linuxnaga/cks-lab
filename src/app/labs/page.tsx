import type { Metadata } from "next";
import { LabList } from "@/components/lab/lab-list";

export const metadata: Metadata = { title: "Lab Arena" };

export default function LabsPage() {
  return <LabList />;
}
