import type { Metadata } from "next";
import { ExamSimulator } from "@/components/exam/exam-simulator";

export const metadata: Metadata = { title: "Exam Simulator" };

export default function ExamPage() {
  return <ExamSimulator />;
}
