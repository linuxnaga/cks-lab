import type { Metadata } from "next";
import { FlashcardDeck } from "@/components/flashcards/flashcard-deck";

export const metadata: Metadata = { title: "Flashcards" };

export default function FlashcardsPage() {
  return <FlashcardDeck />;
}
