import type { Metadata, Viewport } from "next";
import "./globals.css";
import { ProgressProvider } from "@/lib/store/progress-context";
import { AppShell } from "@/components/layout/app-shell";

export const metadata: Metadata = {
  title: { default: "CKS Lab", template: "%s · CKS Lab" },
  description: "Gamified Certified Kubernetes Security Specialist training: hands-on terminal labs, spaced-repetition flashcards and a timed exam simulator.",
};

export const viewport: Viewport = { themeColor: "#0f111a", colorScheme: "dark" };

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="en" className="dark">
      <body>
        <ProgressProvider>
          <AppShell>{children}</AppShell>
        </ProgressProvider>
      </body>
    </html>
  );
}
