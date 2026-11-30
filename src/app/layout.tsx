import type { Metadata, Viewport } from "next";
import { JetBrains_Mono, Plus_Jakarta_Sans } from "next/font/google";
import "./globals.css";

const plusJakarta = Plus_Jakarta_Sans({
  variable: "--font-sans-app",
  subsets: ["latin"],
  weight: ["400", "500", "600", "700"],
});

const jetbrainsMono = JetBrains_Mono({
  variable: "--font-mono-app",
  subsets: ["latin"],
  weight: ["400", "500", "600", "700"],
});

export const metadata: Metadata = {
  title: "LogSentinel AI — Cybersecurity Investigation Workbench",
  description:
    "AI-assisted SOC log investigation workbench: deterministic rules, anomaly scoring, side-by-side case comparison, optional Gemini investigation briefs, and Markdown evidence exports.",
  openGraph: {
    title: "LogSentinel AI — Cybersecurity Investigation Workbench",
    description:
      "AI-assisted SOC log investigation workbench with incident ranking, side-by-side comparison, citation-checked briefs, and Markdown evidence export.",
  },
};

export const viewport: Viewport = { themeColor: "#090D16" };

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="en" className={`${plusJakarta.variable} ${jetbrainsMono.variable} h-full antialiased`}>
      <body className="min-h-full flex flex-col">{children}</body>
    </html>
  );
}
