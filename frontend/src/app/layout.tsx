import type { Metadata } from "next";
import type { ReactNode } from "react";
import "@fontsource-variable/inter";
import "@fontsource-variable/jetbrains-mono";
import "./globals.css";
import { Providers } from "@/components/providers/providers";

export const metadata: Metadata = {
  title: {
    default: "CyberShield",
    template: "%s · CyberShield",
  },
  description: "CyberShield: asset ownership verification and configuration assessment.",
};

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en">
      <body className="min-h-screen font-sans text-ink antialiased">
        <Providers>{children}</Providers>
      </body>
    </html>
  );
}
