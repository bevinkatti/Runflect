import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: {
    default: "Runflect — actionable evidence for agent execution",
    template: "%s · Runflect",
  },
  description:
    "Record agent execution, enforce tool policy, and inspect the evidence locally.",
};

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
