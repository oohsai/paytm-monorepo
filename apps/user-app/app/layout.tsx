import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "PayTM Wallet",
  description: "Send and add money",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
