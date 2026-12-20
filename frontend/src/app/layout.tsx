import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "IAMGraph | Cloud IAM & Kubernetes Attack-Path Analyzer",
  description:
    "Discover multi-hop AWS IAM & Kubernetes RBAC attack paths, simulate blast radius, and generate least-privilege choke-point remediations.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" className="dark">
      <body className="min-h-screen antialiased selection:bg-cyan-500/30 selection:text-cyan-200">
        {children}
      </body>
    </html>
  );
}
