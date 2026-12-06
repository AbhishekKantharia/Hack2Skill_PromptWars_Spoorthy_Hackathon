import type { Metadata } from 'next';
import './globals.css';

export const metadata: Metadata = {
  title: 'AI Scam Shield — Detect, Explain & Prevent Digital Scams',
  description:
    'Hybrid AI and live forensic intelligence platform to detect phishing messages, fraudulent websites, fake offers, spoofed emails, and social engineering with crystal-clear explanations and actionable safety guidance.',
};

export default function RootLayout({ children }: LayoutProps<'/'>) {
  return (
    <html lang="en" className="h-full dark antialiased">
      <body className="min-h-full bg-[#060A13] text-slate-100 font-sans selection:bg-cyan-500/30 selection:text-cyan-100">
        {children}
      </body>
    </html>
  );
}
