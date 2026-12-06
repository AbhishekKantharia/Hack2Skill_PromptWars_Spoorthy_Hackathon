# AI Scam Shield — Detect, Explain & Prevent Digital Scams

**AI Scam Shield** is an AI-powered, multi-channel digital scam detection and prevention platform built for **PromptWars 2026 (Sphoorthy Engineering College)**. It analyzes suspicious SMS/WhatsApp messages, fraudulent websites/URLs, fake job/prize offers, spoofed emails, and social-engineering scripts—explaining **why** content is risky with inline forensic highlights and equipping users with **clear, actionable safety guidance**.

## Key Capabilities

1. **Multi-Channel Threat Scanner**
   - Supports **SMS / Chat Messages**, **Websites / URLs**, **Fake Offers & Task Scams**, **Emails & Raw Headers**, and **Social Engineering / BEC / Extortion Scripts**, with automatic channel detection.
2. **Hybrid Zero-Key AI + Live Forensics Engine**
   - **Always-On Semantic & Behavioral NLP Engine**: Evaluates content across 5 orthogonal risk axes (*Credential/Payment Trap*, *Brand & Sender Deception*, *URL & Technical Risk*, *Urgency & Fear Coercion*, *Social Engineering Pressure*).
   - **Brand & Lookalike Intelligence (`65+` global & Indian brands)**: Detects typosquatting (Damerau-Levenshtein & leetspeak), combosquatting, subdomain tricks, Unicode/Cyrillic homoglyphs, and email display-name spoofing.
   - **Live URL & Domain Forensics (`/api/forensics`)**: SSRF-guarded inspection of DNS records (`A`, `MX`, `SPF`, `DMARC`), RDAP domain registration age, and multi-hop redirect chains.
   - **Email Header Inspector**: Parses `From`, `Reply-To`, `Return-Path`, `SPF`, `DKIM`, and `DMARC` authentication results to surface header mismatches and spoofing.
   - **Optional Live LLM Enhancement**: Seamlessly upgrades explanations via **Google Gemini**, **OpenAI**, or **Groq** when configured via environment variables or the in-app AI Settings modal, while falling back cleanly to the built-in engine with zero API key required.
3. **Explainable Interactive UI (`Detect -> Explain -> Prevent`)**
   - **Interactive Forensic Highlighter**: Clickable inline text highlights linking exact suspicious phrases and URLs to plain-English explanations.
   - **Psychology & Attack Kill-Chain View**: Maps Cialdini manipulation vectors (Scarcity, Authority, Greed, Isolation, Loss Aversion) and the 4-stage attacker trajectory.
   - **Actionable Prevention Playbook**: Trackable immediate safety checklist, emergency recovery steps ("If you already clicked/shared OTP/paid"), copyable safe deflection reply templates, official cybercrime reporting portals (`1930` / `cybercrime.gov.in`, FTC, NCSC), and JSON/Print export.

## Tech Stack

- **Framework**: Next.js 16 (App Router, TypeScript)
- **Styling & Icons**: Tailwind CSS v4, Lucide React
- **Forensics & AI**: Node `dns/promises`, RDAP API, SSRF-guarded HTTP redirect tracer, Hybrid Semantic NLP + optional Gemini / OpenAI / Groq integration
- **Testing**: Vitest (`src/lib/__tests__/scam-engine.test.ts`)

## Local Development

```bash
npm install
npm run dev
```

Optional environment variables (`.env.local`) for live generative AI reasoning:

```bash
GEMINI_API_KEY=your_key_here
# or OPENAI_API_KEY / GROQ_API_KEY
```

## Verification

```bash
npm test
npm run lint
npm run build
```

## License

Licensed under the [GNU General Public License v3.0](LICENSE).
