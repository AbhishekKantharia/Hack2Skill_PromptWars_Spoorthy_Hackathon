# AI Scam Shield — Detect, Explain & Prevent Digital Scams

**AI Scam Shield** is an AI-powered, multi-channel digital scam detection and prevention platform built for **PromptWars 2026 (Sphoorthy Engineering College)**. It analyzes suspicious SMS/WhatsApp messages, fraudulent websites/URLs, fake job/prize offers, spoofed emails, and social-engineering scripts—explaining **why** content is risky with inline forensic highlights and equipping users with **clear, actionable safety guidance**.

## Key Capabilities

1. **Multi-Channel Threat Scanner**
   - Supports **SMS / Chat Messages**, **Websites / URLs**, **Fake Offers & Task Scams**, **Emails & Raw Headers**, and **Social Engineering / BEC / Extortion Scripts**, with automatic channel detection and real-time NDJSON pipeline streaming.
2. **Real Multi-Layer AI & Live Forensics (Zero Mocks)**
   - **Trained TF-IDF + L2 Logistic Regression ML Classifier (`scripts/train-scam-model.mjs`)**: Trained on labeled multi-channel datasets with held-out validation metrics, producing class probabilities and exact per-token linear feature attributions (`src/lib/ml-classifier.ts`).
   - **In-Browser Neural Transformer (`@huggingface/transformers`)**: Executes real `Xenova/mobilebert-uncased-mnli` zero-shot classification directly in the browser via ONNX Runtime WebAssembly (`src/lib/browser-transformer.ts`).
   - **Brand & Lookalike Intelligence (`65+` global & Indian brands)**: Detects typosquatting (Damerau-Levenshtein & leetspeak), combosquatting, subdomain tricks, Unicode/Cyrillic homoglyphs, and email display-name spoofing.
   - **Live URL & Infrastructure Forensics (`/api/forensics`)**: SSRF-guarded inspection of DNS records (`node:dns/promises` + `dns.google` DoH), X.509 SSL/TLS certificates (`node:tls` issuer, trust chain, cert age), RDAP domain registration age, multi-hop redirect chains, and bounded live webpage HTML form inspection.
   - **Email Header Inspector**: Parses `From`, `Reply-To`, `Return-Path`, `SPF`, `DKIM`, and `DMARC` authentication results to surface header mismatches and spoofing.
   - **Adaption Labs Integration (`https://adaptionlabs.ai/app/dashboard`)**: First-class integration with `https://api.prod.adaptionlabs.ai/api/v1/responses` (supporting `qwen3.5-397b`, `deepseek-v4-flash`, `glm-5.2`, `gemma-4-31b-it`, and custom Inference Stacks `stack:...`), live stack/model syncing (`GET /api/adaption`), 1-click adaptive stack provisioning (`POST /api/v1/stacks` with `agentic_memory` & `self_improvement`), and synthetic scam dataset generation (`POST /api/v1/datasets/invent`).
   - **Optional Generative LLM Layer**: Also supports **Google Gemini**, **OpenAI**, or **Groq** reasoning grounded in ML and forensic telemetry when an API key is configured.
3. **Explainable Interactive UI (`Detect -> Explain -> Prevent`)**
   - **Interactive Forensic Highlighter**: Clickable inline text highlights linking exact suspicious phrases and URLs to plain-English explanations.
   - **ML Feature Attribution & Neural Breakdown**: Displays class probability distributions, learned token weights, and transformer NLI label scores.
   - **Psychology & Attack Kill-Chain View**: Maps Cialdini manipulation vectors and dynamic attack trajectories constructed from observed entities.
   - **Actionable Prevention Playbook**: Trackable immediate safety checklist, emergency recovery steps, copyable safe deflection reply templates, official cybercrime reporting portals (`1930` / `cybercrime.gov.in`, FTC, NCSC), and JSON/Print export.
4. **Local Machine Persistence & Retraining Feedback**
   - **Browser IndexedDB + File System Folder Sync (`src/lib/client-local-db.ts`)**: Stores full forensic scan archives locally inside IndexedDB (`ai-scam-shield-local-db`) with JSON/JSONL export/import and optional 1-click sync to a real local folder on your disk via the File System Access API.
   - **Local Disk Data Store (`src/lib/local-store.ts`, `/api/local-store`)**: When running locally (`npm run dev` / `npm start`), automatically persists `scans.json`, `url-forensics.json`, and `feedback.jsonl` inside `./data/` (gitignored). Confirmed labels saved to `data/feedback.jsonl` are automatically incorporated when running `npm run train:ml`.

## Tech Stack

- **Framework**: Next.js 16 (App Router, TypeScript)
- **ML & Neural AI**: Custom TF-IDF Logistic Regression Trainer (`scripts/train-scam-model.mjs`), `@huggingface/transformers` (MobileBERT-MNLI ONNX), Adaption Labs Responses API & Inference Stacks (`api.prod.adaptionlabs.ai/api/v1`), optional Gemini / OpenAI / Groq APIs
- **Live Forensics**: Node `dns/promises`, `dns.google` DoH, `node:tls` X.509 inspection, RDAP API, SSRF-guarded HTTP redirect & HTML form probe
- **Styling & Icons**: Tailwind CSS v4, Lucide React
- **Testing**: Vitest (`src/lib/__tests__/scam-engine.test.ts`)

## Local Development & Model Training

```bash
npm install
npm run train:ml   # Re-train TF-IDF Logistic Regression artifact and print validation F1
npm run dev
```

Optional environment variables (`.env.local`) for live Adaption Labs or generative LLM enhancement:

```bash
ADAPTION_API_KEY=pt_live_your_key_here
# or GEMINI_API_KEY / OPENAI_API_KEY / GROQ_API_KEY
```

## Verification

```bash
npm test
npm run lint
npm run build
```

## License

Licensed under the [GNU General Public License v3.0](LICENSE).
