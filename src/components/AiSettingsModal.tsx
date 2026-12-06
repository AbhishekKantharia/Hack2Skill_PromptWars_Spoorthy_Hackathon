'use client';

import { Cpu, KeyRound, ShieldCheck, Sparkles, X } from 'lucide-react';

export interface AiClientConfig {
  provider: 'auto' | 'ml-only' | 'gemini' | 'openai' | 'groq';
  apiKey: string;
  model: string;
}

export function AiSettingsModal({
  open,
  onClose,
  config,
  onChange,
  enableNeuralAi,
  onToggleNeuralAi,
  serverEngines,
}: {
  open: boolean;
  onClose: () => void;
  config: AiClientConfig;
  onChange: (next: AiClientConfig) => void;
  enableNeuralAi: boolean;
  onToggleNeuralAi: (val: boolean) => void;
  serverEngines: {
    mlClassifierModel?: string;
    mlDatasetSize?: number;
    mlHeldOutF1?: number;
    serverGeminiConfigured: boolean;
    serverOpenAiConfigured: boolean;
    serverGroqConfigured: boolean;
  };
}) {
  if (!open) return null;

  const hasAnyServerKey =
    serverEngines.serverGeminiConfigured ||
    serverEngines.serverOpenAiConfigured ||
    serverEngines.serverGroqConfigured;

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm">
      <div className="w-full max-w-lg rounded-2xl border border-slate-800 bg-[#0B1220] p-6 shadow-2xl">
        <div className="flex items-start justify-between gap-4">
          <div className="flex items-center gap-2.5">
            <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-cyan-500/15 text-cyan-300 border border-cyan-500/30">
              <Cpu className="h-5 w-5" />
            </div>
            <div>
              <h2 className="text-base font-semibold text-white">
                Real AI & Forensic Engine Settings
              </h2>
              <p className="text-xs text-slate-400">
                Trained ML + In-Browser Neural Transformer + Optional Live LLM.
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-white cursor-pointer"
            aria-label="Close AI settings"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="mt-5 space-y-4">
          <div className="rounded-xl border border-emerald-500/25 bg-emerald-500/10 p-3 text-xs text-emerald-200">
            <div className="flex items-center gap-2 font-semibold">
              <ShieldCheck className="h-4 w-4 text-emerald-400" />
              <span>Always-On Trained ML Classifier</span>
            </div>
            <p className="mt-1 text-emerald-200/80">
              {serverEngines.mlClassifierModel ?? 'TF-IDF + L2 Logistic Regression'}
              {serverEngines.mlDatasetSize
                ? ` trained on ${serverEngines.mlDatasetSize} labeled samples (held-out F1: ${(
                    (serverEngines.mlHeldOutF1 ?? 0) * 100
                  ).toFixed(1)}%).`
                : ' runs natively on every scan.'}
            </p>
          </div>

          <label className="flex items-start gap-3 rounded-xl border border-slate-800 bg-[#070C17] p-3 text-xs cursor-pointer">
            <input
              type="checkbox"
              checked={enableNeuralAi}
              onChange={(e) => onToggleNeuralAi(e.target.checked)}
              className="mt-0.5 h-4 w-4 rounded border-slate-600 bg-slate-900 accent-cyan-400"
            />
            <div>
              <div className="flex items-center gap-1.5 font-semibold text-white">
                <Sparkles className="h-3.5 w-3.5 text-cyan-400" />
                <span>In-Browser MobileBERT Neural Transformer (ONNX)</span>
              </div>
              <p className="mt-1 text-slate-400">
                Downloads and runs Xenova/mobilebert-uncased-mnli (~25MB once, cached by browser) directly via WebAssembly for zero-shot semantic scam classification.
              </p>
            </div>
          </label>

          {hasAnyServerKey && (
            <div className="rounded-xl border border-cyan-500/25 bg-cyan-500/10 px-3 py-2 text-xs text-cyan-200">
              Server environment LLM key configured:{' '}
              {[
                serverEngines.serverGeminiConfigured && 'Gemini',
                serverEngines.serverOpenAiConfigured && 'OpenAI',
                serverEngines.serverGroqConfigured && 'Groq',
              ]
                .filter(Boolean)
                .join(', ')}
            </div>
          )}

          <div>
            <label className="block text-xs font-medium text-slate-300">
              Optional Generative LLM Reasoning Layer
            </label>
            <select
              value={config.provider}
              onChange={(e) =>
                onChange({
                  ...config,
                  provider: e.target.value as AiClientConfig['provider'],
                })
              }
              className="mt-1.5 w-full rounded-lg border border-slate-700 bg-[#070C17] px-3 py-2 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
            >
              <option value="auto">
                Auto (Use Server or Session API Key if present; otherwise ML + Forensics)
              </option>
              <option value="ml-only">Disable External LLM (ML + Live Forensics Only)</option>
              <option value="gemini">Google Gemini (Live LLM)</option>
              <option value="openai">OpenAI (Live LLM)</option>
              <option value="groq">Groq Llama (Live LLM)</option>
            </select>
          </div>

          {config.provider !== 'ml-only' && (
            <>
              <div>
                <label className="flex items-center gap-1.5 text-xs font-medium text-slate-300">
                  <KeyRound className="h-3.5 w-3.5 text-cyan-400" />
                  <span>Optional API Key (kept only in memory for this session)</span>
                </label>
                <input
                  type="password"
                  value={config.apiKey}
                  onChange={(e) =>
                    onChange({ ...config, apiKey: e.target.value })
                  }
                  placeholder="AIza... (Gemini) or sk-... (OpenAI) or gsk_... (Groq)"
                  className="mt-1.5 w-full rounded-lg border border-slate-700 bg-[#070C17] px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
                />
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-300">
                  Optional Custom Model Name
                </label>
                <input
                  type="text"
                  value={config.model}
                  onChange={(e) =>
                    onChange({ ...config, model: e.target.value })
                  }
                  placeholder="Defaults: gemini-2.5-flash / gpt-4o-mini / llama-3.3-70b-versatile"
                  className="mt-1.5 w-full rounded-lg border border-slate-700 bg-[#070C17] px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
                />
              </div>
            </>
          )}
        </div>

        <div className="mt-6 flex justify-end gap-2">
          {config.apiKey && (
            <button
              type="button"
              onClick={() =>
                onChange({ provider: 'auto', apiKey: '', model: '' })
              }
              className="rounded-lg border border-slate-700 px-3.5 py-2 text-xs font-medium text-slate-300 hover:bg-slate-800 cursor-pointer"
            >
              Clear Key
            </button>
          )}
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg bg-cyan-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-cyan-400 cursor-pointer"
          >
            Done
          </button>
        </div>
      </div>
    </div>
  );
}
