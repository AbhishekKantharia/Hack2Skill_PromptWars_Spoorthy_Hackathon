'use client';

import { useState } from 'react';
import {
  Cpu,
  Database,
  ExternalLink,
  KeyRound,
  Layers,
  Loader2,
  RefreshCw,
  ShieldCheck,
  Sparkles,
  X,
} from 'lucide-react';
import type { AdaptionModelSummary, AdaptionStackSummary } from '@/types/scam';

export interface AiClientConfig {
  provider: 'auto' | 'ml-only' | 'adaption' | 'gemini' | 'openai' | 'groq';
  apiKey: string;
  model: string;
}

const ADAPTION_RECOMMENDED_MODELS = [
  'qwen3.5-397b',
  'deepseek-v4-flash',
  'glm-5.2',
  'gemma-4-31b-it',
];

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
    serverAdaptionConfigured: boolean;
    serverGeminiConfigured: boolean;
    serverOpenAiConfigured: boolean;
    serverGroqConfigured: boolean;
  };
}) {
  const [syncing, setSyncing] = useState(false);
  const [creatingStack, setCreatingStack] = useState(false);
  const [inventingDataset, setInventingDataset] = useState(false);
  const [stacks, setStacks] = useState<AdaptionStackSummary[]>([]);
  const [models, setModels] = useState<AdaptionModelSummary[]>([]);
  const [adaptionStatus, setAdaptionStatus] = useState<string | null>(null);
  const [adaptionError, setAdaptionError] = useState<string | null>(null);

  if (!open) return null;

  const hasAdaptionAvailable =
    serverEngines.serverAdaptionConfigured || config.apiKey.trim().startsWith('pt_live_');

  const activeServerList = [
    serverEngines.serverAdaptionConfigured && 'Adaption Labs',
    serverEngines.serverGeminiConfigured && 'Gemini',
    serverEngines.serverOpenAiConfigured && 'OpenAI',
    serverEngines.serverGroqConfigured && 'Groq',
  ].filter(Boolean);

  async function handleSyncAdaption() {
    setSyncing(true);
    setAdaptionError(null);
    setAdaptionStatus(null);
    try {
      const headers: Record<string, string> = {};
      if (config.apiKey.trim()) {
        headers['x-adaption-key'] = config.apiKey.trim();
      }
      const res = await fetch('/api/adaption', { headers });
      const data = (await res.json()) as {
        configured?: boolean;
        stacks?: AdaptionStackSummary[];
        models?: AdaptionModelSummary[];
        error?: string;
        message?: string;
      };
      if (!data.configured) {
        setAdaptionError(data.message ?? 'No ADAPTION_API_KEY configured.');
        return;
      }
      if (data.error) {
        setAdaptionError(data.error);
        return;
      }
      setStacks(data.stacks ?? []);
      setModels(data.models ?? []);
      setAdaptionStatus(
        `Connected to Adaption Labs: loaded ${(data.stacks ?? []).length} stack(s) and ${(data.models ?? []).length} model(s).`
      );
    } catch {
      setAdaptionError('Failed to query /api/adaption.');
    } finally {
      setSyncing(false);
    }
  }

  async function handleCreateStack() {
    setCreatingStack(true);
    setAdaptionError(null);
    setAdaptionStatus(null);
    try {
      const res = await fetch('/api/adaption', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          action: 'create_stack',
          apiKey: config.apiKey.trim() || undefined,
          stackName: 'ai-scam-shield',
          baseModel:
            config.model.trim() && !config.model.startsWith('stack')
              ? config.model.trim()
              : 'qwen3.5-397b',
        }),
      });
      const data = (await res.json()) as {
        stack?: AdaptionStackSummary;
        error?: string;
      };
      if (!res.ok || data.error || !data.stack) {
        setAdaptionError(data.error ?? 'Failed to create Adaption stack.');
        return;
      }
      setStacks((prev) => [data.stack!, ...prev]);
      onChange({
        ...config,
        provider: 'adaption',
        model: data.stack.model_id || `stack:${data.stack.name}`,
      });
      setAdaptionStatus(
        `Created adaptive stack "${data.stack.name}" (${data.stack.model_id ?? data.stack.id}) with agentic memory & self-improvement enabled.`
      );
    } catch {
      setAdaptionError('Network error while creating stack.');
    } finally {
      setCreatingStack(false);
    }
  }

  async function handleInventDataset() {
    setInventingDataset(true);
    setAdaptionError(null);
    setAdaptionStatus(null);
    try {
      const res = await fetch('/api/adaption', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          action: 'invent_dataset',
          apiKey: config.apiKey.trim() || undefined,
          rows: 250,
        }),
      });
      const data = (await res.json()) as {
        dataset?: Record<string, unknown>;
        error?: string;
      };
      if (!res.ok || data.error) {
        setAdaptionError(data.error ?? 'Failed to start dataset invention.');
        return;
      }
      const datasetId =
        (data.dataset?.dataset_id as string | undefined) ??
        (data.dataset?.id as string | undefined) ??
        'submitted';
      setAdaptionStatus(
        `Triggered Adaption Adaptive Data job (datasets/invent) — ID: ${datasetId}. Monitor progress in adaptionlabs.ai/app/dashboard.`
      );
    } catch {
      setAdaptionError('Network error while triggering dataset invention.');
    } finally {
      setInventingDataset(false);
    }
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-sm">
      <div className="max-h-[90vh] w-full max-w-xl overflow-y-auto rounded-2xl border border-slate-800 bg-[#0B1220] p-6 shadow-2xl">
        <div className="flex items-start justify-between gap-4">
          <div className="flex items-center gap-2.5">
            <div className="flex h-9 w-9 items-center justify-center rounded-xl border border-cyan-500/30 bg-cyan-500/15 text-cyan-300">
              <Cpu className="h-5 w-5" />
            </div>
            <div>
              <h2 className="text-base font-semibold text-white">
                Adaption Labs & AI Engine Settings
              </h2>
              <p className="text-xs text-slate-400">
                Connect{' '}
                <a
                  href="https://adaptionlabs.ai/app/dashboard"
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-0.5 text-cyan-300 underline hover:text-cyan-200"
                >
                  adaptionlabs.ai/app/dashboard
                  <ExternalLink className="h-3 w-3" />
                </a>{' '}
                for Adaptive Responses, Stacks & Datasets.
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
                Runs Xenova/mobilebert-uncased-mnli directly in your browser via WebAssembly.
              </p>
            </div>
          </label>

          {activeServerList.length > 0 && (
            <div className="rounded-xl border border-cyan-500/25 bg-cyan-500/10 px-3 py-2 text-xs text-cyan-200">
              Server environment key configured: {activeServerList.join(', ')}
            </div>
          )}

          <div>
            <label className="block text-xs font-medium text-slate-300">
              Adaptive Reasoning Provider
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
                Auto (Prioritize Adaption Labs pt_live_ / Env Key, else Gemini/OpenAI/Groq, else ML)
              </option>
              <option value="adaption">Adaption Labs (api.prod.adaptionlabs.ai/api/v1/responses)</option>
              <option value="gemini">Google Gemini</option>
              <option value="openai">OpenAI</option>
              <option value="groq">Groq Llama</option>
              <option value="ml-only">Disable External API (Local ML + Live Forensics Only)</option>
            </select>
          </div>

          {config.provider !== 'ml-only' && (
            <>
              <div>
                <div className="flex items-center justify-between">
                  <label className="flex items-center gap-1.5 text-xs font-medium text-slate-300">
                    <KeyRound className="h-3.5 w-3.5 text-cyan-400" />
                    <span>API Key (Session Memory Only)</span>
                  </label>
                  <a
                    href="https://adaptionlabs.ai/app/dashboard"
                    target="_blank"
                    rel="noopener noreferrer"
                    className="text-[11px] text-cyan-300 hover:underline"
                  >
                    Get pt_live_ key →
                  </a>
                </div>
                <input
                  type="password"
                  value={config.apiKey}
                  onChange={(e) =>
                    onChange({ ...config, apiKey: e.target.value })
                  }
                  placeholder="pt_live_... (Adaption Labs) or AIza... / sk-... / gsk_..."
                  className="mt-1.5 w-full rounded-lg border border-slate-700 bg-[#070C17] px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
                />
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-300">
                  Model or Adaption Stack ID
                </label>
                <input
                  type="text"
                  value={config.model}
                  onChange={(e) =>
                    onChange({ ...config, model: e.target.value })
                  }
                  placeholder="qwen3.5-397b, deepseek-v4-flash, or stack:ai-scam-shield"
                  className="mt-1.5 w-full rounded-lg border border-slate-700 bg-[#070C17] px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
                />

                {(config.provider === 'adaption' || hasAdaptionAvailable) && (
                  <div className="mt-2 flex flex-wrap gap-1.5">
                    {ADAPTION_RECOMMENDED_MODELS.map((m) => (
                      <button
                        key={m}
                        type="button"
                        onClick={() =>
                          onChange({ ...config, provider: 'adaption', model: m })
                        }
                        className={`rounded-md border px-2 py-0.5 font-mono text-[10px] cursor-pointer ${
                          config.model === m
                            ? 'border-cyan-400 bg-cyan-500/20 text-cyan-200'
                            : 'border-slate-700 bg-slate-900 text-slate-400 hover:text-slate-200'
                        }`}
                      >
                        {m}
                      </button>
                    ))}
                  </div>
                )}
              </div>

              {/* Adaption Labs Workspace Operations */}
              <div className="rounded-xl border border-slate-800 bg-[#070C17] p-3.5 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="text-xs font-semibold text-cyan-300">
                    Adaption Labs Workspace Actions
                  </div>
                  <button
                    type="button"
                    onClick={handleSyncAdaption}
                    disabled={syncing}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1 text-[11px] font-medium text-slate-200 hover:border-cyan-500/40 cursor-pointer disabled:opacity-50"
                  >
                    {syncing ? (
                      <Loader2 className="h-3 w-3 animate-spin" />
                    ) : (
                      <RefreshCw className="h-3 w-3" />
                    )}
                    <span>Sync Stacks & Models</span>
                  </button>
                </div>

                <div className="flex flex-wrap gap-2">
                  <button
                    type="button"
                    onClick={handleCreateStack}
                    disabled={creatingStack}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/35 bg-cyan-500/15 px-3 py-1.5 text-[11px] font-semibold text-cyan-200 hover:bg-cyan-500/25 cursor-pointer disabled:opacity-50"
                  >
                    {creatingStack ? (
                      <Loader2 className="h-3.5 w-3.5 animate-spin" />
                    ) : (
                      <Layers className="h-3.5 w-3.5" />
                    )}
                    <span>Create &ldquo;ai-scam-shield&rdquo; Stack</span>
                  </button>

                  <button
                    type="button"
                    onClick={handleInventDataset}
                    disabled={inventingDataset}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-[11px] font-semibold text-slate-200 hover:border-cyan-500/40 cursor-pointer disabled:opacity-50"
                  >
                    {inventingDataset ? (
                      <Loader2 className="h-3.5 w-3.5 animate-spin" />
                    ) : (
                      <Database className="h-3.5 w-3.5 text-cyan-400" />
                    )}
                    <span>Invent Scam Dataset (250 rows)</span>
                  </button>
                </div>

                {stacks.length > 0 && (
                  <div className="space-y-1.5 pt-1">
                    <div className="text-[11px] font-medium text-slate-400">
                      Live Stacks on Adaption Labs (click to use):
                    </div>
                    <div className="flex flex-wrap gap-1.5">
                      {stacks.map((s) => (
                        <button
                          key={s.id}
                          type="button"
                          onClick={() =>
                            onChange({
                              ...config,
                              provider: 'adaption',
                              model: s.model_id || `stack:${s.name}`,
                            })
                          }
                          className="rounded-md border border-cyan-500/35 bg-cyan-500/10 px-2 py-1 font-mono text-[10px] text-cyan-200 hover:bg-cyan-500/25 cursor-pointer"
                        >
                          {s.model_id || s.name} ({s.status})
                        </button>
                      ))}
                    </div>
                  </div>
                )}

                {models.length > 0 && (
                  <div className="space-y-1.5 pt-1">
                    <div className="text-[11px] font-medium text-slate-400">
                      Available Adaption Models ({models.length}):
                    </div>
                    <div className="flex flex-wrap gap-1.5">
                      {models.slice(0, 8).map((m) => (
                        <button
                          key={m.id}
                          type="button"
                          onClick={() =>
                            onChange({
                              ...config,
                              provider: 'adaption',
                              model: m.id,
                            })
                          }
                          className="rounded-md border border-slate-700 bg-slate-900 px-2 py-0.5 font-mono text-[10px] text-slate-300 hover:border-cyan-400 cursor-pointer"
                        >
                          {m.id}
                        </button>
                      ))}
                    </div>
                  </div>
                )}

                {adaptionStatus && (
                  <p className="rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-2 text-[11px] text-emerald-200">
                    {adaptionStatus}
                  </p>
                )}
                {adaptionError && (
                  <p className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-2.5 py-2 text-[11px] text-rose-200">
                    {adaptionError}
                  </p>
                )}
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
