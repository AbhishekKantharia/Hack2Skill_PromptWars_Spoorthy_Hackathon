'use client';

import { useEffect, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Brain,
  CheckCircle2,
  ClipboardPaste,
  Cpu,
  Download,
  Eraser,
  Gift,
  Globe,
  HardDrive,
  Loader2,
  Mail,
  MessageSquareWarning,
  Printer,
  Radar,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  UserCheck,
} from 'lucide-react';
import {
  AiSettingsModal,
  type AiClientConfig,
} from '@/components/AiSettingsModal';
import { AnnotatedContent } from '@/components/AnnotatedContent';
import { ForensicsPanel } from '@/components/ForensicsPanel';
import { GuidancePanel } from '@/components/GuidancePanel';
import { PsychologyKillChainPanel } from '@/components/PsychologyKillChainPanel';
import {
  DimensionBreakdown,
  RiskGauge,
  TIER_THEME,
} from '@/components/RiskGauge';
import {
  ScanHistoryDrawer,
  type LocalStoreServerInfo,
  type ScanHistoryEntry,
} from '@/components/ScanHistoryDrawer';
import {
  clearIndexedDbScans,
  getAllScansFromIndexedDb,
  putScanInIndexedDb,
  updateScanLabelInIndexedDb,
} from '@/lib/client-local-db';
import {
  NEURAL_MODEL_ID,
  runBrowserNeuralClassification,
} from '@/lib/browser-transformer';
import { THREAT_PRESETS } from '@/lib/presets';
import type {
  ChannelType,
  ScamAnalysisResult,
  ThreatPreset,
  TransformerNeuralOutput,
} from '@/types/scam';

type ReportTab = 'explain' | 'forensics' | 'psychology' | 'prevent';

const CHANNELS: Array<{
  id: ChannelType;
  label: string;
  icon: typeof Sparkles;
}> = [
  { id: 'auto', label: 'Auto-Detect', icon: Sparkles },
  { id: 'message', label: 'SMS / Chat', icon: MessageSquareWarning },
  { id: 'website', label: 'Website / URL', icon: Globe },
  { id: 'email', label: 'Email & Headers', icon: Mail },
  { id: 'offer', label: 'Fake Offer / Job', icon: Gift },
  { id: 'social', label: 'Social Engineering', icon: UserCheck },
];

export function ScamShieldApp() {
  const [channel, setChannel] = useState<ChannelType>('auto');
  const [content, setContent] = useState<string>('');
  const [senderInfo, setSenderInfo] = useState<string>('');
  const [emailHeaders, setEmailHeaders] = useState<string>('');
  const [showEmailDrawer, setShowEmailDrawer] = useState<boolean>(false);
  const [enableLiveForensics, setEnableLiveForensics] = useState<boolean>(true);
  const [enableNeuralAi, setEnableNeuralAi] = useState<boolean>(false);

  const [loading, setLoading] = useState<boolean>(false);
  const [loadingStage, setLoadingStage] = useState<string>('');
  const [neuralProgress, setNeuralProgress] = useState<number | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<ScamAnalysisResult | null>(null);
  const [analyzedContent, setAnalyzedContent] = useState<string>('');
  const [activeTab, setActiveTab] = useState<ReportTab>('explain');

  const [aiModalOpen, setAiModalOpen] = useState<boolean>(false);
  const [aiConfig, setAiConfig] = useState<AiClientConfig>({
    provider: 'auto',
    apiKey: '',
    model: '',
  });
  const [serverEngines, setServerEngines] = useState<{
    mlClassifierModel?: string;
    mlDatasetSize?: number;
    mlHeldOutF1?: number;
    serverAdaptionConfigured: boolean;
    serverGeminiConfigured: boolean;
    serverOpenAiConfigured: boolean;
    serverGroqConfigured: boolean;
  }>({
    serverAdaptionConfigured: false,
    serverGeminiConfigured: false,
    serverOpenAiConfigured: false,
    serverGroqConfigured: false,
  });

  const [historyOpen, setHistoryOpen] = useState<boolean>(false);
  const [history, setHistory] = useState<ScanHistoryEntry[]>([]);
  const [serverStoreInfo, setServerStoreInfo] = useState<LocalStoreServerInfo>({});
  const [feedbackSavedNote, setFeedbackSavedNote] = useState<string | null>(null);

  useEffect(() => {
    let active = true;

    async function hydrateLocalStores() {
      const idbRows = await getAllScansFromIndexedDb();
      if (active) setHistory(idbRows);

      try {
        const storeRes = await fetch('/api/local-store');
        if (storeRes.ok) {
          const storeData = (await storeRes.json()) as {
            metadata?: LocalStoreServerInfo;
            scans?: ScanHistoryEntry[];
          };
          if (active && storeData.metadata) {
            setServerStoreInfo(storeData.metadata);
          }
          // Merge any scans persisted on local disk that aren't in IndexedDB yet
          if (active && Array.isArray(storeData.scans) && storeData.scans.length > 0) {
            const knownIds = new Set(idbRows.map((r) => r.id));
            let changed = false;
            for (const s of storeData.scans) {
              if (!knownIds.has(s.id)) {
                await putScanInIndexedDb(s);
                changed = true;
              }
            }
            if (changed) {
              const merged = await getAllScansFromIndexedDb();
              if (active) setHistory(merged);
            }
          }
        }
      } catch {
        // Ignore store fetch errors
      }
    }

    void hydrateLocalStores();

    fetch('/api/health')
      .then((res) => (res.ok ? res.json() : null))
      .then(
        (
          data: {
            engines?: {
              mlClassifierModel?: string;
              mlDatasetSize?: number;
              mlHeldOutF1?: number;
              serverAdaptionConfigured?: boolean;
              serverGeminiConfigured?: boolean;
              serverOpenAiConfigured?: boolean;
              serverGroqConfigured?: boolean;
            };
          } | null
        ) => {
          if (active && data?.engines) {
            setServerEngines({
              mlClassifierModel: data.engines.mlClassifierModel,
              mlDatasetSize: data.engines.mlDatasetSize,
              mlHeldOutF1: data.engines.mlHeldOutF1,
              serverAdaptionConfigured: Boolean(data.engines.serverAdaptionConfigured),
              serverGeminiConfigured: Boolean(data.engines.serverGeminiConfigured),
              serverOpenAiConfigured: Boolean(data.engines.serverOpenAiConfigured),
              serverGroqConfigured: Boolean(data.engines.serverGroqConfigured),
            });
          }
        }
      )
      .catch(() => {});

    return () => {
      active = false;
    };
  }, []);

  async function pushToHistory(entry: ScanHistoryEntry) {
    await putScanInIndexedDb(entry);
    const updated = await getAllScansFromIndexedDb();
    setHistory(updated);
    setServerStoreInfo((prev) => ({
      ...prev,
      scanCount: Math.max(prev.scanCount ?? 0, updated.length),
    }));
  }

  async function handleSaveLocalLabel(
    label: 'legitimate' | 'phishing' | 'fake_offer' | 'social_engineering' | 'fraudulent_url'
  ) {
    if (!result) return;
    const text = analyzedContent || content;
    await updateScanLabelInIndexedDb(result.id, label);
    const refreshed = await getAllScansFromIndexedDb();
    setHistory(refreshed);

    try {
      const res = await fetch('/api/local-store', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          action: 'save_feedback',
          id: result.id,
          label,
          text,
          predictedClass: result.mlClassification.predictedClass,
          riskScore: result.riskScore,
        }),
      });
      const data = (await res.json()) as { metadata?: LocalStoreServerInfo };
      if (data.metadata) setServerStoreInfo(data.metadata);
    } catch {
      // IndexedDB already saved locally
    }

    setFeedbackSavedNote(
      `Saved label "${label.replace(/_/g, ' ')}" locally for offline backup & ML retraining.`
    );
  }

  async function executeScan(overrides?: {
    content: string;
    channel: ChannelType;
    emailHeaders: string;
    senderInfo: string;
    forceNeural?: boolean;
  }) {
    const scanContent = (overrides?.content ?? content).trim();
    const scanHeaders = (overrides?.emailHeaders ?? emailHeaders).trim();
    const scanSender = (overrides?.senderInfo ?? senderInfo).trim();
    const scanChannel = overrides?.channel ?? channel;
    const runNeural = overrides?.forceNeural ?? enableNeuralAi;

    if (!scanContent && !scanHeaders) {
      setError('Paste a suspicious message, URL, offer, email, or social-engineering script first.');
      return;
    }

    setError(null);
    setFeedbackSavedNote(null);
    setLoading(true);
    setNeuralProgress(null);

    let transformerResult: TransformerNeuralOutput | undefined;
    if (runNeural) {
      setLoadingStage(`Running browser Transformer (${NEURAL_MODEL_ID}) via ONNX Runtime...`);
      transformerResult = await runBrowserNeuralClassification(
        [scanHeaders, scanContent].filter(Boolean).join('\n'),
        (evt) => {
          if (typeof evt.progress === 'number') {
            setNeuralProgress(Math.round(evt.progress));
            setLoadingStage(
              `Loading ONNX weights (${evt.file ?? NEURAL_MODEL_ID}): ${Math.round(evt.progress)}%`
            );
          }
        }
      );
      setNeuralProgress(null);
    }

    setLoadingStage('Connecting to ML & Live Forensics pipeline...');

    try {
      const res = await fetch('/api/analyze', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/x-ndjson',
        },
        body: JSON.stringify({
          content: scanContent,
          channel: scanChannel,
          emailHeaders: scanHeaders || undefined,
          senderInfo: scanSender || undefined,
          enableLiveForensics,
          transformerResult,
          aiConfig: {
            provider: aiConfig.provider,
            apiKey: aiConfig.apiKey || undefined,
            model: aiConfig.model || undefined,
          },
        }),
      });

      if (!res.ok || !res.body) {
        const errBody = (await res.json().catch(() => null)) as { error?: string } | null;
        setError(errBody?.error ?? 'Failed to analyze content.');
        return;
      }

      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      let buffer = '';
      let finalResult: ScamAnalysisResult | null = null;

      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        const lines = buffer.split('\n');
        buffer = lines.pop() ?? '';

        for (const line of lines) {
          const trimmed = line.trim();
          if (!trimmed) continue;
          const evt = JSON.parse(trimmed) as {
            type: 'stage' | 'result' | 'error';
            message?: string;
            result?: ScamAnalysisResult;
            error?: string;
          };
          if (evt.type === 'stage' && evt.message) {
            setLoadingStage(evt.message);
          } else if (evt.type === 'error') {
            setError(evt.error ?? 'Failed to analyze content.');
          } else if (evt.type === 'result' && evt.result) {
            finalResult = evt.result;
          }
        }
      }

      if (finalResult) {
        setResult(finalResult);
        setAnalyzedContent(scanContent);
        setActiveTab('explain');
        await pushToHistory({
          id: finalResult.id,
          content: scanContent,
          emailHeaders: scanHeaders || undefined,
          senderInfo: scanSender || undefined,
          result: finalResult,
          savedAt: new Date().toISOString(),
        });
      }
    } catch {
      setError('Unable to reach the analysis server. Please try again.');
    } finally {
      setLoading(false);
      setLoadingStage('');
      setNeuralProgress(null);
    }
  }

  function loadPreset(preset: ThreatPreset) {
    setChannel(preset.channel);
    setContent(preset.content);
    setSenderInfo(preset.senderInfo ?? '');
    setEmailHeaders(preset.emailHeaders ?? '');
    setShowEmailDrawer(Boolean(preset.emailHeaders));
    void executeScan({
      content: preset.content,
      channel: preset.channel,
      emailHeaders: preset.emailHeaders ?? '',
      senderInfo: preset.senderInfo ?? '',
    });
  }

  async function handlePaste() {
    try {
      const text = await navigator.clipboard.readText();
      if (text) {
        setContent(text);
        setError(null);
      }
    } catch {
      setError('Clipboard read blocked by browser — paste directly with Ctrl+V.');
    }
  }

  function handleClear() {
    setContent('');
    setSenderInfo('');
    setEmailHeaders('');
    setError(null);
    setResult(null);
    setAnalyzedContent('');
  }

  function handleExportJson() {
    if (!result) return;
    const blob = new Blob([JSON.stringify(result, null, 2)], {
      type: 'application/json',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `scam-shield-report-${result.id}.json`;
    a.click();
    URL.revokeObjectURL(url);
  }

  const hasAdaptionReady =
    serverEngines.serverAdaptionConfigured ||
    aiConfig.apiKey.trim().startsWith('pt_live_') ||
    aiConfig.provider === 'adaption';

  const hasCustomOrServerAi =
    Boolean(aiConfig.apiKey) ||
    serverEngines.serverAdaptionConfigured ||
    serverEngines.serverGeminiConfigured ||
    serverEngines.serverOpenAiConfigured ||
    serverEngines.serverGroqConfigured;

  const theme = result ? TIER_THEME[result.riskTier] : null;

  return (
    <div className="min-h-screen bg-[#060A13] bg-cyber-grid text-slate-100">
      <header className="no-print sticky top-0 z-30 border-b border-slate-800/80 bg-[#060A13]/90 backdrop-blur-md">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-3 px-4 py-3.5 sm:px-6">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-cyan-500/35 bg-cyan-500/15 shadow-lg shadow-cyan-500/10">
              <Shield className="h-5 w-5 text-cyan-300" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h1 className="text-base font-bold tracking-tight text-white sm:text-lg">
                  AI Scam Shield
                </h1>
                <span className="hidden rounded-full border border-cyan-500/30 bg-cyan-500/10 px-2 py-0.5 font-mono text-[10px] font-semibold text-cyan-300 sm:inline-block">
                  ML + NEURAL + LIVE FORENSICS
                </span>
              </div>
              <p className="text-xs text-slate-400">
                Detect, Explain & Prevent Digital Scams Across Messages, URLs, Offers, Emails & Social Engineering
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => setAiModalOpen(true)}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700/80 bg-slate-900/80 px-3 py-1.5 text-xs font-medium text-slate-200 transition-colors hover:border-cyan-500/40 hover:text-cyan-200 cursor-pointer"
            >
              <Cpu className="h-3.5 w-3.5 text-cyan-400" />
              <span>
                {hasAdaptionReady
                  ? 'Adaption Labs Ready'
                  : hasCustomOrServerAi
                    ? 'ML + Live LLM Ready'
                    : enableNeuralAi
                      ? 'ML + Browser Neural AI'
                      : 'Connect Adaption Labs'}
              </span>
            </button>

            <button
              type="button"
              onClick={() => setHistoryOpen(true)}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700/80 bg-slate-900/80 px-3 py-1.5 text-xs font-medium text-slate-200 transition-colors hover:border-cyan-500/40 cursor-pointer"
            >
              <HardDrive className="h-3.5 w-3.5 text-slate-400" />
              <span>Local Data</span>
              {history.length > 0 && (
                <span className="rounded-full bg-cyan-500/20 px-1.5 py-0.2 font-mono text-[10px] font-semibold text-cyan-300">
                  {history.length}
                </span>
              )}
            </button>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-7xl px-4 py-6 sm:px-6 lg:py-8">
        <div className="grid gap-6 lg:grid-cols-12 lg:items-start">
          {/* LEFT COLUMN */}
          <section className="no-print lg:col-span-5 space-y-4">
            <div className="rounded-2xl border border-slate-800/90 bg-[#0B1220]/95 p-5 shadow-xl space-y-4">
              <div className="flex items-center justify-between">
                <h2 className="text-sm font-semibold text-white">
                  1. Submit Suspicious Content
                </h2>
                <span className="font-mono text-[11px] text-slate-400">
                  Ctrl+Enter to scan
                </span>
              </div>

              <div className="flex flex-wrap gap-1.5">
                {CHANNELS.map((ch) => {
                  const Icon = ch.icon;
                  const active = channel === ch.id;
                  return (
                    <button
                      key={ch.id}
                      type="button"
                      onClick={() => {
                        setChannel(ch.id);
                        if (ch.id === 'email') setShowEmailDrawer(true);
                      }}
                      className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-xs font-medium transition-colors cursor-pointer ${
                        active
                          ? 'border-cyan-500/50 bg-cyan-500/15 text-cyan-200'
                          : 'border-slate-800 bg-[#070C17] text-slate-400 hover:border-slate-700 hover:text-slate-200'
                      }`}
                    >
                      <Icon className="h-3.5 w-3.5" />
                      <span>{ch.label}</span>
                    </button>
                  );
                })}
              </div>

              <div className="space-y-1.5">
                <div className="flex items-center justify-between">
                  <label
                    htmlFor="scam-input"
                    className="text-xs font-medium text-slate-300"
                  >
                    Message, Website URL, Fake Offer, Email Body, or Call Script
                  </label>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={handlePaste}
                      className="inline-flex items-center gap-1 text-[11px] text-cyan-300 hover:text-cyan-200 cursor-pointer"
                    >
                      <ClipboardPaste className="h-3 w-3" />
                      <span>Paste</span>
                    </button>
                    {content && (
                      <button
                        type="button"
                        onClick={handleClear}
                        className="inline-flex items-center gap-1 text-[11px] text-slate-400 hover:text-rose-300 cursor-pointer"
                      >
                        <Eraser className="h-3 w-3" />
                        <span>Clear</span>
                      </button>
                    )}
                  </div>
                </div>

                <textarea
                  id="scam-input"
                  rows={7}
                  value={content}
                  onChange={(e) => setContent(e.target.value)}
                  onKeyDown={(e) => {
                    if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') {
                      e.preventDefault();
                      void executeScan();
                    }
                  }}
                  placeholder="Paste any suspicious SMS, WhatsApp chat, URL (https://...), job/prize offer, email text, or social-engineering conversation..."
                  className="w-full rounded-xl border border-slate-700/80 bg-[#070C17] p-3.5 font-mono text-xs leading-relaxed text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
                />
              </div>

              <div>
                <label
                  htmlFor="sender-info"
                  className="block text-xs font-medium text-slate-300"
                >
                  Optional Sender Number / Handle / Domain
                </label>
                <input
                  id="sender-info"
                  type="text"
                  value={senderInfo}
                  onChange={(e) => setSenderInfo(e.target.value)}
                  placeholder="e.g., +91-98712-40319 or alerts@paypa1-support.xyz"
                  className="mt-1.5 w-full rounded-lg border border-slate-700/80 bg-[#070C17] px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
                />
              </div>

              <div className="rounded-xl border border-slate-800 bg-[#070C17]">
                <button
                  type="button"
                  onClick={() => setShowEmailDrawer((v) => !v)}
                  className="flex w-full items-center justify-between px-3.5 py-2.5 text-xs font-medium text-slate-300 hover:text-white cursor-pointer"
                >
                  <span className="flex items-center gap-2">
                    <Mail className="h-3.5 w-3.5 text-cyan-400" />
                    <span>Email Headers (SPF / DKIM / Reply-To Forensics)</span>
                  </span>
                  <span className="font-mono text-[11px] text-slate-400">
                    {showEmailDrawer ? 'Hide' : emailHeaders ? 'Populated' : 'Optional'}
                  </span>
                </button>
                {showEmailDrawer && (
                  <div className="border-t border-slate-800 p-3">
                    <textarea
                      rows={4}
                      value={emailHeaders}
                      onChange={(e) => setEmailHeaders(e.target.value)}
                      placeholder={`From: "PayPal Security" <alerts@billing-verify.xyz>\nReply-To: claim99@gmail.com\nAuthentication-Results: spf=fail; dkim=none; dmarc=fail`}
                      className="w-full rounded-lg border border-slate-700/80 bg-[#060A13] p-2.5 font-mono text-[11px] text-slate-200 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
                    />
                  </div>
                )}
              </div>

              <div className="space-y-2 pt-1">
                <label className="flex items-center gap-2 text-xs text-slate-300 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={enableLiveForensics}
                    onChange={(e) => setEnableLiveForensics(e.target.checked)}
                    className="h-4 w-4 rounded border-slate-600 bg-slate-900 accent-cyan-400"
                  />
                  <span>Live DNS, TLS Cert, RDAP & HTML Inspection</span>
                </label>

                <label className="flex items-center gap-2 text-xs text-slate-300 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={enableNeuralAi}
                    onChange={(e) => setEnableNeuralAi(e.target.checked)}
                    className="h-4 w-4 rounded border-slate-600 bg-slate-900 accent-cyan-400"
                  />
                  <span>In-Browser MobileBERT Neural Transformer (ONNX ~25MB first load)</span>
                </label>

                <button
                  type="button"
                  onClick={() => void executeScan()}
                  disabled={loading}
                  className="mt-2 inline-flex w-full items-center justify-center gap-2 rounded-xl bg-cyan-400 px-5 py-2.5 text-xs font-bold text-slate-950 shadow-lg shadow-cyan-500/20 transition-all hover:bg-cyan-300 disabled:opacity-60 cursor-pointer"
                >
                  {loading ? (
                    <>
                      <Loader2 className="h-4 w-4 animate-spin" />
                      <span>Analyzing...</span>
                    </>
                  ) : (
                    <>
                      <Radar className="h-4 w-4" />
                      <span>Detect & Explain Scam</span>
                    </>
                  )}
                </button>
              </div>

              {loading && loadingStage && (
                <div className="space-y-1.5 rounded-lg border border-cyan-500/30 bg-cyan-500/10 px-3 py-2 text-xs text-cyan-200">
                  <div className="flex items-center gap-2">
                    <Activity className="h-3.5 w-3.5 shrink-0 animate-pulse text-cyan-300" />
                    <span className="truncate">{loadingStage}</span>
                  </div>
                  {neuralProgress !== null && (
                    <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
                      <div
                        className="h-full bg-cyan-400 transition-all"
                        style={{ width: `${neuralProgress}%` }}
                      />
                    </div>
                  )}
                </div>
              )}

              {error && (
                <div className="flex items-center gap-2 rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">
                  <AlertTriangle className="h-4 w-4 shrink-0 text-rose-400" />
                  <span>{error}</span>
                </div>
              )}
            </div>

            <div className="rounded-2xl border border-slate-800/90 bg-[#0B1220]/95 p-5 space-y-3">
              <div className="flex items-center justify-between">
                <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                  Sample Threat Inputs (Run Live Scan)
                </h2>
              </div>
              <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-1">
                {THREAT_PRESETS.map((preset) => (
                  <button
                    key={preset.id}
                    type="button"
                    onClick={() => loadPreset(preset)}
                    className="group flex items-start justify-between gap-3 rounded-xl border border-slate-800 bg-[#070C17] p-3 text-left transition-all hover:border-cyan-500/45 hover:bg-slate-900/70 cursor-pointer"
                  >
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-xs font-semibold text-white group-hover:text-cyan-200">
                          {preset.label}
                        </span>
                        <span
                          className={`rounded-full px-2 py-0.5 font-mono text-[10px] font-semibold ${
                            preset.expectedTier === 'safe'
                              ? 'bg-emerald-500/15 text-emerald-300'
                              : preset.expectedTier === 'high'
                                ? 'bg-orange-500/15 text-orange-300'
                                : 'bg-rose-500/15 text-rose-300'
                          }`}
                        >
                          {preset.badge}
                        </span>
                      </div>
                      <p className="mt-1 text-[11px] leading-snug text-slate-400">
                        {preset.description}
                      </p>
                    </div>
                  </button>
                ))}
              </div>
            </div>
          </section>

          {/* RIGHT COLUMN */}
          <section className="lg:col-span-7">
            {!result ? (
              <div className="rounded-2xl border border-slate-800/90 bg-[#0B1220]/95 p-6 sm:p-8 space-y-6 shadow-xl">
                <div className="flex items-start gap-4">
                  <div className="flex h-12 w-12 shrink-0 items-center justify-center rounded-2xl border border-cyan-500/30 bg-cyan-500/10">
                    <ShieldCheck className="h-6 w-6 text-cyan-300" />
                  </div>
                  <div>
                    <h2 className="text-lg font-bold text-white">
                      Real Multi-Layer Scam Intelligence
                    </h2>
                    <p className="mt-1 text-sm leading-relaxed text-slate-400">
                      Every scan executes real machine-learning inference (TF-IDF Logistic Regression + optional in-browser MobileBERT Transformer) alongside live DNS, TLS certificate, RDAP, and HTML inspection.
                    </p>
                  </div>
                </div>

                <div className="grid gap-3 sm:grid-cols-2">
                  {[
                    {
                      title: '1. Trained ML & Neural NLP',
                      desc: 'Real TF-IDF Logistic Regression model with per-token attribution plus optional in-browser MobileBERT-MNLI Transformer inference.',
                      icon: Cpu,
                    },
                    {
                      title: '2. Live Network & TLS Forensics',
                      desc: 'Performs real DNS (A/MX/SPF/DMARC), X.509 SSL cert age/issuer checks, RDAP registration lookups, and HTML form probes.',
                      icon: Globe,
                    },
                    {
                      title: '3. Interactive Red-Flag Highlighter',
                      desc: 'Highlights exact deceptive phrases inline and maps psychological pressure levers (Urgency, Authority, Secrecy, Greed).',
                      icon: Brain,
                    },
                    {
                      title: '4. Actionable Safety Playbooks',
                      desc: 'Provides tailored checklists, emergency recovery steps if you already clicked/paid, copyable safe replies, and reporting portals.',
                      icon: ShieldAlert,
                    },
                  ].map((card, i) => {
                    const CardIcon = card.icon;
                    return (
                      <div
                        key={i}
                        className="rounded-xl border border-slate-800 bg-[#070C17] p-4 space-y-1.5"
                      >
                        <div className="flex items-center gap-2 text-xs font-semibold text-cyan-300">
                          <CardIcon className="h-4 w-4" />
                          <span>{card.title}</span>
                        </div>
                        <p className="text-xs leading-relaxed text-slate-400">
                          {card.desc}
                        </p>
                      </div>
                    );
                  })}
                </div>
              </div>
            ) : (
              <div className="space-y-5">
                <div
                  className={`rounded-2xl border bg-[#0B1220] p-5 shadow-xl ${theme?.border} ${theme?.glow}`}
                >
                  <div className="flex flex-col gap-5 sm:flex-row sm:items-center">
                    <RiskGauge score={result.riskScore} tier={result.riskTier} />

                    <div className="min-w-0 flex-1 space-y-2">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex flex-wrap items-center gap-2">
                          <span
                            className={`rounded-full border px-2.5 py-0.5 font-mono text-[11px] font-bold ${theme?.bg} ${theme?.border} ${theme?.text}`}
                          >
                            {theme?.label}
                          </span>
                          <span className="rounded-full bg-slate-800 px-2.5 py-0.5 text-[11px] font-medium text-slate-200">
                            {result.primaryCategory}
                          </span>
                        </div>

                        <div className="no-print flex items-center gap-1.5">
                          <button
                            type="button"
                            onClick={handleExportJson}
                            className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1 text-[11px] text-slate-300 hover:border-cyan-500/40 hover:text-cyan-200 cursor-pointer"
                            title="Export forensic report as JSON"
                          >
                            <Download className="h-3 w-3" />
                            <span>JSON</span>
                          </button>
                          <button
                            type="button"
                            onClick={() => window.print()}
                            className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1 text-[11px] text-slate-300 hover:border-cyan-500/40 hover:text-cyan-200 cursor-pointer"
                            title="Print or Save PDF"
                          >
                            <Printer className="h-3 w-3" />
                            <span>Print</span>
                          </button>
                        </div>
                      </div>

                      <p className="text-sm font-medium leading-relaxed text-white">
                        {result.executiveSummary}
                      </p>

                      <div className="flex flex-wrap items-center gap-x-4 gap-y-1 font-mono text-[11px] text-slate-400">
                        <span>Channel: {result.effectiveChannel.toUpperCase()}</span>
                        <span>ML Scam Prob: {result.mlClassification.scamProbability}%</span>
                        <span>Signals: {result.redFlags.length}</span>
                        <span>Latency: {result.processingMs}ms</span>
                      </div>
                    </div>
                  </div>

                  {result.llmNote && (
                    <div className="mt-4 flex flex-wrap items-center justify-between gap-2 border-t border-slate-800/80 pt-3 text-[11px] text-slate-400">
                      <span>
                        <strong className="text-cyan-300">{result.engineLabel}:</strong>{' '}
                        {result.llmNote}
                      </span>
                    </div>
                  )}

                  {/* Save Human Feedback to Local Machine Store */}
                  <div className="no-print mt-3 flex flex-wrap items-center justify-between gap-2 border-t border-slate-800/70 pt-3 text-[11px]">
                    <span className="text-slate-400">
                      {feedbackSavedNote ?? 'Saved locally to machine store — verify label:'}
                    </span>
                    <div className="flex flex-wrap gap-1.5">
                      <button
                        type="button"
                        onClick={() =>
                          void handleSaveLocalLabel(
                            result.riskTier === 'safe'
                              ? 'phishing'
                              : ((result.mlClassification.predictedClass === 'legitimate'
                                  ? 'phishing'
                                  : result.mlClassification.predictedClass) as
                                  | 'phishing'
                                  | 'fake_offer'
                                  | 'social_engineering'
                                  | 'fraudulent_url')
                          )
                        }
                        className="rounded-md border border-rose-500/35 bg-rose-500/10 px-2.5 py-1 font-medium text-rose-200 hover:bg-rose-500/20 cursor-pointer"
                      >
                        Confirm Scam
                      </button>
                      <button
                        type="button"
                        onClick={() => void handleSaveLocalLabel('legitimate')}
                        className="rounded-md border border-emerald-500/35 bg-emerald-500/10 px-2.5 py-1 font-medium text-emerald-200 hover:bg-emerald-500/20 cursor-pointer"
                      >
                        Mark Legitimate
                      </button>
                    </div>
                  </div>
                </div>

                <div className="no-print flex flex-wrap gap-1.5 rounded-xl border border-slate-800 bg-[#0B1220] p-1.5">
                  {(
                    [
                      { id: 'explain', label: 'Explain & Highlight' },
                      {
                        id: 'forensics',
                        label: `URL & Email Forensics (${result.urls.length + (result.emailForensics.present ? 1 : 0)})`,
                      },
                      { id: 'psychology', label: 'Psychology & Kill Chain' },
                      { id: 'prevent', label: 'Prevent & Safe Actions' },
                    ] as Array<{ id: ReportTab; label: string }>
                  ).map((tab) => (
                    <button
                      key={tab.id}
                      type="button"
                      onClick={() => setActiveTab(tab.id)}
                      className={`flex-1 rounded-lg px-3 py-2 text-xs font-semibold transition-colors whitespace-nowrap cursor-pointer ${
                        activeTab === tab.id
                          ? 'bg-cyan-500/20 text-cyan-200 border border-cyan-500/35'
                          : 'text-slate-400 hover:bg-slate-800/70 hover:text-slate-200'
                      }`}
                    >
                      {tab.label}
                    </button>
                  ))}
                </div>

                <div className="rounded-2xl border border-slate-800/90 bg-[#0B1220] p-5 shadow-xl">
                  {activeTab === 'explain' && (
                    <div className="space-y-6">
                      <div className="flex flex-col justify-between gap-3 rounded-xl border border-cyan-500/25 bg-cyan-500/10 p-4 sm:flex-row sm:items-center">
                        <div className="space-y-0.5">
                          <div className="text-xs font-bold uppercase tracking-wider text-cyan-300">
                            Recommended Decision
                          </div>
                          <p className="text-xs leading-relaxed text-slate-100">
                            {result.guidance.recommendedAction}
                          </p>
                        </div>
                        <button
                          type="button"
                          onClick={() => setActiveTab('prevent')}
                          className="shrink-0 rounded-lg bg-cyan-400 px-3.5 py-2 text-xs font-bold text-slate-950 hover:bg-cyan-300 cursor-pointer"
                        >
                          Open Safety Playbook →
                        </button>
                      </div>

                      <AnnotatedContent
                        content={analyzedContent || content}
                        highlights={result.highlights}
                      />

                      {/* Real ML + Neural Model Attribution Panel */}
                      <div className="rounded-xl border border-slate-800 bg-[#070C17] p-4 space-y-4">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-cyan-300">
                            <Cpu className="h-4 w-4" />
                            <span>Trained Machine Learning Classifier Telemetry</span>
                          </div>
                          <span className="font-mono text-[11px] text-slate-400">
                            {result.mlClassification.latencyMs}ms • F1{' '}
                            {(result.mlClassification.heldOutBinaryF1 * 100).toFixed(1)}%
                          </span>
                        </div>

                        <div className="grid gap-3 sm:grid-cols-2">
                          <div className="space-y-1.5 rounded-lg bg-slate-900/70 p-3 text-xs">
                            <div className="text-[11px] font-semibold text-slate-300">
                              Class Probability Distribution
                            </div>
                            {Object.entries(result.mlClassification.classProbabilities).map(
                              ([cls, prob]) => (
                                <div key={cls} className="space-y-0.5">
                                  <div className="flex justify-between font-mono text-[11px]">
                                    <span className="text-slate-300">
                                      {cls.replace(/_/g, ' ')}
                                    </span>
                                    <span className="text-slate-200">{prob}%</span>
                                  </div>
                                  <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
                                    <div
                                      className={`h-full rounded-full ${
                                        cls === 'legitimate' ? 'bg-emerald-500' : 'bg-cyan-400'
                                      }`}
                                      style={{ width: `${Math.max(prob, 2)}%` }}
                                    />
                                  </div>
                                </div>
                              )
                            )}
                          </div>

                          <div className="space-y-2 rounded-lg bg-slate-900/70 p-3 text-xs">
                            <div className="text-[11px] font-semibold text-slate-300">
                              Top Learned Feature Attributions
                            </div>
                            {result.mlClassification.topScamFeatures.length > 0 ? (
                              <div className="flex flex-wrap gap-1.5">
                                {result.mlClassification.topScamFeatures.map((f, i) => (
                                  <span
                                    key={i}
                                    className="rounded border border-rose-500/30 bg-rose-500/10 px-2 py-0.5 font-mono text-[10px] text-rose-200"
                                  >
                                    {f.feature} (+{f.contribution})
                                  </span>
                                ))}
                              </div>
                            ) : (
                              <p className="text-[11px] text-slate-500">
                                No strong scam-weighted tokens activated.
                              </p>
                            )}
                            {result.mlClassification.topSafeFeatures.length > 0 && (
                              <div className="flex flex-wrap gap-1.5 pt-1">
                                {result.mlClassification.topSafeFeatures.map((f, i) => (
                                  <span
                                    key={i}
                                    className="rounded border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 font-mono text-[10px] text-emerald-200"
                                  >
                                    {f.feature} (-{f.contribution})
                                  </span>
                                ))}
                              </div>
                            )}
                          </div>
                        </div>

                        {/* Browser Transformer Neural Result or 1-Click Runner */}
                        <div className="border-t border-slate-800/80 pt-3">
                          {result.transformerClassification?.executed ? (
                            <div className="space-y-2 text-xs">
                              <div className="flex flex-wrap items-center justify-between gap-2">
                                <span className="font-semibold text-cyan-300">
                                  In-Browser Neural Transformer ({result.transformerClassification.modelId})
                                </span>
                                <span className="font-mono text-[11px] text-slate-400">
                                  {result.transformerClassification.latencyMs}ms • Scam intent{' '}
                                  {result.transformerClassification.scamProbability}%
                                </span>
                              </div>
                              <div className="grid gap-2 sm:grid-cols-2">
                                {result.transformerClassification.labelScores?.map((ls, i) => (
                                  <div
                                    key={i}
                                    className="flex items-center justify-between rounded bg-slate-900 px-2.5 py-1.5 font-mono text-[11px]"
                                  >
                                    <span className="truncate pr-2 text-slate-300">{ls.label}</span>
                                    <span className="font-semibold text-cyan-300">{ls.score}%</span>
                                  </div>
                                ))}
                              </div>
                            </div>
                          ) : (
                            <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                              <span className="text-slate-400">
                                {result.transformerClassification?.note ??
                                  'Browser MobileBERT Neural Transformer is off for fast scanning.'}
                              </span>
                              <button
                                type="button"
                                onClick={() => {
                                  setEnableNeuralAi(true);
                                  void executeScan({
                                    content: analyzedContent || content,
                                    channel,
                                    emailHeaders,
                                    senderInfo,
                                    forceNeural: true,
                                  });
                                }}
                                disabled={loading}
                                className="rounded-lg border border-cyan-500/40 bg-cyan-500/15 px-3 py-1.5 text-[11px] font-semibold text-cyan-200 hover:bg-cyan-500/25 cursor-pointer"
                              >
                                Run Neural Transformer Check
                              </button>
                            </div>
                          )}
                        </div>
                      </div>

                      <div className="rounded-xl border border-slate-800 bg-[#070C17] p-4 space-y-3">
                        <div className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                          5-Axis Threat Assessment
                        </div>
                        <DimensionBreakdown dimensions={result.dimensions} />
                      </div>

                      <div className="space-y-3">
                        <div className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                          Detailed Forensic Findings ({result.redFlags.length})
                        </div>

                        {result.redFlags.length > 0 ? (
                          <div className="space-y-2.5">
                            {result.redFlags.map((flag) => (
                              <div
                                key={flag.id}
                                className="rounded-xl border border-slate-800 bg-[#070C17] p-3.5 space-y-1.5"
                              >
                                <div className="flex flex-wrap items-center justify-between gap-2">
                                  <span className="text-xs font-semibold text-white">
                                    {flag.title}
                                  </span>
                                  <span
                                    className={`rounded-full px-2 py-0.5 font-mono text-[10px] font-semibold uppercase ${
                                      flag.severity === 'critical'
                                        ? 'bg-rose-500/20 text-rose-300'
                                        : flag.severity === 'high'
                                          ? 'bg-orange-500/20 text-orange-300'
                                          : flag.severity === 'medium'
                                            ? 'bg-amber-500/20 text-amber-300'
                                            : 'bg-sky-500/20 text-sky-300'
                                    }`}
                                  >
                                    {flag.severity}
                                  </span>
                                </div>
                                <p className="text-xs leading-relaxed text-slate-300">
                                  {flag.explanation}
                                </p>
                                {flag.evidence && (
                                  <div className="rounded bg-slate-900/90 px-2.5 py-1.5 font-mono text-[11px] text-amber-200 break-all">
                                    Evidence: {flag.evidence}
                                  </div>
                                )}
                              </div>
                            ))}
                          </div>
                        ) : (
                          <div className="flex items-center gap-2 rounded-xl border border-emerald-500/25 bg-emerald-500/10 p-3.5 text-xs text-emerald-200">
                            <CheckCircle2 className="h-4 w-4 text-emerald-400" />
                            <span>
                              No suspicious indicators found across urgency, lookalike domains, credential harvesting, or header spoofing.
                            </span>
                          </div>
                        )}

                        {result.mitigatingSignals.length > 0 && (
                          <div className="space-y-2 pt-2">
                            <div className="text-xs font-semibold uppercase tracking-wider text-emerald-300">
                              Trust & Safety Signals Verified
                            </div>
                            {result.mitigatingSignals.map((sig, idx) => (
                              <div
                                key={idx}
                                className="flex items-start gap-2.5 rounded-xl border border-emerald-500/25 bg-emerald-500/5 p-3 text-xs text-emerald-200"
                              >
                                <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
                                <div>
                                  <div className="font-semibold">{sig.title}</div>
                                  <div className="text-emerald-200/80">{sig.detail}</div>
                                </div>
                              </div>
                            ))}
                          </div>
                        )}
                      </div>
                    </div>
                  )}

                  {activeTab === 'forensics' && (
                    <ForensicsPanel
                      urls={result.urls}
                      emailForensics={result.emailForensics}
                    />
                  )}

                  {activeTab === 'psychology' && (
                    <PsychologyKillChainPanel
                      tactics={result.psychologicalTactics}
                      killChain={result.killChain}
                    />
                  )}

                  {activeTab === 'prevent' && (
                    <GuidancePanel
                      guidance={result.guidance}
                      riskTier={result.riskTier}
                    />
                  )}
                </div>
              </div>
            )}
          </section>
        </div>
      </main>

      <AiSettingsModal
        open={aiModalOpen}
        onClose={() => setAiModalOpen(false)}
        config={aiConfig}
        onChange={setAiConfig}
        enableNeuralAi={enableNeuralAi}
        onToggleNeuralAi={setEnableNeuralAi}
        serverEngines={serverEngines}
      />

      <ScanHistoryDrawer
        open={historyOpen}
        onClose={() => setHistoryOpen(false)}
        entries={history}
        serverStoreInfo={serverStoreInfo}
        onSelect={(entry) => {
          setContent(entry.content);
          setEmailHeaders(entry.emailHeaders ?? '');
          setSenderInfo(entry.senderInfo ?? '');
          setShowEmailDrawer(Boolean(entry.emailHeaders));
          setResult(entry.result);
          setAnalyzedContent(entry.content);
          setFeedbackSavedNote(null);
          setActiveTab('explain');
        }}
        onImportEntries={async (imported) => {
          for (const entry of imported) {
            if (entry?.id && entry?.result && entry?.content) {
              await putScanInIndexedDb({
                ...entry,
                savedAt: entry.savedAt ?? new Date().toISOString(),
              });
            }
          }
          const refreshed = await getAllScansFromIndexedDb();
          setHistory(refreshed);
        }}
        onClear={() => {
          void (async () => {
            await clearIndexedDbScans();
            setHistory([]);
            try {
              await fetch('/api/local-store', { method: 'DELETE' });
              setServerStoreInfo((prev) => ({
                ...prev,
                scanCount: 0,
                feedbackCount: 0,
              }));
            } catch {
              // Ignore
            }
          })();
        }}
      />
    </div>
  );
}
