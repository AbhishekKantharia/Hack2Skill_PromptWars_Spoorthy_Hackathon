'use client';

import { useEffect, useState, useSyncExternalStore } from 'react';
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
  History,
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
  type ScanHistoryEntry,
} from '@/components/ScanHistoryDrawer';
import { THREAT_PRESETS } from '@/lib/presets';
import type {
  ChannelType,
  ScamAnalysisResult,
  ThreatPreset,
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

const HISTORY_STORAGE_KEY = 'ai-scam-shield-history-v1';
const HISTORY_EVENT = 'ai-scam-shield-history-change';
const EMPTY_HISTORY: ScanHistoryEntry[] = [];

let cachedHistoryRaw: string | null = null;
let cachedHistoryParsed: ScanHistoryEntry[] = EMPTY_HISTORY;

function getHistorySnapshot(): ScanHistoryEntry[] {
  if (typeof window === 'undefined') return EMPTY_HISTORY;
  try {
    const raw = window.localStorage.getItem(HISTORY_STORAGE_KEY);
    if (!raw) {
      cachedHistoryRaw = null;
      cachedHistoryParsed = EMPTY_HISTORY;
      return EMPTY_HISTORY;
    }
    if (raw === cachedHistoryRaw) {
      return cachedHistoryParsed;
    }
    const parsed = JSON.parse(raw) as ScanHistoryEntry[];
    cachedHistoryRaw = raw;
    cachedHistoryParsed = Array.isArray(parsed) ? parsed : EMPTY_HISTORY;
    return cachedHistoryParsed;
  } catch {
    return EMPTY_HISTORY;
  }
}

function getHistoryServerSnapshot(): ScanHistoryEntry[] {
  return EMPTY_HISTORY;
}

function subscribeHistory(onStoreChange: () => void): () => void {
  if (typeof window === 'undefined') return () => {};
  const handler = () => onStoreChange();
  window.addEventListener('storage', handler);
  window.addEventListener(HISTORY_EVENT, handler);
  return () => {
    window.removeEventListener('storage', handler);
    window.removeEventListener(HISTORY_EVENT, handler);
  };
}

function writeHistoryStorage(next: ScanHistoryEntry[]) {
  try {
    const raw = JSON.stringify(next);
    window.localStorage.setItem(HISTORY_STORAGE_KEY, raw);
    cachedHistoryRaw = raw;
    cachedHistoryParsed = next;
    window.dispatchEvent(new Event(HISTORY_EVENT));
  } catch {
    // Ignore storage quota issues
  }
}

export function ScamShieldApp() {
  const [channel, setChannel] = useState<ChannelType>('auto');
  const [content, setContent] = useState<string>('');
  const [senderInfo, setSenderInfo] = useState<string>('');
  const [emailHeaders, setEmailHeaders] = useState<string>('');
  const [showEmailDrawer, setShowEmailDrawer] = useState<boolean>(false);
  const [enableLiveForensics, setEnableLiveForensics] = useState<boolean>(true);

  const [loading, setLoading] = useState<boolean>(false);
  const [loadingStage, setLoadingStage] = useState<string>('');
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
  const [serverEngines, setServerEngines] = useState({
    serverGeminiConfigured: false,
    serverOpenAiConfigured: false,
    serverGroqConfigured: false,
  });

  const [historyOpen, setHistoryOpen] = useState<boolean>(false);
  const history = useSyncExternalStore(
    subscribeHistory,
    getHistorySnapshot,
    getHistoryServerSnapshot
  );

  useEffect(() => {
    fetch('/api/health')
      .then((res) => (res.ok ? res.json() : null))
      .then(
        (
          data: {
            engines?: {
              serverGeminiConfigured?: boolean;
              serverOpenAiConfigured?: boolean;
              serverGroqConfigured?: boolean;
            };
          } | null
        ) => {
          if (data?.engines) {
            setServerEngines({
              serverGeminiConfigured: Boolean(data.engines.serverGeminiConfigured),
              serverOpenAiConfigured: Boolean(data.engines.serverOpenAiConfigured),
              serverGroqConfigured: Boolean(data.engines.serverGroqConfigured),
            });
          }
        }
      )
      .catch(() => {});
  }, []);

  function pushToHistory(entry: ScanHistoryEntry) {
    const current = getHistorySnapshot();
    const next = [
      entry,
      ...current.filter((item) => item.content !== entry.content),
    ].slice(0, 12);
    writeHistoryStorage(next);
  }

  async function executeScan(overrides?: {
    content: string;
    channel: ChannelType;
    emailHeaders: string;
    senderInfo: string;
  }) {
    const scanContent = (overrides?.content ?? content).trim();
    const scanHeaders = (overrides?.emailHeaders ?? emailHeaders).trim();
    const scanSender = (overrides?.senderInfo ?? senderInfo).trim();
    const scanChannel = overrides?.channel ?? channel;

    if (!scanContent && !scanHeaders) {
      setError('Paste a suspicious message, URL, offer, email, or social-engineering script first.');
      return;
    }

    setError(null);
    setLoading(true);
    setLoadingStage('Running semantic NLP & brand lookalike analysis...');

    const stageTimer = setTimeout(() => {
      setLoadingStage(
        enableLiveForensics
          ? 'Probing live DNS, RDAP domain age, and redirect chains...'
          : 'Synthesizing explainable threat report...'
      );
    }, 350);

    try {
      const res = await fetch('/api/analyze', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          content: scanContent,
          channel: scanChannel,
          emailHeaders: scanHeaders || undefined,
          senderInfo: scanSender || undefined,
          enableLiveForensics,
          aiConfig: {
            provider: aiConfig.provider,
            apiKey: aiConfig.apiKey || undefined,
            model: aiConfig.model || undefined,
          },
        }),
      });

      const data = (await res.json()) as {
        result?: ScamAnalysisResult;
        error?: string;
      };

      if (!res.ok || !data.result) {
        setError(data.error ?? 'Failed to analyze content.');
      } else {
        setResult(data.result);
        setAnalyzedContent(scanContent);
        setActiveTab('explain');
        pushToHistory({
          id: data.result.id,
          content: scanContent,
          emailHeaders: scanHeaders || undefined,
          senderInfo: scanSender || undefined,
          result: data.result,
        });
      }
    } catch {
      setError('Unable to reach the analysis server. Please try again.');
    } finally {
      clearTimeout(stageTimer);
      setLoading(false);
      setLoadingStage('');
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

  const hasCustomOrServerAi =
    Boolean(aiConfig.apiKey) ||
    serverEngines.serverGeminiConfigured ||
    serverEngines.serverOpenAiConfigured ||
    serverEngines.serverGroqConfigured;

  const theme = result ? TIER_THEME[result.riskTier] : null;

  return (
    <div className="min-h-screen bg-[#060A13] bg-cyber-grid text-slate-100">
      {/* Top Bar */}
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
                  HYBRID FORENSICS AI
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
                {hasCustomOrServerAi ? 'Hybrid AI + LLM Ready' : 'Zero-Key AI Mode'}
              </span>
            </button>

            <button
              type="button"
              onClick={() => setHistoryOpen(true)}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700/80 bg-slate-900/80 px-3 py-1.5 text-xs font-medium text-slate-200 transition-colors hover:border-cyan-500/40 cursor-pointer"
            >
              <History className="h-3.5 w-3.5 text-slate-400" />
              <span>History</span>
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
        {/* Main Two-Column Asymmetric Workbench */}
        <div className="grid gap-6 lg:grid-cols-12 lg:items-start">
          {/* LEFT COLUMN: Threat Input Console */}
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

              {/* Channel Selector */}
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

              {/* Content Textarea */}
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

              {/* Optional Sender Context */}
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

              {/* Collapsible Email Headers */}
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

              {/* Live Forensics Toggle & Submit */}
              <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
                <label className="flex items-center gap-2 text-xs text-slate-300 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={enableLiveForensics}
                    onChange={(e) => setEnableLiveForensics(e.target.checked)}
                    className="h-4 w-4 rounded border-slate-600 bg-slate-900 accent-cyan-400"
                  />
                  <span>Live DNS, RDAP & Redirect Trace</span>
                </label>

                <button
                  type="button"
                  onClick={() => void executeScan()}
                  disabled={loading}
                  className="inline-flex flex-1 items-center justify-center gap-2 rounded-xl bg-cyan-400 px-5 py-2.5 text-xs font-bold text-slate-950 shadow-lg shadow-cyan-500/20 transition-all hover:bg-cyan-300 disabled:opacity-60 sm:flex-none cursor-pointer"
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
                <div className="flex items-center gap-2 rounded-lg border border-cyan-500/30 bg-cyan-500/10 px-3 py-2 text-xs text-cyan-200">
                  <Activity className="h-3.5 w-3.5 animate-pulse text-cyan-300" />
                  <span>{loadingStage}</span>
                </div>
              )}

              {error && (
                <div className="flex items-center gap-2 rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">
                  <AlertTriangle className="h-4 w-4 shrink-0 text-rose-400" />
                  <span>{error}</span>
                </div>
              )}
            </div>

            {/* Instant Threat Presets */}
            <div className="rounded-2xl border border-slate-800/90 bg-[#0B1220]/95 p-5 space-y-3">
              <div className="flex items-center justify-between">
                <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                  Try Realistic Threat Scenarios (1-Click Scan)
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

          {/* RIGHT COLUMN: Explainable Analysis & Action Guidance */}
          <section className="lg:col-span-7">
            {!result ? (
              <div className="rounded-2xl border border-slate-800/90 bg-[#0B1220]/95 p-6 sm:p-8 space-y-6 shadow-xl">
                <div className="flex items-start gap-4">
                  <div className="flex h-12 w-12 shrink-0 items-center justify-center rounded-2xl border border-cyan-500/30 bg-cyan-500/10">
                    <ShieldCheck className="h-6 w-6 text-cyan-300" />
                  </div>
                  <div>
                    <h2 className="text-lg font-bold text-white">
                      Explainable Multi-Vector Scam Inspection
                    </h2>
                    <p className="mt-1 text-sm leading-relaxed text-slate-400">
                      Paste any suspicious SMS, website link, job/prize offer, email, or social-engineering message on the left—or click any 1-click scenario to watch the engine dissect it.
                    </p>
                  </div>
                </div>

                <div className="grid gap-3 sm:grid-cols-2">
                  {[
                    {
                      title: '1. Detect Multi-Channel Scams',
                      desc: 'Scores credential phishing, lookalike domains, task/advance-fee scams, BEC, and digital-arrest coercion across 5 risk axes.',
                      icon: Radar,
                    },
                    {
                      title: '2. Live URL & Email Forensics',
                      desc: 'Catches homoglyphs (micros0ft, paypa1), abused TLDs, URL shortener redirects, newly registered RDAP domains, and SPF/DMARC spoofs.',
                      icon: Globe,
                    },
                    {
                      title: '3. Interactive Red-Flag Highlighter',
                      desc: 'Highlights the exact deceptive phrases inline and maps psychological pressure levers (Urgency, Authority, Secrecy, Greed).',
                      icon: Brain,
                    },
                    {
                      title: '4. Actionable Safety Playbooks',
                      desc: 'Provides immediate checklists, emergency recovery steps if you already clicked/paid, copyable safe replies, and reporting links.',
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
                {/* Executive Verdict Banner */}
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
                        <span>Confidence: {result.confidence}%</span>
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
                </div>

                {/* Report Tabs */}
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

                {/* Tab Content */}
                <div className="rounded-2xl border border-slate-800/90 bg-[#0B1220] p-5 shadow-xl">
                  {activeTab === 'explain' && (
                    <div className="space-y-6">
                      {/* Quick Action Callout */}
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

                      {/* Annotated Highlights */}
                      <AnnotatedContent
                        content={analyzedContent || content}
                        highlights={result.highlights}
                      />

                      {/* 5-Axis Risk Dimensions */}
                      <div className="rounded-xl border border-slate-800 bg-[#070C17] p-4 space-y-3">
                        <div className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                          5-Axis Threat Assessment
                        </div>
                        <DimensionBreakdown dimensions={result.dimensions} />
                      </div>

                      {/* Detailed Red Flags & Mitigating Signals */}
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
        serverEngines={serverEngines}
      />

      <ScanHistoryDrawer
        open={historyOpen}
        onClose={() => setHistoryOpen(false)}
        entries={history}
        onSelect={(entry) => {
          setContent(entry.content);
          setEmailHeaders(entry.emailHeaders ?? '');
          setSenderInfo(entry.senderInfo ?? '');
          setShowEmailDrawer(Boolean(entry.emailHeaders));
          setResult(entry.result);
          setAnalyzedContent(entry.content);
          setActiveTab('explain');
        }}
        onClear={() => {
          try {
            window.localStorage.removeItem(HISTORY_STORAGE_KEY);
            cachedHistoryRaw = null;
            cachedHistoryParsed = EMPTY_HISTORY;
            window.dispatchEvent(new Event(HISTORY_EVENT));
          } catch {
            // Ignore
          }
        }}
      />
    </div>
  );
}
