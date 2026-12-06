'use client';

import { useState } from 'react';
import {
  Check,
  CheckSquare,
  Copy,
  ExternalLink,
  LifeBuoy,
  MessageSquareQuote,
  ShieldCheck,
  Square,
  Siren,
} from 'lucide-react';
import type { ActionGuidance, RiskTier } from '@/types/scam';

export function GuidancePanel({
  guidance,
  riskTier,
}: {
  guidance: ActionGuidance;
  riskTier: RiskTier;
}) {
  const [checkedItems, setCheckedItems] = useState<Record<number, boolean>>({});
  const [copiedIdx, setCopiedIdx] = useState<number | null>(null);

  function toggleItem(idx: number) {
    setCheckedItems((prev) => ({ ...prev, [idx]: !prev[idx] }));
  }

  async function copyTemplate(idx: number, text: string) {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedIdx(idx);
      setTimeout(() => setCopiedIdx(null), 1800);
    } catch {
      // Ignore clipboard permission denials cleanly
    }
  }

  return (
    <div className="space-y-5">
      {/* Verdict Headline Callout */}
      <div
        className={`rounded-xl border p-4 ${
          riskTier === 'safe'
            ? 'border-emerald-500/30 bg-emerald-500/10'
            : riskTier === 'caution'
              ? 'border-amber-500/35 bg-amber-500/10'
              : 'border-rose-500/40 bg-rose-500/10'
        }`}
      >
        <div className="flex items-start gap-3">
          <ShieldCheck
            className={`mt-0.5 h-5 w-5 shrink-0 ${
              riskTier === 'safe'
                ? 'text-emerald-400'
                : riskTier === 'caution'
                  ? 'text-amber-400'
                  : 'text-rose-400'
            }`}
          />
          <div>
            <h3 className="text-sm font-semibold text-white">
              {guidance.verdictHeadline}
            </h3>
            <p className="mt-1 text-xs leading-relaxed text-slate-200">
              {guidance.recommendedAction}
            </p>
          </div>
        </div>
      </div>

      {/* Interactive Safety Checklist */}
      <div className="rounded-xl border border-slate-800 bg-[#070C17] p-4 space-y-3">
        <div className="text-xs font-semibold uppercase tracking-wider text-slate-300">
          Immediate Safety Checklist (Click to Track)
        </div>
        <div className="space-y-2">
          {guidance.immediateChecklist.map((step, idx) => {
            const done = Boolean(checkedItems[idx]);
            return (
              <button
                key={idx}
                type="button"
                onClick={() => toggleItem(idx)}
                className={`flex w-full items-start gap-2.5 rounded-lg border px-3 py-2.5 text-left text-xs transition-colors cursor-pointer ${
                  done
                    ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-200 line-through'
                    : 'border-slate-800 bg-slate-900/60 text-slate-200 hover:border-slate-700'
                }`}
              >
                {done ? (
                  <CheckSquare className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
                ) : (
                  <Square className="mt-0.5 h-4 w-4 shrink-0 text-slate-500" />
                )}
                <span>{step}</span>
              </button>
            );
          })}
        </div>
      </div>

      {/* Already Interacted / Emergency Playbook */}
      <div className="rounded-xl border border-orange-500/30 bg-orange-500/5 p-4 space-y-2.5">
        <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-orange-300">
          <Siren className="h-4 w-4" />
          <span>If You Already Clicked, Replied, or Shared Details</span>
        </div>
        <ul className="space-y-2 text-xs text-slate-200">
          {guidance.ifAlreadyInteracted.map((item, idx) => (
            <li key={idx} className="flex items-start gap-2">
              <span className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-orange-400" />
              <span className="leading-relaxed">{item}</span>
            </li>
          ))}
        </ul>
      </div>

      {/* Independent Verification Steps */}
      <div className="rounded-xl border border-slate-800 bg-[#070C17] p-4 space-y-2.5">
        <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-cyan-300">
          <LifeBuoy className="h-4 w-4" />
          <span>How to Verify Safely Without Engaging</span>
        </div>
        <ul className="space-y-2 text-xs text-slate-300">
          {guidance.verificationSteps.map((step, idx) => (
            <li key={idx} className="flex items-start gap-2">
              <span className="mt-0.5 font-mono text-[11px] font-bold text-cyan-400">
                0{idx + 1}.
              </span>
              <span className="leading-relaxed">{step}</span>
            </li>
          ))}
        </ul>
      </div>

      {/* Copyable Safe Reply Scripts */}
      <div className="space-y-2.5">
        <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-300">
          <MessageSquareQuote className="h-4 w-4 text-cyan-400" />
          <span>Safe Response & Deflection Scripts</span>
        </div>
        <div className="space-y-2.5">
          {guidance.safeReplyTemplates.map((tpl, idx) => (
            <div
              key={idx}
              className="rounded-xl border border-slate-800 bg-[#070C17] p-3.5 space-y-2"
            >
              <div className="flex items-center justify-between gap-2">
                <div>
                  <div className="text-xs font-semibold text-white">{tpl.label}</div>
                  <div className="text-[11px] text-slate-400">{tpl.audience}</div>
                </div>
                <button
                  type="button"
                  onClick={() => copyTemplate(idx, tpl.message)}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800/80 px-2.5 py-1 text-[11px] font-medium text-slate-200 hover:border-cyan-500/40 hover:text-cyan-300 cursor-pointer"
                >
                  {copiedIdx === idx ? (
                    <>
                      <Check className="h-3.5 w-3.5 text-emerald-400" />
                      <span className="text-emerald-300">Copied</span>
                    </>
                  ) : (
                    <>
                      <Copy className="h-3.5 w-3.5" />
                      <span>Copy</span>
                    </>
                  )}
                </button>
              </div>
              <p className="rounded-lg bg-slate-900/70 p-2.5 text-xs italic leading-relaxed text-slate-300">
                &ldquo;{tpl.message}&rdquo;
              </p>
            </div>
          ))}
        </div>
      </div>

      {/* Official Reporting Channels */}
      <div className="rounded-xl border border-slate-800 bg-[#070C17] p-4 space-y-2.5">
        <div className="text-xs font-semibold uppercase tracking-wider text-slate-300">
          Official Fraud & Cybercrime Reporting Portals
        </div>
        <div className="grid gap-2 sm:grid-cols-2">
          {guidance.officialReportingChannels.map((ch, idx) => (
            <div
              key={idx}
              className="flex flex-col justify-between rounded-lg border border-slate-800/90 bg-slate-900/50 p-3"
            >
              <div>
                <div className="text-[10px] font-semibold uppercase tracking-wider text-cyan-400">
                  {ch.region}
                </div>
                <div className="mt-0.5 text-xs font-semibold text-white">
                  {ch.name}
                </div>
                <p className="mt-1 text-[11px] text-slate-400">{ch.action}</p>
              </div>
              {ch.url && (
                <a
                  href={ch.url}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="mt-2 inline-flex items-center gap-1 text-[11px] font-medium text-cyan-300 hover:text-cyan-200"
                >
                  <span>Open Portal</span>
                  <ExternalLink className="h-3 w-3" />
                </a>
              )}
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
