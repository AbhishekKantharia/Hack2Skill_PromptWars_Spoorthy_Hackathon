'use client';

import { Clock, Trash2, X } from 'lucide-react';
import { TIER_THEME } from '@/components/RiskGauge';
import type { ScamAnalysisResult } from '@/types/scam';

export interface ScanHistoryEntry {
  id: string;
  content: string;
  emailHeaders?: string;
  senderInfo?: string;
  result: ScamAnalysisResult;
}

export function ScanHistoryDrawer({
  open,
  onClose,
  entries,
  onSelect,
  onClear,
}: {
  open: boolean;
  onClose: () => void;
  entries: ScanHistoryEntry[];
  onSelect: (entry: ScanHistoryEntry) => void;
  onClear: () => void;
}) {
  if (!open) return null;

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/65 backdrop-blur-xs">
      <div className="flex h-full w-full max-w-md flex-col border-l border-slate-800 bg-[#0B1220] shadow-2xl">
        <div className="flex items-center justify-between border-b border-slate-800 px-5 py-4">
          <div className="flex items-center gap-2">
            <Clock className="h-4 w-4 text-cyan-400" />
            <h2 className="text-sm font-semibold text-white">
              Recent Threat Scans ({entries.length})
            </h2>
          </div>
          <div className="flex items-center gap-2">
            {entries.length > 0 && (
              <button
                type="button"
                onClick={onClear}
                className="inline-flex items-center gap-1 rounded-lg px-2 py-1 text-xs text-slate-400 hover:bg-slate-800 hover:text-rose-300 cursor-pointer"
              >
                <Trash2 className="h-3.5 w-3.5" />
                <span>Clear</span>
              </button>
            )}
            <button
              type="button"
              onClick={onClose}
              className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-white cursor-pointer"
              aria-label="Close history"
            >
              <X className="h-4 w-4" />
            </button>
          </div>
        </div>

        <div className="flex-1 overflow-y-auto p-4 space-y-2.5">
          {entries.length === 0 ? (
            <div className="rounded-xl border border-dashed border-slate-800 p-6 text-center text-xs text-slate-400">
              Your analyzed messages, links, and emails will appear here for quick comparison during this session.
            </div>
          ) : (
            entries.map((entry) => {
              const theme = TIER_THEME[entry.result.riskTier];
              return (
                <button
                  key={entry.id}
                  type="button"
                  onClick={() => {
                    onSelect(entry);
                    onClose();
                  }}
                  className="w-full rounded-xl border border-slate-800 bg-[#070C17] p-3.5 text-left transition-colors hover:border-cyan-500/40 cursor-pointer"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span
                      className={`rounded-full border px-2 py-0.5 font-mono text-[10px] font-semibold ${theme.bg} ${theme.border} ${theme.text}`}
                    >
                      {entry.result.riskScore}/100 • {entry.result.riskTier.toUpperCase()}
                    </span>
                    <span className="font-mono text-[10px] uppercase text-slate-500">
                      {entry.result.effectiveChannel}
                    </span>
                  </div>
                  <div className="mt-2 text-xs font-semibold text-white">
                    {entry.result.primaryCategory}
                  </div>
                  <p className="mt-1 line-clamp-2 text-[11px] text-slate-400">
                    {entry.content}
                  </p>
                </button>
              );
            })
          )}
        </div>
      </div>
    </div>
  );
}
