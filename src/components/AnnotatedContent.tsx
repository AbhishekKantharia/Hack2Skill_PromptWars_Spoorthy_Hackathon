'use client';

import { useState } from 'react';
import { AlertTriangle, CheckCircle2, Info, Sparkles } from 'lucide-react';
import type { HighlightedSpan, Severity } from '@/types/scam';

const SEVERITY_CHIP_STYLE: Record<Severity, string> = {
  critical:
    'bg-rose-500/20 text-rose-200 border-b-2 border-rose-400 hover:bg-rose-500/35',
  high:
    'bg-orange-500/20 text-orange-200 border-b-2 border-orange-400 hover:bg-orange-500/35',
  medium:
    'bg-amber-500/20 text-amber-200 border-b-2 border-amber-400 hover:bg-amber-500/35',
  low: 'bg-sky-500/20 text-sky-200 border-b-2 border-sky-400 hover:bg-sky-500/35',
};

const BADGE_STYLE: Record<Severity, string> = {
  critical: 'bg-rose-500/15 text-rose-300 border-rose-500/40',
  high: 'bg-orange-500/15 text-orange-300 border-orange-500/40',
  medium: 'bg-amber-500/15 text-amber-300 border-amber-500/40',
  low: 'bg-sky-500/15 text-sky-300 border-sky-500/40',
};

export function AnnotatedContent({
  content,
  highlights,
}: {
  content: string;
  highlights: HighlightedSpan[];
}) {
  const [selectedId, setSelectedId] = useState<string | null>(
    highlights[0]?.id ?? null
  );

  const activeHighlight =
    highlights.find((h) => h.id === selectedId) ?? highlights[0] ?? null;

  // Build non-overlapping ordered segments from content + highlights
  const ordered = [...highlights]
    .filter((h) => h.target === 'content' && h.start >= 0 && h.end <= content.length && h.end > h.start)
    .sort((a, b) => a.start - b.start);

  const segments: Array<{ text: string; span?: HighlightedSpan }> = [];
  let cursor = 0;

  for (const span of ordered) {
    if (span.start < cursor) continue;
    if (span.start > cursor) {
      segments.push({ text: content.slice(cursor, span.start) });
    }
    segments.push({ text: content.slice(span.start, span.end), span });
    cursor = span.end;
  }
  if (cursor < content.length) {
    segments.push({ text: content.slice(cursor) });
  }

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2 text-xs font-medium text-slate-300">
          <Sparkles className="h-3.5 w-3.5 text-cyan-400" />
          <span>Interactive Forensic Highlighter</span>
          <span className="rounded-full bg-slate-800 px-2 py-0.5 font-mono text-[11px] text-slate-300">
            {ordered.length} trigger{ordered.length === 1 ? '' : 's'}
          </span>
        </div>
        <div className="flex items-center gap-3 text-[11px] text-slate-400">
          <span className="flex items-center gap-1">
            <span className="h-2 w-2 rounded-full bg-rose-400" /> Critical
          </span>
          <span className="flex items-center gap-1">
            <span className="h-2 w-2 rounded-full bg-orange-400" /> High
          </span>
          <span className="flex items-center gap-1">
            <span className="h-2 w-2 rounded-full bg-amber-400" /> Medium
          </span>
        </div>
      </div>

      <div className="rounded-xl border border-slate-800 bg-[#070C17] p-4 font-mono text-xs leading-relaxed text-slate-200 whitespace-pre-wrap break-words">
        {segments.map((seg, idx) =>
          seg.span ? (
            <button
              key={seg.span.id}
              type="button"
              onClick={() => setSelectedId(seg.span!.id)}
              className={`mx-0.5 inline rounded px-1 py-0.5 text-left transition-colors cursor-pointer ${
                SEVERITY_CHIP_STYLE[seg.span.severity]
              } ${
                activeHighlight?.id === seg.span.id
                  ? 'ring-2 ring-cyan-400/70'
                  : ''
              }`}
              title={`${seg.span.title}: ${seg.span.explanation}`}
            >
              {seg.text}
            </button>
          ) : (
            <span key={`plain-${idx}`}>{seg.text}</span>
          )
        )}
      </div>

      {activeHighlight ? (
        <div className="rounded-xl border border-slate-800/90 bg-slate-900/70 p-3.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <AlertTriangle className="h-4 w-4 text-amber-400" />
              <span className="text-xs font-semibold text-white">
                {activeHighlight.title}
              </span>
            </div>
            <div className="flex items-center gap-2">
              <span
                className={`rounded-full border px-2 py-0.5 text-[10px] font-semibold uppercase ${
                  BADGE_STYLE[activeHighlight.severity]
                }`}
              >
                {activeHighlight.severity}
              </span>
              <span className="rounded-full bg-slate-800 px-2 py-0.5 text-[10px] text-slate-300">
                {activeHighlight.category}
              </span>
            </div>
          </div>
          <p className="mt-2 text-xs leading-relaxed text-slate-300">
            <span className="font-mono text-cyan-300">
              &ldquo;{activeHighlight.text}&rdquo;
            </span>{' '}
            — {activeHighlight.explanation}
          </p>
        </div>
      ) : (
        <div className="flex items-center gap-2 rounded-xl border border-emerald-500/20 bg-emerald-500/5 px-3.5 py-2.5 text-xs text-emerald-300">
          <CheckCircle2 className="h-4 w-4 shrink-0" />
          <span>
            No suspicious phrases or deceptive links were flagged inside the submitted text.
          </span>
        </div>
      )}

      {ordered.length > 1 && (
        <div className="flex items-center gap-1.5 text-[11px] text-slate-400">
          <Info className="h-3.5 w-3.5 text-slate-500" />
          <span>Click any highlighted phrase above to inspect its exact risk rationale.</span>
        </div>
      )}
    </div>
  );
}
