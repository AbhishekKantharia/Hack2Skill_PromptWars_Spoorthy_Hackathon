'use client';

import { Brain, GitBranch, ShieldCheck } from 'lucide-react';
import type { KillChainStep, PsychologicalTactic } from '@/types/scam';

export function PsychologyKillChainPanel({
  tactics,
  killChain,
}: {
  tactics: PsychologicalTactic[];
  killChain: KillChainStep[];
}) {
  return (
    <div className="space-y-6">
      {/* Psychological Manipulation Tactics */}
      <div className="space-y-3">
        <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-300">
          <Brain className="h-4 w-4 text-cyan-400" />
          <span>Psychological Manipulation Vectors</span>
        </div>

        {tactics.length > 0 ? (
          <div className="grid gap-3 sm:grid-cols-2">
            {tactics.map((tactic, idx) => (
              <div
                key={idx}
                className="rounded-xl border border-slate-800 bg-[#070C17] p-3.5 space-y-2"
              >
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <div className="text-xs font-semibold text-white">
                      {tactic.name}
                    </div>
                    <div className="text-[11px] text-cyan-300">
                      Lever: {tactic.cialdiniPrinciple}
                    </div>
                  </div>
                  <span
                    className={`rounded-full px-2 py-0.5 text-[10px] font-semibold uppercase ${
                      tactic.severity === 'critical'
                        ? 'bg-rose-500/20 text-rose-300'
                        : tactic.severity === 'high'
                          ? 'bg-orange-500/20 text-orange-300'
                          : 'bg-amber-500/20 text-amber-300'
                    }`}
                  >
                    {tactic.severity}
                  </span>
                </div>
                <p className="text-xs leading-relaxed text-slate-300">
                  {tactic.description}
                </p>
                {tactic.matchedPhrases.length > 0 && (
                  <div className="flex flex-wrap gap-1.5 pt-1">
                    {tactic.matchedPhrases.map((phrase, pIdx) => (
                      <span
                        key={pIdx}
                        className="rounded bg-slate-800/90 px-2 py-0.5 font-mono text-[10px] text-amber-200"
                      >
                        &ldquo;{phrase}&rdquo;
                      </span>
                    ))}
                  </div>
                )}
              </div>
            ))}
          </div>
        ) : (
          <div className="flex items-center gap-2 rounded-xl border border-emerald-500/20 bg-emerald-500/5 p-3.5 text-xs text-emerald-300">
            <ShieldCheck className="h-4 w-4 shrink-0" />
            <span>
              No coercive psychological pressure, artificial scarcity, or isolation triggers were detected.
            </span>
          </div>
        )}
      </div>

      {/* Attack Kill Chain */}
      <div className="space-y-3">
        <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-300">
          <GitBranch className="h-4 w-4 text-cyan-400" />
          <span>Attack Kill-Chain Trajectory</span>
        </div>
        <div className="space-y-2.5">
          {killChain.map((step) => (
            <div
              key={step.stepNumber}
              className="flex gap-3 rounded-xl border border-slate-800 bg-[#070C17] p-3.5"
            >
              <div className="flex h-7 w-7 shrink-0 items-center justify-center rounded-full border border-cyan-500/35 bg-cyan-500/15 font-mono text-xs font-bold text-cyan-300">
                {step.stepNumber}
              </div>
              <div className="space-y-1">
                <div className="text-xs font-semibold text-white">
                  {step.stage}
                </div>
                <p className="text-xs text-slate-300">
                  <span className="font-medium text-slate-400">Tactic:</span>{' '}
                  {step.attackerGoal}
                </p>
                <p className="text-xs text-rose-300/90">
                  <span className="font-medium text-rose-400">Impact if complied:</span>{' '}
                  {step.ifVictimComplies}
                </p>
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
