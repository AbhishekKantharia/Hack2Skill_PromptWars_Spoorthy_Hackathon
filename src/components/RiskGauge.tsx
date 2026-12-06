'use client';

import type { DimensionScores, RiskTier } from '@/types/scam';

export const TIER_THEME: Record<
  RiskTier,
  {
    label: string;
    stroke: string;
    text: string;
    bg: string;
    border: string;
    glow: string;
  }
> = {
  safe: {
    label: 'LOW RISK / SAFE',
    stroke: '#10b981',
    text: 'text-emerald-400',
    bg: 'bg-emerald-500/10',
    border: 'border-emerald-500/30',
    glow: 'shadow-emerald-500/10',
  },
  caution: {
    label: 'CAUTION / SUSPICIOUS',
    stroke: '#f59e0b',
    text: 'text-amber-400',
    bg: 'bg-amber-500/10',
    border: 'border-amber-500/30',
    glow: 'shadow-amber-500/10',
  },
  high: {
    label: 'HIGH RISK SCAM',
    stroke: '#f97316',
    text: 'text-orange-400',
    bg: 'bg-orange-500/10',
    border: 'border-orange-500/30',
    glow: 'shadow-orange-500/10',
  },
  critical: {
    label: 'CRITICAL SCAM ALERT',
    stroke: '#ef4444',
    text: 'text-rose-400',
    bg: 'bg-rose-500/15',
    border: 'border-rose-500/40',
    glow: 'shadow-rose-500/15',
  },
};

export function RiskGauge({
  score,
  tier,
}: {
  score: number;
  tier: RiskTier;
}) {
  const theme = TIER_THEME[tier];
  const radius = 44;
  const circumference = 2 * Math.PI * radius;
  const clamped = Math.max(0, Math.min(100, score));
  const offset = circumference - (clamped / 100) * circumference;

  return (
    <div className="relative flex h-28 w-28 shrink-0 items-center justify-center">
      <svg className="h-28 w-28 -rotate-90" viewBox="0 0 108 108">
        <circle
          cx="54"
          cy="54"
          r={radius}
          fill="none"
          stroke="rgba(148, 163, 184, 0.14)"
          strokeWidth="9"
        />
        <circle
          cx="54"
          cy="54"
          r={radius}
          fill="none"
          stroke={theme.stroke}
          strokeWidth="9"
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={offset}
          className="transition-all duration-700 ease-out"
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center text-center">
        <span className={`font-mono text-2xl font-bold tabular-nums ${theme.text}`}>
          {clamped}
        </span>
        <span className="text-[10px] font-medium uppercase tracking-wider text-slate-400">
          / 100 Risk
        </span>
      </div>
    </div>
  );
}

const DIMENSION_META: Array<{
  key: keyof DimensionScores;
  label: string;
  hint: string;
}> = [
  {
    key: 'financialAndCredentialTrap',
    label: 'Credential / Payment Trap',
    hint: 'OTP, CVV, UPI fee, gift card, or remote-access asks',
  },
  {
    key: 'deceptionAndImpersonation',
    label: 'Brand & Sender Deception',
    hint: 'Lookalike domains, typosquatting, email header spoofs',
  },
  {
    key: 'technicalAndLinkRisk',
    label: 'URL & Technical Risk',
    hint: 'Abused TLDs, redirects, IP hosts, missing SPF/DMARC',
  },
  {
    key: 'urgencyAndCoercion',
    label: 'Urgency & Fear Coercion',
    hint: 'Countdowns, account blocks, arrest/penalty threats',
  },
  {
    key: 'socialEngineeringPressure',
    label: 'Social Engineering Leverage',
    hint: 'Authority, secrecy, isolation, off-platform redirects',
  },
];

function barColor(val: number): string {
  if (val >= 70) return 'bg-rose-500';
  if (val >= 45) return 'bg-orange-500';
  if (val >= 22) return 'bg-amber-400';
  return 'bg-emerald-500';
}

export function DimensionBreakdown({
  dimensions,
}: {
  dimensions: DimensionScores;
}) {
  return (
    <div className="space-y-3">
      {DIMENSION_META.map((item) => {
        const value = Math.max(0, Math.min(100, dimensions[item.key] ?? 0));
        return (
          <div key={item.key} className="space-y-1">
            <div className="flex items-center justify-between text-xs">
              <div>
                <span className="font-medium text-slate-200">{item.label}</span>
                <span className="ml-2 hidden text-slate-400 sm:inline">
                  — {item.hint}
                </span>
              </div>
              <span className="font-mono font-semibold tabular-nums text-slate-300">
                {value}%
              </span>
            </div>
            <div className="h-2 w-full overflow-hidden rounded-full bg-slate-800/90">
              <div
                className={`h-full rounded-full transition-all duration-500 ${barColor(value)}`}
                style={{ width: `${Math.max(value, 3)}%` }}
              />
            </div>
          </div>
        );
      })}
    </div>
  );
}
