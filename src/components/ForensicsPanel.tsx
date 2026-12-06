'use client';

import { useState } from 'react';
import {
  AlertOctagon,
  ArrowRight,
  FileCode2,
  Globe,
  Loader2,
  Lock,
  MailWarning,
  Search,
  Server,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { TIER_THEME } from '@/components/RiskGauge';
import type { EmailHeaderForensics, UrlForensicReport } from '@/types/scam';

function AuthBadge({
  label,
  status,
}: {
  label: string;
  status: string;
}) {
  const normalized = status.toLowerCase();
  const color =
    normalized === 'pass' || normalized === 'strict_fail' || normalized === 'reject'
      ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
      : normalized === 'fail'
        ? 'border-rose-500/40 bg-rose-500/15 text-rose-300'
        : normalized === 'softfail' || normalized === 'soft_fail' || normalized === 'quarantine'
          ? 'border-amber-500/35 bg-amber-500/10 text-amber-300'
          : 'border-slate-700 bg-slate-800/70 text-slate-400';

  return (
    <span className={`inline-flex items-center gap-1 rounded-md border px-2 py-0.5 font-mono text-[11px] ${color}`}>
      <span className="text-slate-400">{label}:</span>
      <span className="font-semibold uppercase">{status}</span>
    </span>
  );
}

function UrlCard({ report }: { report: UrlForensicReport }) {
  const theme = TIER_THEME[report.verdict];
  return (
    <div className="rounded-xl border border-slate-800 bg-[#070C17] p-4 space-y-3">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-2">
            <Globe className={`h-4 w-4 shrink-0 ${theme.text}`} />
            <span className="truncate font-mono text-xs font-semibold text-white">
              {report.hostname}
            </span>
          </div>
          <p className="mt-1 break-all font-mono text-[11px] text-slate-400">
            {report.rawUrl}
          </p>
        </div>
        <div className="flex items-center gap-2">
          <span
            className={`rounded-full border px-2.5 py-0.5 font-mono text-[11px] font-semibold ${theme.bg} ${theme.border} ${theme.text}`}
          >
            {report.riskScore}/100 • {report.verdict.toUpperCase()}
          </span>
        </div>
      </div>

      {report.brandMatch && (
        <div className="rounded-lg border border-rose-500/35 bg-rose-500/10 p-3 text-xs text-rose-200">
          <div className="flex items-center gap-2 font-semibold text-rose-300">
            <ShieldAlert className="h-4 w-4 shrink-0" />
            <span>
              Impersonates {report.brandMatch.impersonatedBrand} (
              {report.brandMatch.technique.replace(/_/g, ' ')})
            </span>
          </div>
          <p className="mt-1 text-rose-200/90">{report.brandMatch.explanation}</p>
          <p className="mt-1.5 font-mono text-[11px] text-emerald-300">
            Official domain(s): {report.brandMatch.officialDomains.join(', ')}
          </p>
        </div>
      )}

      {report.flags.length > 0 && (
        <ul className="space-y-1.5 text-xs text-slate-300">
          {report.flags.map((flag, i) => (
            <li key={i} className="flex items-start gap-2">
              <span className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-cyan-400" />
              <span>{flag}</span>
            </li>
          ))}
        </ul>
      )}

      {report.liveChecked && (
        <div className="grid gap-2 border-t border-slate-800/80 pt-3 sm:grid-cols-2">
          <div className="rounded-lg bg-slate-900/70 p-2.5 text-[11px]">
            <div className="mb-1 flex items-center gap-1.5 font-semibold text-slate-300">
              <Server className="h-3.5 w-3.5 text-cyan-400" />
              <span>Live DNS & Policy</span>
            </div>
            {report.dns?.resolved ? (
              <div className="space-y-1 font-mono text-slate-400">
                <div>
                  A: {report.dns.aRecords.length > 0 ? report.dns.aRecords.join(', ') : 'none'}
                </div>
                <div className="flex flex-wrap gap-1.5 pt-1">
                  <AuthBadge label="SPF" status={report.dns.spfPolicy ?? 'missing'} />
                  <AuthBadge label="DMARC" status={report.dns.dmarcPolicy ?? 'missing'} />
                </div>
              </div>
            ) : report.dns?.nxdomain ? (
              <p className="text-amber-300">NXDOMAIN: domain is unregistered, expired, or taken down</p>
            ) : (
              <p className="text-slate-400">Live DNS lookup timed out or unavailable from current host</p>
            )}
          </div>

          <div className="rounded-lg bg-slate-900/70 p-2.5 text-[11px]">
            <div className="mb-1 font-semibold text-slate-300">
              RDAP Domain Registration
            </div>
            {report.rdap?.lookedUp ? (
              <div className="space-y-1 font-mono text-slate-400">
                <div>
                  Created:{' '}
                  <span className={report.rdap.isNewlyRegistered ? 'text-rose-300 font-semibold' : 'text-slate-200'}>
                    {report.rdap.createdDate ?? 'unknown'}
                    {report.rdap.domainAgeDays !== undefined
                      ? ` (${report.rdap.domainAgeDays}d old)`
                      : ''}
                  </span>
                </div>
                {report.rdap.registrar && (
                  <div className="truncate">Registrar: {report.rdap.registrar}</div>
                )}
              </div>
            ) : (
              <p className="text-slate-500">
                RDAP unavailable ({report.rdap?.error ?? 'registry rate limit'})
              </p>
            )}
          </div>

          <div className="rounded-lg bg-slate-900/70 p-2.5 text-[11px]">
            <div className="mb-1 flex items-center gap-1.5 font-semibold text-slate-300">
              <Lock className="h-3.5 w-3.5 text-cyan-400" />
              <span>X.509 SSL/TLS Certificate</span>
            </div>
            {report.tls?.inspected ? (
              <div className="space-y-1 font-mono text-slate-400">
                <div className={report.tls.authorized ? 'text-emerald-300' : 'text-rose-300 font-semibold'}>
                  Trust: {report.tls.authorized ? 'Valid CA Chain' : `Invalid (${report.tls.authorizationError ?? 'untrusted'})`}
                </div>
                <div className="truncate">Issuer: {report.tls.issuer}</div>
                <div>
                  Valid: {report.tls.validFrom} → {report.tls.validTo}
                  {report.tls.certAgeDays !== undefined ? ` (${report.tls.certAgeDays}d old)` : ''}
                </div>
              </div>
            ) : (
              <p className="text-slate-500">{report.tls?.error ?? 'TLS not inspected'}</p>
            )}
          </div>

          <div className="rounded-lg bg-slate-900/70 p-2.5 text-[11px]">
            <div className="mb-1 flex items-center gap-1.5 font-semibold text-slate-300">
              <FileCode2 className="h-3.5 w-3.5 text-cyan-400" />
              <span>Live Webpage HTML Probe</span>
            </div>
            {report.pageHtml?.fetched ? (
              <div className="space-y-1 font-mono text-slate-400">
                <div>HTTP Status: {report.pageHtml.statusCode}</div>
                {report.pageHtml.title && (
                  <div className="truncate text-slate-200">Title: {report.pageHtml.title}</div>
                )}
                <div className="flex flex-wrap gap-1.5 pt-0.5">
                  {report.pageHtml.hasPasswordInput && (
                    <span className="rounded bg-amber-500/20 px-1.5 py-0.5 text-amber-200">
                      Password Input
                    </span>
                  )}
                  {report.pageHtml.hasSensitiveField && (
                    <span className="rounded bg-rose-500/20 px-1.5 py-0.5 text-rose-200">
                      OTP/CVV/Seed Input
                    </span>
                  )}
                  {!report.pageHtml.hasPasswordInput && !report.pageHtml.hasSensitiveField && (
                    <span className="text-slate-500">No credential inputs detected</span>
                  )}
                </div>
              </div>
            ) : (
              <p className="text-slate-500">{report.pageHtml?.error ?? 'HTML unavailable'}</p>
            )}
          </div>
        </div>
      )}

      {report.redirectChain && report.redirectChain.length > 1 && (
        <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 p-2.5 text-[11px]">
          <div className="mb-1 font-semibold text-amber-300">
            Redirect Chain ({report.redirectChain.length} hops)
          </div>
          <div className="flex flex-wrap items-center gap-1.5 font-mono text-slate-300">
            {report.redirectChain.map((hop, idx) => (
              <span key={idx} className="inline-flex items-center gap-1">
                <span className="rounded bg-slate-900 px-1.5 py-0.5">
                  [{hop.status}] {hop.url}
                </span>
                {idx < report.redirectChain!.length - 1 && (
                  <ArrowRight className="h-3 w-3 text-amber-400" />
                )}
              </span>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

export function ForensicsPanel({
  urls,
  emailForensics,
}: {
  urls: UrlForensicReport[];
  emailForensics: EmailHeaderForensics;
}) {
  const [probeInput, setProbeInput] = useState('');
  const [probing, setProbing] = useState(false);
  const [probeError, setProbeError] = useState<string | null>(null);
  const [probeResult, setProbeResult] = useState<UrlForensicReport | null>(null);

  async function handleQuickProbe(e: React.FormEvent) {
    e.preventDefault();
    if (!probeInput.trim()) return;
    setProbing(true);
    setProbeError(null);
    try {
      const res = await fetch('/api/forensics', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: probeInput.trim() }),
      });
      const data = (await res.json()) as { report?: UrlForensicReport; error?: string };
      if (!res.ok || !data.report) {
        setProbeError(data.error ?? 'Probe failed');
      } else {
        setProbeResult(data.report);
      }
    } catch {
      setProbeError('Network error while probing URL');
    } finally {
      setProbing(false);
    }
  }

  return (
    <div className="space-y-5">
      <div className="space-y-2.5">
        <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-300">
          <MailWarning className="h-4 w-4 text-cyan-400" />
          <span>Email Authentication & Header Inspection</span>
        </div>

        {emailForensics.present ? (
          <div className="rounded-xl border border-slate-800 bg-[#070C17] p-4 space-y-3">
            <div className="flex flex-wrap gap-2">
              <AuthBadge label="SPF" status={emailForensics.spfStatus} />
              <AuthBadge label="DKIM" status={emailForensics.dkimStatus} />
              <AuthBadge label="DMARC" status={emailForensics.dmarcStatus} />
              <span className="rounded-md border border-slate-700 bg-slate-900 px-2 py-0.5 font-mono text-[11px] text-slate-300">
                Header Risk: {emailForensics.headerRiskScore}/100
              </span>
            </div>

            <div className="grid gap-2 text-xs font-mono sm:grid-cols-3">
              <div className="rounded-lg bg-slate-900/70 p-2.5">
                <div className="text-[10px] uppercase text-slate-500">From</div>
                <div className="mt-0.5 break-all text-slate-200">
                  {emailForensics.fromEmail ?? emailForensics.fromRaw ?? 'N/A'}
                </div>
              </div>
              <div className="rounded-lg bg-slate-900/70 p-2.5">
                <div className="text-[10px] uppercase text-slate-500">Reply-To</div>
                <div
                  className={`mt-0.5 break-all ${
                    emailForensics.replyToDomain &&
                    emailForensics.fromDomain &&
                    emailForensics.replyToDomain !== emailForensics.fromDomain
                      ? 'text-rose-300 font-semibold'
                      : 'text-slate-200'
                  }`}
                >
                  {emailForensics.replyToEmail ?? 'Not specified'}
                </div>
              </div>
              <div className="rounded-lg bg-slate-900/70 p-2.5">
                <div className="text-[10px] uppercase text-slate-500">Return-Path</div>
                <div className="mt-0.5 break-all text-slate-200">
                  {emailForensics.returnPathEmail ?? 'Not specified'}
                </div>
              </div>
            </div>

            {emailForensics.findings.length > 0 && (
              <div className="space-y-2">
                {emailForensics.findings.map((f, idx) => (
                  <div
                    key={idx}
                    className={`rounded-lg border p-2.5 text-xs ${
                      f.severity === 'low'
                        ? 'border-emerald-500/25 bg-emerald-500/5 text-emerald-200'
                        : 'border-rose-500/30 bg-rose-500/10 text-rose-200'
                    }`}
                  >
                    <div className="flex items-center gap-1.5 font-semibold">
                      {f.severity === 'low' ? (
                        <ShieldCheck className="h-3.5 w-3.5 text-emerald-400" />
                      ) : (
                        <AlertOctagon className="h-3.5 w-3.5 text-rose-400" />
                      )}
                      <span>{f.title}</span>
                    </div>
                    <p className="mt-1 text-slate-300">{f.detail}</p>
                  </div>
                ))}
              </div>
            )}
          </div>
        ) : (
          <div className="rounded-xl border border-dashed border-slate-800 bg-slate-900/30 p-3.5 text-xs text-slate-400">
            No email headers provided in this scan. Paste raw headers (From, Reply-To, Authentication-Results) in the left Email Headers drawer to verify SPF/DKIM/DMARC alignment.
          </div>
        )}
      </div>

      <div className="space-y-2.5">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-300">
            <Globe className="h-4 w-4 text-cyan-400" />
            <span>Extracted URL & Domain Forensics ({urls.length})</span>
          </div>
        </div>

        {urls.length > 0 ? (
          <div className="space-y-3">
            {urls.map((u, idx) => (
              <UrlCard key={`${u.rawUrl}-${idx}`} report={u} />
            ))}
          </div>
        ) : (
          <div className="rounded-xl border border-dashed border-slate-800 bg-slate-900/30 p-3.5 text-xs text-slate-400">
            No URLs or web domains were detected in the submitted content.
          </div>
        )}
      </div>

      <div className="rounded-xl border border-slate-800 bg-slate-900/40 p-4 space-y-3">
        <div className="text-xs font-semibold text-slate-200">
          Standalone Live URL / Domain Probe
        </div>
        <form onSubmit={handleQuickProbe} className="flex gap-2">
          <input
            type="text"
            value={probeInput}
            onChange={(e) => setProbeInput(e.target.value)}
            placeholder="https://example.com"
            className="flex-1 rounded-lg border border-slate-700 bg-[#070C17] px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
          />
          <button
            type="submit"
            disabled={probing}
            className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-500/20 px-3.5 py-2 text-xs font-semibold text-cyan-300 border border-cyan-500/35 hover:bg-cyan-500/30 disabled:opacity-50 cursor-pointer"
          >
            {probing ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <Search className="h-3.5 w-3.5" />
            )}
            <span>Probe</span>
          </button>
        </form>
        {probeError && <p className="text-xs text-rose-400">{probeError}</p>}
        {probeResult && <UrlCard report={probeResult} />}
      </div>
    </div>
  );
}
