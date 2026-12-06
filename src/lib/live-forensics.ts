import dns from 'node:dns/promises';
import { isOfficialBrandDomain } from '@/lib/brands';
import { analyzeUrlStatic, isPrivateOrReservedIp } from '@/lib/url-analyzer';
import type {
  DnsForensics,
  RdapForensics,
  RedirectHop,
  RiskTier,
  UrlForensicReport,
} from '@/types/scam';

function withTimeout<T>(promise: Promise<T>, ms: number, label: string): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`${label} timed out`)), ms);
    promise
      .then((val) => {
        clearTimeout(timer);
        resolve(val);
      })
      .catch((err) => {
        clearTimeout(timer);
        reject(err);
      });
  });
}

function scoreToTier(score: number): RiskTier {
  if (score >= 70) return 'critical';
  if (score >= 45) return 'high';
  if (score >= 22) return 'caution';
  return 'safe';
}

async function inspectDns(hostname: string, registrableDomain: string): Promise<DnsForensics> {
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(hostname)) {
    return {
      resolved: true,
      aRecords: [hostname],
      mxRecords: [],
      spfPolicy: 'missing',
      dmarcPolicy: 'missing',
    };
  }

  try {
    const [aRes, mxRes, txtRes, dmarcRes] = await Promise.allSettled([
      withTimeout(dns.resolve4(hostname), 1800, 'DNS A'),
      withTimeout(dns.resolveMx(registrableDomain), 1800, 'DNS MX'),
      withTimeout(dns.resolveTxt(registrableDomain), 1800, 'DNS TXT'),
      withTimeout(dns.resolveTxt(`_dmarc.${registrableDomain}`), 1800, 'DNS DMARC'),
    ]);

    const aRecords = aRes.status === 'fulfilled' ? aRes.value : [];
    const mxRecords =
      mxRes.status === 'fulfilled' ? mxRes.value.map((m) => m.exchange) : [];

    const aErrorCode =
      aRes.status === 'rejected' && aRes.reason && typeof aRes.reason === 'object' && 'code' in aRes.reason
        ? String((aRes.reason as { code?: unknown }).code)
        : undefined;
    const nxdomain = aErrorCode === 'ENOTFOUND';

    const txtStrings =
      txtRes.status === 'fulfilled'
        ? txtRes.value.map((chunks) => chunks.join(''))
        : [];
    const spfRecord = txtStrings.find((t) => t.toLowerCase().startsWith('v=spf1'));
    let spfPolicy: DnsForensics['spfPolicy'] = 'missing';
    if (spfRecord) {
      if (spfRecord.includes('-all')) spfPolicy = 'strict_fail';
      else if (spfRecord.includes('~all')) spfPolicy = 'soft_fail';
      else spfPolicy = 'neutral_or_pass_all';
    }

    const dmarcStrings =
      dmarcRes.status === 'fulfilled'
        ? dmarcRes.value.map((chunks) => chunks.join(''))
        : [];
    const dmarcRecord = dmarcStrings.find((t) => t.toLowerCase().startsWith('v=dmarc1'));
    let dmarcPolicy: DnsForensics['dmarcPolicy'] = 'missing';
    if (dmarcRecord) {
      if (/p=reject/i.test(dmarcRecord)) dmarcPolicy = 'reject';
      else if (/p=quarantine/i.test(dmarcRecord)) dmarcPolicy = 'quarantine';
      else dmarcPolicy = 'none';
    }

    const resolved = aRecords.length > 0 || mxRecords.length > 0 || txtStrings.length > 0;
    const lookupUnavailable = !resolved && !nxdomain;
    return {
      resolved,
      nxdomain,
      lookupUnavailable,
      aRecords: aRecords.slice(0, 5),
      mxRecords: mxRecords.slice(0, 5),
      spfRecord,
      spfPolicy,
      dmarcRecord,
      dmarcPolicy,
    };
  } catch (err) {
    return {
      resolved: false,
      lookupUnavailable: true,
      aRecords: [],
      mxRecords: [],
      error: err instanceof Error ? err.message : 'DNS lookup failed',
    };
  }
}

async function inspectRdap(registrableDomain: string): Promise<RdapForensics> {
  if (!registrableDomain || /^\d{1,3}(\.\d{1,3}){3}$/.test(registrableDomain)) {
    return { lookedUp: false, error: 'Not a domain name' };
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 2200);

  try {
    const res = await fetch(
      `https://rdap.org/domain/${encodeURIComponent(registrableDomain)}`,
      {
        signal: controller.signal,
        headers: { Accept: 'application/rdap+json, application/json' },
      }
    );
    clearTimeout(timer);

    if (!res.ok) {
      return { lookedUp: false, error: `RDAP status ${res.status}` };
    }

    const data = (await res.json()) as {
      events?: Array<{ eventAction?: string; eventDate?: string }>;
      entities?: Array<{
        roles?: string[];
        vcardArray?: unknown[];
      }>;
    };

    const regEvent = data.events?.find(
      (e) =>
        e.eventAction === 'registration' ||
        e.eventAction === 'registered' ||
        e.eventAction === 'creation'
    );

    let createdDate: string | undefined;
    let domainAgeDays: number | undefined;
    let isNewlyRegistered = false;

    if (regEvent?.eventDate) {
      createdDate = regEvent.eventDate.split('T')[0];
      const createdMs = Date.parse(regEvent.eventDate);
      if (!Number.isNaN(createdMs)) {
        domainAgeDays = Math.max(0, Math.floor((Date.now() - createdMs) / 86_400_000));
        isNewlyRegistered = domainAgeDays <= 90;
      }
    }

    let registrar: string | undefined;
    const registrarEntity = data.entities?.find((e) => e.roles?.includes('registrar'));
    if (registrarEntity?.vcardArray && Array.isArray(registrarEntity.vcardArray[1])) {
      const fnRow = (registrarEntity.vcardArray[1] as unknown[][]).find(
        (row) => Array.isArray(row) && row[0] === 'fn'
      );
      if (fnRow && typeof fnRow[3] === 'string') {
        registrar = fnRow[3];
      }
    }

    return {
      lookedUp: true,
      registrar,
      createdDate,
      domainAgeDays,
      isNewlyRegistered,
    };
  } catch (err) {
    clearTimeout(timer);
    return {
      lookedUp: false,
      error: err instanceof Error ? err.message : 'RDAP lookup unavailable',
    };
  }
}

async function traceRedirectsSafely(startUrl: string): Promise<{
  hops: RedirectHop[];
  finalUrl: string;
}> {
  const hops: RedirectHop[] = [];
  let currentUrl = startUrl;

  for (let i = 0; i < 4; i++) {
    let parsed: URL;
    try {
      parsed = new URL(currentUrl);
    } catch {
      break;
    }

    if (!['http:', 'https:'].includes(parsed.protocol)) break;
    if (isPrivateOrReservedIp(parsed.hostname)) break;

    // Resolve DNS first to verify IP isn't private/internal
    try {
      const ips = await withTimeout(dns.resolve4(parsed.hostname), 1200, 'Redirect DNS');
      if (ips.some((ip) => isPrivateOrReservedIp(ip))) break;
    } catch {
      break;
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 1800);

    try {
      const res = await fetch(currentUrl, {
        method: 'HEAD',
        redirect: 'manual',
        signal: controller.signal,
        headers: { 'User-Agent': 'AIScamShield-Forensics/1.0' },
      });
      clearTimeout(timer);

      const location = res.headers.get('location') ?? undefined;
      hops.push({ url: currentUrl, status: res.status, location });

      if (location && res.status >= 300 && res.status < 400) {
        currentUrl = new URL(location, currentUrl).toString();
      } else {
        break;
      }
    } catch {
      clearTimeout(timer);
      break;
    }
  }

  return { hops, finalUrl: currentUrl };
}

export async function enrichUrlWithLiveForensics(
  baseReport: UrlForensicReport
): Promise<UrlForensicReport> {
  if (isPrivateOrReservedIp(baseReport.hostname)) {
    return {
      ...baseReport,
      flags: [...baseReport.flags, 'Private/internal IP or localhost target blocked from outbound probing'],
      liveChecked: false,
    };
  }

  const [dnsRes, rdapRes, redirectRes] = await Promise.all([
    inspectDns(baseReport.hostname, baseReport.registrableDomain),
    inspectRdap(baseReport.registrableDomain),
    traceRedirectsSafely(baseReport.normalizedUrl),
  ]);

  let nextScore = baseReport.riskScore;
  const nextFlags = [...baseReport.flags];
  let brandMatch = baseReport.brandMatch;

  // Check if any A record resolves to private IP (DNS rebinding guard)
  if (dnsRes.aRecords.some((ip) => isPrivateOrReservedIp(ip))) {
    nextFlags.push('Domain resolves to a private/reserved IP address (suspicious DNS configuration)');
    nextScore += 35;
  }

  if (dnsRes.nxdomain && !isOfficialBrandDomain(baseReport.hostname)) {
    nextFlags.push('Domain returned NXDOMAIN in live DNS (inactive, taken down, or non-existent)');
    nextScore += 15;
  }

  if (rdapRes.isNewlyRegistered && rdapRes.domainAgeDays !== undefined) {
    nextFlags.push(
      `Domain registered only ${rdapRes.domainAgeDays} day(s) ago (${rdapRes.createdDate ?? 'recent'})`
    );
    nextScore += rdapRes.domainAgeDays <= 30 ? 35 : 20;
  }

  if (redirectRes.hops.length > 1 && redirectRes.finalUrl !== baseReport.normalizedUrl) {
    const destReport = analyzeUrlStatic(redirectRes.finalUrl);
    if (destReport.hostname !== baseReport.hostname) {
      nextFlags.push(`Redirects across domains to ${destReport.hostname}`);
      nextScore = Math.max(nextScore + 15, destReport.riskScore);
      if (!brandMatch && destReport.brandMatch) {
        brandMatch = destReport.brandMatch;
      }
    }
  }

  const boundedScore = Math.min(100, nextScore);
  return {
    ...baseReport,
    flags: Array.from(new Set(nextFlags)),
    riskScore: boundedScore,
    verdict: scoreToTier(boundedScore),
    brandMatch,
    dns: dnsRes,
    rdap: rdapRes,
    redirectChain: redirectRes.hops,
    finalUrl: redirectRes.finalUrl,
    liveChecked: true,
  };
}

export async function enrichUrlsBatch(
  reports: UrlForensicReport[]
): Promise<UrlForensicReport[]> {
  // Bound live probing to at most 3 distinct URLs per request to keep latency snappy
  const targetSlice = reports.slice(0, 3);
  const enriched = await Promise.all(
    targetSlice.map((report) => enrichUrlWithLiveForensics(report))
  );
  return [...enriched, ...reports.slice(3)];
}
