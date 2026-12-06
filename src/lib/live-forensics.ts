import dns from 'node:dns/promises';
import tls from 'node:tls';
import { isOfficialBrandDomain } from '@/lib/brands';
import { analyzeUrlStatic, isPrivateOrReservedIp } from '@/lib/url-analyzer';
import type {
  DnsForensics,
  PageHtmlForensics,
  RdapForensics,
  RedirectHop,
  RiskTier,
  TlsForensics,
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

async function queryDoh(name: string, type: 'A' | 'MX' | 'TXT'): Promise<{
  status: number;
  answers: string[];
} | null> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 2400);
  try {
    const res = await fetch(
      `https://dns.google/resolve?name=${encodeURIComponent(name)}&type=${type}`,
      {
        signal: controller.signal,
        headers: { Accept: 'application/dns-json' },
      }
    );
    clearTimeout(timer);
    if (!res.ok) return null;
    const data = (await res.json()) as {
      Status?: number;
      Answer?: Array<{ data?: string }>;
    };
    const answers = (data.Answer ?? [])
      .map((a) => (a.data ?? '').replace(/^"|"$/g, '').trim())
      .filter(Boolean);
    return { status: data.Status ?? 0, answers };
  } catch {
    clearTimeout(timer);
    return null;
  }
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

    let aRecords = aRes.status === 'fulfilled' ? aRes.value : [];
    let mxRecords =
      mxRes.status === 'fulfilled' ? mxRes.value.map((m) => m.exchange) : [];
    let txtStrings =
      txtRes.status === 'fulfilled'
        ? txtRes.value.map((chunks) => chunks.join(''))
        : [];
    let dmarcStrings =
      dmarcRes.status === 'fulfilled'
        ? dmarcRes.value.map((chunks) => chunks.join(''))
        : [];

    const aErrorCode =
      aRes.status === 'rejected' &&
      aRes.reason &&
      typeof aRes.reason === 'object' &&
      'code' in aRes.reason
        ? String((aRes.reason as { code?: unknown }).code)
        : undefined;
    let nxdomain = aErrorCode === 'ENOTFOUND';

    // Real DNS-over-HTTPS fallback if local resolver failed/timed out
    if (aRecords.length === 0 && !nxdomain) {
      const [dohA, dohMx, dohTxt, dohDmarc] = await Promise.all([
        queryDoh(hostname, 'A'),
        queryDoh(registrableDomain, 'MX'),
        queryDoh(registrableDomain, 'TXT'),
        queryDoh(`_dmarc.${registrableDomain}`, 'TXT'),
      ]);
      if (dohA) {
        if (dohA.status === 3) nxdomain = true;
        aRecords = dohA.answers.filter((a) => /^\d{1,3}(\.\d{1,3}){3}$/.test(a));
      }
      if (dohMx && mxRecords.length === 0) {
        mxRecords = dohMx.answers.map((s) => s.split(/\s+/).pop() ?? s);
      }
      if (dohTxt && txtStrings.length === 0) {
        txtStrings = dohTxt.answers;
      }
      if (dohDmarc && dmarcStrings.length === 0) {
        dmarcStrings = dohDmarc.answers;
      }
    }

    const spfRecord = txtStrings.find((t) => t.toLowerCase().startsWith('v=spf1'));
    let spfPolicy: DnsForensics['spfPolicy'] = 'missing';
    if (spfRecord) {
      if (spfRecord.includes('-all')) spfPolicy = 'strict_fail';
      else if (spfRecord.includes('~all')) spfPolicy = 'soft_fail';
      else spfPolicy = 'neutral_or_pass_all';
    }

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

async function fetchRdapEndpoint(url: string): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 4500);
  try {
    return await fetch(url, {
      signal: controller.signal,
      redirect: 'follow',
      headers: {
        Accept: 'application/rdap+json, application/json',
        'User-Agent': 'AIScamShield-Forensics/1.0 (+https://ai-scam-shield-chi.vercel.app)',
      },
    });
  } finally {
    clearTimeout(timer);
  }
}

async function inspectRdap(registrableDomain: string): Promise<RdapForensics> {
  if (!registrableDomain || /^\d{1,3}(\.\d{1,3}){3}$/.test(registrableDomain)) {
    return { lookedUp: false, error: 'IP host (no RDAP domain registration)' };
  }

  const tld = registrableDomain.split('.').pop()?.toLowerCase() ?? '';
  const candidates = [`https://rdap.org/domain/${encodeURIComponent(registrableDomain)}`];
  if (tld === 'com' || tld === 'net') {
    candidates.push(
      `https://rdap.verisign.com/${tld}/v1/domain/${encodeURIComponent(registrableDomain)}`
    );
  } else if (tld === 'org') {
    candidates.push(
      `https://rdap.publicinterestregistry.org/rdap/domain/${encodeURIComponent(registrableDomain)}`
    );
  }

  let lastError = 'RDAP query unavailable';
  for (const endpoint of candidates) {
    try {
      const res = await fetchRdapEndpoint(endpoint);
      if (!res.ok) {
        lastError = `RDAP status ${res.status}`;
        continue;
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
      lastError = err instanceof Error ? err.message : 'RDAP fetch error';
    }
  }

  return { lookedUp: false, error: lastError };
}

async function inspectTlsCertificate(
  hostname: string,
  protocol: string,
  resolvedIps: string[]
): Promise<TlsForensics> {
  if (protocol !== 'https:') {
    return { inspected: false, error: 'Non-HTTPS URL (no TLS)' };
  }
  if (isPrivateOrReservedIp(hostname) || resolvedIps.some((ip) => isPrivateOrReservedIp(ip))) {
    return { inspected: false, error: 'Blocked private IP' };
  }

  return new Promise<TlsForensics>((resolve) => {
    let settled = false;
    const finish = (res: TlsForensics) => {
      if (!settled) {
        settled = true;
        resolve(res);
      }
    };

    const socket = tls.connect(
      {
        host: hostname,
        port: 443,
        servername: hostname,
        rejectUnauthorized: false,
      },
      () => {
        try {
          const cert = socket.getPeerCertificate(false);
          const authorized = socket.authorized;
          const authErr = socket.authorizationError
            ? String(socket.authorizationError)
            : undefined;
          socket.end();

          if (!cert || Object.keys(cert).length === 0) {
            finish({ inspected: false, error: 'No peer certificate presented' });
            return;
          }

          const validFrom = cert.valid_from;
          const validTo = cert.valid_to;
          let certAgeDays: number | undefined;
          let isNewlyIssuedCert = false;
          if (validFrom) {
            const ms = Date.parse(validFrom);
            if (!Number.isNaN(ms)) {
              certAgeDays = Math.max(0, Math.floor((Date.now() - ms) / 86_400_000));
              isNewlyIssuedCert = certAgeDays <= 14;
            }
          }

          const pickCertField = (val?: string | string[]): string | undefined =>
            Array.isArray(val) ? val[0] : val;

          const issuer =
            pickCertField(cert.issuer?.O) ||
            pickCertField(cert.issuer?.CN) ||
            'Unknown Certificate Authority';
          const subject = pickCertField(cert.subject?.CN) || hostname;

          finish({
            inspected: true,
            authorized,
            authorizationError: authorized ? undefined : authErr,
            issuer,
            subject,
            validFrom: validFrom ? new Date(validFrom).toISOString().split('T')[0] : undefined,
            validTo: validTo ? new Date(validTo).toISOString().split('T')[0] : undefined,
            certAgeDays,
            isNewlyIssuedCert,
          });
        } catch (err) {
          socket.destroy();
          finish({
            inspected: false,
            error: err instanceof Error ? err.message : 'TLS inspection error',
          });
        }
      }
    );

    socket.setTimeout(2600, () => {
      socket.destroy();
      finish({ inspected: false, error: 'TLS handshake timed out' });
    });

    socket.on('error', (err) => {
      socket.destroy();
      finish({ inspected: false, error: err.message });
    });
  });
}

async function traceRedirectsAndInspectPage(startUrl: string): Promise<{
  hops: RedirectHop[];
  finalUrl: string;
  pageHtml: PageHtmlForensics;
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

    try {
      const ips = await withTimeout(dns.resolve4(parsed.hostname), 1400, 'Redirect DNS');
      if (ips.some((ip) => isPrivateOrReservedIp(ip))) break;
    } catch {
      // Allow hop if DoH already validated or continue carefully
      if (isPrivateOrReservedIp(parsed.hostname)) break;
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 2400);

    try {
      const res = await fetch(currentUrl, {
        method: 'GET',
        redirect: 'manual',
        signal: controller.signal,
        headers: {
          'User-Agent': 'AIScamShield-Forensics/1.0',
          Accept: 'text/html,application/xhtml+xml;q=0.9,*/*;q=0.5',
        },
      });
      clearTimeout(timer);

      const location = res.headers.get('location') ?? undefined;
      hops.push({ url: currentUrl, status: res.status, location });

      if (location && res.status >= 300 && res.status < 400) {
        currentUrl = new URL(location, currentUrl).toString();
        continue;
      }

      const contentType = res.headers.get('content-type') ?? '';
      if (!contentType.includes('text/html') && !contentType.includes('xhtml')) {
        return {
          hops,
          finalUrl: currentUrl,
          pageHtml: { fetched: true, statusCode: res.status, flags: [] },
        };
      }

      // Safely read bounded HTML chunk (max 48 KB)
      const reader = res.body?.getReader();
      let html = '';
      if (reader) {
        const decoder = new TextDecoder();
        let total = 0;
        while (total < 48_000) {
          const { done, value } = await reader.read();
          if (done) break;
          if (value) {
            total += value.byteLength;
            html += decoder.decode(value, { stream: true });
          }
        }
        await reader.cancel().catch(() => {});
      }

      const titleMatch = html.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
      const title = titleMatch ? titleMatch[1].replace(/\s+/g, ' ').trim().slice(0, 120) : undefined;
      const hasPasswordInput = /<input[^>]+type=["']?password["']?/i.test(html);
      const hasSensitiveField =
        /<input[^>]+(?:name|id|placeholder)=["'][^"']*(?:otp|cvv|pin|card|seed|mnemonic|passcode)[^"']*["']/i.test(
          html
        );

      let externalFormAction: string | undefined;
      const formMatches = html.matchAll(/<form[^>]+action=["']([^"']+)["']/gi);
      const finalHost = parsed.hostname.toLowerCase();
      for (const fm of formMatches) {
        const actionRaw = fm[1].trim();
        if (/^https?:\/\//i.test(actionRaw)) {
          try {
            const actionHost = new URL(actionRaw).hostname.toLowerCase();
            if (actionHost && actionHost !== finalHost && !actionHost.endsWith(`.${finalHost}`)) {
              externalFormAction = actionRaw;
              break;
            }
          } catch {
            // ignore invalid form action
          }
        }
      }

      const pageFlags: string[] = [];
      const official = isOfficialBrandDomain(finalHost);
      if (!official && hasPasswordInput) {
        pageFlags.push('Live HTML contains a password login form on an unverified/unofficial domain');
      }
      if (!official && hasSensitiveField) {
        pageFlags.push('Live HTML requests OTP, PIN, CVV, card, or wallet seed inputs');
      }
      if (externalFormAction) {
        pageFlags.push(`Form submits credentials externally to "${externalFormAction}"`);
      }

      return {
        hops,
        finalUrl: currentUrl,
        pageHtml: {
          fetched: true,
          statusCode: res.status,
          title,
          hasPasswordInput,
          hasSensitiveField,
          externalFormAction,
          flags: pageFlags,
        },
      };
    } catch (err) {
      clearTimeout(timer);
      return {
        hops,
        finalUrl: currentUrl,
        pageHtml: {
          fetched: false,
          flags: [],
          error: err instanceof Error ? err.message : 'HTTP fetch unavailable',
        },
      };
    }
  }

  return {
    hops,
    finalUrl: currentUrl,
    pageHtml: { fetched: false, flags: [], error: 'Redirect limit reached or blocked' },
  };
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

  const dnsRes = await inspectDns(baseReport.hostname, baseReport.registrableDomain);

  // Stop before connecting if DNS resolved to private IP
  if (dnsRes.aRecords.some((ip) => isPrivateOrReservedIp(ip))) {
    return {
      ...baseReport,
      dns: dnsRes,
      flags: [
        ...baseReport.flags,
        'Domain resolves to a private/reserved IP address (suspicious DNS configuration)',
      ],
      riskScore: Math.min(100, baseReport.riskScore + 35),
      verdict: scoreToTier(Math.min(100, baseReport.riskScore + 35)),
      liveChecked: true,
    };
  }

  const [rdapRes, tlsRes, pageProbe] = await Promise.all([
    inspectRdap(baseReport.registrableDomain),
    inspectTlsCertificate(baseReport.hostname, baseReport.protocol, dnsRes.aRecords),
    traceRedirectsAndInspectPage(baseReport.normalizedUrl),
  ]);

  let nextScore = baseReport.riskScore;
  const nextFlags = [...baseReport.flags];
  let brandMatch = baseReport.brandMatch;

  if (dnsRes.nxdomain && !isOfficialBrandDomain(baseReport.hostname)) {
    nextFlags.push('Domain returned NXDOMAIN in live DNS (inactive, taken down, or non-existent)');
    nextScore += 15;
  }

  if (rdapRes.isNewlyRegistered && rdapRes.domainAgeDays !== undefined) {
    nextFlags.push(
      `RDAP shows domain registered only ${rdapRes.domainAgeDays} day(s) ago (${rdapRes.createdDate ?? 'recent'})`
    );
    nextScore += rdapRes.domainAgeDays <= 30 ? 35 : 20;
  }

  if (tlsRes.inspected) {
    if (tlsRes.authorized === false) {
      nextFlags.push(
        `Invalid or untrusted SSL/TLS certificate (${tlsRes.authorizationError ?? 'untrusted'})`
      );
      nextScore += 28;
    } else if (tlsRes.isNewlyIssuedCert && tlsRes.certAgeDays !== undefined && !isOfficialBrandDomain(baseReport.hostname)) {
      nextFlags.push(
        `TLS certificate issued only ${tlsRes.certAgeDays} day(s) ago (${tlsRes.issuer ?? 'CA'})`
      );
      nextScore += 12;
    }
  }

  if (pageProbe.hops.length > 1 && pageProbe.finalUrl !== baseReport.normalizedUrl) {
    const destReport = analyzeUrlStatic(pageProbe.finalUrl);
    if (destReport.hostname !== baseReport.hostname) {
      nextFlags.push(`Redirects across domains to ${destReport.hostname}`);
      nextScore = Math.max(nextScore + 15, destReport.riskScore);
      if (!brandMatch && destReport.brandMatch) {
        brandMatch = destReport.brandMatch;
      }
    }
  }

  if (pageProbe.pageHtml.flags.length > 0) {
    nextFlags.push(...pageProbe.pageHtml.flags);
    nextScore += pageProbe.pageHtml.externalFormAction ? 32 : 24;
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
    tls: tlsRes,
    pageHtml: pageProbe.pageHtml,
    redirectChain: pageProbe.hops,
    finalUrl: pageProbe.finalUrl,
    liveChecked: true,
  };
}

export async function enrichUrlsBatch(
  reports: UrlForensicReport[]
): Promise<UrlForensicReport[]> {
  const targetSlice = reports.slice(0, 3);
  const enriched = await Promise.all(
    targetSlice.map((report) => enrichUrlWithLiveForensics(report))
  );
  return [...enriched, ...reports.slice(3)];
}
