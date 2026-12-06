import {
  detectBrandImpersonation,
  extractRegistrableDomain,
  hasNonAsciiConfusables,
  isOfficialBrandDomain,
  PHISHING_LURE_TOKENS,
  SUSPICIOUS_TLDS,
  URL_SHORTENERS,
} from '@/lib/brands';
import type { RiskTier, UrlForensicReport } from '@/types/scam';

export interface ExtractedUrlMatch {
  rawUrl: string;
  start: number;
  end: number;
}

const KNOWN_SCHEMELESS_TLDS =
  'com|org|net|in|co\\.in|gov\\.in|org\\.in|io|app|dev|gov|edu|top|xyz|tk|ml|ga|cf|gq|work|click|link|zip|mov|cfd|rest|shop|support|live|icu|vip|cam|loan|win|bid|buzz|fit|monster|quest|sbs|bond|cyou|surf|online|site|website|club|info|ru|su|ly|me|gg|us|uk|co\\.uk|to|gd|is';

export function extractUrlsWithOffsets(text: string): ExtractedUrlMatch[] {
  const results: ExtractedUrlMatch[] = [];
  const occupied: Array<[number, number]> = [];

  const stripTrailingPunct = (raw: string): string => {
    return raw.replace(/[),.;:!?'"\]}>]+$/, '');
  };

  // 1. Explicit http(s):// URLs
  const explicitRegex = /https?:\/\/[^\s<>"'`]+/gi;
  let match: RegExpExecArray | null;
  while ((match = explicitRegex.exec(text)) !== null) {
    const cleaned = stripTrailingPunct(match[0]);
    if (cleaned.length < 10) continue;
    const start = match.index;
    const end = start + cleaned.length;
    results.push({ rawUrl: cleaned, start, end });
    occupied.push([start, end]);
  }

  // 2. Schemeless domains (e.g. bit.ly/xyz or paypa1-verify.top/login) not inside email addresses or already captured
  const schemelessRegex = new RegExp(
    `(?<![@\\w./-])([a-zA-Z0-9-]+(?:\\.[a-zA-Z0-9-]+)*\\.(?:${KNOWN_SCHEMELESS_TLDS}))(?::\\d{2,5})?(?:\\/[^\\s<>"'\`)]*)?`,
    'gi'
  );
  while ((match = schemelessRegex.exec(text)) !== null) {
    const start = match.index;
    const rawCandidate = stripTrailingPunct(match[0]);
    const end = start + rawCandidate.length;

    // Skip if overlapping an explicit URL
    const overlaps = occupied.some(([s, e]) => start < e && end > s);
    if (overlaps) continue;

    // Skip if immediately followed by @ or looks like filename extension (e.g. invoice.zip without path/lure unless .zip domain)
    const afterChar = text[end] ?? '';
    if (afterChar === '@') continue;

    // Avoid matching plain abbreviations like "Rs.500" or filenames like "report.in" unless it has a path or suspicious TLD or >=2 dots
    const hostPart = rawCandidate.split('/')[0].split(':')[0].toLowerCase();
    const tld = hostPart.split('.').pop() ?? '';
    const hasPath = rawCandidate.includes('/');
    const hasKnownShortener = URL_SHORTENERS.has(hostPart);
    const hasSuspiciousTld = SUSPICIOUS_TLDS.has(tld);
    const isFileExtensionTrap = ['zip', 'mov'].includes(tld) && !hasPath && !hostPart.includes('-');

    if (isFileExtensionTrap) continue;
    if (!hasPath && !hasKnownShortener && !hasSuspiciousTld && !hostPart.startsWith('www.')) {
      // Check if it looks like a real multi-part domain with known brand/lure
      const hasBrandOrLure =
        Boolean(detectBrandImpersonation(hostPart)) ||
        Boolean(isOfficialBrandDomain(hostPart)) ||
        PHISHING_LURE_TOKENS.some((t) => hostPart.includes(t));
      if (!hasBrandOrLure) continue;
    }

    results.push({ rawUrl: rawCandidate, start, end });
    occupied.push([start, end]);
  }

  return results.sort((a, b) => a.start - b.start);
}

export function isPrivateOrReservedIp(hostname: string): boolean {
  const clean = hostname.replace(/^\[|\]$/g, '').toLowerCase();
  if (clean === 'localhost' || clean.endsWith('.local') || clean.endsWith('.internal')) {
    return true;
  }
  if (clean === '::1' || clean.startsWith('fe80:') || clean.startsWith('fc') || clean.startsWith('fd')) {
    return true;
  }
  const ipv4 = clean.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!ipv4) return false;

  const [, a, b] = ipv4.map(Number);
  if (a === 10 || a === 127 || a === 0) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  return false;
}

function scoreToTier(score: number): RiskTier {
  if (score >= 70) return 'critical';
  if (score >= 45) return 'high';
  if (score >= 22) return 'caution';
  return 'safe';
}

export function analyzeUrlStatic(rawUrl: string): UrlForensicReport {
  const normalizedUrl = /^https?:\/\//i.test(rawUrl) ? rawUrl : `https://${rawUrl}`;
  const hadExplicitHttp = /^http:\/\//i.test(rawUrl);
  const flags: string[] = [];
  let riskScore = 0;

  let parsed: URL | null = null;
  try {
    parsed = new URL(normalizedUrl);
  } catch {
    return {
      rawUrl,
      normalizedUrl,
      protocol: 'invalid',
      hostname: rawUrl,
      registrableDomain: rawUrl,
      tld: '',
      flags: ['Malformed or obfuscated URL syntax'],
      riskScore: 65,
      verdict: 'high',
      liveChecked: false,
    };
  }

  const hostname = parsed.hostname.toLowerCase();
  const registrableDomain = extractRegistrableDomain(hostname);
  const tld = registrableDomain.includes('.') ? registrableDomain.split('.').pop() ?? '' : '';
  const pathAndQuery = `${parsed.pathname}${parsed.search}`.toLowerCase();

  // 1. Userinfo @ obfuscation (e.g. https://paypal.com@evil.top)
  if (parsed.username || parsed.password || rawUrl.includes('@')) {
    flags.push('Contains "@" userinfo obfuscation designed to disguise the true destination host');
    riskScore += 45;
  }

  // 2. Raw IP address host
  const isIpv4 = /^\d{1,3}(\.\d{1,3}){3}$/.test(hostname);
  if (isIpv4 || hostname.startsWith('[')) {
    flags.push('Uses a raw IP address instead of a verifiable domain name');
    riskScore += 42;
  }

  // 3. Punycode / IDN homograph
  if (hostname.includes('xn--') || hasNonAsciiConfusables(rawUrl)) {
    flags.push('Contains Punycode (xn--) or non-ASCII homoglyph characters');
    riskScore += 40;
  }

  // 4. Brand impersonation
  const brandMatch = detectBrandImpersonation(hostname);
  if (brandMatch) {
    flags.push(`Impersonates ${brandMatch.impersonatedBrand} via ${brandMatch.technique.replace(/_/g, ' ')}`);
    riskScore += brandMatch.technique === 'homoglyph' || brandMatch.technique === 'subdomain_trick' ? 48 : 42;
  }

  // 5. Suspicious / abused TLD
  if (SUSPICIOUS_TLDS.has(tld)) {
    flags.push(`High-abuse top-level domain (.${tld}) frequently used in disposable scam campaigns`);
    riskScore += 22;
  }

  // 6. URL Shortener
  if (URL_SHORTENERS.has(hostname) || URL_SHORTENERS.has(registrableDomain)) {
    flags.push('Uses a URL shortener that conceals the true landing destination');
    riskScore += 25;
  }

  // 7. Excessive subdomain nesting
  const labelCount = hostname.split('.').filter(Boolean).length;
  if (!isIpv4 && labelCount >= 4) {
    flags.push(`Deep subdomain nesting (${labelCount} levels) often used to mimic trusted portals`);
    riskScore += 18;
  }

  // 8. Unencrypted HTTP on sensitive workflow
  const sensitivePath = /(login|signin|verify|kyc|bank|pay|wallet|billing|password|otp|account)/i.test(pathAndQuery);
  if (hadExplicitHttp) {
    if (sensitivePath) {
      flags.push('Insecure unencrypted HTTP link requesting login, KYC, or financial verification');
      riskScore += 30;
    } else {
      flags.push('Uses unencrypted HTTP instead of HTTPS');
      riskScore += 14;
    }
  }

  // 9. Lure keywords in unofficial domain
  const officialBrand = isOfficialBrandDomain(hostname);
  const lureTokensInHost = PHISHING_LURE_TOKENS.filter((token) => hostname.includes(token));
  if (!officialBrand && lureTokensInHost.length > 0) {
    flags.push(`Unofficial domain uses high-trust lure terms (${lureTokensInHost.slice(0, 3).join(', ')})`);
    riskScore += Math.min(24, lureTokensInHost.length * 10);
  }

  // 10. Open redirect or base64 payload in query string
  if (/(redirect|next|url|target|dest|return|goto)=/i.test(parsed.search)) {
    const hasBase64Hint = /=(aHR0c|http)/i.test(parsed.search);
    flags.push(
      hasBase64Hint
        ? 'Contains an encoded/external redirect parameter capable of bouncing victims to another malicious site'
        : 'Contains a redirect parameter that may forward users off-site'
    );
    riskScore += hasBase64Hint ? 28 : 14;
  }

  // 11. Dangerous executable / installer extension
  if (/\.(apk|exe|msi|scr|bat|ps1|vbs|iso|dmg|jar)(\?|$)/i.test(parsed.pathname)) {
    flags.push('Links directly to an executable or sideloaded app installer (.apk/.exe/.scr)');
    riskScore += 45;
  }

  // 12. Very long obfuscated URL
  if (rawUrl.length > 120 && !officialBrand) {
    flags.push('Unusually long URL with tracking or obfuscation parameters');
    riskScore += 10;
  }

  // Official domain dampening when no @ or open-redirect trap is present
  if (officialBrand && !rawUrl.includes('@') && !/(redirect|url|goto)=http/i.test(parsed.search)) {
    flags.push(`Verified official domain for ${officialBrand.name}`);
    riskScore = Math.max(0, Math.min(riskScore, 12));
  }

  const finalScore = Math.max(0, Math.min(100, riskScore));

  return {
    rawUrl,
    normalizedUrl,
    protocol: hadExplicitHttp ? 'http:' : parsed.protocol,
    hostname,
    registrableDomain,
    tld,
    flags,
    riskScore: finalScore,
    verdict: scoreToTier(finalScore),
    brandMatch,
    liveChecked: false,
  };
}
