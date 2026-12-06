import {
  detectBrandImpersonation,
  detectDisplayNameBrandSpoof,
  extractRegistrableDomain,
  FREE_WEBMAIL_DOMAINS,
  SUSPICIOUS_TLDS,
} from '@/lib/brands';
import type { EmailHeaderForensics } from '@/types/scam';

interface ParsedAddress {
  raw: string;
  displayName?: string;
  email?: string;
  domain?: string;
}

function parseEmailAddressField(rawValue?: string): ParsedAddress {
  if (!rawValue) return { raw: '' };
  const trimmed = rawValue.trim();

  // Match: "Display Name" <user@domain.com> or Display Name <user@domain.com>
  const bracketMatch = trimmed.match(/^(.*?)\s*<([^<>\s]+@[^<>\s]+)>/);
  if (bracketMatch) {
    const displayName = bracketMatch[1].replace(/^["']|["']$/g, '').trim() || undefined;
    const email = bracketMatch[2].trim().toLowerCase();
    const domain = email.split('@')[1]?.toLowerCase();
    return { raw: trimmed, displayName, email, domain };
  }

  // Plain email address
  const plainMatch = trimmed.match(/([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/);
  if (plainMatch) {
    const email = plainMatch[1].toLowerCase();
    const domain = email.split('@')[1]?.toLowerCase();
    return { raw: trimmed, email, domain };
  }

  return { raw: trimmed };
}

export function extractInlineHeadersFromText(text: string): {
  extractedHeaders: string;
  bodyWithoutHeaders: string;
} {
  const lines = text.split(/\r?\n/);
  const headerLineRegex =
    /^(From|Reply-To|Return-Path|To|Subject|Date|Authentication-Results|Received-SPF|DKIM-Signature|DMARC|X-Originating-IP|X-Mailer|Message-ID)\s*:/i;

  let headerEnd = 0;
  let matchedCount = 0;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (headerLineRegex.test(line)) {
      matchedCount++;
      headerEnd = i + 1;
    } else if (matchedCount > 0 && /^\s+\S/.test(line)) {
      // Folded header continuation
      headerEnd = i + 1;
    } else if (matchedCount > 0 && line.trim() === '') {
      headerEnd = i + 1;
      break;
    } else {
      break;
    }
  }

  if (matchedCount >= 2) {
    return {
      extractedHeaders: lines.slice(0, headerEnd).join('\n').trim(),
      bodyWithoutHeaders: lines.slice(headerEnd).join('\n').trim(),
    };
  }

  return { extractedHeaders: '', bodyWithoutHeaders: text };
}

function parseHeaderMap(rawHeaders: string): Record<string, string> {
  const map: Record<string, string> = {};
  const lines = rawHeaders.split(/\r?\n/);
  let currentKey = '';

  for (const line of lines) {
    if (/^\s+/.test(line) && currentKey) {
      map[currentKey] = `${map[currentKey]} ${line.trim()}`.trim();
      continue;
    }
    const idx = line.indexOf(':');
    if (idx > 0) {
      const key = line.slice(0, idx).trim().toLowerCase();
      const val = line.slice(idx + 1).trim();
      if (map[key]) {
        map[key] = `${map[key]} | ${val}`;
      } else {
        map[key] = val;
      }
      currentKey = key;
    }
  }
  return map;
}

export function analyzeEmailHeaders(rawHeaders?: string, senderInfo?: string): EmailHeaderForensics {
  const combinedSource = [rawHeaders?.trim(), senderInfo?.includes('@') ? `From: ${senderInfo.trim()}` : '']
    .filter(Boolean)
    .join('\n');

  if (!combinedSource) {
    return {
      present: false,
      spfStatus: 'unknown',
      dkimStatus: 'unknown',
      dmarcStatus: 'unknown',
      mismatches: [],
      findings: [],
      headerRiskScore: 0,
    };
  }

  const headers = parseHeaderMap(combinedSource);
  const from = parseEmailAddressField(headers['from']);
  const replyTo = parseEmailAddressField(headers['reply-to']);
  const returnPath = parseEmailAddressField(headers['return-path']);
  const subject = headers['subject'];
  const authResults = `${headers['authentication-results'] ?? ''} ${headers['received-spf'] ?? ''}`.toLowerCase();

  let spfStatus: EmailHeaderForensics['spfStatus'] = 'unknown';
  if (/spf=fail/i.test(authResults) || /\bfail\b.*sender ip/i.test(headers['received-spf'] ?? '')) spfStatus = 'fail';
  else if (/spf=softfail/i.test(authResults)) spfStatus = 'softfail';
  else if (/spf=none/i.test(authResults)) spfStatus = 'none';
  else if (/spf=pass/i.test(authResults)) spfStatus = 'pass';

  let dkimStatus: EmailHeaderForensics['dkimStatus'] = 'unknown';
  if (/dkim=fail/i.test(authResults)) dkimStatus = 'fail';
  else if (/dkim=none/i.test(authResults)) dkimStatus = 'none';
  else if (/dkim=pass/i.test(authResults) || headers['dkim-signature']) dkimStatus = 'pass';

  let dmarcStatus: EmailHeaderForensics['dmarcStatus'] = 'unknown';
  if (/dmarc=fail/i.test(authResults)) dmarcStatus = 'fail';
  else if (/dmarc=none/i.test(authResults)) dmarcStatus = 'none';
  else if (/dmarc=pass/i.test(authResults)) dmarcStatus = 'pass';

  const mismatches: string[] = [];
  const findings: EmailHeaderForensics['findings'] = [];
  let headerRiskScore = 0;

  // 1. Display-name brand spoofing
  const displayNameSpoof =
    from.displayName && from.domain
      ? detectDisplayNameBrandSpoof(from.displayName, from.domain)
      : undefined;

  if (displayNameSpoof) {
    findings.push({
      severity: 'critical',
      title: `Display-Name Brand Spoof (${displayNameSpoof.impersonatedBrand})`,
      detail: displayNameSpoof.explanation,
    });
    mismatches.push(`Display name "${from.displayName}" ≠ sender domain "${from.domain}"`);
    headerRiskScore += 42;
  }

  // 2. From domain impersonation
  if (from.domain) {
    const fromBrandLookalike = detectBrandImpersonation(from.domain);
    if (fromBrandLookalike) {
      findings.push({
        severity: 'critical',
        title: `Lookalike Sender Domain (${from.domain})`,
        detail: fromBrandLookalike.explanation,
      });
      headerRiskScore += 40;
    }

    const fromTld = from.domain.split('.').pop() ?? '';
    if (SUSPICIOUS_TLDS.has(fromTld)) {
      findings.push({
        severity: 'high',
        title: `High-Risk Sender TLD (.${fromTld})`,
        detail: `The sender domain "${from.domain}" uses a TLD commonly abused for disposable phishing infrastructure.`,
      });
      headerRiskScore += 20;
    }

    // Free webmail pretending to be official desk/support/HR
    if (
      FREE_WEBMAIL_DOMAINS.has(from.domain) &&
      from.displayName &&
      /(bank|support|security|billing|official|admin|hr|payroll|police|tax|verify)/i.test(from.displayName)
    ) {
      findings.push({
        severity: 'high',
        title: 'Official Role Using Free Consumer Webmail',
        detail: `"${from.displayName}" is sending from free webmail (${from.domain}) instead of a corporate or institutional domain.`,
      });
      headerRiskScore += 26;
    }
  }

  // 3. From vs Reply-To domain mismatch
  if (from.domain && replyTo.domain) {
    const fromRoot = extractRegistrableDomain(from.domain);
    const replyRoot = extractRegistrableDomain(replyTo.domain);
    if (fromRoot !== replyRoot) {
      mismatches.push(`From (${from.domain}) ≠ Reply-To (${replyTo.domain})`);
      const replyFree = FREE_WEBMAIL_DOMAINS.has(replyRoot);
      findings.push({
        severity: replyFree ? 'critical' : 'high',
        title: 'Reply-To Address Hijack / Domain Mismatch',
        detail: `Replies are silently routed to "${replyTo.email}" (${replyRoot}), a completely different domain from the visible From address "${from.email}".`,
      });
      headerRiskScore += replyFree ? 38 : 26;
    }
  }

  // 4. From vs Return-Path mismatch
  if (from.domain && returnPath.domain) {
    const fromRoot = extractRegistrableDomain(from.domain);
    const returnRoot = extractRegistrableDomain(returnPath.domain);
    if (fromRoot !== returnRoot) {
      mismatches.push(`From (${from.domain}) ≠ Return-Path (${returnPath.domain})`);
      findings.push({
        severity: 'medium',
        title: 'Return-Path / Envelope Sender Mismatch',
        detail: `Bounce envelope Return-Path points to "${returnPath.email}" rather than "${fromRoot}", which can indicate spoofed or unaligned mail relays.`,
      });
      headerRiskScore += 18;
    }
  }

  // 5. SPF / DKIM / DMARC failures
  if (spfStatus === 'fail' || spfStatus === 'softfail') {
    findings.push({
      severity: spfStatus === 'fail' ? 'critical' : 'high',
      title: `SPF Authentication ${spfStatus === 'fail' ? 'Failed' : 'Soft-Failed'}`,
      detail: 'The sending mail server IP is NOT authorized by the claimed domain’s SPF policy.',
    });
    headerRiskScore += spfStatus === 'fail' ? 32 : 20;
  }

  if (dkimStatus === 'fail' || dkimStatus === 'none') {
    findings.push({
      severity: dkimStatus === 'fail' ? 'high' : 'medium',
      title: dkimStatus === 'fail' ? 'DKIM Cryptographic Signature Failed' : 'Missing DKIM Signature',
      detail: 'The message lacks a valid DKIM signature proving authenticity and integrity in transit.',
    });
    headerRiskScore += dkimStatus === 'fail' ? 25 : 12;
  }

  if (dmarcStatus === 'fail') {
    findings.push({
      severity: 'critical',
      title: 'DMARC Policy Failed',
      detail: 'Both domain alignment and authentication checks failed DMARC verification — strong indicator of sender spoofing.',
    });
    headerRiskScore += 32;
  }

  // 6. All auth passing mitigating note
  if (spfStatus === 'pass' && dkimStatus === 'pass' && dmarcStatus === 'pass' && mismatches.length === 0) {
    findings.push({
      severity: 'low',
      title: 'SPF, DKIM & DMARC Passed with Aligned Domains',
      detail: 'Cryptographic sender authentication checks passed; still verify link destinations and message requests.',
    });
  }

  return {
    present: Boolean(rawHeaders?.trim() || from.email),
    fromRaw: from.raw || undefined,
    fromDisplayName: from.displayName,
    fromEmail: from.email,
    fromDomain: from.domain,
    replyToEmail: replyTo.email,
    replyToDomain: replyTo.domain,
    returnPathEmail: returnPath.email,
    returnPathDomain: returnPath.domain,
    subject,
    spfStatus,
    dkimStatus,
    dmarcStatus,
    displayNameSpoof,
    mismatches,
    findings,
    headerRiskScore: Math.min(100, headerRiskScore),
  };
}
