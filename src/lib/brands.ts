import type { BrandMatch } from '@/types/scam';

export interface KnownBrand {
  name: string;
  category: string;
  aliases: string[];
  officialDomains: string[];
}

export const KNOWN_BRANDS: KnownBrand[] = [
  // Global Tech & Platforms
  { name: 'Google', category: 'Tech / Cloud', aliases: ['google', 'gmail', 'gsuite', 'workspace'], officialDomains: ['google.com', 'gmail.com', 'accounts.google.com', 'youtube.com'] },
  { name: 'Microsoft', category: 'Tech / Cloud', aliases: ['microsoft', 'office365', 'outlook', 'onedrive', 'msft', 'windows'], officialDomains: ['microsoft.com', 'live.com', 'outlook.com', 'office.com', 'microsoftonline.com'] },
  { name: 'Apple', category: 'Tech / Cloud', aliases: ['apple', 'icloud', 'appstore', 'itunes', 'appleid'], officialDomains: ['apple.com', 'icloud.com'] },
  { name: 'Meta / Facebook', category: 'Social', aliases: ['facebook', 'meta', 'fb', 'messenger'], officialDomains: ['facebook.com', 'meta.com', 'fb.com', 'messenger.com'] },
  { name: 'Instagram', category: 'Social', aliases: ['instagram', 'insta'], officialDomains: ['instagram.com'] },
  { name: 'WhatsApp', category: 'Messaging', aliases: ['whatsapp', 'whatapp'], officialDomains: ['whatsapp.com', 'wa.me'] },
  { name: 'Telegram', category: 'Messaging', aliases: ['telegram'], officialDomains: ['telegram.org', 't.me'] },
  { name: 'LinkedIn', category: 'Social', aliases: ['linkedin'], officialDomains: ['linkedin.com'] },
  { name: 'Netflix', category: 'Streaming', aliases: ['netflix'], officialDomains: ['netflix.com'] },
  { name: 'GitHub', category: 'Developer', aliases: ['github'], officialDomains: ['github.com', 'github.io'] },
  { name: 'Discord', category: 'Messaging', aliases: ['discord'], officialDomains: ['discord.com', 'discord.gg'] },
  { name: 'Zoom', category: 'Collaboration', aliases: ['zoom'], officialDomains: ['zoom.us', 'zoom.com'] },
  { name: 'Adobe', category: 'Software', aliases: ['adobe', 'acrobat', 'docusign'], officialDomains: ['adobe.com', 'docusign.com', 'docusign.net'] },

  // Global Finance & Payments
  { name: 'PayPal', category: 'Payments', aliases: ['paypal'], officialDomains: ['paypal.com', 'paypal.me'] },
  { name: 'Stripe', category: 'Payments', aliases: ['stripe'], officialDomains: ['stripe.com'] },
  { name: 'Chase', category: 'Banking', aliases: ['chase', 'jpmorgan'], officialDomains: ['chase.com', 'jpmorgan.com'] },
  { name: 'Bank of America', category: 'Banking', aliases: ['bankofamerica', 'bofa'], officialDomains: ['bankofamerica.com'] },
  { name: 'Wells Fargo', category: 'Banking', aliases: ['wellsfargo'], officialDomains: ['wellsfargo.com'] },
  { name: 'Citibank', category: 'Banking', aliases: ['citibank', 'citi'], officialDomains: ['citi.com', 'citibank.com', 'citibank.co.in'] },
  { name: 'HSBC', category: 'Banking', aliases: ['hsbc'], officialDomains: ['hsbc.com', 'hsbc.co.in', 'hsbc.co.uk'] },
  { name: 'American Express', category: 'Payments', aliases: ['amex', 'americanexpress'], officialDomains: ['americanexpress.com'] },

  // Indian Banking, UPI & Fintech
  { name: 'State Bank of India (SBI)', category: 'Banking', aliases: ['sbi', 'onlinesbi', 'yonosbi', 'statebank'], officialDomains: ['sbi.co.in', 'onlinesbi.sbi', 'onlinesbi.com'] },
  { name: 'HDFC Bank', category: 'Banking', aliases: ['hdfc', 'hdfcbank'], officialDomains: ['hdfcbank.com', 'hdfc.com'] },
  { name: 'ICICI Bank', category: 'Banking', aliases: ['icici', 'icicibank'], officialDomains: ['icicibank.com'] },
  { name: 'Axis Bank', category: 'Banking', aliases: ['axisbank', 'axis'], officialDomains: ['axisbank.com'] },
  { name: 'Kotak Mahindra Bank', category: 'Banking', aliases: ['kotak', 'kotakbank'], officialDomains: ['kotak.com', 'kotakbank.com'] },
  { name: 'Paytm', category: 'UPI / Fintech', aliases: ['paytm'], officialDomains: ['paytm.com', 'paytmbank.com'] },
  { name: 'PhonePe', category: 'UPI / Fintech', aliases: ['phonepe'], officialDomains: ['phonepe.com'] },
  { name: 'Google Pay / GPay', category: 'UPI / Fintech', aliases: ['gpay', 'googlepay'], officialDomains: ['pay.google.com'] },
  { name: 'Razorpay', category: 'Payments', aliases: ['razorpay'], officialDomains: ['razorpay.com'] },
  { name: 'NPCI / BHIM', category: 'UPI / Fintech', aliases: ['npci', 'bhimupi', 'bhim'], officialDomains: ['npci.org.in', 'bhimupi.org.in'] },

  // E-Commerce & Travel
  { name: 'Amazon', category: 'E-Commerce', aliases: ['amazon', 'amzn', 'primevideo'], officialDomains: ['amazon.com', 'amazon.in', 'amazon.co.uk', 'amzn.to'] },
  { name: 'Flipkart', category: 'E-Commerce', aliases: ['flipkart'], officialDomains: ['flipkart.com'] },
  { name: 'Myntra', category: 'E-Commerce', aliases: ['myntra'], officialDomains: ['myntra.com'] },
  { name: 'eBay', category: 'E-Commerce', aliases: ['ebay'], officialDomains: ['ebay.com'] },
  { name: 'Walmart', category: 'E-Commerce', aliases: ['walmart'], officialDomains: ['walmart.com'] },
  { name: 'Zomato', category: 'Food Delivery', aliases: ['zomato'], officialDomains: ['zomato.com'] },
  { name: 'Swiggy', category: 'Food Delivery', aliases: ['swiggy'], officialDomains: ['swiggy.com'] },

  // Logistics & Courier
  { name: 'DHL', category: 'Courier', aliases: ['dhl', 'dhlexpress'], officialDomains: ['dhl.com', 'dhl.de'] },
  { name: 'FedEx', category: 'Courier', aliases: ['fedex'], officialDomains: ['fedex.com'] },
  { name: 'UPS', category: 'Courier', aliases: ['ups'], officialDomains: ['ups.com'] },
  { name: 'USPS', category: 'Courier', aliases: ['usps'], officialDomains: ['usps.com'] },
  { name: 'India Post', category: 'Courier', aliases: ['indiapost'], officialDomains: ['indiapost.gov.in'] },
  { name: 'BlueDart', category: 'Courier', aliases: ['bluedart'], officialDomains: ['bluedart.com'] },
  { name: 'Delhivery', category: 'Courier', aliases: ['delhivery'], officialDomains: ['delhivery.com'] },

  // Crypto & Wallets
  { name: 'Binance', category: 'Crypto', aliases: ['binance'], officialDomains: ['binance.com', 'binance.us'] },
  { name: 'Coinbase', category: 'Crypto', aliases: ['coinbase'], officialDomains: ['coinbase.com'] },
  { name: 'MetaMask', category: 'Crypto', aliases: ['metamask'], officialDomains: ['metamask.io'] },
  { name: 'Trust Wallet', category: 'Crypto', aliases: ['trustwallet'], officialDomains: ['trustwallet.com'] },
  { name: 'Ledger', category: 'Crypto', aliases: ['ledger'], officialDomains: ['ledger.com'] },

  // Telecom & Government
  { name: 'Airtel', category: 'Telecom', aliases: ['airtel'], officialDomains: ['airtel.in', 'airtel.com'] },
  { name: 'Jio', category: 'Telecom', aliases: ['jio', 'myjio'], officialDomains: ['jio.com'] },
  { name: 'Income Tax India', category: 'Government', aliases: ['incometax', 'incometaxindia', 'efiling'], officialDomains: ['incometax.gov.in', 'incometaxindia.gov.in'] },
  { name: 'UIDAI / Aadhaar', category: 'Government', aliases: ['uidai', 'aadhaar', 'aadhar'], officialDomains: ['uidai.gov.in'] },
  { name: 'EPFO', category: 'Government', aliases: ['epfo', 'epfindia'], officialDomains: ['epfindia.gov.in'] },
  { name: 'IRS', category: 'Government', aliases: ['irs'], officialDomains: ['irs.gov'] },
];

export const SUSPICIOUS_TLDS = new Set([
  'top', 'xyz', 'tk', 'ml', 'ga', 'cf', 'gq', 'work', 'click', 'link',
  'zip', 'mov', 'cfd', 'rest', 'shop', 'support', 'live', 'icu', 'vip',
  'cam', 'loan', 'win', 'bid', 'buzz', 'fit', 'monster', 'quest', 'sbs',
  'bond', 'cyou', 'surf', 'online', 'site', 'website', 'club', 'info',
  'ru', 'su',
]);

export const URL_SHORTENERS = new Set([
  'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'rb.gy', 'is.gd', 'cutt.ly',
  'ow.ly', 'shorturl.at', 'rebrand.ly', 'tiny.cc', 'v.gd', 's.id',
  'buff.ly', 'clck.ru', 'urlz.fr', 'shorte.st', 'adf.ly',
]);

export const FREE_WEBMAIL_DOMAINS = new Set([
  'gmail.com', 'yahoo.com', 'outlook.com', 'hotmail.com', 'live.com',
  'aol.com', 'proton.me', 'protonmail.com', 'icloud.com', 'mail.com',
  'yandex.com', 'zoho.com', 'gmx.com', 'rediffmail.com',
]);

export const PHISHING_LURE_TOKENS = [
  'login', 'signin', 'verify', 'secure', 'security', 'account', 'update',
  'kyc', 'support', 'helpdesk', 'alert', 'billing', 'payment', 'refund',
  'claim', 'reward', 'bonus', 'gift', 'auth', 'portal', 'recover',
  'unlock', 'suspended', 'confirm', 'wallet', 'connect', 'parcel', 'customs',
];

const CONFUSABLE_CHAR_MAP: Record<string, string> = {
  // Cyrillic / Greek visual homoglyphs
  '\u0430': 'a', '\u0410': 'a',
  '\u0435': 'e', '\u0415': 'e',
  '\u043e': 'o', '\u041e': 'o',
  '\u0440': 'p', '\u0420': 'p',
  '\u0441': 'c', '\u0421': 'c',
  '\u0443': 'y', '\u0423': 'y',
  '\u0445': 'x', '\u0425': 'x',
  '\u0456': 'i', '\u0406': 'i',
  '\u0455': 's', '\u0405': 's',
  '\u0458': 'j', '\u0408': 'j',
  '\u043a': 'k', '\u041a': 'k',
  '\u043c': 'm', '\u041c': 'm',
  '\u043d': 'h', '\u041d': 'h',
  '\u0442': 't', '\u0422': 't',
  '\u03bf': 'o', '\u039f': 'o',
  '\u03b1': 'a', '\u0391': 'a',
  '\u03b5': 'e', '\u0395': 'e',
  '\u03b9': 'i', '\u0399': 'i',
  // Common leetspeak substitutions
  '0': 'o',
  '1': 'l',
  '3': 'e',
  '4': 'a',
  '5': 's',
  '7': 't',
  '8': 'b',
};

export function hasNonAsciiConfusables(input: string): boolean {
  return /[^\x00-\x7F]/.test(input);
}

export function normalizeConfusables(input: string): string {
  let out = '';
  for (const ch of input.toLowerCase()) {
    out += CONFUSABLE_CHAR_MAP[ch] ?? ch;
  }
  return out
    .replace(/rn/g, 'm')
    .replace(/vv/g, 'w')
    .replace(/cl/g, 'd');
}

export function levenshteinDistance(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  if (m === 0) return n;
  if (n === 0) return m;

  const dp: number[][] = Array.from({ length: m + 1 }, () => new Array(n + 1).fill(0));
  for (let i = 0; i <= m; i++) dp[i][0] = i;
  for (let j = 0; j <= n; j++) dp[0][j] = j;

  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(
        dp[i - 1][j] + 1,
        dp[i][j - 1] + 1,
        dp[i - 1][j - 1] + cost
      );
      if (
        i > 1 &&
        j > 1 &&
        a[i - 1] === b[j - 2] &&
        a[i - 2] === b[j - 1]
      ) {
        dp[i][j] = Math.min(dp[i][j], dp[i - 2][j - 2] + 1);
      }
    }
  }
  return dp[m][n];
}

export function extractRegistrableDomain(hostname: string): string {
  const clean = hostname.toLowerCase().replace(/\.+$/, '');
  const parts = clean.split('.').filter(Boolean);
  if (parts.length <= 2) return clean;

  // Handle common 2-level ccTLDs such as .co.in, .co.uk, .org.in, .gov.in
  const lastTwo = `${parts[parts.length - 2]}.${parts[parts.length - 1]}`;
  const multiLevelSuffixes = new Set([
    'co.in', 'org.in', 'gov.in', 'net.in', 'ac.in',
    'co.uk', 'org.uk', 'gov.uk', 'ac.uk',
    'com.au', 'net.au', 'org.au', 'co.jp', 'com.br', 'com.sg',
  ]);
  if (multiLevelSuffixes.has(lastTwo) && parts.length >= 3) {
    return `${parts[parts.length - 3]}.${lastTwo}`;
  }
  return lastTwo;
}

export function isOfficialBrandDomain(hostname: string): KnownBrand | undefined {
  const cleanHost = hostname.toLowerCase().replace(/\.+$/, '');
  for (const brand of KNOWN_BRANDS) {
    for (const official of brand.officialDomains) {
      if (cleanHost === official || cleanHost.endsWith(`.${official}`)) {
        return brand;
      }
    }
  }
  return undefined;
}

export function detectBrandImpersonation(hostname: string): BrandMatch | undefined {
  const cleanHost = hostname.toLowerCase().replace(/\.+$/, '');
  if (!cleanHost || /^\d{1,3}(\.\d{1,3}){3}$/.test(cleanHost)) {
    return undefined;
  }

  // Exact official domain or valid subdomain of an official domain is safe
  if (isOfficialBrandDomain(cleanHost)) {
    return undefined;
  }

  const registrable = extractRegistrableDomain(cleanHost);
  const tld = registrable.split('.').pop() ?? '';
  const labels = cleanHost.split('.');
  const subdomainPart = labels.slice(0, Math.max(0, labels.length - registrable.split('.').length)).join('.');

  // 1. Subdomain trick: e.g., paypal.com.verify-account.top or sbi.co.in.kyc.xyz
  for (const brand of KNOWN_BRANDS) {
    for (const official of brand.officialDomains) {
      const officialPrefix = official.split('.')[0];
      if (
        subdomainPart.includes(official) ||
        (officialPrefix.length >= 4 && subdomainPart.split('.').includes(officialPrefix))
      ) {
        return {
          detectedToken: cleanHost,
          impersonatedBrand: brand.name,
          category: brand.category,
          officialDomains: brand.officialDomains,
          similarityScore: 0.96,
          technique: 'subdomain_trick',
          explanation: `Places "${brand.name}" inside a deceptive subdomain while the actual controlling domain is "${registrable}".`,
        };
      }
    }
  }

  // 2. Check domain labels (both raw and confusable-normalized)
  const domainCore = registrable.split('.')[0] ?? '';
  const tokens = cleanHost
    .split(/[.-]/)
    .filter((t) => t.length >= 3 && !PHISHING_LURE_TOKENS.includes(t) && t !== tld);

  const normalizedCore = normalizeConfusables(domainCore);
  const isPunycode = cleanHost.includes('xn--');
  const hasConfusable = hasNonAsciiConfusables(cleanHost);

  for (const brand of KNOWN_BRANDS) {
    for (const alias of brand.aliases) {
      if (alias.length < 3) continue;

      // Homoglyph / Punycode check
      if ((isPunycode || hasConfusable) && (normalizedCore.includes(alias) || levenshteinDistance(normalizedCore, alias) <= 1)) {
        return {
          detectedToken: registrable,
          impersonatedBrand: brand.name,
          category: brand.category,
          officialDomains: brand.officialDomains,
          similarityScore: 0.97,
          technique: 'homoglyph',
          explanation: `Uses IDN/Unicode confusable characters ("${registrable}") that visually mimic "${brand.name}".`,
        };
      }

      // Exact brand token embedded with hyphen/lure words (combosquatting) or wrong TLD
      if (domainCore === alias) {
        return {
          detectedToken: registrable,
          impersonatedBrand: brand.name,
          category: brand.category,
          officialDomains: brand.officialDomains,
          similarityScore: 0.95,
          technique: 'tld_abuse',
          explanation: `Uses the exact brand name "${alias}" on an unofficial domain "${registrable}" instead of ${brand.officialDomains.join(' / ')}.`,
        };
      }

      const rawContainsAlias = domainCore.includes(alias);
      const normContainsAlias = normalizedCore.includes(alias);
      const hasLure = PHISHING_LURE_TOKENS.some((lure) => cleanHost.includes(lure));

      if ((rawContainsAlias || normContainsAlias) && alias.length >= 3) {
        // Avoid false positives like "ups" inside "backups" or "setup" unless hyphenated/lure-paired
        const boundaryMatch = new RegExp(`(^|[-.])${alias}($|[-.])`).test(cleanHost) ||
          new RegExp(`(^|[-.])${alias}($|[-.])`).test(normalizeConfusables(cleanHost));

        if (boundaryMatch || (alias.length >= 5 && (hasLure || !rawContainsAlias))) {
          return {
            detectedToken: registrable,
            impersonatedBrand: brand.name,
            category: brand.category,
            officialDomains: brand.officialDomains,
            similarityScore: rawContainsAlias ? 0.91 : 0.94,
            technique: rawContainsAlias ? 'combosquatting' : 'typosquatting',
            explanation: rawContainsAlias
              ? `Combines "${brand.name}" with lure/extra tokens in "${registrable}" (official: ${brand.officialDomains[0]}).`
              : `Substitutes lookalike characters (e.g. 0/O, 1/l, rn/m) in "${registrable}" to impersonate "${brand.name}".`,
          };
        }
      }

      // Levenshtein typosquatting against tokens & domainCore
      const candidates = [domainCore, ...tokens];
      for (const candidate of candidates) {
        if (alias.length < 4 && candidate !== alias) continue;
        const normCandidate = normalizeConfusables(candidate);
        const distRaw = levenshteinDistance(candidate, alias);
        const distNorm = levenshteinDistance(normCandidate, alias);
        const maxDist = alias.length >= 7 ? 2 : 1;

        if ((distRaw > 0 && distRaw <= maxDist) || (distNorm <= maxDist && candidate !== alias)) {
          // Avoid ultra-common English words matching short aliases (e.g. "sale" vs "safe", "site" vs "citi")
          if (alias.length <= 4 && distRaw >= 1 && distNorm >= 1) continue;
          const similarity = Number((1 - Math.min(distRaw, distNorm) / Math.max(alias.length, candidate.length)).toFixed(2));
          return {
            detectedToken: registrable,
            impersonatedBrand: brand.name,
            category: brand.category,
            officialDomains: brand.officialDomains,
            similarityScore: Math.max(0.8, similarity),
            technique: 'typosquatting',
            explanation: `Domain "${registrable}" is ${Math.min(distRaw, distNorm)} edit(s) away from "${brand.name}" (official: ${brand.officialDomains[0]}).`,
          };
        }
      }
    }
  }

  return undefined;
}

export function detectDisplayNameBrandSpoof(displayName: string, senderDomain: string): BrandMatch | undefined {
  if (!displayName || !senderDomain) return undefined;
  const lowerName = displayName.toLowerCase();
  const cleanDomain = senderDomain.toLowerCase();

  for (const brand of KNOWN_BRANDS) {
    const mentionsBrand =
      lowerName.includes(brand.name.toLowerCase()) ||
      brand.aliases.some((a) => a.length >= 4 && new RegExp(`\\b${a}\\b`, 'i').test(lowerName));

    if (!mentionsBrand) continue;

    const matchesOfficial = brand.officialDomains.some(
      (official) => cleanDomain === official || cleanDomain.endsWith(`.${official}`)
    );

    if (!matchesOfficial) {
      return {
        detectedToken: `${displayName} <@${cleanDomain}>`,
        impersonatedBrand: brand.name,
        category: brand.category,
        officialDomains: brand.officialDomains,
        similarityScore: 0.95,
        technique: 'display_name_spoof',
        explanation: `Display name claims to be "${brand.name}", but the actual email domain "${cleanDomain}" is NOT an official ${brand.name} domain (${brand.officialDomains.join(', ')}).`,
      };
    }
  }

  return undefined;
}
