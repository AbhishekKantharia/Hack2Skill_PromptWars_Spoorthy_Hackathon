import { isOfficialBrandDomain } from '@/lib/brands';
import {
  analyzeEmailHeaders,
  extractInlineHeadersFromText,
} from '@/lib/email-forensics';
import {
  analyzeUrlStatic,
  extractUrlsWithOffsets,
} from '@/lib/url-analyzer';
import type {
  ActionGuidance,
  ChannelType,
  DimensionScores,
  EffectiveChannel,
  HighlightedSpan,
  KillChainStep,
  MitigatingSignal,
  PsychologicalTactic,
  RedFlag,
  RiskTier,
  ScamAnalysisResult,
  ScamCategory,
  Severity,
  UrlForensicReport,
} from '@/types/scam';

interface SignalRule {
  id: string;
  title: string;
  category: string;
  dimension: keyof DimensionScores;
  severity: Severity;
  weight: number;
  tactic?: string;
  cialdiniPrinciple?: string;
  patterns: RegExp[];
  explanation: string;
  scamHint?: ScamCategory;
}

const SIGNAL_RULES: SignalRule[] = [
  // Urgency & Coercion
  {
    id: 'urgency-deadline',
    title: 'Artificial Time Pressure',
    category: 'Urgency Trap',
    dimension: 'urgencyAndCoercion',
    severity: 'high',
    weight: 18,
    tactic: 'Scarcity & Time-Pressure Panic',
    cialdiniPrinciple: 'Scarcity',
    patterns: [
      /\bwithin\s+\d+\s*(?:minutes?|mins?|hours?|hrs?|days?)\b/gi,
      /\b(?:urgent(?:ly)?|immediately|right now|act now|today only|expires?\s+(?:soon|today|in)|final\s+(?:notice|warning)|last\s+chance|limited\s+slots?)\b/gi,
    ],
    explanation:
      'Creates panic with an artificial countdown so you react before verifying through an official channel.',
  },
  {
    id: 'account-suspension-threat',
    title: 'Account Suspension / Penalty Threat',
    category: 'Fear & Coercion',
    dimension: 'urgencyAndCoercion',
    severity: 'high',
    weight: 22,
    tactic: 'Fear & Loss Aversion',
    cialdiniPrinciple: 'Loss Aversion',
    patterns: [
      /\b(?:permanently\s+blocked|account\s+(?:will\s+be\s+)?(?:blocked|suspended|frozen|deactivated|closed|terminated|limited)|kyc\s+(?:expired|incomplete|suspended)|sim\s+(?:will\s+be\s+)?blocked|disconnected\s+tonight|avoid\s+(?:penalty|legal\s+action)|cannot\s+be\s+reversed)\b/gi,
    ],
    explanation:
      'Threatens sudden loss of banking, telecom, or account access to override critical thinking.',
    scamHint: 'Credential Phishing',
  },
  {
    id: 'legal-extortion-threat',
    title: 'Law Enforcement / Extortion Coercion',
    category: 'Extortion / Digital Arrest',
    dimension: 'urgencyAndCoercion',
    severity: 'critical',
    weight: 30,
    tactic: 'Authority Intimidation',
    cialdiniPrinciple: 'Authority',
    patterns: [
      /\b(?:digital\s+arrest|arrest\s+warrant|court\s+summons|non-bailable|money\s+laundering|narcotics|customs\s+seizure|police\s+complaint|cyber\s*crime\s+(?:branch|cell|notice)|cbi\s+officer|enforcement\s+directorate|stay\s+on\s+(?:video|skype)\s+call)\b/gi,
    ],
    explanation:
      'Mimics police, customs, or courts to intimidate targets into secrecy and coerced transfers ("digital arrest" extortion).',
    scamHint: 'Extortion / Digital Arrest',
  },

  // Financial & Credential Harvesting Traps
  {
    id: 'credential-otp-harvest',
    title: 'Sensitive Credential / OTP / CVV Request',
    category: 'Credential Harvesting',
    dimension: 'financialAndCredentialTrap',
    severity: 'critical',
    weight: 34,
    tactic: 'Direct Credential Extraction',
    patterns: [
      /\b(?:share|send|enter|verify|confirm|provide|submit)\s+(?:your\s+)?(?:6-digit\s+|4-digit\s+)?(?:otp|pin|cvv|mpin|upi\s+pin|atm\s+pin|password|passcode|card\s+details|netbanking|pan\s+details)\b/gi,
      /\b(?:seed\s+phrase|recovery\s+phrase|12-word|24-word|private\s+key|mnemonic)\b/gi,
    ],
    explanation:
      'Legitimate banks, support teams, and platforms never ask you to share OTPs, PINs, CVVs, passwords, or wallet seed phrases.',
    scamHint: 'Credential Phishing',
  },
  {
    id: 'remote-access-trap',
    title: 'Remote Screen-Control App Trap',
    category: 'Malware / Remote Access',
    dimension: 'financialAndCredentialTrap',
    severity: 'critical',
    weight: 34,
    tactic: 'Device Takeover Setup',
    patterns: [
      /\b(?:anydesk|teamviewer|quicksupport|rustdesk|ultraviewer|supremo|alpemix|install\s+remote\s+access|screen\s+sharing\s+app)\b/gi,
    ],
    explanation:
      'Attackers instruct victims to install remote-desktop tools so they can view OTPs and drain bank/UPI apps silently.',
    scamHint: 'Malware / Remote Access Trap',
  },
  {
    id: 'advance-fee-giftcard-upi',
    title: 'Advance Fee / Gift Card / Unverified Payment Demand',
    category: 'Advance-Fee / Payment Trap',
    dimension: 'financialAndCredentialTrap',
    severity: 'critical',
    weight: 28,
    tactic: 'Irreversible Payment Extraction',
    patterns: [
      /\b(?:refundable\s+(?:fee|deposit)|activation\s+fee|registration\s+fee|processing\s+fee|clearance\s+fee|customs\s+(?:fee|duty)|gift\s+card|voucher\s+pins?|wire\s+transfer|pay\s+(?:via\s+)?upi|scan\s+(?:the\s+)?qr\s+to\s+receive)\b/gi,
      /\b[a-z0-9._-]{3,}@(?:okaxis|okicici|okhdfcbank|oksbi|ybl|ibl|axl|paytm|upi|apl)\b/gi,
    ],
    explanation:
      'Requests upfront fees, gift card PINs, or direct UPI/QR transfers — legitimate prizes, refunds, and employers never charge upfront fees.',
    scamHint: 'Fake Offer / Advance-Fee Scam',
  },

  // Fake Offers & Investment / Job Scams
  {
    id: 'unrealistic-job-task-offer',
    title: 'Unrealistic Work-From-Home / Task Income Lure',
    category: 'Fake Job / Task Offer',
    dimension: 'financialAndCredentialTrap',
    severity: 'high',
    weight: 26,
    tactic: 'Greed & Easy-Money Hook',
    cialdiniPrinciple: 'Reciprocity / Greed',
    patterns: [
      /\b(?:earn\s+(?:rs\.?|inr|\$|usd)\s*\d[\d,]*(?:\s*(?:to|-)\s*(?:rs\.?|inr|\$|usd)?\s*\d[\d,]*)?\s*(?:daily|per\s+day|weekly|per\s+hour)|liking\s+youtube\s+videos|rating\s+products|task\s+partner\s+program|work[- ]from[- ]home\s+(?:task|job)|daily\s+payouts?)\b/gi,
    ],
    explanation:
      'Matches organized "task-job" scams that pay tiny initial sums for simple likes/reviews before demanding large prepaid deposits.',
    scamHint: 'Job / Task Scam',
  },
  {
    id: 'prize-lottery-lure',
    title: 'Unsolicited Prize / Lottery / Bonus Claim',
    category: 'Fake Reward / Giveaway',
    dimension: 'deceptionAndImpersonation',
    severity: 'high',
    weight: 24,
    tactic: 'Unexpected Windfall Bait',
    cialdiniPrinciple: 'Reciprocity',
    patterns: [
      /\b(?:congratulations[!,\s]|you(?:'ve|\s+have)?\s+(?:been\s+selected|won)|lucky\s+winner|unclaimed\s+(?:reward|prize|cashback)|unlock\s+(?:rs\.?|inr|\$)?\s*\d[\d,]*\s+bonus|claim\s+(?:your\s+)?(?:prize|reward|iphone|jackpot))\b/gi,
    ],
    explanation:
      'Uses unsolicited prizes or guaranteed bonuses to lure victims into paying fees or entering credentials.',
    scamHint: 'Fake Offer / Advance-Fee Scam',
  },
  {
    id: 'crypto-investment-promise',
    title: 'Guaranteed Crypto / Investment Return Claim',
    category: 'Crypto / Investment Fraud',
    dimension: 'financialAndCredentialTrap',
    severity: 'high',
    weight: 26,
    tactic: 'FOMO & Guaranteed Profit',
    cialdiniPrinciple: 'Social Proof & Scarcity',
    patterns: [
      /\b(?:guaranteed\s+(?:returns?|profit)|double\s+your\s+(?:money|crypto|btc|usdt)|risk[- ]free\s+(?:trading|profit)|vip\s+(?:trading|signal)\s+group|10x\s+returns?)\b/gi,
    ],
    explanation:
      'No legitimate financial product guarantees risk-free or multiplied daily returns.',
    scamHint: 'Crypto / Investment Fraud',
  },

  // Social Engineering & Secrecy
  {
    id: 'secrecy-isolation',
    title: 'Secrecy & Anti-Verification Directive',
    category: 'Social Engineering',
    dimension: 'socialEngineeringPressure',
    severity: 'critical',
    weight: 28,
    tactic: 'Victim Isolation',
    cialdiniPrinciple: 'Compliance / Isolation',
    patterns: [
      /\b(?:do\s+not\s+(?:mention|tell|share|inform|discuss)|don'?t\s+(?:tell|mention)\s+(?:anyone|finance|family|team)|keep\s+(?:this\s+)?confidential|strictly\s+confidential|cannot\s+take\s+calls?\s+right\s+now)\b/gi,
    ],
    explanation:
      'Explicitly isolates you from colleagues, finance teams, or family so nobody interrupts the scam with a sanity check.',
    scamHint: 'Social Engineering / Impersonation',
  },
  {
    id: 'authority-bec-impersonation',
    title: 'Executive / Authority Impersonation',
    category: 'Authority Impersonation',
    dimension: 'socialEngineeringPressure',
    severity: 'high',
    weight: 20,
    tactic: 'Status & Authority Leverage',
    cialdiniPrinciple: 'Authority',
    patterns: [
      /\b(?:confidential\s+board\s+meeting|this\s+is\s+(?:your\s+)?(?:ceo|director|manager|hr)|i\s+will\s+reimburse\s+you|unauthorized\s+(?:purchase|transaction)|audit\s+support\s+needs|billing\s+protection\s+team)\b/gi,
    ],
    explanation:
      'Invokes executive, security, or audit authority to discourage questioning an unusual request.',
    scamHint: 'Social Engineering / Impersonation',
  },
  {
    id: 'off-platform-migration',
    title: 'Off-Platform Migration to Encrypted Chat',
    category: 'Channel Redirection',
    dimension: 'socialEngineeringPressure',
    severity: 'medium',
    weight: 16,
    tactic: 'Evading Platform Moderation',
    patterns: [
      /\b(?:message\s+(?:our\s+\w+\s+)?on\s+(?:telegram|whatsapp)|contact\s+(?:us\s+)?on\s+(?:telegram|whatsapp)|join\s+(?:our\s+)?telegram)\b/gi,
      /(?:^|\s)@[a-zA-Z0-9_]{5,}\b/g,
    ],
    explanation:
      'Pushes conversations onto unmonitored Telegram/WhatsApp accounts where platform fraud protections do not apply.',
  },
  {
    id: 'generic-salutation-pressure',
    title: 'Generic Salutation Paired With Account Action',
    category: 'Impersonation Clue',
    dimension: 'deceptionAndImpersonation',
    severity: 'low',
    weight: 8,
    patterns: [/\b(?:dear\s+(?:customer|user|valued\s+member|account\s+holder))\b/gi],
    explanation:
      'Mass phishing templates frequently address recipients generically rather than by verified name.',
  },
];

const ANTI_PHISHING_SAFE_PATTERNS = [
  /\b(?:never\s+(?:call|ask|send\s+links?)\s+(?:for|asking\s+for)\s+(?:your\s+)?(?:pin|password|otp)|do\s+not\s+share\s+(?:your\s+)?otp|log\s+in\s+directly\s+through\s+the\s+official)\b/i,
];

function scoreToTier(score: number): RiskTier {
  if (score >= 70) return 'critical';
  if (score >= 45) return 'high';
  if (score >= 22) return 'caution';
  return 'safe';
}

export function detectEffectiveChannel(
  requested: ChannelType,
  content: string,
  hasEmailHeaders: boolean,
  urls: UrlForensicReport[]
): EffectiveChannel {
  if (requested !== 'auto') return requested;
  if (hasEmailHeaders || /\b(?:dear\s+customer|regards,|subject:)\b/i.test(content)) {
    return 'email';
  }
  const trimmed = content.trim();
  const wordCount = trimmed.split(/\s+/).filter(Boolean).length;
  if (urls.length > 0 && wordCount <= 3 && !/\s/.test(trimmed)) {
    return 'website';
  }
  if (
    /\b(?:earn\s+(?:rs\.?|inr|\$)|congratulations|lucky\s+winner|activation\s+fee|work[- ]from[- ]home|task\s+partner|guaranteed\s+returns?)\b/i.test(
      content
    )
  ) {
    return 'offer';
  }
  if (
    /\b(?:board\s+meeting|do\s+not\s+mention|confidential|gift\s+card|anydesk|teamviewer|digital\s+arrest|arrest\s+warrant|reimburse)\b/i.test(
      content
    )
  ) {
    return 'social';
  }
  return 'message';
}

function resolveNonOverlappingHighlights(spans: HighlightedSpan[]): HighlightedSpan[] {
  const severityRank: Record<Severity, number> = {
    critical: 4,
    high: 3,
    medium: 2,
    low: 1,
  };

  const sorted = [...spans].sort((a, b) => {
    if (a.start !== b.start) return a.start - b.start;
    const rankDiff = severityRank[b.severity] - severityRank[a.severity];
    if (rankDiff !== 0) return rankDiff;
    return b.end - b.start - (a.end - a.start);
  });

  const accepted: HighlightedSpan[] = [];
  for (const span of sorted) {
    const overlaps = accepted.some((existing) => span.start < existing.end && span.end > existing.start);
    if (!overlaps) {
      accepted.push(span);
    }
  }
  return accepted;
}

function buildKillChain(
  category: ScamCategory,
  urls: UrlForensicReport[],
  effectiveChannel: EffectiveChannel
): KillChainStep[] {
  const hasUrl = urls.length > 0;
  const firstHost = urls[0]?.hostname ?? 'a scammer-controlled portal';

  switch (category) {
    case 'Credential Phishing':
    case 'Fraudulent Website / Lookalike':
      return [
        {
          stepNumber: 1,
          stage: 'Hook & Impersonation',
          attackerGoal: `Pose as a trusted institution via ${effectiveChannel === 'email' ? 'spoofed email' : 'urgent alert'} to gain instant credibility.`,
          ifVictimComplies: 'Victim trusts the branding or fear trigger and stops checking sender authenticity.',
        },
        {
          stepNumber: 2,
          stage: 'Deceptive Routing',
          attackerGoal: hasUrl
            ? `Funnel the victim onto lookalike host "${firstHost}" instead of the official domain.`
            : 'Pressure victim into clicking an unverified link or entering details.',
          ifVictimComplies: 'Credentials, card details, or OTPs are captured in real time by attacker infrastructure.',
        },
        {
          stepNumber: 3,
          stage: 'Session / Account Takeover',
          attackerGoal: 'Replay stolen login credentials + OTP immediately to bypass 2FA.',
          ifVictimComplies: 'Unauthorized funds transfer, SIM/account lockout, and password reset.',
        },
        {
          stepNumber: 4,
          stage: 'Financial Extraction',
          attackerGoal: 'Rapidly drain funds or abuse the compromised account to target your contacts.',
          ifVictimComplies: 'Irreversible financial loss unless bank fraud team freezes the transaction immediately.',
        },
      ];
    case 'Job / Task Scam':
    case 'Fake Offer / Advance-Fee Scam':
    case 'Crypto / Investment Fraud':
      return [
        {
          stepNumber: 1,
          stage: 'Unrealistic Windfall Bait',
          attackerGoal: 'Promise effortless daily income, a luxury prize, or risk-free returns.',
          ifVictimComplies: 'Victim initiates conversation on Telegram/WhatsApp or clicks claim link.',
        },
        {
          stepNumber: 2,
          stage: 'Trust Conditioning',
          attackerGoal: 'Use fake dashboards, group social proof, or tiny initial payouts to lower skepticism.',
          ifVictimComplies: 'Victim believes the scheme is genuine and commits larger amounts.',
        },
        {
          stepNumber: 3,
          stage: 'Advance-Fee / Prepaid Trap',
          attackerGoal: 'Demand "activation", "tax", or "task upgrade" fees via UPI, crypto, or gift cards.',
          ifVictimComplies: 'Sunk-cost fallacy keeps the victim paying escalating "unlock" charges.',
        },
        {
          stepNumber: 4,
          stage: 'Ghosting & Cutoff',
          attackerGoal: 'Block the victim once deposits dry up or threaten fake penalties if they stop.',
          ifVictimComplies: 'Total loss of deposited funds with zero recoverable goods or wages.',
        },
      ];
    case 'Extortion / Digital Arrest':
    case 'Social Engineering / Impersonation':
    case 'Malware / Remote Access Trap':
      return [
        {
          stepNumber: 1,
          stage: 'Authority & Shock',
          attackerGoal: 'Claim to be a CEO, executive, IT auditor, or law-enforcement official with an emergency.',
          ifVictimComplies: 'Adrenaline and deference override normal verification procedures.',
        },
        {
          stepNumber: 2,
          stage: 'Isolation & Secrecy',
          attackerGoal: 'Forbid contacting finance, family, or official helplines ("confidential" / "stay on call").',
          ifVictimComplies: 'Removes external reality checks that would immediately expose the scam.',
        },
        {
          stepNumber: 3,
          stage: 'Bypass Control / Remote Access',
          attackerGoal: 'Extract gift card PINs, urgent wires, or AnyDesk/TeamViewer screen access.',
          ifVictimComplies: 'Attacker gains untraceable funds or full live control of the device.',
        },
        {
          stepNumber: 4,
          stage: 'Escalation',
          attackerGoal: 'Keep demanding additional "clearance" payments or drain linked banking apps.',
          ifVictimComplies: 'Severe financial loss and potential compromise of personal identity data.',
        },
      ];
    default:
      return [
        {
          stepNumber: 1,
          stage: 'Initial Contact',
          attackerGoal: 'Deliver an informational notification without demanding immediate credentials or money.',
          ifVictimComplies: 'No high-risk trigger observed; verify independently via official apps or bookmarks.',
        },
      ];
  }
}

function buildActionGuidance(
  tier: RiskTier,
  category: ScamCategory,
  urls: UrlForensicReport[],
  effectiveChannel: EffectiveChannel
): ActionGuidance {
  if (tier === 'safe') {
    return {
      verdictHeadline: 'No active scam indicators detected — standard verification habits still apply.',
      recommendedAction:
        'Content appears low-risk, though you should always navigate to sensitive accounts via saved bookmarks or official apps.',
      immediateChecklist: [
        'If this asks you to sign in, open a new tab and use your saved bookmark rather than any link.',
        'Verify the sender domain matches the exact official domain of the organization.',
        'Watch for follow-up requests asking for OTPs, PINs, or urgent transfers.',
      ],
      ifAlreadyInteracted: [
        'No emergency action needed unless you noticed unusual account activity separately.',
      ],
      verificationSteps: [
        'Compare the sender address and domain against the organization’s official website.',
        'Check notifications directly inside the official mobile app.',
      ],
      safeReplyTemplates: [
        {
          label: 'Polite Independent Verification',
          audience: 'Unknown or unverified business contact',
          message:
            'Thanks for reaching out. As a security practice, I verify all account and payment requests directly through official company channels before taking action.',
        },
      ],
      officialReportingChannels: [
        {
          region: 'India',
          name: 'National Cyber Crime Helpline',
          action: 'Call 1930 or report online if any suspicious follow-up occurs',
          url: 'https://cybercrime.gov.in',
        },
        {
          region: 'United States',
          name: 'FTC ReportFraud',
          action: 'Report suspected fraud',
          url: 'https://reportfraud.ftc.gov',
        },
      ],
    };
  }

  const brandNames = Array.from(
    new Set(urls.map((u) => u.brandMatch?.impersonatedBrand).filter(Boolean))
  ) as string[];
  const brandText = brandNames.length > 0 ? brandNames.join(' / ') : 'the claimed organization';

  const immediateChecklist = [
    'Do NOT click any links, download attachments, or scan QR codes in this message.',
    'Do NOT share OTPs, ATM/UPI PINs, CVVs, passwords, or wallet seed phrases.',
    'Do NOT install remote-access apps (AnyDesk, TeamViewer, QuickSupport) for anyone calling or messaging.',
    `Verify independently: open the official ${brandText} app or type their official domain manually.`,
  ];

  if (effectiveChannel === 'email') {
    immediateChecklist.push('Mark the email as "Report Phishing" in your mail client and do not hit Reply.');
  } else if (effectiveChannel === 'offer') {
    immediateChecklist.push('Never pay a "refundable" activation, tax, or processing fee to claim a job or prize.');
  }

  const ifAlreadyInteracted = [
    'If you entered a password on a link: change that password immediately AND update any other account reusing it, then enable hardware/app 2FA.',
    'If you shared an OTP, card CVV, or authorized a UPI/bank transfer: call your bank’s official fraud helpline AND dial 1930 (India) / your local cyber fraud desk immediately to freeze the funds.',
    'If you installed a remote-access tool (AnyDesk/TeamViewer): disconnect Wi-Fi/mobile data immediately, uninstall the app, and run a malware scan.',
    'Preserve screenshots, URLs, transaction IDs (UTR), and headers for law enforcement reporting.',
  ];

  const verificationSteps = [
    brandNames.length > 0
      ? `Check the official domain(s) for ${brandText}: ${urls.find((u) => u.brandMatch)?.brandMatch?.officialDomains.join(', ') ?? 'official app only'}.`
      : 'Type the organization’s real domain manually in a fresh browser tab instead of trusting links.',
    'For executive/colleague requests ("CEO", "HR", "friend"): verify via an out-of-band voice call to their known saved number.',
    'Check your real account status inside the official mobile app — critical alerts always appear there too.',
  ];

  const safeReplyTemplates = [
    {
      label: 'Hard Refusal / Anti-Scam Boundary',
      audience: 'Phishing / Task Scam / Advance-Fee Sender',
      message:
        'I do not verify accounts, share OTPs/credentials, or pay upfront fees through external links or messaging apps. I will contact the official organization directly.',
    },
    {
      label: 'Out-of-Band Executive / Authority Check',
      audience: 'Suspected BEC / Authority Impersonation',
      message:
        'Per security policy, urgent payment or confidential gift-card requests require live voice verification on a known internal number and finance dual-approval. Please call my desk line to confirm.',
    },
  ];

  if (category === 'Extortion / Digital Arrest') {
    safeReplyTemplates.unshift({
      label: 'End Extortion Call / Disconnect Safely',
      audience: 'Fake Police / Customs / TRAI Caller',
      message:
        'Law enforcement does not conduct "digital arrests" or demand transfers over video call. I am disconnecting now and verifying directly with my local police station and cyber helpline 1930.',
    });
  }

  return {
    verdictHeadline:
      tier === 'critical'
        ? `High-confidence ${category.toLowerCase()} attempt — stop all engagement immediately.`
        : `Multiple high-risk ${category.toLowerCase()} indicators detected — do not comply without independent verification.`,
    recommendedAction:
      tier === 'critical'
        ? 'Block the sender, avoid every link/QR/app request, and report the incident if you already interacted.'
        : 'Pause and verify independently via an official app or saved phone number before clicking or transferring anything.',
    immediateChecklist,
    ifAlreadyInteracted,
    verificationSteps,
    safeReplyTemplates,
    officialReportingChannels: [
      {
        region: 'India',
        name: 'National Cyber Crime Reporting Portal & Helpline 1930',
        action: 'Call 1930 immediately for financial fraud or file online',
        url: 'https://cybercrime.gov.in',
      },
      {
        region: 'India (SMS/Calls)',
        name: 'Sanchar Saathi Chakshu Portal',
        action: 'Report suspected fraud calls, SMS, and WhatsApp scams',
        url: 'https://sancharsaathi.gov.in/sfc/',
      },
      {
        region: 'United States',
        name: 'FTC ReportFraud & FBI IC3',
        action: 'Submit phishing, impersonation, and wire fraud reports',
        url: 'https://reportfraud.ftc.gov',
      },
      {
        region: 'United Kingdom / Global',
        name: 'NCSC Suspicious Email / Action Fraud',
        action: 'Forward phishing emails to report@phishing.gov.uk',
        url: 'https://www.ncsc.gov.uk/collection/phishing-scams',
      },
    ],
  };
}

export function runBuiltInScamAnalysis(params: {
  content: string;
  channel?: ChannelType;
  emailHeaders?: string;
  senderInfo?: string;
}): ScamAnalysisResult {
  const startMs = Date.now();
  const rawContent = params.content ?? '';
  const requestedChannel = params.channel ?? 'auto';

  // Extract inline email headers if user pasted a raw email directly into content
  const { extractedHeaders } = extractInlineHeadersFromText(rawContent);
  const combinedHeaders = [params.emailHeaders?.trim(), extractedHeaders].filter(Boolean).join('\n');

  // 1. URL Extraction & Static Inspection
  const urlMatches = extractUrlsWithOffsets(rawContent);
  const seenUrlMap = new Map<string, UrlForensicReport>();
  const urlReports: UrlForensicReport[] = [];
  const highlights: HighlightedSpan[] = [];
  const redFlags: RedFlag[] = [];
  const mitigatingSignals: MitigatingSignal[] = [];

  for (let i = 0; i < urlMatches.length; i++) {
    const m = urlMatches[i];
    let report = seenUrlMap.get(m.rawUrl);
    if (!report) {
      report = analyzeUrlStatic(m.rawUrl);
      seenUrlMap.set(m.rawUrl, report);
      urlReports.push(report);
    }

    const severity: Severity =
      report.riskScore >= 70
        ? 'critical'
        : report.riskScore >= 45
          ? 'high'
          : report.riskScore >= 20
            ? 'medium'
            : 'low';

    if (report.riskScore >= 20) {
      highlights.push({
        id: `url-span-${i}`,
        target: 'content',
        start: m.start,
        end: m.end,
        text: m.rawUrl,
        category: report.brandMatch ? 'Lookalike Domain' : 'Suspicious URL',
        severity,
        title: report.brandMatch
          ? `Impersonates ${report.brandMatch.impersonatedBrand}`
          : `Risky URL (${report.hostname})`,
        explanation: report.flags[0] ?? 'Suspicious link structure detected.',
        tactic: 'Deceptive Routing',
      });
    } else if (isOfficialBrandDomain(report.hostname)) {
      mitigatingSignals.push({
        title: `Verified Official Link (${report.hostname})`,
        detail: `Domain resolves directly to an official domain for ${isOfficialBrandDomain(report.hostname)?.name}.`,
      });
    }
  }

  for (let i = 0; i < urlReports.length; i++) {
    const u = urlReports[i];
    if (u.riskScore >= 20) {
      redFlags.push({
        id: `url-flag-${i}`,
        title: u.brandMatch
          ? `Lookalike URL Impersonating ${u.brandMatch.impersonatedBrand}`
          : `Suspicious Link Destination (${u.hostname})`,
        category: u.brandMatch ? 'Brand Impersonation' : 'Malicious / Suspicious URL',
        severity: u.riskScore >= 70 ? 'critical' : u.riskScore >= 45 ? 'high' : 'medium',
        evidence: u.rawUrl,
        explanation: u.flags.join(' • '),
        dimension: u.brandMatch ? 'deceptionAndImpersonation' : 'technicalAndLinkRisk',
      });
    }
  }

  // 2. Email Header Forensics
  const emailForensics = analyzeEmailHeaders(combinedHeaders, params.senderInfo);
  emailForensics.findings.forEach((f, idx) => {
    if (f.severity === 'low') {
      mitigatingSignals.push({ title: f.title, detail: f.detail });
    } else {
      redFlags.push({
        id: `email-flag-${idx}`,
        title: f.title,
        category: 'Email Authentication / Header Anomaly',
        severity: f.severity,
        evidence: emailForensics.mismatches[0] ?? emailForensics.fromRaw ?? 'Email Headers',
        explanation: f.detail,
        dimension: 'deceptionAndImpersonation',
      });
    }
  });

  // 3. Weighted NLP & Psychological Signal Rules
  const dimensionAccumulator: DimensionScores = {
    urgencyAndCoercion: 0,
    deceptionAndImpersonation: 0,
    technicalAndLinkRisk: 0,
    financialAndCredentialTrap: 0,
    socialEngineeringPressure: 0,
  };

  const tacticMap = new Map<string, PsychologicalTactic>();
  const categoryVoteMap = new Map<ScamCategory, number>();

  const bumpCategoryVote = (cat: ScamCategory, score: number) => {
    categoryVoteMap.set(cat, (categoryVoteMap.get(cat) ?? 0) + score);
  };

  for (const rule of SIGNAL_RULES) {
    const matchedStrings: string[] = [];

    for (const regex of rule.patterns) {
      regex.lastIndex = 0;
      let match: RegExpExecArray | null;
      while ((match = regex.exec(rawContent)) !== null) {
        const matchedText = match[0];
        if (!matchedText.trim()) continue;
        matchedStrings.push(matchedText.trim());
        highlights.push({
          id: `${rule.id}-${match.index}`,
          target: 'content',
          start: match.index,
          end: match.index + matchedText.length,
          text: matchedText,
          category: rule.category,
          severity: rule.severity,
          title: rule.title,
          explanation: rule.explanation,
          tactic: rule.tactic,
        });
      }
    }

    if (matchedStrings.length > 0) {
      const uniqueMatches = Array.from(new Set(matchedStrings)).slice(0, 4);
      const bonus = Math.min(10, (matchedStrings.length - 1) * 4);
      dimensionAccumulator[rule.dimension] = Math.min(
        100,
        dimensionAccumulator[rule.dimension] + rule.weight + bonus
      );

      redFlags.push({
        id: `rule-${rule.id}`,
        title: rule.title,
        category: rule.category,
        severity: rule.severity,
        evidence: uniqueMatches.join('", "'),
        explanation: rule.explanation,
        dimension: rule.dimension,
      });

      if (rule.tactic) {
        const existing = tacticMap.get(rule.tactic);
        if (existing) {
          existing.matchedPhrases = Array.from(
            new Set([...existing.matchedPhrases, ...uniqueMatches])
          ).slice(0, 6);
        } else {
          tacticMap.set(rule.tactic, {
            name: rule.tactic,
            cialdiniPrinciple: rule.cialdiniPrinciple ?? 'Manipulation',
            severity: rule.severity,
            description: rule.explanation,
            matchedPhrases: uniqueMatches,
          });
        }
      }

      if (rule.scamHint) {
        bumpCategoryVote(rule.scamHint, rule.weight + bonus);
      }
    }
  }

  // Factor URL & Header scores into dimensions
  const maxUrlRisk = urlReports.reduce((max, u) => Math.max(max, u.riskScore), 0);
  const hasBrandLookalikeUrl = urlReports.some((u) => Boolean(u.brandMatch));
  if (maxUrlRisk > 0) {
    dimensionAccumulator.technicalAndLinkRisk = Math.min(
      100,
      Math.max(dimensionAccumulator.technicalAndLinkRisk, maxUrlRisk)
    );
    if (hasBrandLookalikeUrl) {
      dimensionAccumulator.deceptionAndImpersonation = Math.min(
        100,
        dimensionAccumulator.deceptionAndImpersonation + 48
      );
      bumpCategoryVote('Fraudulent Website / Lookalike', maxUrlRisk);
    }
  }

  if (emailForensics.headerRiskScore > 0) {
    dimensionAccumulator.deceptionAndImpersonation = Math.min(
      100,
      dimensionAccumulator.deceptionAndImpersonation + Math.round(emailForensics.headerRiskScore * 0.85)
    );
    dimensionAccumulator.technicalAndLinkRisk = Math.min(
      100,
      Math.max(dimensionAccumulator.technicalAndLinkRisk, Math.round(emailForensics.headerRiskScore * 0.7))
    );
    bumpCategoryVote('Suspicious Email / Spoofing', emailForensics.headerRiskScore);
  }

  // Mitigating calibration: anti-phishing education + verified official URL + zero suspicious indicators
  const hasAntiPhishingNotice = ANTI_PHISHING_SAFE_PATTERNS.some((p) => p.test(rawContent));
  if (hasAntiPhishingNotice && maxUrlRisk < 20 && emailForensics.headerRiskScore < 20) {
    mitigatingSignals.push({
      title: 'Explicit Anti-OTP / Official Login Guidance',
      detail: 'Message explicitly warns against sharing PINs/OTPs and points only to official login channels.',
    });
    // Reduce accidental false positives on legitimate security advisories that mention "OTP" or "PIN"
    dimensionAccumulator.financialAndCredentialTrap = Math.max(
      0,
      dimensionAccumulator.financialAndCredentialTrap - 35
    );
  }

  // Also check if an alert mentions a brand by name in text + suspicious non-official URL
  if (urlReports.some((u) => u.riskScore >= 45)) {
    bumpCategoryVote('Credential Phishing', 35);
  }

  // Compute Composite Risk Score
  const activeDims = Object.values(dimensionAccumulator).filter((v) => v > 0);
  const maxDim = activeDims.length > 0 ? Math.max(...activeDims) : 0;
  const weightedSum =
    dimensionAccumulator.financialAndCredentialTrap * 0.28 +
    dimensionAccumulator.deceptionAndImpersonation * 0.26 +
    dimensionAccumulator.technicalAndLinkRisk * 0.22 +
    dimensionAccumulator.urgencyAndCoercion * 0.14 +
    dimensionAccumulator.socialEngineeringPressure * 0.1;

  // Compound risk: multi-vector scams (e.g., Urgency + Lookalike URL + OTP) amplify danger
  const multiVectorBoost = activeDims.filter((v) => v >= 25).length >= 2 ? 14 : 0;
  const rawComposite = Math.max(weightedSum + multiVectorBoost, maxDim * 0.86);
  const riskScore = Math.max(0, Math.min(99, Math.round(rawComposite)));
  const riskTier = scoreToTier(riskScore);

  const effectiveChannel = detectEffectiveChannel(
    requestedChannel,
    rawContent,
    emailForensics.present,
    urlReports
  );

  // Determine Primary & Secondary Categories
  let primaryCategory: ScamCategory = 'Legitimate / Low Risk';
  const sortedVotes = Array.from(categoryVoteMap.entries()).sort((a, b) => b[1] - a[1]);
  if (riskTier !== 'safe') {
    if (sortedVotes.length > 0) {
      primaryCategory = sortedVotes[0][0];
    } else if (effectiveChannel === 'website') {
      primaryCategory = 'Fraudulent Website / Lookalike';
    } else if (effectiveChannel === 'email') {
      primaryCategory = 'Suspicious Email / Spoofing';
    } else if (effectiveChannel === 'offer') {
      primaryCategory = 'Fake Offer / Advance-Fee Scam';
    } else if (effectiveChannel === 'social') {
      primaryCategory = 'Social Engineering / Impersonation';
    } else {
      primaryCategory = 'Credential Phishing';
    }
  }

  const secondaryCategories = sortedVotes
    .slice(1, 3)
    .map(([cat]) => cat)
    .filter((cat) => cat !== primaryCategory);

  // Sort redFlags by severity
  const sevWeight: Record<Severity, number> = { critical: 4, high: 3, medium: 2, low: 1 };
  redFlags.sort((a, b) => sevWeight[b.severity] - sevWeight[a.severity]);

  const cleanHighlights = resolveNonOverlappingHighlights(highlights);
  const psychologicalTactics = Array.from(tacticMap.values()).sort(
    (a, b) => sevWeight[b.severity] - sevWeight[a.severity]
  );

  // Executive Summary & Why-Risky bullets
  const topReasons = redFlags.slice(0, 4).map((rf) => `${rf.title}: ${rf.explanation}`);
  const executiveSummary =
    riskTier === 'safe'
      ? 'This content shows no high-risk phishing, impersonation, or financial-trap signals. Always access sensitive accounts directly through official apps or saved bookmarks.'
      : `Classified as ${riskTier.toUpperCase()} RISK (${riskScore}/100) — ${primaryCategory}. Detected ${redFlags.length} concrete risk signal${redFlags.length === 1 ? '' : 's'}${
          urlReports.some((u) => u.brandMatch)
            ? ` including active brand impersonation (${urlReports.find((u) => u.brandMatch)?.brandMatch?.impersonatedBrand})`
            : ''
        }${
          emailForensics.mismatches.length > 0 || emailForensics.spfStatus === 'fail'
            ? ' and email authentication/header anomalies'
            : ''
        }.`;

  const confidence =
    riskTier === 'safe'
      ? Math.max(76, 94 - redFlags.length * 6)
      : Math.min(98, 68 + redFlags.length * 5 + (maxUrlRisk >= 45 ? 8 : 0));

  const elapsed = Math.max(4, Date.now() - startMs);

  return {
    id: `scan-${Date.now().toString(36)}`,
    analysisEngine: 'hybrid-builtin',
    engineLabel: 'AI Scam Shield Hybrid Semantic & Forensics Engine',
    detectedChannel: effectiveChannel,
    effectiveChannel,
    riskScore,
    riskTier,
    confidence,
    primaryCategory,
    secondaryCategories,
    executiveSummary,
    whyRiskyBullets:
      topReasons.length > 0
        ? topReasons
        : ['No overt phishing, coercion, or credential-harvesting patterns were matched.'],
    dimensions: dimensionAccumulator,
    highlights: cleanHighlights,
    redFlags,
    mitigatingSignals,
    urls: urlReports,
    emailForensics,
    psychologicalTactics,
    killChain: buildKillChain(primaryCategory, urlReports, effectiveChannel),
    guidance: buildActionGuidance(riskTier, primaryCategory, urlReports, effectiveChannel),
    analyzedAt: new Date().toISOString(),
    processingMs: elapsed,
    inputPreview: rawContent.slice(0, 140),
  };
}

export function recalculateWithLiveUrlForensics(
  base: ScamAnalysisResult,
  enrichedUrls: UrlForensicReport[]
): ScamAnalysisResult {
  if (enrichedUrls.length === 0) return base;

  const extraFlags: RedFlag[] = [];
  let maxLiveUrlRisk = base.dimensions.technicalAndLinkRisk;
  const extraMitigating: MitigatingSignal[] = [];

  for (let i = 0; i < enrichedUrls.length; i++) {
    const u = enrichedUrls[i];
    maxLiveUrlRisk = Math.max(maxLiveUrlRisk, u.riskScore);

    if (u.rdap?.isNewlyRegistered && u.rdap.domainAgeDays !== undefined) {
      extraFlags.push({
        id: `live-rdap-${i}`,
        title: `Newly Registered Domain (${u.rdap.domainAgeDays} days old)`,
        category: 'Live Domain Forensics',
        severity: u.rdap.domainAgeDays <= 30 ? 'critical' : 'high',
        evidence: `${u.registrableDomain} created ${u.rdap.createdDate ?? 'recently'}`,
        explanation:
          'Phishing and scam domains are commonly registered days or weeks before an attack wave.',
        dimension: 'technicalAndLinkRisk',
      });
    } else if (u.rdap?.domainAgeDays !== undefined && u.rdap.domainAgeDays > 730 && u.riskScore < 25) {
      extraMitigating.push({
        title: `Established Domain History (${Math.floor(u.rdap.domainAgeDays / 365)}+ years)`,
        detail: `${u.registrableDomain} has been registered for ${u.rdap.domainAgeDays} days.`,
      });
    }

    if (u.redirectChain && u.redirectChain.length > 1) {
      const finalHost = u.finalUrl ? (() => {
        try {
          return new URL(u.finalUrl).hostname;
        } catch {
          return u.finalUrl;
        }
      })() : undefined;
      if (finalHost && finalHost !== u.hostname) {
        extraFlags.push({
          id: `live-redirect-${i}`,
          title: `Cross-Domain Redirect (${u.hostname} → ${finalHost})`,
          category: 'Live Redirect Forensics',
          severity: 'high',
          evidence: `${u.rawUrl} redirects to ${u.finalUrl}`,
          explanation:
            'The visible link secretly forwards visitors to a different destination domain.',
          dimension: 'technicalAndLinkRisk',
        });
      }
    }

    if (u.dns?.nxdomain && !isOfficialBrandDomain(u.hostname)) {
      extraFlags.push({
        id: `live-dns-fail-${i}`,
        title: 'Domain Returned NXDOMAIN (Non-Existent)',
        category: 'Live DNS Forensics',
        severity: 'medium',
        evidence: u.hostname,
        explanation:
          'Domain either does not exist, has already been taken down for abuse, or uses a typo host.',
        dimension: 'technicalAndLinkRisk',
      });
    } else if (u.dns?.resolved && u.dns.dmarcPolicy === 'missing' && u.riskScore >= 25) {
      extraFlags.push({
        id: `live-dmarc-missing-${i}`,
        title: 'No DMARC Email Protection Record',
        category: 'Live DNS Forensics',
        severity: 'low',
        evidence: u.registrableDomain,
        explanation: 'Domain lacks a DMARC policy record in public DNS.',
        dimension: 'technicalAndLinkRisk',
      });
    }
  }

  const nextDimensions: DimensionScores = {
    ...base.dimensions,
    technicalAndLinkRisk: Math.min(100, maxLiveUrlRisk),
  };

  const activeDims = Object.values(nextDimensions).filter((v) => v > 0);
  const maxDim = activeDims.length > 0 ? Math.max(...activeDims) : 0;
  const weightedSum =
    nextDimensions.financialAndCredentialTrap * 0.28 +
    nextDimensions.deceptionAndImpersonation * 0.26 +
    nextDimensions.technicalAndLinkRisk * 0.22 +
    nextDimensions.urgencyAndCoercion * 0.14 +
    nextDimensions.socialEngineeringPressure * 0.1;
  const multiVectorBoost = activeDims.filter((v) => v >= 25).length >= 2 ? 14 : 0;
  const nextRiskScore = Math.max(
    base.riskScore,
    Math.min(99, Math.round(Math.max(weightedSum + multiVectorBoost, maxDim * 0.86)))
  );
  const nextTier = scoreToTier(nextRiskScore);

  const mergedFlags = [...extraFlags, ...base.redFlags];
  const sevWeight: Record<Severity, number> = { critical: 4, high: 3, medium: 2, low: 1 };
  mergedFlags.sort((a, b) => sevWeight[b.severity] - sevWeight[a.severity]);

  return {
    ...base,
    urls: enrichedUrls,
    dimensions: nextDimensions,
    riskScore: nextRiskScore,
    riskTier: nextTier,
    redFlags: mergedFlags,
    mitigatingSignals: [...base.mitigatingSignals, ...extraMitigating],
    whyRiskyBullets: mergedFlags.slice(0, 4).map((rf) => `${rf.title}: ${rf.explanation}`),
    guidance:
      nextTier !== base.riskTier
        ? buildActionGuidance(nextTier, base.primaryCategory, enrichedUrls, base.effectiveChannel)
        : base.guidance,
  };
}
