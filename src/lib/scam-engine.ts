import { isOfficialBrandDomain } from '@/lib/brands';
import {
  analyzeEmailHeaders,
  extractInlineHeadersFromText,
} from '@/lib/email-forensics';
import { runTrainedScamClassifier } from '@/lib/ml-classifier';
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
  TransformerNeuralOutput,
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

function buildDynamicKillChain(params: {
  category: ScamCategory;
  urls: UrlForensicReport[];
  redFlags: RedFlag[];
  tactics: PsychologicalTactic[];
  effectiveChannel: EffectiveChannel;
}): KillChainStep[] {
  const { category, urls, redFlags, tactics, effectiveChannel } = params;
  const riskyUrl = urls.find((u) => u.riskScore >= 25);
  const impersonated = urls.find((u) => u.brandMatch)?.brandMatch;
  const topTactic = tactics[0];
  const hasRemoteTool = redFlags.some((f) => f.id.includes('remote-access'));
  const hasOtpOrCred = redFlags.some((f) => f.id.includes('credential-otp') || riskyUrl?.pageHtml?.hasPasswordInput);
  const hasPaymentTrap = redFlags.some((f) => f.id.includes('advance-fee') || f.id.includes('task-offer'));

  if (redFlags.length === 0) {
    return [
      {
        stepNumber: 1,
        stage: 'Observed Notification',
        attackerGoal: `Message delivered on ${effectiveChannel} channel without coercive demands, deceptive links, or credential traps.`,
        ifVictimComplies: 'No hostile exploit path identified; verifying inside your official bookmark or app remains safe practice.',
      },
    ];
  }

  const steps: KillChainStep[] = [
    {
      stepNumber: 1,
      stage: impersonated ? `Impersonating ${impersonated.impersonatedBrand}` : 'Initial Bait & Credibility Hook',
      attackerGoal: impersonated
        ? `Mimics ${impersonated.impersonatedBrand} via ${impersonated.technique.replace(/_/g, ' ')} on "${impersonated.detectedToken}" to borrow institutional trust.`
        : `Uses ${effectiveChannel} channel (${category}) to establish authority or unexpected urgency.`,
      ifVictimComplies: 'Target treats the sender as legitimate and lowers defensive verification.',
    },
    {
      stepNumber: 2,
      stage: topTactic ? `Psychological Lever: ${topTactic.name}` : 'Pressure & Compliance Conditioning',
      attackerGoal: topTactic
        ? `Exploits ${topTactic.cialdiniPrinciple} via phrases like "${topTactic.matchedPhrases.slice(0, 2).join('", "')}".`
        : `Applies behavioral pressure (${redFlags[0]?.title}) to discourage independent verification.`,
      ifVictimComplies: 'Target rushes into the requested action without checking with family, finance, or official helplines.',
    },
  ];

  if (riskyUrl) {
    steps.push({
      stepNumber: 3,
      stage: `Redirect to ${riskyUrl.hostname}`,
      attackerGoal: riskyUrl.pageHtml?.hasPasswordInput
        ? `Serves a live credential-harvesting form on unofficial host "${riskyUrl.hostname}"${riskyUrl.pageHtml.title ? ` ("${riskyUrl.pageHtml.title}")` : ''}.`
        : `Routes target to "${riskyUrl.rawUrl}" (${riskyUrl.flags[0] ?? 'unverified external infrastructure'}).`,
      ifVictimComplies: hasOtpOrCred
        ? 'Entered login credentials, card CVVs, or OTPs are captured directly by the attacker.'
        : 'Browser session or device is exposed to phishing forms or malicious downloads.',
    });
  } else if (hasRemoteTool) {
    steps.push({
      stepNumber: 3,
      stage: 'Remote Device Takeover',
      attackerGoal: 'Convinces the victim to install AnyDesk/TeamViewer and share the session code.',
      ifVictimComplies: 'Attacker watches banking OTPs and initiates silent UPI/netbanking transfers.',
    });
  } else {
    steps.push({
      stepNumber: 3,
      stage: hasPaymentTrap ? 'Upfront Payment / UPI Extraction' : 'Credential / Token Extraction',
      attackerGoal: hasPaymentTrap
        ? 'Collects irreversible "activation", gift card PINs, or UPI transfers under a pretext.'
        : 'Coerces victim into sharing sensitive codes, OTPs, or personal banking info directly.',
      ifVictimComplies: 'Attacker receives funds or one-time authentication codes directly.',
    });
  }

  steps.push({
    stepNumber: 4,
    stage: 'Account Takeover or Irreversible Loss',
    attackerGoal: hasPaymentTrap
      ? 'Blocks contact after collecting upfront fees or escalates into larger "unlock" deposits.'
      : 'Replays stolen credentials/OTPs immediately to drain funds or lock out the real owner.',
    ifVictimComplies: 'Direct financial loss unless frozen immediately via bank fraud desk and cybercrime helpline.',
  });

  return steps;
}

function buildDynamicActionGuidance(params: {
  tier: RiskTier;
  category: ScamCategory;
  urls: UrlForensicReport[];
  redFlags: RedFlag[];
  effectiveChannel: EffectiveChannel;
  emailMismatches: string[];
}): ActionGuidance {
  const { tier, category, urls, redFlags, effectiveChannel, emailMismatches } = params;

  if (tier === 'safe') {
    const officialUrl = urls.find((u) => isOfficialBrandDomain(u.hostname));
    return {
      verdictHeadline: 'Verified low risk — no active phishing, spoofing, or financial traps detected.',
      recommendedAction: officialUrl
        ? `Link points directly to official domain "${officialUrl.hostname}". Standard good practice still favors using saved bookmarks or the official app.`
        : 'No deceptive indicators matched. Continue normal verification if any unexpected follow-up requests OTPs or transfers.',
      immediateChecklist: [
        'For banking or account access, prefer opening your saved bookmark or official mobile app directly.',
        'Confirm any payment request out-of-band before sending funds.',
      ],
      ifAlreadyInteracted: [
        'No emergency remediation required based on the signals inspected here.',
      ],
      verificationSteps: [
        officialUrl
          ? `Observed domain "${officialUrl.hostname}" matches the official registry.`
          : 'Confirm sender identity via your known contact list.',
      ],
      safeReplyTemplates: [
        {
          label: 'Standard Verification Confirmation',
          audience: 'External business or account contact',
          message:
            'Thank you. I verify account and financial updates directly inside the official portal rather than through message links.',
        },
      ],
      officialReportingChannels: [
        {
          region: 'India',
          name: 'National Cyber Crime Helpline',
          action: 'Dial 1930 or report online if suspicious activity occurs later',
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

  const brandMatches = urls.map((u) => u.brandMatch).filter(Boolean);
  const brandNames = Array.from(new Set(brandMatches.map((b) => b!.impersonatedBrand)));
  const brandLabel = brandNames.length > 0 ? brandNames.join(' / ') : 'the claimed organization';
  const officialDomains = Array.from(new Set(brandMatches.flatMap((b) => b!.officialDomains)));
  const riskyHosts = urls.filter((u) => u.riskScore >= 25).map((u) => u.hostname);

  const immediateChecklist: string[] = [];
  if (riskyHosts.length > 0) {
    immediateChecklist.push(
      `Do NOT open or enter data on flagged host(s): ${riskyHosts.join(', ')}.`
    );
  }
  if (redFlags.some((f) => f.id.includes('credential-otp'))) {
    immediateChecklist.push(
      'Never share the requested OTP, PIN, CVV, password, or wallet recovery phrase.'
    );
  }
  if (redFlags.some((f) => f.id.includes('remote-access'))) {
    immediateChecklist.push(
      'Refuse to install AnyDesk, TeamViewer, QuickSupport, or any screen-sharing tool.'
    );
  }
  if (redFlags.some((f) => f.id.includes('advance-fee') || f.id.includes('task-offer'))) {
    immediateChecklist.push(
      'Do NOT pay any "refundable" activation, tax, customs, or registration fee via UPI, gift card, or crypto.'
    );
  }
  if (emailMismatches.length > 0) {
    immediateChecklist.push(
      `Email header anomaly detected (${emailMismatches[0]}) — mark as Phishing and do NOT reply.`
    );
  }
  if (immediateChecklist.length === 0) {
    immediateChecklist.push(
      `Stop engaging on this ${effectiveChannel} thread and block the sender.`
    );
  }
  immediateChecklist.push(
    officialDomains.length > 0
      ? `Verify directly via official ${brandLabel} domain(s) (${officialDomains.join(', ')}) or their official mobile app.`
      : `Verify independently by calling ${brandLabel} on an official published number (never a number inside the message).`
  );

  const ifAlreadyInteracted = [
    'Entered a password or PIN on a link: change that password immediately across all accounts that reused it and enable app/hardware 2FA.',
    'Shared OTP, card CVV, or sent money via UPI/wire: call your bank’s official fraud line AND dial 1930 (India) or your local cybercrime desk immediately with UTR/transaction ID.',
    'Installed remote-access software: disconnect internet immediately, uninstall the remote tool, and inspect recent bank/UPI alerts.',
    'Keep screenshots, raw URLs, UPI IDs, and email headers as evidence for reporting.',
  ];

  const verificationSteps = [
    officialDomains.length > 0
      ? `Only trust exact official domains for ${brandLabel}: ${officialDomains.join(', ')}.`
      : 'Type official company URLs manually in a fresh tab rather than clicking message links.',
    'For urgent boss/HR/police/family claims: place an independent voice call to their known saved phone number.',
  ];

  const safeReplyTemplates = [
    {
      label: 'Direct Anti-Scam Refusal',
      audience: `${category} sender`,
      message: `I do not share OTPs/credentials, pay upfront fees, or open unverified links (${riskyHosts[0] ?? 'external links'}). I will verify directly through official ${brandLabel} channels.`,
    },
    {
      label: 'Independent Out-of-Band Verification',
      audience: 'Executive / Authority / Support Claim',
      message:
        'Security policy requires independent voice verification on an official published or saved phone number before any payment, remote session, or account action.',
    },
  ];

  if (category === 'Extortion / Digital Arrest') {
    safeReplyTemplates.unshift({
      label: 'Terminate Extortion Call Script',
      audience: 'Fake Police / Customs / TRAI Caller',
      message:
        'Indian law enforcement never conducts "digital arrests" or demands verification transfers over video call. I am disconnecting and reporting this to helpline 1930.',
    });
  }

  return {
    verdictHeadline:
      tier === 'critical'
        ? `High-confidence ${category} detected (${redFlags.length} forensic trigger${redFlags.length === 1 ? '' : 's'}).`
        : `Elevated ${category} risk (${redFlags.length} signal${redFlags.length === 1 ? '' : 's'}) — verify independently first.`,
    recommendedAction:
      riskyHosts.length > 0
        ? `Do not visit ${riskyHosts[0]} or comply with any request. Verify strictly via official ${brandLabel} channels.`
        : `Do not transfer funds, install remote tools, or share credentials without independent out-of-band confirmation.`,
    immediateChecklist,
    ifAlreadyInteracted,
    verificationSteps,
    safeReplyTemplates,
    officialReportingChannels: [
      {
        region: 'India',
        name: 'National Cyber Crime Portal & Helpline 1930',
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

function mapMlClassToCategory(mlClass: string): ScamCategory | null {
  switch (mlClass) {
    case 'phishing':
      return 'Credential Phishing';
    case 'fake_offer':
      return 'Fake Offer / Advance-Fee Scam';
    case 'social_engineering':
      return 'Social Engineering / Impersonation';
    case 'fraudulent_url':
      return 'Fraudulent Website / Lookalike';
    default:
      return null;
  }
}

export function runBuiltInScamAnalysis(params: {
  content: string;
  channel?: ChannelType;
  emailHeaders?: string;
  senderInfo?: string;
  transformerResult?: TransformerNeuralOutput;
}): ScamAnalysisResult {
  const startMs = Date.now();
  const rawContent = params.content ?? '';
  const requestedChannel = params.channel ?? 'auto';

  const { extractedHeaders } = extractInlineHeadersFromText(rawContent);
  const combinedHeaders = [params.emailHeaders?.trim(), extractedHeaders].filter(Boolean).join('\n');

  // 1. Real Trained TF-IDF Logistic Regression Classifier
  const mlInput = [combinedHeaders, params.senderInfo, rawContent].filter(Boolean).join('\n');
  const mlClassification = runTrainedScamClassifier(mlInput);

  // 2. URL Extraction & Structural Forensics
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

  // 3. Email Header Forensics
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

  // 4. Explainable Behavioral Signal Extraction & Highlight Offsets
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

  // Anti-phishing baseline calibration when verified official domain + explicit anti-OTP advice
  const hasAntiPhishingNotice = ANTI_PHISHING_SAFE_PATTERNS.some((p) => p.test(rawContent));
  if (hasAntiPhishingNotice && maxUrlRisk < 20 && emailForensics.headerRiskScore < 20) {
    mitigatingSignals.push({
      title: 'Explicit Anti-OTP / Official Login Guidance',
      detail: 'Message explicitly warns against sharing PINs/OTPs and points only to official login channels.',
    });
    dimensionAccumulator.financialAndCredentialTrap = Math.max(
      0,
      dimensionAccumulator.financialAndCredentialTrap - 35
    );
  }

  // Incorporate real ML Classifier signal & attributions
  const mlCat = mapMlClassToCategory(mlClassification.predictedClass);
  if (mlCat && mlClassification.scamProbability >= 55) {
    bumpCategoryVote(mlCat, Math.round(mlClassification.scamProbability * 0.35));
    if (mlClassification.topScamFeatures.length > 0) {
      redFlags.push({
        id: 'ml-classifier-signal',
        title: `TF-IDF ML Classifier: ${mlClassification.predictedClass.replace(/_/g, ' ').toUpperCase()} (${mlClassification.scamProbability}% scam probability)`,
        category: 'Trained Machine Learning Model',
        severity: mlClassification.scamProbability >= 80 ? 'high' : 'medium',
        evidence: mlClassification.topScamFeatures
          .map((f) => `${f.feature} (+${f.contribution})`)
          .join(', '),
        explanation: `Statistical TF-IDF Logistic Regression model (${mlClassification.datasetSize} labeled examples, held-out F1 ${(mlClassification.heldOutBinaryF1 * 100).toFixed(1)}%) identified high-weight scam tokens.`,
        dimension: 'socialEngineeringPressure',
      });
    }
  } else if (mlClassification.scamProbability < 30 && maxUrlRisk < 20 && emailForensics.headerRiskScore < 20) {
    mitigatingSignals.push({
      title: `ML Classifier Predicts Legitimate (${(100 - mlClassification.scamProbability).toFixed(1)}% safe confidence)`,
      detail:
        mlClassification.topSafeFeatures.length > 0
          ? `Key benign tokens: ${mlClassification.topSafeFeatures.map((f) => f.feature).join(', ')}.`
          : 'No learned high-weight scam n-grams dominated the TF-IDF feature vector.',
    });
  }

  // Incorporate Browser Transformer Neural Model if executed
  const transformer = params.transformerResult;
  if (transformer?.executed && typeof transformer.scamProbability === 'number') {
    if (transformer.scamProbability >= 65) {
      redFlags.push({
        id: 'neural-transformer-signal',
        title: `Neural Transformer (${transformer.modelId}): ${transformer.scamProbability}% scam intent`,
        category: 'Deep Neural NLP (Zero-Shot NLI)',
        severity: transformer.scamProbability >= 85 ? 'high' : 'medium',
        evidence: `${transformer.topLabel ?? 'scam'} (${transformer.latencyMs ?? 0}ms in-browser)`,
        explanation:
          'MobileBERT Multi-Genre Natural Language Inference Transformer classified the semantic intent as hostile/fraudulent.',
        dimension: 'socialEngineeringPressure',
      });
    } else if (transformer.scamProbability < 35 && maxUrlRisk < 20) {
      mitigatingSignals.push({
        title: `Neural Transformer Benign Intent (${(100 - transformer.scamProbability).toFixed(1)}% safe)`,
        detail: `${transformer.modelId} classified the semantic intent as "${transformer.topLabel}".`,
      });
    }
  }

  if (urlReports.some((u) => u.riskScore >= 45)) {
    bumpCategoryVote('Credential Phishing', 35);
  }

  // Compute Composite Risk Score blending Forensics/Rules + ML Classifier + Optional Transformer
  const activeDims = Object.values(dimensionAccumulator).filter((v) => v > 0);
  const maxDim = activeDims.length > 0 ? Math.max(...activeDims) : 0;
  const weightedSum =
    dimensionAccumulator.financialAndCredentialTrap * 0.28 +
    dimensionAccumulator.deceptionAndImpersonation * 0.26 +
    dimensionAccumulator.technicalAndLinkRisk * 0.22 +
    dimensionAccumulator.urgencyAndCoercion * 0.14 +
    dimensionAccumulator.socialEngineeringPressure * 0.1;

  const multiVectorBoost = activeDims.filter((v) => v >= 25).length >= 2 ? 14 : 0;
  const forensicRuleScore = Math.max(weightedSum + multiVectorBoost, maxDim * 0.86);

  // Blend ML model signal (when text has enough words/features, ML gives genuine generalization beyond static rules)
  const mlBlend =
    forensicRuleScore >= 35
      ? Math.max(forensicRuleScore, forensicRuleScore * 0.78 + mlClassification.scamProbability * 0.22)
      : mlClassification.scamProbability >= 78 && mitigatingSignals.length === 0
        ? mlClassification.scamProbability * 0.55 + forensicRuleScore * 0.45
        : forensicRuleScore * 0.8 + mlClassification.scamProbability * 0.2;

  const finalRawScore =
    transformer?.executed && typeof transformer.scamProbability === 'number'
      ? mlBlend * 0.82 + transformer.scamProbability * 0.18
      : mlBlend;

  const riskScore =
    hasAntiPhishingNotice && maxUrlRisk < 20 && emailForensics.headerRiskScore < 20 && redFlags.length === 0
      ? Math.min(18, Math.round(finalRawScore))
      : Math.max(0, Math.min(99, Math.round(finalRawScore)));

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

  const sevWeight: Record<Severity, number> = { critical: 4, high: 3, medium: 2, low: 1 };
  redFlags.sort((a, b) => sevWeight[b.severity] - sevWeight[a.severity]);

  const cleanHighlights = resolveNonOverlappingHighlights(highlights);
  const psychologicalTactics = Array.from(tacticMap.values()).sort(
    (a, b) => sevWeight[b.severity] - sevWeight[a.severity]
  );

  const topReasons = redFlags.slice(0, 4).map((rf) => `${rf.title}: ${rf.explanation}`);
  const executiveSummary =
    riskTier === 'safe'
      ? `Assessed as LOW RISK (${riskScore}/100). TF-IDF ML classifier rated scam probability at ${mlClassification.scamProbability}%, with zero deceptive URLs or credential traps observed.`
      : `Classified as ${riskTier.toUpperCase()} RISK (${riskScore}/100) — ${primaryCategory}. ML classifier scored ${mlClassification.scamProbability}% scam probability alongside ${redFlags.length} concrete forensic trigger${redFlags.length === 1 ? '' : 's'}${
          urlReports.some((u) => u.brandMatch)
            ? ` including active brand impersonation (${urlReports.find((u) => u.brandMatch)?.brandMatch?.impersonatedBrand})`
            : ''
        }.`;

  const confidence =
    riskTier === 'safe'
      ? Math.max(76, Math.round(100 - riskScore * 0.7))
      : Math.min(98, Math.round(68 + redFlags.length * 4 + (maxUrlRisk >= 45 ? 8 : 0)));

  const elapsed = Math.max(4, Date.now() - startMs);

  return {
    id: `scan-${Date.now().toString(36)}`,
    analysisEngine: transformer?.executed ? 'ml-transformer-forensics' : 'ml-forensics',
    engineLabel: transformer?.executed
      ? 'TF-IDF ML + MobileBERT Transformer + Forensics'
      : 'TF-IDF Logistic Regression ML + Forensics',
    mlClassification,
    transformerClassification: transformer,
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
    killChain: buildDynamicKillChain({
      category: primaryCategory,
      urls: urlReports,
      redFlags,
      tactics: psychologicalTactics,
      effectiveChannel,
    }),
    guidance: buildDynamicActionGuidance({
      tier: riskTier,
      category: primaryCategory,
      urls: urlReports,
      redFlags,
      effectiveChannel,
      emailMismatches: emailForensics.mismatches,
    }),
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
        category: 'Live RDAP Forensics',
        severity: u.rdap.domainAgeDays <= 30 ? 'critical' : 'high',
        evidence: `${u.registrableDomain} registered ${u.rdap.createdDate ?? 'recently'}`,
        explanation:
          'Phishing and scam domains are commonly registered days or weeks before an attack wave.',
        dimension: 'technicalAndLinkRisk',
      });
    } else if (u.rdap?.domainAgeDays !== undefined && u.rdap.domainAgeDays > 730 && u.riskScore < 25) {
      extraMitigating.push({
        title: `Established Domain Age (${Math.floor(u.rdap.domainAgeDays / 365)}+ years)`,
        detail: `${u.registrableDomain} has been registered since ${u.rdap.createdDate ?? 'established history'} (${u.rdap.domainAgeDays} days).`,
      });
    }

    if (u.tls?.inspected) {
      if (u.tls.authorized === false) {
        extraFlags.push({
          id: `live-tls-invalid-${i}`,
          title: 'Invalid / Untrusted SSL Certificate',
          category: 'Live TLS Inspection',
          severity: 'high',
          evidence: `${u.hostname} (${u.tls.authorizationError ?? 'untrusted'})`,
          explanation: 'TLS certificate failed standard CA trust validation.',
          dimension: 'technicalAndLinkRisk',
        });
      } else if (u.tls.isNewlyIssuedCert && u.tls.certAgeDays !== undefined && !isOfficialBrandDomain(u.hostname)) {
        extraFlags.push({
          id: `live-tls-new-${i}`,
          title: `Newly Issued TLS Certificate (${u.tls.certAgeDays} days old)`,
          category: 'Live TLS Inspection',
          severity: 'medium',
          evidence: `${u.tls.issuer ?? 'CA'} valid from ${u.tls.validFrom}`,
          explanation: 'Attackers routinely provision fresh short-lived TLS certificates right before launching phishing pages.',
          dimension: 'technicalAndLinkRisk',
        });
      }
    }

    if (u.pageHtml?.fetched && u.pageHtml.flags.length > 0) {
      extraFlags.push({
        id: `live-html-${i}`,
        title: 'Live Webpage Requests Sensitive Credentials',
        category: 'Live HTML Inspection',
        severity: 'critical',
        evidence: `${u.hostname}${u.pageHtml.title ? ` — "${u.pageHtml.title}"` : ''}`,
        explanation: u.pageHtml.flags.join(' • '),
        dimension: 'financialAndCredentialTrap',
      });
    }

    if (u.redirectChain && u.redirectChain.length > 1) {
      const finalHost = u.finalUrl
        ? (() => {
            try {
              return new URL(u.finalUrl).hostname;
            } catch {
              return u.finalUrl;
            }
          })()
        : undefined;
      if (finalHost && finalHost !== u.hostname) {
        extraFlags.push({
          id: `live-redirect-${i}`,
          title: `Cross-Domain Redirect (${u.hostname} -> ${finalHost})`,
          category: 'Live Redirect Forensics',
          severity: 'high',
          evidence: `${u.rawUrl} redirects to ${u.finalUrl}`,
          explanation: 'The visible link forwards visitors to a different destination domain.',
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
    killChain: buildDynamicKillChain({
      category: base.primaryCategory,
      urls: enrichedUrls,
      redFlags: mergedFlags,
      tactics: base.psychologicalTactics,
      effectiveChannel: base.effectiveChannel,
    }),
    guidance: buildDynamicActionGuidance({
      tier: nextTier,
      category: base.primaryCategory,
      urls: enrichedUrls,
      redFlags: mergedFlags,
      effectiveChannel: base.effectiveChannel,
      emailMismatches: base.emailForensics.mismatches,
    }),
  };
}
