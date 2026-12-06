export type ChannelType =
  | 'auto'
  | 'message'
  | 'website'
  | 'email'
  | 'offer'
  | 'social';

export type EffectiveChannel = Exclude<ChannelType, 'auto'>;

export type RiskTier = 'safe' | 'caution' | 'high' | 'critical';

export type Severity = 'low' | 'medium' | 'high' | 'critical';

export type ScamCategory =
  | 'Credential Phishing'
  | 'Fraudulent Website / Lookalike'
  | 'Fake Offer / Advance-Fee Scam'
  | 'Job / Task Scam'
  | 'Suspicious Email / Spoofing'
  | 'Social Engineering / Impersonation'
  | 'Extortion / Digital Arrest'
  | 'Crypto / Investment Fraud'
  | 'Malware / Remote Access Trap'
  | 'Legitimate / Low Risk';

export interface DimensionScores {
  urgencyAndCoercion: number;
  deceptionAndImpersonation: number;
  technicalAndLinkRisk: number;
  financialAndCredentialTrap: number;
  socialEngineeringPressure: number;
}

export type HighlightTarget = 'content' | 'email_headers';

export interface HighlightedSpan {
  id: string;
  target: HighlightTarget;
  start: number;
  end: number;
  text: string;
  category: string;
  severity: Severity;
  title: string;
  explanation: string;
  tactic?: string;
}

export interface BrandMatch {
  detectedToken: string;
  impersonatedBrand: string;
  category: string;
  officialDomains: string[];
  similarityScore: number;
  technique:
    | 'typosquatting'
    | 'homoglyph'
    | 'combosquatting'
    | 'subdomain_trick'
    | 'display_name_spoof'
    | 'tld_abuse';
  explanation: string;
}

export interface RedirectHop {
  url: string;
  status: number;
  location?: string;
}

export interface DnsForensics {
  resolved: boolean;
  nxdomain?: boolean;
  lookupUnavailable?: boolean;
  aRecords: string[];
  mxRecords: string[];
  spfRecord?: string;
  spfPolicy?: 'strict_fail' | 'soft_fail' | 'neutral_or_pass_all' | 'missing';
  dmarcRecord?: string;
  dmarcPolicy?: 'reject' | 'quarantine' | 'none' | 'missing';
  error?: string;
}

export interface RdapForensics {
  lookedUp: boolean;
  registrar?: string;
  createdDate?: string;
  domainAgeDays?: number;
  isNewlyRegistered?: boolean;
  error?: string;
}

export interface TlsForensics {
  inspected: boolean;
  authorized?: boolean;
  authorizationError?: string;
  issuer?: string;
  subject?: string;
  validFrom?: string;
  validTo?: string;
  certAgeDays?: number;
  isNewlyIssuedCert?: boolean;
  error?: string;
}

export interface PageHtmlForensics {
  fetched: boolean;
  statusCode?: number;
  title?: string;
  hasPasswordInput?: boolean;
  hasSensitiveField?: boolean;
  externalFormAction?: string;
  flags: string[];
  error?: string;
}

export interface UrlForensicReport {
  rawUrl: string;
  normalizedUrl: string;
  protocol: string;
  hostname: string;
  registrableDomain: string;
  tld: string;
  flags: string[];
  riskScore: number;
  verdict: RiskTier;
  brandMatch?: BrandMatch;
  redirectChain?: RedirectHop[];
  finalUrl?: string;
  dns?: DnsForensics;
  rdap?: RdapForensics;
  tls?: TlsForensics;
  pageHtml?: PageHtmlForensics;
  liveChecked: boolean;
}

export interface EmailHeaderForensics {
  present: boolean;
  fromRaw?: string;
  fromDisplayName?: string;
  fromEmail?: string;
  fromDomain?: string;
  replyToEmail?: string;
  replyToDomain?: string;
  returnPathEmail?: string;
  returnPathDomain?: string;
  subject?: string;
  spfStatus: 'pass' | 'fail' | 'softfail' | 'none' | 'unknown';
  dkimStatus: 'pass' | 'fail' | 'none' | 'unknown';
  dmarcStatus: 'pass' | 'fail' | 'none' | 'unknown';
  displayNameSpoof?: BrandMatch;
  mismatches: string[];
  findings: Array<{
    severity: Severity;
    title: string;
    detail: string;
  }>;
  headerRiskScore: number;
}

export interface RedFlag {
  id: string;
  title: string;
  category: string;
  severity: Severity;
  evidence: string;
  explanation: string;
  dimension: keyof DimensionScores;
}

export interface MitigatingSignal {
  title: string;
  detail: string;
}

export interface PsychologicalTactic {
  name: string;
  cialdiniPrinciple: string;
  severity: Severity;
  description: string;
  matchedPhrases: string[];
}

export interface KillChainStep {
  stepNumber: number;
  stage: string;
  attackerGoal: string;
  ifVictimComplies: string;
}

export interface SafeReplyTemplate {
  label: string;
  audience: string;
  message: string;
}

export interface ReportingChannel {
  region: string;
  name: string;
  action: string;
  url?: string;
}

export interface ActionGuidance {
  verdictHeadline: string;
  recommendedAction: string;
  immediateChecklist: string[];
  ifAlreadyInteracted: string[];
  verificationSteps: string[];
  safeReplyTemplates: SafeReplyTemplate[];
  officialReportingChannels: ReportingChannel[];
}

export type AnalysisEngineMode =
  | 'ml-forensics'
  | 'ml-transformer-forensics'
  | 'ml-adaption'
  | 'ml-gemini'
  | 'ml-openai'
  | 'ml-groq';

export interface AdaptionStackSummary {
  id: string;
  name: string;
  model_id: string;
  status: string;
  model?: string;
  agentic_memory?: boolean;
  self_improvement?: boolean;
}

export interface AdaptionModelSummary {
  id: string;
  owned_by?: string;
}

export interface MlFeatureAttribution {
  feature: string;
  contribution: number;
}

export interface MlClassifierOutput {
  modelType: string;
  datasetSize: number;
  heldOutBinaryF1: number;
  predictedClass: string;
  scamProbability: number;
  classProbabilities: Record<string, number>;
  topScamFeatures: MlFeatureAttribution[];
  topSafeFeatures: MlFeatureAttribution[];
  latencyMs: number;
}

export interface TransformerNeuralOutput {
  executed: boolean;
  modelId: string;
  scamProbability?: number;
  topLabel?: string;
  labelScores?: Array<{ label: string; score: number }>;
  latencyMs?: number;
  note?: string;
}

export interface AnalysisRequestPayload {
  content: string;
  channel: ChannelType;
  emailHeaders?: string;
  senderInfo?: string;
  enableLiveForensics?: boolean;
  transformerResult?: TransformerNeuralOutput;
  aiConfig?: {
    provider?: 'auto' | 'ml-only' | 'adaption' | 'gemini' | 'openai' | 'groq';
    apiKey?: string;
    model?: string;
  };
}

export interface ScamAnalysisResult {
  id: string;
  analysisEngine: AnalysisEngineMode;
  engineLabel: string;
  llmNote?: string;
  mlClassification: MlClassifierOutput;
  transformerClassification?: TransformerNeuralOutput;
  detectedChannel: EffectiveChannel;
  effectiveChannel: EffectiveChannel;
  riskScore: number;
  riskTier: RiskTier;
  confidence: number;
  primaryCategory: ScamCategory;
  secondaryCategories: ScamCategory[];
  executiveSummary: string;
  whyRiskyBullets: string[];
  dimensions: DimensionScores;
  highlights: HighlightedSpan[];
  redFlags: RedFlag[];
  mitigatingSignals: MitigatingSignal[];
  urls: UrlForensicReport[];
  emailForensics: EmailHeaderForensics;
  psychologicalTactics: PsychologicalTactic[];
  killChain: KillChainStep[];
  guidance: ActionGuidance;
  analyzedAt: string;
  processingMs: number;
  inputPreview: string;
}

export interface ThreatPreset {
  id: string;
  label: string;
  channel: EffectiveChannel;
  badge: string;
  expectedTier: RiskTier;
  senderInfo?: string;
  emailHeaders?: string;
  content: string;
  description: string;
}
