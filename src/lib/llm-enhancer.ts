import type {
  AnalysisEngineMode,
  RiskTier,
  ScamAnalysisResult,
} from '@/types/scam';

interface LlmConfig {
  provider?: 'auto' | 'ml-only' | 'gemini' | 'openai' | 'groq';
  apiKey?: string;
  model?: string;
}

interface LlmEnhancementPayload {
  executiveSummary?: string;
  whyRiskyBullets?: string[];
  verdictHeadline?: string;
  recommendedAction?: string;
  contextualSafeReply?: string;
  additionalRiskDelta?: number;
}

function scoreToTier(score: number): RiskTier {
  if (score >= 70) return 'critical';
  if (score >= 45) return 'high';
  if (score >= 22) return 'caution';
  return 'safe';
}

function resolveProviderAndKey(config?: LlmConfig): {
  provider: 'ml-only' | 'gemini' | 'openai' | 'groq';
  apiKey?: string;
  model: string;
} {
  const requested = config?.provider ?? 'auto';
  if (requested === 'ml-only') {
    return { provider: 'ml-only', model: 'none' };
  }

  const userKey = config?.apiKey?.trim();
  const envGemini = process.env.GEMINI_API_KEY?.trim();
  const envOpenAI = process.env.OPENAI_API_KEY?.trim();
  const envGroq = process.env.GROQ_API_KEY?.trim();

  if (requested === 'gemini' || (requested === 'auto' && (userKey?.startsWith('AIza') || envGemini))) {
    const key = requested === 'gemini' ? userKey || envGemini : userKey?.startsWith('AIza') ? userKey : envGemini;
    if (key) {
      return {
        provider: 'gemini',
        apiKey: key,
        model: config?.model?.trim() || 'gemini-2.5-flash',
      };
    }
  }

  if (requested === 'groq' || (requested === 'auto' && (userKey?.startsWith('gsk_') || envGroq))) {
    const key = requested === 'groq' ? userKey || envGroq : userKey?.startsWith('gsk_') ? userKey : envGroq;
    if (key) {
      return {
        provider: 'groq',
        apiKey: key,
        model: config?.model?.trim() || 'llama-3.3-70b-versatile',
      };
    }
  }

  if (requested === 'openai' || (requested === 'auto' && (userKey || envOpenAI))) {
    const key = userKey || envOpenAI;
    if (key) {
      return {
        provider: 'openai',
        apiKey: key,
        model: config?.model?.trim() || 'gpt-4o-mini',
      };
    }
  }

  return { provider: 'ml-only', model: 'none' };
}

function buildGroundedPrompt(
  content: string,
  baseline: ScamAnalysisResult,
  emailHeaders?: string
): string {
  const compactTelemetry = {
    channel: baseline.effectiveChannel,
    baselineScore: baseline.riskScore,
    baselineTier: baseline.riskTier,
    primaryCategory: baseline.primaryCategory,
    mlClassification: {
      predictedClass: baseline.mlClassification.predictedClass,
      scamProbability: baseline.mlClassification.scamProbability,
      topScamFeatures: baseline.mlClassification.topScamFeatures,
    },
    transformerNeural: baseline.transformerClassification?.executed
      ? {
          modelId: baseline.transformerClassification.modelId,
          topLabel: baseline.transformerClassification.topLabel,
          scamProbability: baseline.transformerClassification.scamProbability,
        }
      : null,
    redFlags: baseline.redFlags.slice(0, 8).map((r) => ({
      title: r.title,
      severity: r.severity,
      evidence: r.evidence,
    })),
    urls: baseline.urls.map((u) => ({
      url: u.rawUrl,
      hostname: u.hostname,
      riskScore: u.riskScore,
      flags: u.flags,
      brandImpersonated: u.brandMatch?.impersonatedBrand,
      domainAgeDays: u.rdap?.domainAgeDays,
      tlsIssuer: u.tls?.issuer,
      tlsAgeDays: u.tls?.certAgeDays,
      pageTitle: u.pageHtml?.title,
      hasPasswordInput: u.pageHtml?.hasPasswordInput,
    })),
    emailHeaders: baseline.emailForensics.present
      ? {
          from: baseline.emailForensics.fromEmail,
          replyTo: baseline.emailForensics.replyToEmail,
          spf: baseline.emailForensics.spfStatus,
          dkim: baseline.emailForensics.dkimStatus,
          dmarc: baseline.emailForensics.dmarcStatus,
          mismatches: baseline.emailForensics.mismatches,
        }
      : null,
  };

  return `You are AI Scam Shield, a cybersecurity analyst protecting users from phishing, fraudulent websites, fake offers, suspicious emails, and social engineering.

Analyze the submitted content and the real ML, neural, and forensic telemetry below. Respond ONLY with valid JSON:
{
  "executiveSummary": "2-3 plain-English sentences explaining whether this is a scam, what evidence proved it, and what attack tactic is used.",
  "whyRiskyBullets": ["3 to 5 specific, evidence-backed bullet strings citing exact domains/phrases/telemetry from the input"],
  "verdictHeadline": "Short 1-sentence safety verdict headline",
  "recommendedAction": "Clear, actionable next-step guidance",
  "contextualSafeReply": "A tailored safe copy-paste reply or verification script for this exact message",
  "additionalRiskDelta": 0
}

Rules:
- Ground every statement strictly in the submitted text and telemetry; never fabricate domains, headers, or metrics.
- "additionalRiskDelta" MUST be an integer between -10 and 15 reflecting nuanced context.

TELEMETRY:
${JSON.stringify(compactTelemetry, null, 2)}

EMAIL HEADERS:
${(emailHeaders ?? '').slice(0, 1200)}

SUBMITTED CONTENT:
${content.slice(0, 3500)}`;
}

function safeParseJsonObject(rawText: string): LlmEnhancementPayload | null {
  try {
    const cleaned = rawText
      .trim()
      .replace(/^```json\s*/i, '')
      .replace(/^```\s*/i, '')
      .replace(/```$/i, '')
      .trim();
    return JSON.parse(cleaned) as LlmEnhancementPayload;
  } catch {
    return null;
  }
}

async function callGemini(apiKey: string, model: string, prompt: string): Promise<LlmEnhancementPayload | null> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 8500);
  try {
    const url = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent?key=${encodeURIComponent(apiKey)}`;
    const res = await fetch(url, {
      method: 'POST',
      signal: controller.signal,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        contents: [{ parts: [{ text: prompt }] }],
        generationConfig: {
          temperature: 0.2,
          responseMimeType: 'application/json',
        },
      }),
    });
    clearTimeout(timer);
    if (!res.ok) return null;
    const data = (await res.json()) as {
      candidates?: Array<{ content?: { parts?: Array<{ text?: string }> } }>;
    };
    const text = data.candidates?.[0]?.content?.parts?.[0]?.text;
    return text ? safeParseJsonObject(text) : null;
  } catch {
    clearTimeout(timer);
    return null;
  }
}

async function callOpenAiCompatible(
  endpoint: string,
  apiKey: string,
  model: string,
  prompt: string
): Promise<LlmEnhancementPayload | null> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 8500);
  try {
    const res = await fetch(endpoint, {
      method: 'POST',
      signal: controller.signal,
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${apiKey}`,
      },
      body: JSON.stringify({
        model,
        temperature: 0.2,
        response_format: { type: 'json_object' },
        messages: [
          {
            role: 'system',
            content: 'You are a precise cybersecurity scam analyst. Always output strict JSON.',
          },
          { role: 'user', content: prompt },
        ],
      }),
    });
    clearTimeout(timer);
    if (!res.ok) return null;
    const data = (await res.json()) as {
      choices?: Array<{ message?: { content?: string } }>;
    };
    const text = data.choices?.[0]?.message?.content;
    return text ? safeParseJsonObject(text) : null;
  } catch {
    clearTimeout(timer);
    return null;
  }
}

export async function enhanceAnalysisWithLlm(params: {
  content: string;
  emailHeaders?: string;
  baseline: ScamAnalysisResult;
  aiConfig?: LlmConfig;
}): Promise<ScamAnalysisResult> {
  const hasTransformer = Boolean(params.baseline.transformerClassification?.executed);
  const resolved = resolveProviderAndKey(params.aiConfig);

  if (resolved.provider === 'ml-only' || !resolved.apiKey) {
    return {
      ...params.baseline,
      analysisEngine: hasTransformer ? 'ml-transformer-forensics' : 'ml-forensics',
      engineLabel: hasTransformer
        ? 'TF-IDF ML + MobileBERT Transformer + Live Network Forensics'
        : 'TF-IDF Logistic Regression ML + Live Network Forensics',
      llmNote:
        'Generative LLM layer is not configured (no external API key supplied). Predictions came from the trained TF-IDF Logistic Regression model' +
        (hasTransformer ? ', MobileBERT-MNLI Neural Transformer,' : '') +
        ' and live DNS/TLS/RDAP/HTML forensics.',
    };
  }

  const prompt = buildGroundedPrompt(params.content, params.baseline, params.emailHeaders);
  let llmOutput: LlmEnhancementPayload | null = null;
  let engineMode: AnalysisEngineMode = hasTransformer
    ? 'ml-transformer-forensics'
    : 'ml-forensics';
  let engineLabel = params.baseline.engineLabel;

  if (resolved.provider === 'gemini') {
    llmOutput = await callGemini(resolved.apiKey, resolved.model, prompt);
    engineMode = 'ml-gemini';
    engineLabel = `ML + Forensics + Live Gemini (${resolved.model})`;
  } else if (resolved.provider === 'groq') {
    llmOutput = await callOpenAiCompatible(
      'https://api.groq.com/openai/v1/chat/completions',
      resolved.apiKey,
      resolved.model,
      prompt
    );
    engineMode = 'ml-groq';
    engineLabel = `ML + Forensics + Live Groq (${resolved.model})`;
  } else if (resolved.provider === 'openai') {
    llmOutput = await callOpenAiCompatible(
      'https://api.openai.com/v1/chat/completions',
      resolved.apiKey,
      resolved.model,
      prompt
    );
    engineMode = 'ml-openai';
    engineLabel = `ML + Forensics + Live OpenAI (${resolved.model})`;
  }

  if (!llmOutput) {
    return {
      ...params.baseline,
      analysisEngine: hasTransformer ? 'ml-transformer-forensics' : 'ml-forensics',
      engineLabel: hasTransformer
        ? 'TF-IDF ML + MobileBERT Transformer + Live Network Forensics'
        : 'TF-IDF Logistic Regression ML + Live Network Forensics',
      llmNote: `Live ${resolved.provider.toUpperCase()} API call failed or timed out; report uses the trained ML classifier and live forensics directly.`,
    };
  }

  const delta =
    typeof llmOutput.additionalRiskDelta === 'number'
      ? Math.max(-10, Math.min(15, Math.round(llmOutput.additionalRiskDelta)))
      : 0;
  const nextScore = Math.max(0, Math.min(99, params.baseline.riskScore + delta));
  const nextTier = scoreToTier(nextScore);

  const nextReplies = [...params.baseline.guidance.safeReplyTemplates];
  if (llmOutput.contextualSafeReply && llmOutput.contextualSafeReply.trim().length > 10) {
    nextReplies.unshift({
      label: 'LLM-Generated Tailored Response',
      audience: 'Contextual response for this exact message',
      message: llmOutput.contextualSafeReply.trim(),
    });
  }

  return {
    ...params.baseline,
    analysisEngine: engineMode,
    engineLabel,
    llmNote: `Enhanced with live ${resolved.provider.toUpperCase()} reasoning grounded in ML probabilities and live forensic signals.`,
    riskScore: nextScore,
    riskTier: nextTier,
    executiveSummary: llmOutput.executiveSummary?.trim() || params.baseline.executiveSummary,
    whyRiskyBullets:
      Array.isArray(llmOutput.whyRiskyBullets) && llmOutput.whyRiskyBullets.length > 0
        ? llmOutput.whyRiskyBullets.slice(0, 6)
        : params.baseline.whyRiskyBullets,
    guidance: {
      ...params.baseline.guidance,
      verdictHeadline: llmOutput.verdictHeadline?.trim() || params.baseline.guidance.verdictHeadline,
      recommendedAction:
        llmOutput.recommendedAction?.trim() || params.baseline.guidance.recommendedAction,
      safeReplyTemplates: nextReplies,
    },
  };
}
