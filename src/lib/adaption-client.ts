import type { AdaptionModelSummary, AdaptionStackSummary } from '@/types/scam';

export const ADAPTION_BASE_URL = 'https://api.prod.adaptionlabs.ai/api/v1';
export const DEFAULT_ADAPTION_MODEL = 'qwen3.5-397b';

export interface AdaptionResponsesOutputItem {
  type?: string;
  content?: Array<{
    type?: string;
    text?: string;
  }>;
}

export interface AdaptionResponsesPayload {
  id?: string;
  status?: string;
  model?: string;
  output_text?: string;
  output?: AdaptionResponsesOutputItem[];
}

export function extractAdaptionOutputText(data: AdaptionResponsesPayload): string | null {
  if (typeof data.output_text === 'string' && data.output_text.trim()) {
    return data.output_text.trim();
  }
  if (Array.isArray(data.output)) {
    const chunks: string[] = [];
    for (const item of data.output) {
      if (!Array.isArray(item.content)) continue;
      for (const block of item.content) {
        if (typeof block.text === 'string' && block.text.trim()) {
          chunks.push(block.text.trim());
        }
      }
    }
    if (chunks.length > 0) {
      return chunks.join('\n').trim();
    }
  }
  return null;
}

export async function callAdaptionResponses(params: {
  apiKey: string;
  model: string;
  instructions: string;
  input: string;
}): Promise<{
  text: string | null;
  responseId?: string;
  modelUsed?: string;
  error?: string;
}> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 14_000);
  try {
    const res = await fetch(`${ADAPTION_BASE_URL}/responses`, {
      method: 'POST',
      signal: controller.signal,
      headers: {
        Authorization: `Bearer ${params.apiKey}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        model: params.model || DEFAULT_ADAPTION_MODEL,
        instructions: params.instructions,
        input: params.input,
      }),
    });
    clearTimeout(timer);

    if (!res.ok) {
      const errText = await res.text().catch(() => '');
      return {
        text: null,
        error: `Adaption API HTTP ${res.status}${errText ? `: ${errText.slice(0, 140)}` : ''}`,
      };
    }

    const data = (await res.json()) as AdaptionResponsesPayload;
    const text = extractAdaptionOutputText(data);
    return {
      text,
      responseId: data.id,
      modelUsed: data.model ?? params.model,
      error: text ? undefined : 'Empty output_text returned by Adaption Responses API',
    };
  } catch (err) {
    clearTimeout(timer);
    return {
      text: null,
      error: err instanceof Error ? err.message : 'Adaption API request failed',
    };
  }
}

export async function fetchAdaptionWorkspace(apiKey: string): Promise<{
  stacks: AdaptionStackSummary[];
  models: AdaptionModelSummary[];
  error?: string;
}> {
  const headers = {
    Authorization: `Bearer ${apiKey}`,
    Accept: 'application/json',
  };

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 6500);

  try {
    const [stacksRes, modelsRes] = await Promise.all([
      fetch(`${ADAPTION_BASE_URL}/stacks`, { headers, signal: controller.signal }),
      fetch(`${ADAPTION_BASE_URL}/models`, { headers, signal: controller.signal }),
    ]);
    clearTimeout(timer);

    if (!stacksRes.ok && !modelsRes.ok) {
      return {
        stacks: [],
        models: [],
        error: `Adaption API rejected credentials or endpoint (HTTP ${stacksRes.status})`,
      };
    }

    const stacksJson = stacksRes.ok
      ? ((await stacksRes.json()) as { data?: AdaptionStackSummary[]; stacks?: AdaptionStackSummary[] } | AdaptionStackSummary[])
      : [];
    const modelsJson = modelsRes.ok
      ? ((await modelsRes.json()) as { data?: AdaptionModelSummary[]; models?: AdaptionModelSummary[] } | AdaptionModelSummary[])
      : [];

    const stacks = Array.isArray(stacksJson)
      ? stacksJson
      : stacksJson.data ?? stacksJson.stacks ?? [];
    const models = Array.isArray(modelsJson)
      ? modelsJson
      : modelsJson.data ?? modelsJson.models ?? [];

    return { stacks, models };
  } catch (err) {
    clearTimeout(timer);
    return {
      stacks: [],
      models: [],
      error: err instanceof Error ? err.message : 'Unable to reach Adaption Labs API',
    };
  }
}

export async function createAdaptionScamStack(params: {
  apiKey: string;
  name?: string;
  baseModel?: string;
}): Promise<{ stack?: AdaptionStackSummary; error?: string }> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 8000);
  try {
    const res = await fetch(`${ADAPTION_BASE_URL}/stacks`, {
      method: 'POST',
      signal: controller.signal,
      headers: {
        Authorization: `Bearer ${params.apiKey}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        name: params.name || 'ai-scam-shield',
        model: params.baseModel || DEFAULT_ADAPTION_MODEL,
        instructions:
          'You are AI Scam Shield, a precise cybersecurity analyst identifying phishing, fraudulent websites, fake offers, spoofed emails, and social engineering with grounded forensic evidence and safe actionable guidance.',
        agentic_memory: true,
        self_improvement: true,
      }),
    });
    clearTimeout(timer);
    if (!res.ok) {
      const txt = await res.text().catch(() => '');
      return { error: `HTTP ${res.status}${txt ? `: ${txt.slice(0, 160)}` : ''}` };
    }
    const stack = (await res.json()) as AdaptionStackSummary;
    return { stack };
  } catch (err) {
    clearTimeout(timer);
    return {
      error: err instanceof Error ? err.message : 'Failed to create Adaption stack',
    };
  }
}

export async function inventAdaptionScamDataset(params: {
  apiKey: string;
  rows?: number;
  name?: string;
}): Promise<{ dataset?: Record<string, unknown>; error?: string }> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 8000);
  try {
    const res = await fetch(`${ADAPTION_BASE_URL}/datasets/invent`, {
      method: 'POST',
      signal: controller.signal,
      headers: {
        Authorization: `Bearer ${params.apiKey}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        name: params.name || 'ai-scam-shield-multichannel-corpus',
        rows: params.rows || 250,
        domains: ['cybersecurity', 'fraud_detection', 'phishing'],
        dataset_prompt:
          'Generate realistic multi-channel digital safety classification records across SMS phishing, fraudulent lookalike URLs, fake job/task offers, spoofed emails with header anomalies, social engineering/BEC attempts, and benign official notifications, each labeled with risk_tier, scam_category, psychological_tactic, and plain-English explanation.',
      }),
    });
    clearTimeout(timer);
    if (!res.ok) {
      const txt = await res.text().catch(() => '');
      return { error: `HTTP ${res.status}${txt ? `: ${txt.slice(0, 160)}` : ''}` };
    }
    const dataset = (await res.json()) as Record<string, unknown>;
    return { dataset };
  } catch (err) {
    clearTimeout(timer);
    return {
      error: err instanceof Error ? err.message : 'Failed to trigger dataset invention',
    };
  }
}
