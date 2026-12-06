import { NextResponse } from 'next/server';
import { enrichUrlsBatch } from '@/lib/live-forensics';
import { enhanceAnalysisWithLlm, resolveProviderAndKey } from '@/lib/llm-enhancer';
import { saveScanLocally } from '@/lib/local-store';
import {
  recalculateWithLiveUrlForensics,
  runBuiltInScamAnalysis,
} from '@/lib/scam-engine';
import type { AnalysisRequestPayload, ChannelType } from '@/types/scam';

const ALLOWED_CHANNELS = new Set<ChannelType>([
  'auto',
  'message',
  'website',
  'email',
  'offer',
  'social',
]);

async function executeAnalysisPipeline(
  body: Partial<AnalysisRequestPayload>,
  onStage?: (message: string) => void
) {
  const startedAt = Date.now();
  const content = typeof body.content === 'string' ? body.content.trim() : '';
  const emailHeaders =
    typeof body.emailHeaders === 'string' ? body.emailHeaders.trim().slice(0, 8000) : '';
  const senderInfo =
    typeof body.senderInfo === 'string' ? body.senderInfo.trim().slice(0, 500) : '';

  const safeContent = (content || emailHeaders).slice(0, 20000);
  const channel: ChannelType =
    body.channel && ALLOWED_CHANNELS.has(body.channel) ? body.channel : 'auto';

  onStage?.('Running TF-IDF Logistic Regression ML & structural brand/email parser...');
  let result = runBuiltInScamAnalysis({
    content: safeContent,
    channel,
    emailHeaders,
    senderInfo,
    transformerResult: body.transformerResult,
  });

  if (body.enableLiveForensics !== false && result.urls.length > 0) {
    onStage?.(
      `ML classified (${result.mlClassification.latencyMs}ms) — probing live DNS, TLS cert, RDAP & HTML for ${result.urls.length} URL(s)...`
    );
    const enrichedUrls = await enrichUrlsBatch(result.urls);
    result = recalculateWithLiveUrlForensics(result, enrichedUrls);
  }

  const resolvedLlm = resolveProviderAndKey(body.aiConfig);
  if (resolvedLlm.provider !== 'ml-only' && resolvedLlm.apiKey) {
    onStage?.(
      resolvedLlm.provider === 'adaption'
        ? `Calling Adaption Labs Responses API (${resolvedLlm.model})...`
        : `Running live ${resolvedLlm.provider.toUpperCase()} reasoning (${resolvedLlm.model})...`
    );
  }

  result = await enhanceAnalysisWithLlm({
    content: safeContent,
    emailHeaders,
    baseline: result,
    aiConfig: body.aiConfig,
  });

  result.processingMs = Math.max(4, Date.now() - startedAt);

  await saveScanLocally({
    content: safeContent,
    emailHeaders: emailHeaders || undefined,
    senderInfo: senderInfo || undefined,
    result,
  }).catch(() => {});

  return result;
}

export async function POST(req: Request) {
  try {
    const body = (await req.json()) as Partial<AnalysisRequestPayload>;
    const content = typeof body.content === 'string' ? body.content.trim() : '';
    const emailHeaders =
      typeof body.emailHeaders === 'string' ? body.emailHeaders.trim() : '';

    if (!content && !emailHeaders) {
      return NextResponse.json(
        { error: 'Please paste a message, URL, offer, or email content to analyze.' },
        { status: 400 }
      );
    }

    const wantsStream = req.headers.get('accept')?.includes('application/x-ndjson');

    if (wantsStream) {
      const encoder = new TextEncoder();
      const stream = new ReadableStream({
        async start(controller) {
          const emit = (payload: unknown) => {
            controller.enqueue(encoder.encode(`${JSON.stringify(payload)}\n`));
          };
          try {
            const result = await executeAnalysisPipeline(body, (message) =>
              emit({ type: 'stage', message })
            );
            emit({ type: 'result', result });
          } catch {
            emit({ type: 'error', error: 'Unable to process scam analysis request.' });
          } finally {
            controller.close();
          }
        },
      });

      return new Response(stream, {
        headers: {
          'Content-Type': 'application/x-ndjson; charset=utf-8',
          'Cache-Control': 'no-store',
        },
      });
    }

    const result = await executeAnalysisPipeline(body);
    return NextResponse.json(
      { result },
      { headers: { 'Cache-Control': 'no-store' } }
    );
  } catch (err) {
    console.error('Analysis error:', err);
    return NextResponse.json(
      { error: 'Unable to process scam analysis request.' },
      { status: 500 }
    );
  }
}
