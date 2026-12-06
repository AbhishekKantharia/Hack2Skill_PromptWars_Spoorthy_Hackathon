import { NextResponse } from 'next/server';
import { enrichUrlsBatch } from '@/lib/live-forensics';
import { enhanceAnalysisWithLlm } from '@/lib/llm-enhancer';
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

export async function POST(req: Request) {
  const startedAt = Date.now();
  try {
    const body = (await req.json()) as Partial<AnalysisRequestPayload>;
    const content = typeof body.content === 'string' ? body.content.trim() : '';
    const emailHeaders =
      typeof body.emailHeaders === 'string' ? body.emailHeaders.trim().slice(0, 8000) : '';
    const senderInfo =
      typeof body.senderInfo === 'string' ? body.senderInfo.trim().slice(0, 500) : '';

    if (!content && !emailHeaders) {
      return NextResponse.json(
        { error: 'Please paste a message, URL, offer, or email content to analyze.' },
        { status: 400 }
      );
    }

    const safeContent = (content || emailHeaders).slice(0, 20000);
    const channel: ChannelType =
      body.channel && ALLOWED_CHANNELS.has(body.channel) ? body.channel : 'auto';

    // Step 1: Deterministic Semantic NLP, Brand Lookalike & Email Header Forensics
    let result = runBuiltInScamAnalysis({
      content: safeContent,
      channel,
      emailHeaders,
      senderInfo,
    });

    // Step 2: Optional Live DNS, RDAP Domain Age & Redirect Forensics
    if (body.enableLiveForensics !== false && result.urls.length > 0) {
      const enrichedUrls = await enrichUrlsBatch(result.urls);
      result = recalculateWithLiveUrlForensics(result, enrichedUrls);
    }

    // Step 3: Optional Live Generative AI Reasoning (Env Key or BYOK, with graceful built-in fallback)
    result = await enhanceAnalysisWithLlm({
      content: safeContent,
      emailHeaders,
      baseline: result,
      aiConfig: body.aiConfig,
    });

    result.processingMs = Math.max(8, Date.now() - startedAt);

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
