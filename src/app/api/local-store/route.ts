import { connection, NextResponse } from 'next/server';
import {
  clearLocalStore,
  getLocalStoreSnapshot,
  saveFeedbackLocally,
  saveScanLocally,
} from '@/lib/local-store';
import type { ScamAnalysisResult } from '@/types/scam';

const ALLOWED_LABELS = new Set([
  'legitimate',
  'phishing',
  'fake_offer',
  'social_engineering',
  'fraudulent_url',
]);

export async function GET() {
  await connection();
  try {
    const snapshot = await getLocalStoreSnapshot();
    return NextResponse.json(snapshot, {
      headers: { 'Cache-Control': 'no-store' },
    });
  } catch {
    return NextResponse.json(
      { error: 'Unable to read local machine store.' },
      { status: 500 }
    );
  }
}

export async function POST(req: Request) {
  try {
    const body = (await req.json()) as {
      action?: 'save_scan' | 'save_feedback';
      content?: string;
      emailHeaders?: string;
      senderInfo?: string;
      result?: ScamAnalysisResult;
      id?: string;
      label?:
        | 'legitimate'
        | 'phishing'
        | 'fake_offer'
        | 'social_engineering'
        | 'fraudulent_url';
      text?: string;
      predictedClass?: string;
      riskScore?: number;
    };

    if (body.action === 'save_feedback') {
      if (
        !body.label ||
        !ALLOWED_LABELS.has(body.label) ||
        typeof body.text !== 'string' ||
        !body.text.trim()
      ) {
        return NextResponse.json(
          { error: 'Invalid feedback label or text payload.' },
          { status: 400 }
        );
      }

      const record = await saveFeedbackLocally({
        id: body.id || `fb-${Date.now().toString(36)}`,
        label: body.label,
        text: body.text.trim().slice(0, 20000),
        predictedClass: body.predictedClass,
        riskScore: body.riskScore,
      });

      const snapshot = await getLocalStoreSnapshot();
      return NextResponse.json(
        { saved: record, metadata: snapshot.metadata },
        { headers: { 'Cache-Control': 'no-store' } }
      );
    }

    if (!body.result || typeof body.content !== 'string') {
      return NextResponse.json(
        { error: 'Missing scan result or content.' },
        { status: 400 }
      );
    }

    const saved = await saveScanLocally({
      content: body.content,
      emailHeaders: body.emailHeaders,
      senderInfo: body.senderInfo,
      result: body.result,
    });
    const snapshot = await getLocalStoreSnapshot();
    return NextResponse.json(
      { saved, metadata: snapshot.metadata },
      { headers: { 'Cache-Control': 'no-store' } }
    );
  } catch {
    return NextResponse.json(
      { error: 'Failed to write to local machine store.' },
      { status: 500 }
    );
  }
}

export async function DELETE() {
  try {
    await clearLocalStore();
    const snapshot = await getLocalStoreSnapshot();
    return NextResponse.json(
      { cleared: true, metadata: snapshot.metadata },
      { headers: { 'Cache-Control': 'no-store' } }
    );
  } catch {
    return NextResponse.json(
      { error: 'Failed to clear local store.' },
      { status: 500 }
    );
  }
}
