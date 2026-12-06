import { NextResponse } from 'next/server';
import { enrichUrlWithLiveForensics } from '@/lib/live-forensics';
import { saveUrlForensicsLocally } from '@/lib/local-store';
import { analyzeUrlStatic } from '@/lib/url-analyzer';

export async function POST(req: Request) {
  try {
    const body = (await req.json()) as { url?: unknown };
    if (typeof body?.url !== 'string' || !body.url.trim()) {
      return NextResponse.json(
        { error: 'Please provide a valid URL string.' },
        { status: 400 }
      );
    }

    const rawUrl = body.url.trim().slice(0, 2048);
    const staticReport = analyzeUrlStatic(rawUrl);
    const liveReport = await enrichUrlWithLiveForensics(staticReport);

    await saveUrlForensicsLocally(liveReport).catch(() => {});

    return NextResponse.json(
      { report: liveReport },
      { headers: { 'Cache-Control': 'no-store' } }
    );
  } catch {
    return NextResponse.json(
      { error: 'Failed to inspect URL forensics.' },
      { status: 500 }
    );
  }
}
