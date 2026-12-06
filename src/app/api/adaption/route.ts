import { connection, NextResponse } from 'next/server';
import {
  createAdaptionScamStack,
  fetchAdaptionWorkspace,
  inventAdaptionScamDataset,
} from '@/lib/adaption-client';

function resolveKeyFromRequest(req: Request, bodyKey?: unknown): string | undefined {
  const headerKey = req.headers.get('x-adaption-key')?.trim();
  const explicitKey = typeof bodyKey === 'string' ? bodyKey.trim() : undefined;
  return explicitKey || headerKey || process.env.ADAPTION_API_KEY?.trim();
}

export async function GET(req: Request) {
  await connection();
  const apiKey = resolveKeyFromRequest(req);

  if (!apiKey) {
    return NextResponse.json(
      {
        configured: false,
        stacks: [],
        models: [],
        message:
          'No ADAPTION_API_KEY configured on server or provided in session. Paste a pt_live_... key from adaptionlabs.ai/app/dashboard or set ADAPTION_API_KEY in Vercel env.',
      },
      { headers: { 'Cache-Control': 'no-store' } }
    );
  }

  const workspace = await fetchAdaptionWorkspace(apiKey);
  return NextResponse.json(
    {
      configured: true,
      stacks: workspace.stacks,
      models: workspace.models,
      error: workspace.error,
    },
    { headers: { 'Cache-Control': 'no-store' } }
  );
}

export async function POST(req: Request) {
  try {
    const body = (await req.json()) as {
      action?: 'create_stack' | 'invent_dataset';
      apiKey?: string;
      stackName?: string;
      baseModel?: string;
      rows?: number;
    };

    const apiKey = resolveKeyFromRequest(req, body.apiKey);
    if (!apiKey) {
      return NextResponse.json(
        {
          error:
            'Missing Adaption API key. Provide a pt_live_... key from adaptionlabs.ai/app/dashboard or configure ADAPTION_API_KEY.',
        },
        { status: 400 }
      );
    }

    if (body.action === 'create_stack') {
      const res = await createAdaptionScamStack({
        apiKey,
        name: body.stackName,
        baseModel: body.baseModel,
      });
      if (res.error) {
        return NextResponse.json({ error: res.error }, { status: 502 });
      }
      return NextResponse.json(
        { stack: res.stack },
        { headers: { 'Cache-Control': 'no-store' } }
      );
    }

    if (body.action === 'invent_dataset') {
      const res = await inventAdaptionScamDataset({
        apiKey,
        rows: body.rows,
      });
      if (res.error) {
        return NextResponse.json({ error: res.error }, { status: 502 });
      }
      return NextResponse.json(
        { dataset: res.dataset },
        { headers: { 'Cache-Control': 'no-store' } }
      );
    }

    return NextResponse.json(
      { error: 'Unsupported action. Use "create_stack" or "invent_dataset".' },
      { status: 400 }
    );
  } catch {
    return NextResponse.json(
      { error: 'Invalid Adaption API request payload.' },
      { status: 400 }
    );
  }
}
