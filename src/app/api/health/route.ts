import { connection, NextResponse } from 'next/server';

export async function GET() {
  await connection();
  return NextResponse.json(
    {
      status: 'ok',
      service: 'AI Scam Shield',
      engines: {
        builtInHybridEngine: true,
        liveDnsRdapForensics: true,
        serverGeminiConfigured: Boolean(process.env.GEMINI_API_KEY?.trim()),
        serverOpenAiConfigured: Boolean(process.env.OPENAI_API_KEY?.trim()),
        serverGroqConfigured: Boolean(process.env.GROQ_API_KEY?.trim()),
      },
    },
    { headers: { 'Cache-Control': 'no-store' } }
  );
}
