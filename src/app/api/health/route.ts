import { connection, NextResponse } from 'next/server';
import artifactJson from '@/lib/scam-model-artifact.json';

export async function GET() {
  await connection();
  return NextResponse.json(
    {
      status: 'ok',
      service: 'AI Scam Shield',
      engines: {
        mlClassifierModel: artifactJson.modelType,
        mlDatasetSize: artifactJson.datasetSize,
        mlHeldOutF1: artifactJson.metrics.heldOutBinaryScamF1,
        browserNeuralSupported: true,
        liveDnsTlsRdapHtmlForensics: true,
        serverAdaptionConfigured: Boolean(process.env.ADAPTION_API_KEY?.trim()),
        serverGeminiConfigured: Boolean(process.env.GEMINI_API_KEY?.trim()),
        serverOpenAiConfigured: Boolean(process.env.OPENAI_API_KEY?.trim()),
        serverGroqConfigured: Boolean(process.env.GROQ_API_KEY?.trim()),
      },
    },
    { headers: { 'Cache-Control': 'no-store' } }
  );
}
