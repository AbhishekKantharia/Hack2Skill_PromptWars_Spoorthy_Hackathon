'use client';

import type { TransformerNeuralOutput } from '@/types/scam';

export const NEURAL_MODEL_ID = 'Xenova/mobilebert-uncased-mnli';

const CANDIDATE_LABELS = [
  'credential phishing or bank impersonation scam',
  'fake job offer, lottery prize, or advance-fee scam',
  'social engineering manipulation, extortion, or urgent fraud',
  'legitimate safe notification or normal message',
] as const;

type ZeroShotPipeline = (
  text: string,
  labels: readonly string[],
  options?: { multi_label?: boolean }
) => Promise<{
  sequence: string;
  labels: string[];
  scores: number[];
}>;

let cachedPipelinePromise: Promise<ZeroShotPipeline> | null = null;
let lastLoadedModelReady = false;

export interface NeuralProgressEvent {
  status: string;
  progress?: number;
  file?: string;
}

export function isNeuralModelLoaded(): boolean {
  return lastLoadedModelReady;
}

export async function getOrLoadZeroShotClassifier(
  onProgress?: (evt: NeuralProgressEvent) => void
): Promise<ZeroShotPipeline> {
  if (!cachedPipelinePromise) {
    cachedPipelinePromise = (async () => {
      const transformers = await import('@huggingface/transformers');
      transformers.env.allowLocalModels = false;

      const pipe = await transformers.pipeline(
        'zero-shot-classification',
        NEURAL_MODEL_ID,
        {
          progress_callback: (info: {
            status?: string;
            progress?: number;
            file?: string;
          }) => {
            onProgress?.({
              status: info.status ?? 'loading',
              progress: typeof info.progress === 'number' ? info.progress : undefined,
              file: info.file,
            });
          },
        }
      );

      lastLoadedModelReady = true;
      return pipe as unknown as ZeroShotPipeline;
    })().catch((err) => {
      cachedPipelinePromise = null;
      lastLoadedModelReady = false;
      throw err;
    });
  }

  return cachedPipelinePromise;
}

export async function runBrowserNeuralClassification(
  content: string,
  onProgress?: (evt: NeuralProgressEvent) => void
): Promise<TransformerNeuralOutput> {
  const started = performance.now();
  try {
    const classifier = await getOrLoadZeroShotClassifier(onProgress);
    const truncated = content.slice(0, 1200);
    const out = await classifier(truncated, CANDIDATE_LABELS, {
      multi_label: false,
    });

    const labelScores = out.labels.map((label, idx) => ({
      label,
      score: Number(((out.scores[idx] ?? 0) * 100).toFixed(1)),
    }));

    const legitEntry = labelScores.find((item) =>
      item.label.includes('legitimate safe')
    );
    const legitScore = legitEntry ? legitEntry.score : 0;
    const scamProbability = Number(Math.max(0, Math.min(100, 100 - legitScore)).toFixed(1));

    return {
      executed: true,
      modelId: NEURAL_MODEL_ID,
      scamProbability,
      topLabel: labelScores[0]?.label,
      labelScores,
      latencyMs: Math.round(performance.now() - started),
      note: 'Executed genuine MobileBERT-MNLI Transformer neural inference in-browser via ONNX Runtime Web.',
    };
  } catch (err) {
    return {
      executed: false,
      modelId: NEURAL_MODEL_ID,
      note:
        err instanceof Error
          ? `Browser Transformer unavailable: ${err.message}`
          : 'Browser Transformer unavailable',
    };
  }
}
