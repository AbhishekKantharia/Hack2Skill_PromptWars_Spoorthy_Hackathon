import artifactJson from '@/lib/scam-model-artifact.json';
import type { MlClassifierOutput, MlFeatureAttribution } from '@/types/scam';

interface TrainedArtifact {
  modelType: string;
  datasetSize: number;
  metrics: {
    heldOutMultiClassAccuracy: number;
    heldOutBinaryScamPrecision: number;
    heldOutBinaryScamRecall: number;
    heldOutBinaryScamF1: number;
  };
  classes: string[];
  vocab: string[];
  idf: number[];
  models: Record<string, { weights: number[]; bias: number }>;
}

const ARTIFACT = artifactJson as TrainedArtifact;
const FEAT_INDEX = new Map<string, number>(
  ARTIFACT.vocab.map((feat, idx) => [feat, idx])
);

function extractFeatures(rawText: string): Map<string, number> {
  const text = rawText.toLowerCase();
  const counts = new Map<string, number>();
  const bump = (feat: string, weight = 1) => {
    counts.set(feat, (counts.get(feat) ?? 0) + weight);
  };

  const words = text
    .replace(/https?:\/\//g, ' url_scheme ')
    .replace(/[^a-z0-9_@.]+/g, ' ')
    .trim()
    .split(/\s+/)
    .filter((w) => w.length >= 2 && w.length <= 40);

  for (let i = 0; i < words.length; i++) {
    const w = words[i];
    bump(`w:${w}`, 1);
    if (i < words.length - 1) {
      bump(`b:${w}_${words[i + 1]}`, 1);
    }

    if (w.includes('.') || w.includes('@') || /\d/.test(w) || w.length >= 7) {
      const padded = `^${w}$`;
      for (let n = 3; n <= 4; n++) {
        for (let k = 0; k <= padded.length - n; k++) {
          bump(`c:${padded.slice(k, k + n)}`, 0.6);
        }
      }
    }
  }

  const tlds = text.match(
    /\.(top|xyz|tk|ml|ga|cf|gq|work|click|link|zip|cfd|rest|shop|support|live|icu|vip|cam|loan|buzz|fit|sbs|cyou|ru|apk|exe)\b/g
  );
  if (tlds) {
    for (const t of tlds) bump(`tld:${t}`, 2);
  }
  if (/https?:\/\/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/.test(text)) {
    bump('struct:ip_url', 2.5);
  }
  if (/https?:\/\/[^/\s]+@/.test(text)) {
    bump('struct:at_userinfo', 2.5);
  }
  if (/xn--/.test(text)) {
    bump('struct:punycode', 2.5);
  }
  if (/redirect=|aHR0c/i.test(rawText)) {
    bump('struct:redirect_param', 2);
  }
  if (/spf=fail|dmarc=fail|spf=softfail/.test(text)) {
    bump('struct:auth_fail', 2.5);
  }
  if (/spf=pass[\s\S]*dkim=pass[\s\S]*dmarc=pass/.test(text)) {
    bump('struct:auth_pass', 2.5);
  }

  return counts;
}

function sigmoid(z: number): number {
  if (z >= 0) return 1 / (1 + Math.exp(-z));
  const ez = Math.exp(z);
  return ez / (1 + ez);
}

function formatFeatureLabel(rawFeature: string): string {
  if (rawFeature.startsWith('w:')) return rawFeature.slice(2);
  if (rawFeature.startsWith('b:')) return rawFeature.slice(2).replace(/_/g, ' ');
  if (rawFeature.startsWith('c:')) return `substr(${rawFeature.slice(2)})`;
  if (rawFeature.startsWith('tld:')) return `TLD ${rawFeature.slice(4)}`;
  if (rawFeature.startsWith('struct:')) return rawFeature.slice(7).replace(/_/g, ' ');
  return rawFeature;
}

export function runTrainedScamClassifier(inputText: string): MlClassifierOutput {
  const started = performance.now();
  const feats = extractFeatures(inputText);

  const vec = new Map<number, number>();
  let normSq = 0;
  for (const [f, tf] of feats.entries()) {
    const idx = FEAT_INDEX.get(f);
    if (idx === undefined) continue;
    const val = (1 + Math.log(tf)) * ARTIFACT.idf[idx];
    vec.set(idx, val);
    normSq += val * val;
  }
  const norm = Math.sqrt(normSq) || 1;
  for (const [idx, val] of vec.entries()) {
    vec.set(idx, val / norm);
  }

  const rawProbs: Record<string, number> = {};
  let sum = 0;
  for (const cls of ARTIFACT.classes) {
    const m = ARTIFACT.models[cls];
    let z = m.bias;
    for (const [idx, val] of vec.entries()) {
      z += m.weights[idx] * val;
    }
    const p = sigmoid(z);
    rawProbs[cls] = p;
    sum += p;
  }

  const classProbabilities: Record<string, number> = {};
  let predictedClass = ARTIFACT.classes[0];
  let bestProb = -1;
  for (const cls of ARTIFACT.classes) {
    const prob = sum > 0 ? rawProbs[cls] / sum : 1 / ARTIFACT.classes.length;
    classProbabilities[cls] = Number((prob * 100).toFixed(1));
    if (prob > bestProb) {
      bestProb = prob;
      predictedClass = cls;
    }
  }

  const legitProb = (classProbabilities.legitimate ?? 0) / 100;
  const scamProbability = Number(((1 - legitProb) * 100).toFixed(1));

  // Linear attribution against the predicted scam class (or negative legitimate weights)
  const targetWeights =
    predictedClass !== 'legitimate'
      ? ARTIFACT.models[predictedClass].weights
      : ARTIFACT.models.phishing.weights;
  const legitWeights = ARTIFACT.models.legitimate.weights;

  const scamAttributions: MlFeatureAttribution[] = [];
  const safeAttributions: MlFeatureAttribution[] = [];

  for (const [idx, val] of vec.entries()) {
    const featName = ARTIFACT.vocab[idx];
    if (featName.startsWith('c:')) continue; // Prefer readable word/bigram/structural tokens for explanation
    const scamDelta = (targetWeights[idx] - legitWeights[idx]) * val;
    const label = formatFeatureLabel(featName);
    if (scamDelta > 0.04) {
      scamAttributions.push({
        feature: label,
        contribution: Number(scamDelta.toFixed(3)),
      });
    } else if (scamDelta < -0.04) {
      safeAttributions.push({
        feature: label,
        contribution: Number(Math.abs(scamDelta).toFixed(3)),
      });
    }
  }

  scamAttributions.sort((a, b) => b.contribution - a.contribution);
  safeAttributions.sort((a, b) => b.contribution - a.contribution);

  const latencyMs = Math.max(0.2, Number((performance.now() - started).toFixed(2)));

  return {
    modelType: ARTIFACT.modelType,
    datasetSize: ARTIFACT.datasetSize,
    heldOutBinaryF1: ARTIFACT.metrics.heldOutBinaryScamF1,
    predictedClass,
    scamProbability,
    classProbabilities,
    topScamFeatures: scamAttributions.slice(0, 6),
    topSafeFeatures: safeAttributions.slice(0, 4),
    latencyMs,
  };
}
