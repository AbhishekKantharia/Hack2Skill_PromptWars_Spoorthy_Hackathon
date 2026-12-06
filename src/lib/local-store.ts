import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import type { ScamAnalysisResult, UrlForensicReport } from '@/types/scam';

export interface StoredScanRecord {
  id: string;
  content: string;
  emailHeaders?: string;
  senderInfo?: string;
  result: ScamAnalysisResult;
  savedAt: string;
  userLabel?: 'legitimate' | 'phishing' | 'fake_offer' | 'social_engineering' | 'fraudulent_url';
}

export interface LocalFeedbackRecord {
  id: string;
  label: 'legitimate' | 'phishing' | 'fake_offer' | 'social_engineering' | 'fraudulent_url';
  text: string;
  predictedClass?: string;
  riskScore?: number;
  recordedAt: string;
}

export interface LocalStoreMetadata {
  storageMode: 'local-disk' | 'serverless-tmp';
  persistentAcrossRestarts: boolean;
  dataDir: string;
  scansFile: string;
  forensicsFile: string;
  feedbackFile: string;
  scanCount: number;
  forensicsCount: number;
  feedbackCount: number;
}

const MAX_STORED_SCANS = 200;
const MAX_STORED_FORENSICS = 200;

let writeLock: Promise<void> = Promise.resolve();

function enqueueWrite<T>(task: () => Promise<T>): Promise<T> {
  const run = writeLock.then(task, task);
  writeLock = run.then(
    () => undefined,
    () => undefined
  );
  return run;
}

export function resolveDataDirectory(): {
  dir: string;
  storageMode: 'local-disk' | 'serverless-tmp';
  persistentAcrossRestarts: boolean;
} {
  if (process.env.AI_SCAM_SHIELD_DATA_DIR?.trim()) {
    return {
      dir: path.resolve(/*turbopackIgnore: true*/ process.env.AI_SCAM_SHIELD_DATA_DIR.trim()),
      storageMode: 'local-disk',
      persistentAcrossRestarts: true,
    };
  }

  const isServerlessReadOnly =
    process.env.VERCEL === '1' ||
    Boolean(process.env.AWS_LAMBDA_FUNCTION_NAME);

  if (isServerlessReadOnly) {
    return {
      dir: path.join(/*turbopackIgnore: true*/ os.tmpdir(), 'ai-scam-shield-data'),
      storageMode: 'serverless-tmp',
      persistentAcrossRestarts: false,
    };
  }

  return {
    dir: path.join(/*turbopackIgnore: true*/ process.cwd(), 'data'),
    storageMode: 'local-disk',
    persistentAcrossRestarts: true,
  };
}

async function ensureDir(dir: string) {
  await fs.mkdir(dir, { recursive: true });
}

async function readJsonArray<T>(filePath: string): Promise<T[]> {
  try {
    const raw = await fs.readFile(filePath, 'utf8');
    const parsed = JSON.parse(raw) as unknown;
    return Array.isArray(parsed) ? (parsed as T[]) : [];
  } catch {
    return [];
  }
}

async function writeJsonAtomic(filePath: string, data: unknown): Promise<void> {
  const dir = path.dirname(filePath);
  await ensureDir(dir);
  const tmpPath = `${filePath}.${process.pid}.${Date.now()}.tmp`;
  await fs.writeFile(tmpPath, JSON.stringify(data, null, 2), 'utf8');
  await fs.rename(tmpPath, filePath);
}

async function countJsonlLines(filePath: string): Promise<number> {
  try {
    const raw = await fs.readFile(filePath, 'utf8');
    return raw
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter(Boolean).length;
  } catch {
    return 0;
  }
}

export async function getLocalStoreSnapshot(): Promise<{
  metadata: LocalStoreMetadata;
  scans: StoredScanRecord[];
  forensics: Array<UrlForensicReport & { probedAt: string }>;
}> {
  const loc = resolveDataDirectory();
  const scansFile = path.join(loc.dir, 'scans.json');
  const forensicsFile = path.join(loc.dir, 'url-forensics.json');
  const feedbackFile = path.join(loc.dir, 'feedback.jsonl');

  const [scans, forensics, feedbackCount] = await Promise.all([
    readJsonArray<StoredScanRecord>(scansFile),
    readJsonArray<UrlForensicReport & { probedAt: string }>(forensicsFile),
    countJsonlLines(feedbackFile),
  ]);

  return {
    metadata: {
      storageMode: loc.storageMode,
      persistentAcrossRestarts: loc.persistentAcrossRestarts,
      dataDir: loc.dir,
      scansFile,
      forensicsFile,
      feedbackFile,
      scanCount: scans.length,
      forensicsCount: forensics.length,
      feedbackCount,
    },
    scans,
    forensics,
  };
}

export function saveScanLocally(record: {
  content: string;
  emailHeaders?: string;
  senderInfo?: string;
  result: ScamAnalysisResult;
}): Promise<StoredScanRecord> {
  return enqueueWrite(async () => {
    const loc = resolveDataDirectory();
    const scansFile = path.join(loc.dir, 'scans.json');
    const existing = await readJsonArray<StoredScanRecord>(scansFile);

    const nextEntry: StoredScanRecord = {
      id: record.result.id,
      content: record.content,
      emailHeaders: record.emailHeaders,
      senderInfo: record.senderInfo,
      result: record.result,
      savedAt: new Date().toISOString(),
    };

    const deduped = [
      nextEntry,
      ...existing.filter((item) => item.id !== nextEntry.id),
    ].slice(0, MAX_STORED_SCANS);

    await writeJsonAtomic(scansFile, deduped);
    return nextEntry;
  });
}

export function saveUrlForensicsLocally(
  report: UrlForensicReport
): Promise<void> {
  return enqueueWrite(async () => {
    const loc = resolveDataDirectory();
    const forensicsFile = path.join(loc.dir, 'url-forensics.json');
    const existing = await readJsonArray<UrlForensicReport & { probedAt: string }>(
      forensicsFile
    );

    const entry = {
      ...report,
      probedAt: new Date().toISOString(),
    };

    const next = [
      entry,
      ...existing.filter((item) => item.normalizedUrl !== report.normalizedUrl),
    ].slice(0, MAX_STORED_FORENSICS);

    await writeJsonAtomic(forensicsFile, next);
  });
}

export function saveFeedbackLocally(
  feedback: Omit<LocalFeedbackRecord, 'recordedAt'>
): Promise<LocalFeedbackRecord> {
  return enqueueWrite(async () => {
    const loc = resolveDataDirectory();
    await ensureDir(loc.dir);
    const feedbackFile = path.join(loc.dir, 'feedback.jsonl');
    const scansFile = path.join(loc.dir, 'scans.json');

    const record: LocalFeedbackRecord = {
      ...feedback,
      recordedAt: new Date().toISOString(),
    };

    await fs.appendFile(feedbackFile, `${JSON.stringify(record)}\n`, 'utf8');

    // Also attach label to matching scan if present
    const scans = await readJsonArray<StoredScanRecord>(scansFile);
    let updated = false;
    const nextScans = scans.map((s) => {
      if (s.id === feedback.id) {
        updated = true;
        return { ...s, userLabel: feedback.label };
      }
      return s;
    });
    if (updated) {
      await writeJsonAtomic(scansFile, nextScans);
    }

    return record;
  });
}

export function clearLocalStore(): Promise<void> {
  return enqueueWrite(async () => {
    const loc = resolveDataDirectory();
    await Promise.all([
      fs.rm(path.join(/*turbopackIgnore: true*/ loc.dir, 'scans.json'), { force: true }).catch(() => undefined),
      fs.rm(path.join(/*turbopackIgnore: true*/ loc.dir, 'url-forensics.json'), { force: true }).catch(() => undefined),
      fs.rm(path.join(/*turbopackIgnore: true*/ loc.dir, 'feedback.jsonl'), { force: true }).catch(() => undefined),
    ]);
  });
}
