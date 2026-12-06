'use client';

import type { ScamAnalysisResult } from '@/types/scam';

export interface LocalClientScanEntry {
  id: string;
  content: string;
  emailHeaders?: string;
  senderInfo?: string;
  result: ScamAnalysisResult;
  savedAt: string;
  userLabel?: 'legitimate' | 'phishing' | 'fake_offer' | 'social_engineering' | 'fraudulent_url';
}

const DB_NAME = 'ai-scam-shield-local-db';
const DB_VERSION = 1;
const STORE_SCANS = 'scans';
const LEGACY_LOCALSTORAGE_KEY = 'ai-scam-shield-history-v1';

interface FileSystemWritable {
  write: (data: string) => Promise<void>;
  close: () => Promise<void>;
}

interface FileSystemFileHandleLike {
  createWritable: () => Promise<FileSystemWritable>;
}

export interface DirectoryHandleLike {
  name: string;
  getFileHandle: (
    name: string,
    opts?: { create?: boolean }
  ) => Promise<FileSystemFileHandleLike>;
}

let linkedDirectoryHandle: DirectoryHandleLike | null = null;

function openDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    if (typeof window === 'undefined' || !('indexedDB' in window)) {
      reject(new Error('IndexedDB unavailable'));
      return;
    }
    const req = window.indexedDB.open(DB_NAME, DB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(STORE_SCANS)) {
        const store = db.createObjectStore(STORE_SCANS, { keyPath: 'id' });
        store.createIndex('savedAt', 'savedAt', { unique: false });
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? new Error('IndexedDB open failed'));
  });
}

export async function migrateLegacyLocalStorage(): Promise<void> {
  if (typeof window === 'undefined') return;
  try {
    const raw = window.localStorage.getItem(LEGACY_LOCALSTORAGE_KEY);
    if (!raw) return;
    const parsed = JSON.parse(raw) as Array<{
      id: string;
      content: string;
      emailHeaders?: string;
      senderInfo?: string;
      result: ScamAnalysisResult;
    }>;
    if (Array.isArray(parsed)) {
      for (const item of parsed) {
        if (item?.id && item?.result) {
          await putScanInIndexedDb({
            ...item,
            savedAt: item.result.analyzedAt ?? new Date().toISOString(),
          });
        }
      }
    }
    window.localStorage.removeItem(LEGACY_LOCALSTORAGE_KEY);
  } catch {
    // Ignore legacy migration errors cleanly
  }
}

export async function getAllScansFromIndexedDb(): Promise<LocalClientScanEntry[]> {
  try {
    await migrateLegacyLocalStorage();
    const db = await openDb();
    return await new Promise<LocalClientScanEntry[]>((resolve, reject) => {
      const tx = db.transaction(STORE_SCANS, 'readonly');
      const store = tx.objectStore(STORE_SCANS);
      const req = store.getAll();
      req.onsuccess = () => {
        const rows = (req.result as LocalClientScanEntry[]) ?? [];
        rows.sort((a, b) => b.savedAt.localeCompare(a.savedAt));
        resolve(rows);
      };
      req.onerror = () => reject(req.error);
    });
  } catch {
    return [];
  }
}

export async function putScanInIndexedDb(entry: LocalClientScanEntry): Promise<void> {
  try {
    const db = await openDb();
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(STORE_SCANS, 'readwrite');
      const store = tx.objectStore(STORE_SCANS);
      store.put(entry);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });

    if (linkedDirectoryHandle) {
      await writeEntryToLinkedDirectory(linkedDirectoryHandle, entry);
    }
  } catch {
    // Ignore storage quota / private-browsing exceptions
  }
}

export async function updateScanLabelInIndexedDb(
  id: string,
  label: LocalClientScanEntry['userLabel']
): Promise<LocalClientScanEntry | null> {
  try {
    const db = await openDb();
    return await new Promise<LocalClientScanEntry | null>((resolve, reject) => {
      const tx = db.transaction(STORE_SCANS, 'readwrite');
      const store = tx.objectStore(STORE_SCANS);
      const getReq = store.get(id);
      getReq.onsuccess = () => {
        const existing = getReq.result as LocalClientScanEntry | undefined;
        if (!existing) {
          resolve(null);
          return;
        }
        const updated: LocalClientScanEntry = { ...existing, userLabel: label };
        store.put(updated);
        tx.oncomplete = () => resolve(updated);
      };
      tx.onerror = () => reject(tx.error);
    });
  } catch {
    return null;
  }
}

export async function clearIndexedDbScans(): Promise<void> {
  try {
    const db = await openDb();
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(STORE_SCANS, 'readwrite');
      tx.objectStore(STORE_SCANS).clear();
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
  } catch {
    // Ignore
  }
}

export function supportsLocalDirectoryPicker(): boolean {
  return (
    typeof window !== 'undefined' &&
    typeof (window as unknown as { showDirectoryPicker?: unknown }).showDirectoryPicker === 'function'
  );
}

export function getLinkedDirectoryName(): string | null {
  return linkedDirectoryHandle?.name ?? null;
}

export async function linkLocalDiskDirectory(): Promise<string | null> {
  if (!supportsLocalDirectoryPicker()) return null;
  const picker = (
    window as unknown as {
      showDirectoryPicker: (opts?: { mode?: 'readwrite' }) => Promise<DirectoryHandleLike>;
    }
  ).showDirectoryPicker;

  const handle = await picker({ mode: 'readwrite' });
  linkedDirectoryHandle = handle;

  // Backfill existing IndexedDB scans into the chosen local folder immediately
  const existing = await getAllScansFromIndexedDb();
  for (const entry of existing) {
    await writeEntryToLinkedDirectory(handle, entry);
  }
  return handle.name;
}

async function writeEntryToLinkedDirectory(
  dir: DirectoryHandleLike,
  entry: LocalClientScanEntry
): Promise<void> {
  try {
    const safeId = entry.id.replace(/[^a-zA-Z0-9_-]/g, '_');
    const fileHandle = await dir.getFileHandle(`${safeId}.json`, { create: true });
    const writable = await fileHandle.createWritable();
    await writable.write(JSON.stringify(entry, null, 2));
    await writable.close();
  } catch {
    // Ignore permission revocation
  }
}
