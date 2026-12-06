'use client';

import { useRef, useState } from 'react';
import {
  Clock,
  Database,
  Download,
  FolderOpen,
  HardDrive,
  Trash2,
  Upload,
  X,
} from 'lucide-react';
import { TIER_THEME } from '@/components/RiskGauge';
import {
  getLinkedDirectoryName,
  linkLocalDiskDirectory,
  supportsLocalDirectoryPicker,
  type LocalClientScanEntry,
} from '@/lib/client-local-db';

export type ScanHistoryEntry = LocalClientScanEntry;

export interface LocalStoreServerInfo {
  storageMode?: 'local-disk' | 'serverless-tmp';
  persistentAcrossRestarts?: boolean;
  dataDir?: string;
  scanCount?: number;
  feedbackCount?: number;
}

export function ScanHistoryDrawer({
  open,
  onClose,
  entries,
  onSelect,
  onClear,
  onImportEntries,
  serverStoreInfo,
}: {
  open: boolean;
  onClose: () => void;
  entries: ScanHistoryEntry[];
  onSelect: (entry: ScanHistoryEntry) => void;
  onClear: () => void;
  onImportEntries: (entries: ScanHistoryEntry[]) => Promise<void>;
  serverStoreInfo: LocalStoreServerInfo;
}) {
  const [linkedFolder, setLinkedFolder] = useState<string | null>(() =>
    getLinkedDirectoryName()
  );
  const [folderStatus, setFolderStatus] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  if (!open) return null;

  const canPickFolder = supportsLocalDirectoryPicker();

  async function handleLinkFolder() {
    try {
      const name = await linkLocalDiskDirectory();
      if (name) {
        setLinkedFolder(name);
        setFolderStatus(
          `Synced ${entries.length} scan file(s) to local folder "${name}". Future scans auto-write there.`
        );
      }
    } catch {
      setFolderStatus('Folder selection cancelled or permission denied.');
    }
  }

  function handleExportArchive() {
    const payload = {
      exportedAt: new Date().toISOString(),
      source: 'AI Scam Shield Local Machine Store',
      count: entries.length,
      scans: entries,
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], {
      type: 'application/json',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `ai-scam-shield-local-backup-${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
  }

  function handleExportJsonl() {
    const lines = entries.map((e) =>
      JSON.stringify({
        label:
          e.userLabel ??
          (e.result.riskTier === 'safe' ? 'legitimate' : e.result.mlClassification.predictedClass),
        text: e.content,
        riskScore: e.result.riskScore,
        savedAt: e.savedAt,
      })
    );
    const blob = new Blob([lines.join('\n') + (lines.length ? '\n' : '')], {
      type: 'application/x-ndjson',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `ai-scam-shield-dataset-${Date.now()}.jsonl`;
    a.click();
    URL.revokeObjectURL(url);
  }

  async function handleImportFile(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const text = await file.text();
      const parsed = JSON.parse(text) as
        | { scans?: ScanHistoryEntry[] }
        | ScanHistoryEntry[];
      const imported = Array.isArray(parsed)
        ? parsed
        : Array.isArray(parsed.scans)
          ? parsed.scans
          : [];
      if (imported.length > 0) {
        await onImportEntries(imported);
        setFolderStatus(`Imported ${imported.length} scan(s) into local IndexedDB.`);
      } else {
        setFolderStatus('No valid scan records found in JSON file.');
      }
    } catch {
      setFolderStatus('Failed to parse backup JSON file.');
    } finally {
      e.target.value = '';
    }
  }

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/65 backdrop-blur-xs">
      <div className="flex h-full w-full max-w-md flex-col border-l border-slate-800 bg-[#0B1220] shadow-2xl">
        <div className="flex items-center justify-between border-b border-slate-800 px-5 py-4">
          <div className="flex items-center gap-2">
            <HardDrive className="h-4 w-4 text-cyan-400" />
            <h2 className="text-sm font-semibold text-white">
              Local Machine Store ({entries.length})
            </h2>
          </div>
          <div className="flex items-center gap-2">
            {entries.length > 0 && (
              <button
                type="button"
                onClick={onClear}
                className="inline-flex items-center gap-1 rounded-lg px-2 py-1 text-xs text-slate-400 hover:bg-slate-800 hover:text-rose-300 cursor-pointer"
              >
                <Trash2 className="h-3.5 w-3.5" />
                <span>Clear</span>
              </button>
            )}
            <button
              type="button"
              onClick={onClose}
              className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-white cursor-pointer"
              aria-label="Close local store"
            >
              <X className="h-4 w-4" />
            </button>
          </div>
        </div>

        {/* Local Persistence Status & Sync Controls */}
        <div className="border-b border-slate-800/80 bg-[#070C17] p-4 space-y-3 text-xs">
          <div className="space-y-1">
            <div className="flex items-center justify-between">
              <span className="flex items-center gap-1.5 font-semibold text-cyan-300">
                <Database className="h-3.5 w-3.5" />
                <span>Browser IndexedDB (On This Machine)</span>
              </span>
              <span className="font-mono text-[11px] text-emerald-300">
                {entries.length} stored
              </span>
            </div>
            <p className="text-[11px] text-slate-400">
              {serverStoreInfo.storageMode === 'local-disk'
                ? `Also saving permanently to local disk: ${serverStoreInfo.dataDir} (${serverStoreInfo.scanCount ?? 0} scans, ${serverStoreInfo.feedbackCount ?? 0} feedback labels).`
                : 'Deployed serverless container is ephemeral; scans persist locally inside this machine’s IndexedDB and can sync to a disk folder below.'}
            </p>
          </div>

          <div className="flex flex-wrap gap-1.5">
            {canPickFolder && (
              <button
                type="button"
                onClick={handleLinkFolder}
                className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/35 bg-cyan-500/15 px-2.5 py-1.5 text-[11px] font-semibold text-cyan-200 hover:bg-cyan-500/25 cursor-pointer"
              >
                <FolderOpen className="h-3.5 w-3.5" />
                <span>
                  {linkedFolder ? `Folder: ${linkedFolder}` : 'Sync to Local Folder'}
                </span>
              </button>
            )}
            <button
              type="button"
              onClick={handleExportArchive}
              disabled={entries.length === 0}
              className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-[11px] text-slate-200 hover:border-cyan-500/40 disabled:opacity-40 cursor-pointer"
            >
              <Download className="h-3 w-3" />
              <span>Backup JSON</span>
            </button>
            <button
              type="button"
              onClick={handleExportJsonl}
              disabled={entries.length === 0}
              className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-[11px] text-slate-200 hover:border-cyan-500/40 disabled:opacity-40 cursor-pointer"
            >
              <Download className="h-3 w-3" />
              <span>Export JSONL</span>
            </button>
            <button
              type="button"
              onClick={() => fileInputRef.current?.click()}
              className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-[11px] text-slate-200 hover:border-cyan-500/40 cursor-pointer"
            >
              <Upload className="h-3 w-3" />
              <span>Import</span>
            </button>
            <input
              ref={fileInputRef}
              type="file"
              accept=".json,application/json"
              onChange={handleImportFile}
              className="hidden"
            />
          </div>

          {folderStatus && (
            <p className="rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-1.5 text-[11px] text-emerald-200">
              {folderStatus}
            </p>
          )}
        </div>

        <div className="flex-1 overflow-y-auto p-4 space-y-2.5">
          {entries.length === 0 ? (
            <div className="rounded-xl border border-dashed border-slate-800 p-6 text-center text-xs text-slate-400">
              Analyzed messages, links, and emails are stored locally on your machine here for offline review, backup, and ML feedback labeling.
            </div>
          ) : (
            entries.map((entry) => {
              const theme = TIER_THEME[entry.result.riskTier];
              return (
                <button
                  key={entry.id}
                  type="button"
                  onClick={() => {
                    onSelect(entry);
                    onClose();
                  }}
                  className="w-full rounded-xl border border-slate-800 bg-[#070C17] p-3.5 text-left transition-colors hover:border-cyan-500/40 cursor-pointer"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span
                      className={`rounded-full border px-2 py-0.5 font-mono text-[10px] font-semibold ${theme.bg} ${theme.border} ${theme.text}`}
                    >
                      {entry.result.riskScore}/100 • {entry.result.riskTier.toUpperCase()}
                    </span>
                    <div className="flex items-center gap-2 font-mono text-[10px] text-slate-500">
                      {entry.userLabel && (
                        <span className="rounded bg-cyan-500/15 px-1.5 py-0.5 text-cyan-300">
                          {entry.userLabel}
                        </span>
                      )}
                      <span className="uppercase">{entry.result.effectiveChannel}</span>
                    </div>
                  </div>
                  <div className="mt-2 text-xs font-semibold text-white">
                    {entry.result.primaryCategory}
                  </div>
                  <p className="mt-1 line-clamp-2 text-[11px] text-slate-400">
                    {entry.content}
                  </p>
                  <div className="mt-1.5 flex items-center gap-1 font-mono text-[10px] text-slate-500">
                    <Clock className="h-3 w-3" />
                    <span>{new Date(entry.savedAt).toLocaleString()}</span>
                  </div>
                </button>
              );
            })
          )}
        </div>
      </div>
    </div>
  );
}
