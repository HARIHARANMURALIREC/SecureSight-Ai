import { ChangeEvent, FormEvent, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { api, ApiError } from "../services/api";
import type { BulkImportResult, Website } from "../types";
import { EmptyState } from "../components/EmptyState";
import { formatDate } from "../lib/utils";

const MAX_FILE_BYTES = 5 * 1024 * 1024;
const MAX_PREVIEW_ROWS = 100;

type ImportMode = "csv" | "paste";

interface ImportPreviewRow {
  id: string;
  row: number;
  url: string;
  name: string;
  scan_frequency: string;
  notify_on_critical: boolean;
  valid: boolean;
  duplicate: boolean;
  reason?: string;
  selected: boolean;
}

export function WebsitesPage() {
  const qc = useQueryClient();
  const { data } = useQuery({ queryKey: ["websites"], queryFn: () => api<Website[]>("/api/websites") });
  const [open, setOpen] = useState(false);
  const [bulkOpen, setBulkOpen] = useState(false);
  const [name, setName] = useState("");
  const [url, setUrl] = useState("");
  const [monitoring, setMonitoring] = useState(true);
  const [interval, setInterval] = useState(60);
  const [importMode, setImportMode] = useState<ImportMode>("csv");
  const [preview, setPreview] = useState<ImportPreviewRow[]>([]);
  const [importFile, setImportFile] = useState<File | null>(null);
  const [importError, setImportError] = useState("");
  const [importing, setImporting] = useState(false);
  const [importProgress, setImportProgress] = useState(0);
  const [importResult, setImportResult] = useState<BulkImportResult | null>(null);
  const [pasteValue, setPasteValue] = useState("");
  const cancelImport = useRef(false);

  const create = useMutation({
    mutationFn: () =>
      api<Website>("/api/websites", {
        method: "POST",
        body: JSON.stringify({ name, url, monitoring_enabled: monitoring, monitoring_interval: interval }),
      }),
    onSuccess: () => {
      toast.success("Website added. Initial scan started.");
      qc.invalidateQueries({ queryKey: ["websites"] });
      setOpen(false);
    },
    onError: (err) => toast.error(err instanceof ApiError ? err.message : "Could not add website"),
  });

  function onSubmit(e: FormEvent) {
    e.preventDefault();
    create.mutate();
  }

  function resetImport() {
    setPreview([]);
    setImportFile(null);
    setPasteValue("");
    setImportError("");
    setImportProgress(0);
    setImportResult(null);
    cancelImport.current = false;
  }

  function closeImport() {
    if (importing) {
      cancelImport.current = true;
      return;
    }
    setOpen(false);
    setBulkOpen(false);
    resetImport();
  }

  function openImport() {
    resetImport();
    setOpen(true);
    setBulkOpen(true);
  }

  async function parseSelectedFile(file: File) {
    setImportError("");
    setImportResult(null);
    setImportFile(file);
    if (!file.name.toLowerCase().endsWith(".csv")) {
      setPreview([]);
      setImportError("Only .csv files are supported.");
      return;
    }
    if (file.size > MAX_FILE_BYTES) {
      setPreview([]);
      setImportError("The CSV file is too large. Maximum size is 5 MB.");
      return;
    }
    try {
      const rows = parseCsvText(await file.text());
      setPreview(buildPreview(rows, data || []));
    } catch (error) {
      setPreview([]);
      setImportError(error instanceof Error ? error.message : "Could not parse this CSV file.");
    }
  }

  function onFileChange(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    if (file) void parseSelectedFile(file);
    event.target.value = "";
  }

  function onPasteChange(value: string) {
    setPasteValue(value);
    setImportError("");
    setImportResult(null);
    try {
      const rows = value
        .split(/[\n,]+/)
        .map((item) => item.trim())
        .filter(Boolean)
        .map((item) => ({ url: item }));
      if (rows.length > MAX_PREVIEW_ROWS) {
        setPreview([]);
        setImportError(`This import has more than ${MAX_PREVIEW_ROWS} rows.`);
        return;
      }
      if (!rows.length) {
        setPreview([]);
        setImportError("Enter at least one website URL.");
        return;
      }
      setPreview(buildPreview(rows, data || []));
    } catch (error) {
      setPreview([]);
      setImportError(error instanceof Error ? error.message : "Could not parse these URLs.");
    }
  }

  function togglePreviewRow(id: string) {
    setPreview((rows) => rows.map((row) => (row.id === id ? { ...row, selected: !row.selected } : row)));
  }

  async function submitImport() {
    const selected = preview.filter((row) => row.selected && row.valid && !row.duplicate);
    if (!selected.length) {
      setImportResult({
        added: [],
        skipped: preview
          .filter((row) => row.duplicate)
          .map((row) => ({ row: row.row, url: row.url, reason: row.reason || "Duplicate website." })),
        failed: preview
          .filter((row) => !row.valid)
          .map((row) => ({ row: row.row, url: row.url, reason: row.reason || "Invalid row." })),
        total_rows: preview.length,
        limit: 25,
        current_count: data?.length || 0,
      });
      setImportError(preview.length ? "There are no selectable valid websites in this import." : "Enter at least one website URL.");
      return;
    }

    cancelImport.current = false;
    setImporting(true);
    setImportResult(null);
    setImportError("");
    setImportProgress(0);
    const aggregate: BulkImportResult = {
      added: [],
      skipped: preview
        .filter((row) => row.duplicate)
        .map((row) => ({ row: row.row, url: row.url, reason: row.reason || "Duplicate website." })),
      failed: preview
        .filter((row) => !row.valid)
        .map((row) => ({ row: row.row, url: row.url, reason: row.reason || "Invalid row." })),
      total_rows: preview.length,
      limit: 25,
      current_count: data?.length || 0,
    };

    try {
      const batchSize = 10;
      for (let offset = 0; offset < selected.length; offset += batchSize) {
        if (cancelImport.current) break;
        const batch = selected.slice(offset, offset + batchSize);
        let result: BulkImportResult;
        if (importMode === "csv") {
          const form = new FormData();
          form.append("file", new File([rowsToCsv(batch)], "bulk-import.csv", { type: "text/csv" }));
          result = await api<BulkImportResult>("/api/websites/bulk-import", { method: "POST", body: form });
        } else {
          result = await api<BulkImportResult>("/api/websites/bulk-import", {
            method: "POST",
            body: JSON.stringify({
              urls: batch.map((row) => ({
                url: row.url,
                name: row.name,
                scan_frequency: row.scan_frequency,
                notify_on_critical: row.notify_on_critical,
              })),
            }),
          });
        }
        aggregate.added.push(...result.added);
        aggregate.skipped.push(...result.skipped);
        aggregate.failed.push(...result.failed);
        aggregate.limit = result.limit;
        aggregate.current_count = result.current_count;
        setImportProgress(Math.min(100, Math.round(((offset + batch.length) / selected.length) * 100)));
      }
      if (cancelImport.current) {
        setImportError("Import cancelled after the current batch. Completed rows remain added.");
      }
      setImportResult(aggregate);
      qc.invalidateQueries({ queryKey: ["websites"] });
    } catch (error) {
      if (error instanceof ApiError) {
        setImportError(error.message);
      } else {
        setImportError("Import stopped unexpectedly. Completed rows remain added.");
      }
      if (aggregate.added.length || aggregate.failed.length || aggregate.skipped.length) {
        setImportResult(aggregate);
      }
    } finally {
      setImporting(false);
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="font-display text-4xl text-white">Websites</h1>
          <p className="text-slate-400">Optional. Quick Scan works without saving a site.</p>
        </div>
        <div className="flex gap-2">
          <button onClick={openImport} className="rounded-xl border border-cyan-400/40 px-4 py-2 font-semibold text-cyan-200">
            Bulk Import
          </button>
          <button onClick={() => setOpen(true)} className="rounded-xl bg-cyan-400 px-4 py-2 font-semibold text-slate-950">
            + Add Website
          </button>
        </div>
      </div>
      {!data?.length ? (
        <EmptyState title="No saved websites" body="Add a site only if you want continuous monitoring, history, and alerts." />
      ) : (
        <div className="grid gap-4 md:grid-cols-2">
          {data.map((w) => (
            <Link key={w.id} to={`/websites/${w.id}`} className="glass rounded-2xl p-5 hover:border-cyan-400/40">
              <div className="flex items-center justify-between">
                <h3 className="font-display text-xl text-white">{w.name}</h3>
                <span className="text-cyan-300">{w.current_score ?? "—"}</span>
              </div>
              <p className="mt-1 truncate text-sm text-slate-400">{w.url}</p>
              <p className="mt-3 text-xs text-slate-500">
                {w.monitoring_enabled ? "Monitoring on" : "Monitoring paused"} · Last scan {formatDate(w.last_scan_at)}
              </p>
            </Link>
          ))}
        </div>
      )}
      {open && (
        <div className="fixed inset-0 z-20 flex items-center justify-center bg-black/70 p-4">
          {bulkOpen ? (
            <div className="glass w-full max-w-4xl rounded-3xl p-6">
              <div className="flex items-start justify-between gap-4">
                <div>
                  <h2 className="font-display text-2xl text-white">Bulk Import Websites</h2>
                  <p className="mt-1 text-sm text-slate-400">Add up to 100 authorized websites. Imported sites start monitoring immediately.</p>
                </div>
                <button type="button" onClick={closeImport} className="text-sm text-slate-400 hover:text-white">
                  {importing ? "Cancel after batch" : "Close"}
                </button>
              </div>
              {!importResult && (
                <>
                  <div className="mt-5 flex gap-2 border-b border-white/10">
                    {(["csv", "paste"] as const).map((mode) => (
                      <button
                        key={mode}
                        type="button"
                        onClick={() => {
                          setImportMode(mode);
                          setPreview([]);
                          setImportError("");
                          setImportFile(null);
                        }}
                        className={`border-b-2 px-3 py-2 text-sm ${importMode === mode ? "border-cyan-300 text-cyan-200" : "border-transparent text-slate-400"}`}
                      >
                        {mode === "csv" ? "CSV upload" : "Paste URLs"}
                      </button>
                    ))}
                  </div>
                  {importMode === "csv" ? (
                    <div
                      onDragOver={(event) => event.preventDefault()}
                      onDrop={(event) => {
                        event.preventDefault();
                        const file = event.dataTransfer.files?.[0];
                        if (file) void parseSelectedFile(file);
                      }}
                      className="mt-5 rounded-2xl border border-dashed border-cyan-400/40 bg-cyan-400/5 p-6 text-center"
                    >
                      <p className="text-sm text-slate-300">Drag and drop a CSV here, or choose a file</p>
                      <label className="mt-3 inline-block cursor-pointer rounded-xl bg-cyan-400 px-4 py-2 text-sm font-semibold text-slate-950">
                        Choose CSV
                        <input type="file" accept=".csv,text/csv" onChange={onFileChange} className="hidden" />
                      </label>
                      {importFile && <p className="mt-2 text-xs text-cyan-200">{importFile.name}</p>}
                      <p className="mt-2 text-xs text-slate-500">Maximum 5 MB · required header: url</p>
                      <button type="button" onClick={downloadTemplate} className="mt-3 text-xs text-cyan-300 underline">
                        Download CSV template
                      </button>
                    </div>
                  ) : (
                    <div className="mt-5">
                      <textarea
                        value={pasteValue}
                        onChange={(event) => onPasteChange(event.target.value)}
                        placeholder={"https://example.com\nshop.example.com, api.example.com"}
                        rows={5}
                        className="w-full rounded-2xl border border-white/10 bg-black/30 px-4 py-3 font-mono text-sm"
                      />
                      <p className="mt-2 text-xs text-slate-500">One URL per line or comma-separated. https:// is added when missing.</p>
                    </div>
                  )}
                  {importError && <p className="mt-4 rounded-xl border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-sm text-rose-200">{importError}</p>}
                  {!!preview.length && (
                    <>
                      <div className="mt-5 flex flex-wrap items-center justify-between gap-2">
                        <p className="text-sm text-slate-300">Preview ({preview.length} row{preview.length === 1 ? "" : "s"})</p>
                        <p className="text-xs text-slate-500">{selectedImportCount(preview)} selected for import</p>
                      </div>
                      <div className="mt-3 max-h-64 overflow-auto rounded-2xl border border-white/10">
                        <table className="w-full text-left text-xs">
                          <thead className="sticky top-0 bg-slate-900 text-slate-400">
                            <tr>
                              <th className="p-3">#</th>
                              <th className="p-3">URL</th>
                              <th className="p-3">Validity</th>
                              <th className="p-3">Duplicate</th>
                              <th className="p-3">Status</th>
                            </tr>
                          </thead>
                          <tbody>
                            {preview.map((row) => (
                              <tr key={row.id} className="border-t border-white/5">
                                <td className="p-3 text-slate-500">{row.row}</td>
                                <td className="max-w-xs truncate p-3 font-mono text-slate-200">{row.url || "—"}</td>
                                <td className={`p-3 ${row.valid ? "text-emerald-300" : "text-rose-300"}`}>{row.valid ? "Valid" : "Invalid"}</td>
                                <td className={`p-3 ${row.duplicate ? "text-amber-200" : "text-slate-500"}`}>{row.duplicate ? "Yes" : "No"}</td>
                                <td className="p-3">
                                  {row.valid && !row.duplicate ? (
                                    <label className="flex items-center gap-2 text-slate-300">
                                      <input type="checkbox" checked={row.selected} onChange={() => togglePreviewRow(row.id)} />
                                      Include
                                    </label>
                                  ) : (
                                    <span className="text-slate-500">{row.reason}</span>
                                  )}
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </>
                  )}
                  {importing && (
                    <div className="mt-5">
                      <div className="flex justify-between text-xs text-slate-400">
                        <span>Importing websites in batches…</span>
                        <span>{importProgress}%</span>
                      </div>
                      <div className="mt-2 h-2 overflow-hidden rounded-full bg-slate-800">
                        <div className="h-full rounded-full bg-cyan-300 transition-all" style={{ width: `${importProgress}%` }} />
                      </div>
                    </div>
                  )}
                  <div className="mt-5 flex justify-end gap-2">
                    <button type="button" onClick={closeImport} className="rounded-xl border border-white/10 px-4 py-2 text-sm">
                      {importing ? "Stop after batch" : "Cancel"}
                    </button>
                    <button
                      type="button"
                      disabled={importing || !preview.length}
                      onClick={() => void submitImport()}
                      className="rounded-xl bg-cyan-400 px-4 py-2 text-sm font-semibold text-slate-950 disabled:opacity-40"
                    >
                      Import {selectedImportCount(preview)} websites
                    </button>
                  </div>
                </>
              )}
              {importResult && (
                <ImportSummary result={importResult} error={importError} onDone={closeImport} />
              )}
            </div>
          ) : (
            <form onSubmit={onSubmit} className="glass w-full max-w-md rounded-3xl p-6 space-y-4">
              <h2 className="font-display text-2xl text-white">Add Website</h2>
              <input className="w-full rounded-xl border border-white/10 bg-black/30 px-3 py-2" placeholder="Website name" value={name} onChange={(e) => setName(e.target.value)} required />
              <input className="w-full rounded-xl border border-white/10 bg-black/30 px-3 py-2" placeholder="https://your-site.com" value={url} onChange={(e) => setUrl(e.target.value)} required />
              <label className="flex items-center gap-2 text-sm">
                <input type="checkbox" checked={monitoring} onChange={(e) => setMonitoring(e.target.checked)} /> Monitoring enabled
              </label>
              <select className="w-full rounded-xl border border-white/10 bg-black/30 px-3 py-2" value={interval} onChange={(e) => setInterval(Number(e.target.value))}>
                <option value={5}>5 minutes (demo)</option>
                <option value={15}>15 minutes</option>
                <option value={60}>1 hour</option>
                <option value={360}>6 hours</option>
                <option value={1440}>Daily</option>
              </select>
              <p className="text-xs text-slate-500">Only add websites you own or are authorized to assess.</p>
              <div className="flex gap-2">
                <button type="button" onClick={() => setOpen(false)} className="flex-1 rounded-xl border border-white/10 py-2">
                  Cancel
                </button>
                <button className="flex-1 rounded-xl bg-cyan-400 py-2 font-semibold text-slate-950">Save</button>
              </div>
            </form>
          )}
        </div>
      )}
    </div>
  );
}

function selectedImportCount(rows: ImportPreviewRow[]) {
  return rows.filter((row) => row.selected && row.valid && !row.duplicate).length;
}

function downloadTemplate() {
  const content = "url,name,scan_frequency,notify_on_critical\nhttps://example.com,Example,60,true\n";
  const url = URL.createObjectURL(new Blob([content], { type: "text/csv;charset=utf-8" }));
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = "securesight-websites-template.csv";
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(url);
}

function parseCsvText(text: string): Array<Record<string, string>> {
  const records: string[][] = [];
  let record: string[] = [];
  let cell = "";
  let quoted = false;
  for (let index = 0; index < text.length; index += 1) {
    const character = text[index];
    if (character === "\"") {
      if (quoted && text[index + 1] === "\"") {
        cell += "\"";
        index += 1;
      } else {
        quoted = !quoted;
      }
    } else if (character === "," && !quoted) {
      record.push(cell);
      cell = "";
    } else if ((character === "\n" || character === "\r") && !quoted) {
      if (character === "\r" && text[index + 1] === "\n") index += 1;
      record.push(cell);
      if (record.some((value) => value.trim())) records.push(record);
      record = [];
      cell = "";
    } else {
      cell += character;
    }
  }
  if (quoted) throw new Error("CSV contains an unfinished quoted value.");
  if (cell || record.length) {
    record.push(cell);
    if (record.some((value) => value.trim())) records.push(record);
  }
  if (!records.length) throw new Error("The CSV file is empty.");
  if (records.length === 1) throw new Error("The CSV file has no website rows.");
  if (records.length - 1 > MAX_PREVIEW_ROWS) {
    throw new Error(`This import has more than ${MAX_PREVIEW_ROWS} rows.`);
  }
  const headers = records[0].map((header) => header.trim().toLowerCase());
  const urlIndex = headers.indexOf("url");
  if (urlIndex < 0) throw new Error("CSV must include a url column.");
  return records.slice(1).map((values) => ({
    url: values[urlIndex] || "",
    name: values[headers.indexOf("name")] || "",
    scan_frequency: values[headers.indexOf("scan_frequency")] || "",
    notify_on_critical: values[headers.indexOf("notify_on_critical")] || "",
  }));
}

function buildPreview(rows: Array<Record<string, string>>, websites: Website[]): ImportPreviewRow[] {
  const existing = new Set(websites.map((website) => canonicalClientUrl(website.url)));
  const seen = new Set<string>();
  return rows.slice(0, MAX_PREVIEW_ROWS).map((raw, index) => {
    const rawUrl = String(raw.url || "").trim();
    const normalized = normalizeClientUrl(rawUrl);
    const frequency = String(raw.scan_frequency || "").trim() || "60";
    const notifyValue = String(raw.notify_on_critical || "").trim().toLowerCase();
    const frequencyValue = frequency.toLowerCase();
    const validFrequency = ["5", "5m", "5min", "15", "15m", "15min", "60", "60m", "hourly", "1h", "360", "6h", "6 hours", "1440", "daily", "24h"].includes(frequencyValue);
    const validNotify = !notifyValue || ["1", "0", "true", "false", "yes", "no", "on", "off"].includes(notifyValue);
    const valid = normalized.valid && validFrequency && validNotify;
    const canonical = normalized.url ? canonicalClientUrl(normalized.url) : "";
    const duplicate = valid && (existing.has(canonical) || seen.has(canonical));
    if (valid && !duplicate) seen.add(canonical);
    return {
      id: `${index}-${rawUrl}`,
      row: index + 1,
      url: normalized.url,
      name: String(raw.name || "").trim() || (normalized.hostname || "Website"),
      scan_frequency: frequency,
      notify_on_critical: !["0", "false", "no", "off"].includes(notifyValue),
      valid,
      duplicate,
      reason: !valid
        ? normalized.reason || (!validFrequency ? "Invalid scan frequency" : !validNotify ? "Invalid notify_on_critical value" : "Invalid row.")
        : duplicate
          ? existing.has(canonical)
            ? "Already monitored"
            : "Duplicate in this import"
          : undefined,
      selected: valid && !duplicate,
    };
  });
}

function normalizeClientUrl(raw: string): { valid: boolean; url: string; hostname: string; reason?: string } {
  if (!raw) return { valid: false, url: "", hostname: "", reason: "URL is empty" };
  const value = raw.includes("://") ? raw : `https://${raw}`;
  try {
    const parsed = new URL(value);
    if (!["http:", "https:"].includes(parsed.protocol)) {
      return { valid: false, url: value, hostname: "", reason: "Only http/https URLs are allowed" };
    }
    if (!parsed.hostname || parsed.username || parsed.password || /\s/.test(parsed.hostname)) {
      return { valid: false, url: value, hostname: "", reason: "Invalid hostname" };
    }
    parsed.hash = "";
    return { valid: true, url: parsed.toString().replace(/\/$/, ""), hostname: parsed.hostname };
  } catch {
    return { valid: false, url: value, hostname: "", reason: "Invalid URL format" };
  }
}

function canonicalClientUrl(value: string) {
  return value.replace(/\/+$/, "").toLowerCase();
}

function rowsToCsv(rows: ImportPreviewRow[]) {
  const escape = (value: string | number | boolean) => `"${String(value).replace(/"/g, "\"\"")}"`;
  return [
    "url,name,scan_frequency,notify_on_critical",
    ...rows.map((row) => [row.url, row.name, row.scan_frequency, row.notify_on_critical].map(escape).join(",")),
  ].join("\n");
}

function ImportSummary({ result, error, onDone }: { result: BulkImportResult; error: string; onDone: () => void }) {
  return (
    <div className="mt-6 space-y-5">
      <div className="grid gap-3 sm:grid-cols-3">
        <SummaryStat label="Added successfully" value={result.added.length} tone="text-emerald-300" />
        <SummaryStat label="Skipped duplicates" value={result.skipped.length} tone="text-amber-200" />
        <SummaryStat label="Failed / invalid" value={result.failed.length} tone="text-rose-300" />
      </div>
      {error && <p className="rounded-xl border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-sm text-amber-200">{error}</p>}
      {!!result.added.length && (
        <div>
          <h3 className="text-sm text-slate-300">Initial scans queued</h3>
          <p className="mt-1 text-xs text-slate-500">{result.added.length} website(s) will be scanned by the monitoring worker.</p>
        </div>
      )}
      {!!(result.skipped.length || result.failed.length) && (
        <div className="max-h-48 overflow-y-auto rounded-2xl border border-white/10 p-3 text-xs">
          {[...result.skipped, ...result.failed].map((item) => (
            <div key={`${item.row}-${item.url}-${item.reason}`} className="flex gap-3 border-b border-white/5 py-2 last:border-0">
              <span className="w-8 text-slate-500">#{item.row}</span>
              <span className="min-w-0 flex-1 truncate font-mono text-slate-300">{item.url || "empty URL"}</span>
              <span className="text-slate-400">{item.reason}</span>
            </div>
          ))}
        </div>
      )}
      <button type="button" onClick={onDone} className="w-full rounded-xl bg-cyan-400 py-2.5 font-semibold text-slate-950">
        Done
      </button>
    </div>
  );
}

function SummaryStat({ label, value, tone }: { label: string; value: number; tone: string }) {
  return (
    <div className="rounded-2xl border border-white/10 bg-black/20 p-4">
      <div className="text-xs text-slate-400">{label}</div>
      <div className={`mt-1 font-display text-3xl ${tone}`}>{value}</div>
    </div>
  );
}
