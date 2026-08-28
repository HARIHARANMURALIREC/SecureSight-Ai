import { FormEvent, useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { motion } from "framer-motion";
import { toast } from "sonner";
import { api, ApiError } from "../services/api";
import type { Scan } from "../types";
import { AuthReminder } from "../components/EmptyState";
import { ScoreRing } from "../components/ScoreRing";
import { SeverityBadge } from "../components/SeverityBadge";

const STEPS = [
  "Initializing scanner",
  "Checking HTTPS",
  "Checking TLS",
  "Checking security headers",
  "Checking cookies",
  "Checking redirects",
  "Analyzing server information",
  "Checking DNS email posture",
  "Checking mixed content and stack",
  "Calculating risk",
  "Writing AI fixes",
];

export function ScanPage() {
  const [url, setUrl] = useState("");
  const [scan, setScan] = useState<Scan | null>(null);
  const navigate = useNavigate();

  async function start(e: FormEvent) {
    e.preventDefault();
    try {
      const created = await api<Scan>("/api/scans/quick", { method: "POST", body: JSON.stringify({ url }) });
      setScan(created);
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : "Could not start scan");
    }
  }

  useEffect(() => {
    if (!scan || ["completed", "failed", "unavailable", "restricted", "rate_limited", "server_error", "completed_with_errors"].includes(scan.status) && scan.status !== "running" && scan.status !== "queued") {
      if (scan && scan.status !== "running" && scan.status !== "queued") return;
    }
    if (!scan || (scan.status !== "running" && scan.status !== "queued")) return;
    const id = setInterval(async () => {
      const latest = await api<Scan>(`/api/scans/${scan.id}`);
      setScan(latest);
    }, 800);
    return () => clearInterval(id);
  }, [scan?.id, scan?.status]);

  const running = scan && (scan.status === "running" || scan.status === "queued");
  const done = scan && !running;

  return (
    <div className="mx-auto max-w-3xl space-y-8">
      <div>
        <h1 className="font-display text-4xl text-white">Quick Scan</h1>
        <p className="mt-2 text-slate-400">No website registration required. Results stay on your account.</p>
      </div>
      <form onSubmit={start} className="glass rounded-3xl p-6 space-y-4">
        <label className="text-xs text-slate-400">Website URL</label>
        <input
          value={url}
          onChange={(e) => setUrl(e.target.value)}
          placeholder="https://example.com or http://127.0.0.1:8080"
          className="w-full rounded-xl border border-white/10 bg-black/40 px-4 py-3 font-mono text-sm"
          required
        />
        <p className="text-xs text-slate-500">
          Public sites work anytime. Localhost / 127.0.0.1 is allowed in development for apps running on your machine.
        </p>
        <AuthReminder />
        <button disabled={!!running} className="w-full rounded-xl bg-cyan-400 py-3 font-semibold text-slate-950">
          Start Security Scan
        </button>
      </form>
      {running && (
        <div className="glass rounded-3xl p-6">
          <p className="text-sm text-cyan-300">Scanning {scan.url}</p>
          <div className="mt-4 space-y-2">
            {STEPS.map((step, i) => {
              const active = (scan.progress_step ?? 0) >= i;
              return (
                <motion.div
                  key={step}
                  initial={{ opacity: 0.4 }}
                  animate={{ opacity: active ? 1 : 0.35 }}
                  className="flex items-center gap-3 text-sm"
                >
                  <span className={`h-2 w-2 rounded-full ${active ? "bg-cyan-300" : "bg-slate-600"}`} />
                  {step}
                </motion.div>
              );
            })}
          </div>
          <p className="mt-4 text-xs text-slate-500">{scan.progress_message}</p>
        </div>
      )}
      {done && (
        <div className="glass rounded-3xl p-6 space-y-6">
          <div className="flex flex-wrap items-center justify-between gap-6">
            <div>
              <p className="text-sm text-slate-400">{scan.url}</p>
              <h2 className="font-display text-2xl text-white">{scan.grade || scan.status}</h2>
              {scan.error_message && <p className="mt-2 text-sm text-amber-200">{scan.error_message}</p>}
            </div>
            <ScoreRing score={scan.score} />
          </div>
          <div className="space-y-3">
            {scan.vulnerabilities.map((v) => (
              <button
                key={v.id}
                onClick={() => navigate(`/vulnerabilities/${v.id}`)}
                className="w-full rounded-xl border border-white/10 px-4 py-3 text-left hover:bg-white/5"
              >
                <div className="flex items-center justify-between gap-3">
                  <span className="font-medium text-white">{v.title}</span>
                  <SeverityBadge severity={v.severity} />
                </div>
                {v.ai_analysis && (
                  <p className="mt-2 text-sm text-slate-400">
                    <span className="text-cyan-300">AI fix: </span>
                    {v.ai_analysis.remediation}
                  </p>
                )}
              </button>
            ))}
          </div>
          <div className="flex flex-wrap items-center gap-4">
            <button onClick={() => navigate(`/scans/${scan.id}`)} className="text-sm text-cyan-300">
              Open full assessment →
            </button>
            <button onClick={() => navigate(`/coach/${scan.id}`)} className="rounded-xl bg-cyan-400 px-4 py-2 text-sm font-semibold text-slate-950">
              Start Security Coach
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
