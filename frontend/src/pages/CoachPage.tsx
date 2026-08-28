import { useMemo, useState } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { Bot, CheckCircle2 } from "lucide-react";
import { api } from "../services/api";
import type { CoachSession, Scan } from "../types";
import { SeverityBadge } from "../components/SeverityBadge";
import { ScoreRing } from "../components/ScoreRing";

export function CoachPage() {
  const { scanId: routeScanId } = useParams();
  const [params] = useSearchParams();
  const navigate = useNavigate();
  const [stepIndex, setStepIndex] = useState(0);

  const { data: recentScans } = useQuery({
    queryKey: ["recent-scans-coach"],
    queryFn: () => api<Scan[]>("/api/scans?limit=8"),
    enabled: !routeScanId && !params.get("scan_id"),
  });

  const scanId = routeScanId || params.get("scan_id") || recentScans?.[0]?.id || "";

  const { data: session, isLoading, error } = useQuery({
    queryKey: ["coach", scanId],
    queryFn: () => api<CoachSession>(`/api/ai/coach/${scanId}`),
    enabled: !!scanId,
  });

  const step = useMemo(() => session?.steps?.[stepIndex], [session, stepIndex]);

  if (!scanId && !isLoading) {
    return (
      <div className="mx-auto max-w-2xl space-y-4">
        <h1 className="font-display text-4xl text-white">Security Coach</h1>
        <p className="text-slate-400">Run a Quick Scan first, then come back for a guided fix walkthrough.</p>
        <button onClick={() => navigate("/scan")} className="rounded-xl bg-cyan-400 px-4 py-2 font-semibold text-slate-950">
          Start Quick Scan
        </button>
      </div>
    );
  }

  if (isLoading || !session) {
    return <div className="text-slate-400">{error ? "Could not load coach session." : "Preparing your coaching plan…"}</div>;
  }

  const done = stepIndex >= (session.steps?.length || 0);

  return (
    <div className="mx-auto max-w-3xl space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <p className="text-xs uppercase tracking-widest text-cyan-300">Guided fix</p>
          <h1 className="font-display text-4xl text-white">Security Coach</h1>
          <p className="mt-2 text-slate-400">{session.plain_intro}</p>
          {session.fallback_notice && <p className="mt-2 text-sm text-amber-200">{session.fallback_notice}</p>}
        </div>
        <ScoreRing score={session.score} />
      </div>

      {session.priority_title && (
        <div className="glass rounded-3xl p-5">
          <div className="flex flex-wrap items-center gap-3">
            <Bot className="h-4 w-4 text-cyan-300" />
            <span className="text-sm text-slate-400">Priority #{1}</span>
            {session.priority_severity && <SeverityBadge severity={session.priority_severity} />}
          </div>
          <h2 className="mt-2 font-display text-2xl text-white">{session.priority_title}</h2>
          <p className="mt-1 text-sm text-slate-400">{session.open_count} open findings on this scan</p>
          {session.priority_vulnerability_id && (
            <Link to={`/vulnerabilities/${session.priority_vulnerability_id}`} className="mt-3 inline-block text-sm text-cyan-300">
              Open finding details →
            </Link>
          )}
        </div>
      )}

      <div className="glass rounded-3xl p-6">
        {done ? (
          <div className="space-y-4 text-center">
            <CheckCircle2 className="mx-auto h-10 w-10 text-emerald-300" />
            <h2 className="font-display text-2xl text-white">You finished this coaching pass</h2>
            <p className="text-slate-400">Deploy the change, then rescan to verify the finding is gone.</p>
            <div className="flex flex-wrap justify-center gap-2">
              <button onClick={() => navigate(`/scans/${session.scan_id}`)} className="rounded-xl border border-white/15 px-4 py-2">
                Back to scan
              </button>
              <button onClick={() => navigate("/scan")} className="rounded-xl bg-cyan-400 px-4 py-2 font-semibold text-slate-950">
                Rescan now
              </button>
            </div>
          </div>
        ) : (
          <>
            <div className="mb-4 flex gap-2">
              {session.steps.map((s) => (
                <span
                  key={s.index}
                  className={`h-1.5 flex-1 rounded-full ${s.index <= stepIndex ? "bg-cyan-300" : "bg-slate-700"}`}
                />
              ))}
            </div>
            <p className="text-xs uppercase tracking-widest text-slate-400">
              Step {stepIndex + 1} of {session.steps.length}
            </p>
            <h2 className="mt-2 font-display text-2xl text-white">{step?.title}</h2>
            <p className="mt-3 whitespace-pre-wrap text-slate-300">{step?.body}</p>
            <div className="mt-6 flex flex-wrap gap-2">
              <button
                disabled={stepIndex === 0}
                onClick={() => setStepIndex((i) => Math.max(0, i - 1))}
                className="rounded-xl border border-white/15 px-4 py-2 disabled:opacity-40"
              >
                Back
              </button>
              <button
                onClick={() => setStepIndex((i) => i + 1)}
                className="rounded-xl bg-cyan-400 px-4 py-2 font-semibold text-slate-950"
              >
                {stepIndex === session.steps.length - 1 ? "Finish" : "Next step"}
              </button>
              {session.priority_vulnerability_id && step?.cta === "Open finding" && (
                <button
                  onClick={() => navigate(`/vulnerabilities/${session.priority_vulnerability_id}`)}
                  className="rounded-xl border border-cyan-400/40 px-4 py-2 text-cyan-200"
                >
                  Open finding
                </button>
              )}
            </div>
          </>
        )}
      </div>
    </div>
  );
}
