import { Link, useNavigate, useParams } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { Pie, PieChart, Cell, ResponsiveContainer, Tooltip } from "recharts";
import { toast } from "sonner";
import { api } from "../services/api";
import { downloadReport } from "../services/api";
import type { Scan } from "../types";
import { ScoreRing } from "../components/ScoreRing";
import { SeverityBadge } from "../components/SeverityBadge";
import { categoryLabel, formatDate } from "../lib/utils";

const COLORS: Record<string, string> = {
  critical: "#fb7185",
  high: "#fb923c",
  medium: "#fbbf24",
  low: "#38bdf8",
  informational: "#94a3b8",
};

export function ScanDetailPage() {
  const { id } = useParams();
  const navigate = useNavigate();
  const { data: scan } = useQuery({
    queryKey: ["scan", id],
    queryFn: () => api<Scan>(`/api/scans/${id}`),
    refetchInterval: (q) => (q.state.data?.status === "running" ? 800 : false),
  });
  if (!scan) return <div className="text-slate-400">Loading…</div>;
  const pie = Object.entries(scan.severity_counts || {})
    .filter(([, n]) => n)
    .map(([name, value]) => ({ name, value }));

  return (
    <div className="space-y-8">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <p className="text-xs uppercase tracking-widest text-cyan-300">Security assessment</p>
          <h1 className="font-display text-3xl text-white">{scan.url}</h1>
          <p className="text-sm text-slate-400">
            {formatDate(scan.completed_at || scan.started_at)} · {scan.scan_type} · {scan.status}
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <button
            onClick={async () => {
              try {
                await downloadReport(scan.id);
              } catch {
                toast.error("Could not generate report");
              }
            }}
            className="rounded-xl border border-white/15 px-4 py-2"
          >
            Generate Report
          </button>
          <button onClick={() => navigate(`/coach/${scan.id}`)} className="rounded-xl bg-cyan-400 px-4 py-2 font-semibold text-slate-950">
            Security Coach
          </button>
        </div>
      </div>
      <div className="grid gap-6 lg:grid-cols-3">
        <div className="glass rounded-3xl p-6 flex flex-col items-center">
          <ScoreRing score={scan.score} />
          <p className="mt-2 text-slate-400">{scan.grade}</p>
        </div>
        <div className="glass rounded-3xl p-6 lg:col-span-2">
          <p className="text-sm text-slate-400">Vulnerability distribution</p>
          <div className="h-48">
            <ResponsiveContainer>
              <PieChart>
                <Pie data={pie} dataKey="value" nameKey="name" innerRadius={50} outerRadius={80}>
                  {pie.map((entry) => (
                    <Cell key={entry.name} fill={COLORS[entry.name] || "#64748b"} />
                  ))}
                </Pie>
                <Tooltip
                  formatter={(value, name) => [`${value} finding${Number(value) === 1 ? "" : "s"}`, String(name).toUpperCase()]}
                  contentStyle={{
                    background: "#0b1018",
                    border: "1px solid rgba(255,255,255,0.15)",
                    borderRadius: "12px",
                    color: "#e2e8f0",
                  }}
                  itemStyle={{ color: "#e2e8f0" }}
                  labelStyle={{ color: "#94a3b8" }}
                />
              </PieChart>
            </ResponsiveContainer>
          </div>
          <div className="mt-2 flex flex-wrap gap-3 text-xs text-slate-400">
            {Object.keys(COLORS).map((k) => (
              <span key={k}>
                {k}: {scan.severity_counts?.[k] || 0}
              </span>
            ))}
          </div>
        </div>
      </div>
      <div className="grid gap-3 sm:grid-cols-2 md:grid-cols-3 lg:grid-cols-5">
        {[
          "ssl_tls",
          "headers",
          "cookies",
          "redirects",
          "information_disclosure",
          "dns_email",
          "mixed_content",
          "tech_stack",
          "cors",
          "availability",
        ].map((cat) => (
          <div key={cat} className="glass rounded-2xl p-4 text-sm">
            <div className="text-slate-400">{categoryLabel(cat)}</div>
            <div className="text-xl text-white">{scan.vulnerabilities.filter((v) => v.category === cat).length}</div>
          </div>
        ))}
      </div>
      <div className="glass rounded-3xl p-6 overflow-x-auto">
        <table className="w-full text-sm">
          <thead className="text-left text-slate-400">
            <tr>
              <th className="pb-2">Severity</th>
              <th>Title</th>
              <th>Category</th>
              <th>Detected</th>
              <th>Status</th>
            </tr>
          </thead>
          <tbody>
            {scan.vulnerabilities.map((v) => (
              <tr key={v.id} className="border-t border-white/5 cursor-pointer align-top" onClick={() => navigate(`/vulnerabilities/${v.id}`)}>
                <td className="py-3">
                  <SeverityBadge severity={v.severity} />
                </td>
                <td>
                  <div>{v.title}</div>
                  {v.ai_analysis && (
                    <p className="mt-1 max-w-xl text-xs text-slate-400">
                      AI fix: {v.ai_analysis.remediation}
                    </p>
                  )}
                </td>
                <td>{categoryLabel(v.category)}</td>
                <td>{formatDate(v.created_at)}</td>
                <td className="capitalize">{v.status}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {scan.website_id && (
        <Link to={`/websites/${scan.website_id}`} className="text-sm text-cyan-300">
          Back to website →
        </Link>
      )}
    </div>
  );
}
