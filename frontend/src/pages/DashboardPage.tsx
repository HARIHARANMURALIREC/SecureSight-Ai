import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { Bell, CalendarClock, Globe, Radar, ShieldAlert, Activity } from "lucide-react";
import { api } from "../services/api";
import type { Dashboard } from "../types";
import { ScoreRing } from "../components/ScoreRing";
import { SeverityBadge } from "../components/SeverityBadge";
import { EmptyState, Skeleton } from "../components/EmptyState";
import { formatDate } from "../lib/utils";
import { useAuth } from "../hooks/useAuth";
import type { ReactNode } from "react";

export function DashboardPage() {
  const { user } = useAuth();
  const { data, isLoading } = useQuery({
    queryKey: ["dashboard"],
    queryFn: () => api<Dashboard>("/api/dashboard"),
    refetchInterval: 10000,
  });

  if (isLoading || !data) {
    return <Skeleton className="h-96" />;
  }

  const sev = data.severity_counts;
  return (
    <div className="space-y-8">
      <div>
        <p className="text-sm text-slate-400">Welcome back</p>
        <h1 className="font-display text-4xl text-white">{user?.name}</h1>
        <p className="mt-1 text-slate-400">Security Overview</p>
      </div>
      {!data.worker_available && (
        <div className="rounded-2xl border border-amber-500/30 bg-amber-500/10 px-4 py-3 text-sm text-amber-200">
          Monitoring worker unavailable. Quick Scan still works. Start the worker to enable scheduled checks.
        </div>
      )}
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <Stat label="Total Websites" value={data.websites} icon={<Globe className="h-4 w-4" />} />
        <Stat label="Active Monitoring" value={data.active_monitoring} icon={<Radar className="h-4 w-4" />} />
        <Stat label="Open Vulnerabilities" value={data.open_vulnerabilities} icon={<ShieldAlert className="h-4 w-4" />} />
        <Stat label="Security Alerts" value={data.unread_alerts} icon={<Bell className="h-4 w-4" />} />
      </div>
      <div className="grid gap-6 lg:grid-cols-3">
        <div className="glass rounded-3xl p-6 lg:col-span-1 flex flex-col items-center">
          <p className="self-start text-sm text-slate-400">Overall Security Health</p>
          <ScoreRing score={data.average_score} />
          <div className="mt-6 grid w-full grid-cols-2 gap-2 text-sm">
            <Sev n={sev.critical} label="Critical" />
            <Sev n={sev.high} label="High" />
            <Sev n={sev.medium} label="Medium" />
            <Sev n={sev.low} label="Low" />
          </div>
        </div>
        <div className="glass rounded-3xl p-6 lg:col-span-2">
          <p className="text-sm text-slate-400">Score history</p>
          <div className="h-56 mt-4">
            {data.score_history.length ? (
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={data.score_history}>
                  <CartesianGrid stroke="rgba(255,255,255,0.06)" />
                  <XAxis dataKey="date" hide />
                  <YAxis domain={[0, 100]} stroke="#64748b" />
                  <Tooltip contentStyle={{ background: "#0b1018", border: "1px solid #1f2937" }} />
                  <Area type="monotone" dataKey="score" stroke="#22d3ee" fill="rgba(34,211,238,0.15)" />
                </AreaChart>
              </ResponsiveContainer>
            ) : (
              <p className="text-sm text-slate-500">Run a scan to see score history.</p>
            )}
          </div>
        </div>
      </div>
      <div className="grid gap-6 lg:grid-cols-2">
        <Panel title="TLS expiry calendar">
          <div className="mb-3 flex items-center gap-2 text-xs text-slate-500">
            <CalendarClock className="h-3.5 w-3.5" /> Certificate days remaining from latest scans
          </div>
          {!data.tls_expiry?.length ? (
            <p className="text-sm text-slate-500">Scan an HTTPS site to track certificate expiry.</p>
          ) : (
            <ul className="space-y-2">
              {data.tls_expiry.map((item) => {
                const days = item.tls_days_remaining;
                const tone =
                  days == null ? "text-slate-300" : days <= 14 ? "text-rose-300" : days <= 45 ? "text-amber-200" : "text-emerald-300";
                return (
                  <li key={item.website_id}>
                    <Link
                      to={`/websites/${item.website_id}`}
                      className="flex items-center justify-between gap-3 rounded-xl border border-white/5 px-3 py-2 hover:bg-white/5"
                    >
                      <div className="min-w-0">
                        <div className="truncate text-sm text-white">{item.name}</div>
                        <div className="truncate text-xs text-slate-500">{item.domain}</div>
                      </div>
                      <div className={`shrink-0 text-sm font-medium ${tone}`}>
                        {days == null ? "—" : days < 0 ? "Expired" : `${days}d`}
                      </div>
                    </Link>
                  </li>
                );
              })}
            </ul>
          )}
        </Panel>
        <Panel title="Uptime snapshot">
          <div className="mb-3 flex items-center gap-2 text-xs text-slate-500">
            <Activity className="h-3.5 w-3.5" /> Last reachability from scans / monitoring
          </div>
          {!data.uptime?.length ? (
            <p className="text-sm text-slate-500">Add a website to track uptime signals.</p>
          ) : (
            <ul className="space-y-2">
              {data.uptime.map((item) => (
                <li key={item.website_id}>
                  <Link
                    to={`/websites/${item.website_id}`}
                    className="flex items-center justify-between gap-3 rounded-xl border border-white/5 px-3 py-2 hover:bg-white/5"
                  >
                    <div className="min-w-0">
                      <div className="truncate text-sm text-white">{item.name}</div>
                      <div className="text-xs text-slate-500">Next check {formatDate(item.next_scan_at)}</div>
                    </div>
                    <span
                      className={`rounded-full px-2 py-0.5 text-xs ${
                        item.last_uptime_ok === true
                          ? "bg-emerald-500/15 text-emerald-300"
                          : item.last_uptime_ok === false
                            ? "bg-rose-500/15 text-rose-300"
                            : "bg-slate-500/15 text-slate-300"
                      }`}
                    >
                      {item.last_uptime_ok === true ? "Up" : item.last_uptime_ok === false ? "Down" : "Unknown"}
                    </span>
                  </Link>
                </li>
              ))}
            </ul>
          )}
        </Panel>
      </div>
      <div className="grid gap-6 lg:grid-cols-2">
        <Panel title="Recent scans">
          {data.recent_scans.length === 0 ? (
            <EmptyState title="No scans yet" body="Run a Quick Scan without adding a website." />
          ) : (
            <ul className="space-y-2">
              {data.recent_scans.map((s) => (
                <li key={String(s.id)}>
                  <Link to={`/scans/${s.id}`} className="flex items-center justify-between rounded-xl border border-white/5 px-3 py-2 hover:bg-white/5">
                    <span className="truncate text-sm">{String(s.url)}</span>
                    <span className="text-cyan-300">{s.score == null ? "…" : Math.round(Number(s.score))}</span>
                  </Link>
                </li>
              ))}
            </ul>
          )}
        </Panel>
        <Panel title="Recent vulnerabilities">
          {data.recent_vulnerabilities.length === 0 ? (
            <p className="text-sm text-slate-500">No findings yet.</p>
          ) : (
            <ul className="space-y-2">
              {data.recent_vulnerabilities.map((v) => (
                <li key={String(v.id)}>
                  <Link to={`/vulnerabilities/${v.id}`} className="flex items-center justify-between gap-3 rounded-xl border border-white/5 px-3 py-2 hover:bg-white/5">
                    <span className="truncate text-sm">{String(v.title)}</span>
                    <SeverityBadge severity={String(v.severity)} />
                  </Link>
                </li>
              ))}
            </ul>
          )}
        </Panel>
        <Panel title="Recent alerts">
          {data.recent_alerts.length === 0 ? (
            <p className="text-sm text-slate-500">No alerts yet.</p>
          ) : (
            <ul className="space-y-2">
              {data.recent_alerts.map((a) => (
                <li key={a.id} className="rounded-xl border border-white/5 px-3 py-2 text-sm">
                  <SeverityBadge severity={a.severity} />
                  <div className="mt-1">{a.title}</div>
                  <div className="text-xs text-slate-500">{formatDate(a.created_at)}</div>
                </li>
              ))}
            </ul>
          )}
        </Panel>
        <Panel title="Monitored websites">
          {data.monitored_websites.length === 0 ? (
            <EmptyState title="No websites saved" body="Quick Scan works without saving. Add a website only if you want continuous monitoring." />
          ) : (
            <ul className="space-y-2">
              {data.monitored_websites.map((w) => (
                <li key={w.id}>
                  <Link to={`/websites/${w.id}`} className="flex items-center justify-between rounded-xl border border-white/5 px-3 py-2 hover:bg-white/5">
                    <span>{w.name}</span>
                    <span className="text-cyan-300">{w.current_score ?? "—"}</span>
                  </Link>
                </li>
              ))}
            </ul>
          )}
        </Panel>
      </div>
    </div>
  );
}

function Stat({ label, value, icon }: { label: string; value: number; icon: ReactNode }) {
  return (
    <div className="glass rounded-2xl p-5">
      <div className="flex items-center justify-between text-slate-400 text-sm">
        {label} {icon}
      </div>
      <div className="mt-3 font-display text-3xl text-white">{value}</div>
    </div>
  );
}

function Sev({ n, label }: { n: number; label: string }) {
  return (
    <div className="rounded-xl bg-black/30 px-3 py-2">
      <div className="text-xs text-slate-400">{label}</div>
      <div className="text-lg text-white">{n || 0}</div>
    </div>
  );
}

function Panel({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div className="glass rounded-3xl p-6">
      <h2 className="mb-4 font-display text-xl text-white">{title}</h2>
      {children}
    </div>
  );
}
