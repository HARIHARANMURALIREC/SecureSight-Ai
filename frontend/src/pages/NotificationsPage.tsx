import { useNavigate } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { api, ApiError } from "../services/api";
import type { AlertItem } from "../types";
import { SeverityBadge } from "../components/SeverityBadge";
import { EmptyState } from "../components/EmptyState";
import { formatDate } from "../lib/utils";

export function NotificationsPage() {
  const navigate = useNavigate();
  const qc = useQueryClient();
  const { data } = useQuery({ queryKey: ["notifications"], queryFn: () => api<AlertItem[]>("/api/notifications") });
  const readAll = useMutation({
    mutationFn: () => api("/api/notifications/read-all", { method: "POST" }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["notifications"] }),
  });
  const readOne = useMutation({
    mutationFn: (id: string) => api(`/api/notifications/${id}/read`, { method: "PATCH" }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["notifications"] }),
  });
  const action = useMutation({
    mutationFn: ({ id, next, snooze_hours }: { id: string; next: string; snooze_hours?: number }) =>
      api(`/api/notifications/${id}/action`, {
        method: "PATCH",
        body: JSON.stringify({ action: next, snooze_hours: snooze_hours ?? 24 }),
      }),
    onSuccess: () => {
      toast.success("Inbox updated");
      qc.invalidateQueries({ queryKey: ["notifications"] });
    },
    onError: (err) => toast.error(err instanceof ApiError ? err.message : "Could not update alert"),
  });

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="font-display text-4xl text-white">Inbox</h1>
          <p className="text-sm text-slate-400">Acknowledge, snooze, or mark issues you are fixing.</p>
        </div>
        <button onClick={() => readAll.mutate()} className="text-sm text-cyan-300">
          Mark all read
        </button>
      </div>
      {!data?.length ? (
        <EmptyState title="No alerts" body="Alerts appear when monitoring detects a meaningful security change." />
      ) : (
        <div className="space-y-3">
          {data.map((a) => (
            <div key={a.id} className={`glass rounded-2xl p-4 ${a.is_read ? "opacity-80" : ""}`}>
              <button
                onClick={() => {
                  readOne.mutate(a.id);
                  if (a.vulnerability_id) navigate(`/vulnerabilities/${a.vulnerability_id}`);
                  else if (a.website_id) navigate(`/websites/${a.website_id}`);
                }}
                className="w-full text-left"
              >
                <div className="flex flex-wrap items-center gap-3">
                  <SeverityBadge severity={a.severity} />
                  <span className="font-medium text-white">{a.title}</span>
                  <span className="rounded-full border border-white/10 px-2 py-0.5 text-[10px] uppercase tracking-wide text-slate-400">
                    {a.action_status || "open"}
                  </span>
                  {!a.is_read && <span className="ml-auto h-2 w-2 rounded-full bg-cyan-300" />}
                </div>
                <p className="mt-2 text-sm text-slate-400">{a.message}</p>
                <p className="mt-1 text-xs text-slate-500">
                  {a.alert_type} · {formatDate(a.created_at)} {a.email_sent ? "· email sent" : ""}
                </p>
              </button>
              <div className="mt-3 flex flex-wrap gap-2">
                <ActionBtn label="Acknowledge" onClick={() => action.mutate({ id: a.id, next: "acknowledge" })} />
                <ActionBtn label="Snooze 24h" onClick={() => action.mutate({ id: a.id, next: "snooze", snooze_hours: 24 })} />
                <ActionBtn label="I'm fixing" onClick={() => action.mutate({ id: a.id, next: "fixing" })} />
                {(a.action_status === "acknowledged" || a.action_status === "fixing") && (
                  <ActionBtn label="Reopen" onClick={() => action.mutate({ id: a.id, next: "reopen" })} />
                )}
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

function ActionBtn({ label, onClick }: { label: string; onClick: () => void }) {
  return (
    <button
      type="button"
      onClick={(e) => {
        e.stopPropagation();
        onClick();
      }}
      className="rounded-lg border border-white/10 px-2.5 py-1 text-xs text-slate-300 hover:bg-white/5"
    >
      {label}
    </button>
  );
}
