import { useMutation } from "@tanstack/react-query";
import { toast } from "sonner";
import { useAuth } from "../hooks/useAuth";
import { api } from "../services/api";
import type { User } from "../types";

export function SettingsPage() {
  const { user, refresh } = useAuth();
  const save = useMutation({
    mutationFn: (body: Partial<User>) => api<User>("/api/auth/me/settings", { method: "PATCH", body: JSON.stringify(body) }),
    onSuccess: async () => {
      toast.success("Preferences saved");
      await refresh();
    },
  });
  const testEmail = useMutation({
    mutationFn: () => api<{ sent: boolean; message: string }>("/api/notifications/test-email", { method: "POST" }),
    onSuccess: (res) => (res.sent ? toast.success(res.message) : toast.error(res.message)),
    onError: () => toast.error("Could not send test email"),
  });
  if (!user) return null;

  function Toggle({ field, label }: { field: keyof User; label: string }) {
    const on = Boolean(user![field]);
    return (
      <button
        type="button"
        onClick={() => save.mutate({ [field]: !on })}
        className="flex w-full items-center justify-between rounded-2xl border border-white/10 px-4 py-3"
      >
        <span>{label}</span>
        <span className={`rounded-full px-3 py-1 text-xs ${on ? "bg-emerald-500/20 text-emerald-300" : "bg-slate-700 text-slate-300"}`}>
          {on ? "ON" : "OFF"}
        </span>
      </button>
    );
  }

  const freq = user.digest_frequency || "weekly";

  return (
    <div className="mx-auto max-w-xl space-y-6">
      <h1 className="font-display text-4xl text-white">Settings</h1>
      <div className="glass space-y-3 rounded-3xl p-6">
        <h2 className="text-sm text-slate-400">Alert channels</h2>
        <Toggle field="email_notifications" label="Email notifications" />
        <Toggle field="high_severity_alerts" label="High severity alerts" />
        <Toggle field="medium_severity_alerts" label="Medium severity alerts" />
        <Toggle field="certificate_alerts" label="Certificate alerts" />
        <Toggle field="in_app_notifications" label="In-app notifications" />
      </div>
      <div className="glass space-y-3 rounded-3xl p-6">
        <h2 className="text-sm text-slate-400">How SecureSight talks to you</h2>
        <Toggle field="scan_complete_emails" label="Email when a manual/quick scan finishes" />
        <Toggle field="nudge_emails" label="Remind me about open high issues (3 / 7 days)" />
        <Toggle field="digest_emails" label="Security digest emails" />
        <div className="rounded-2xl border border-white/10 px-4 py-3">
          <div className="mb-2 text-sm text-slate-300">Digest frequency</div>
          <div className="flex gap-2">
            {(["daily", "weekly", "off"] as const).map((option) => (
              <button
                key={option}
                type="button"
                onClick={() => save.mutate({ digest_frequency: option, digest_emails: option !== "off" })}
                className={`rounded-lg px-3 py-1.5 text-xs capitalize ${
                  freq === option ? "bg-cyan-400 text-slate-950" : "border border-white/10 text-slate-300"
                }`}
              >
                {option}
              </button>
            ))}
          </div>
        </div>
        <button
          type="button"
          onClick={() => testEmail.mutate()}
          className="w-full rounded-xl bg-cyan-400 py-2.5 font-semibold text-slate-950"
        >
          {testEmail.isPending ? "Sending…" : "Send test email"}
        </button>
      </div>
      <p className="text-xs text-slate-500">
        SecureSight never emails cookie values, passwords, or API keys. Digests and nudges require the monitoring worker.
        Test messages are sent to {user.email}.
      </p>
    </div>
  );
}
