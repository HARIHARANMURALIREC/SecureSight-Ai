import type { ReactNode } from "react";
import { cn } from "../lib/utils";

export function EmptyState({
  title,
  body,
  action,
  icon,
}: {
  title: string;
  body: string;
  action?: ReactNode;
  icon?: ReactNode;
}) {
  return (
    <div className="glass rounded-2xl px-8 py-12 text-center">
      {icon && <div className="mx-auto mb-4 flex h-12 w-12 items-center justify-center rounded-full bg-cyan-400/10 text-cyan-300">{icon}</div>}
      <h3 className="font-display text-xl text-white">{title}</h3>
      <p className="mx-auto mt-2 max-w-md text-sm text-slate-400">{body}</p>
      {action && <div className="mt-6">{action}</div>}
    </div>
  );
}

export function Skeleton({ className }: { className?: string }) {
  return <div className={cn("animate-pulse rounded-xl bg-white/5", className)} />;
}

export function AuthReminder() {
  return (
    <p className="text-xs text-slate-400">
      Only scan websites you own or are authorized to assess. SecureSight performs non-destructive posture checks.
    </p>
  );
}
