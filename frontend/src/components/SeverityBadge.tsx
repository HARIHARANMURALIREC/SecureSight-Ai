import { cn, severityClass } from "../lib/utils";

export function SeverityBadge({ severity }: { severity: string }) {
  return (
    <span className={cn("inline-flex items-center rounded-full border px-2.5 py-0.5 text-xs font-medium uppercase tracking-wide", severityClass(severity))}>
      {severity}
    </span>
  );
}
