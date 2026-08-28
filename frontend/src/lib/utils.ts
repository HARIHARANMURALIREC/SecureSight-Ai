import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

export function scoreColor(score: number | null | undefined) {
  if (score == null) return "#64748b";
  if (score >= 90) return "#34d399";
  if (score >= 75) return "#22d3ee";
  if (score >= 50) return "#fbbf24";
  if (score >= 25) return "#fb923c";
  return "#fb7185";
}

export function severityClass(severity: string) {
  const map: Record<string, string> = {
    critical: "bg-rose-500/15 text-rose-300 border-rose-500/30",
    high: "bg-orange-500/15 text-orange-300 border-orange-500/30",
    medium: "bg-amber-500/15 text-amber-200 border-amber-500/30",
    low: "bg-sky-500/15 text-sky-300 border-sky-500/30",
    informational: "bg-slate-500/15 text-slate-300 border-slate-500/30",
  };
  return map[severity] || map.informational;
}

export function formatDate(value?: string | null) {
  if (!value) return "—";
  return new Date(value).toLocaleString(undefined, {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function categoryLabel(category: string) {
  const map: Record<string, string> = {
    ssl_tls: "SSL/TLS",
    headers: "Headers",
    cookies: "Cookies",
    redirects: "Redirects",
    information_disclosure: "Information Disclosure",
    availability: "Availability",
    url: "URL",
    dns_email: "DNS / Email",
    mixed_content: "Mixed Content",
    tech_stack: "Tech Stack",
    cors: "CORS",
  };
  return map[category] || category;
}
