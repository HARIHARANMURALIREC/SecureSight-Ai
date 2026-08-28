import { useState } from "react";
import { useNavigate, useParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { api, ApiError } from "../services/api";
import type { Comparison, ExplainSimple, Scan, SubdomainDiscovery, ThirdPartyRisk, Website } from "../types";
import { ScoreRing } from "../components/ScoreRing";
import { SeverityBadge } from "../components/SeverityBadge";
import { formatDate } from "../lib/utils";

export function WebsiteDetailPage() {
  const { id } = useParams();
  const navigate = useNavigate();
  const qc = useQueryClient();
  const [selectedHosts, setSelectedHosts] = useState<string[]>([]);
  const [subdomains, setSubdomains] = useState<SubdomainDiscovery | null>(null);
  const [expandedVendor, setExpandedVendor] = useState<string | null>(null);
  const [vendorExplanation, setVendorExplanation] = useState<ExplainSimple | null>(null);

  const { data: website } = useQuery({
    queryKey: ["website", id],
    queryFn: () => api<Website>(`/api/websites/${id}`),
    refetchInterval: 5000,
  });
  const { data: scans } = useQuery({
    queryKey: ["website-scans", id],
    queryFn: () => api<Scan[]>(`/api/websites/${id}/scans`),
    enabled: !!id,
  });
  const { data: comparisons } = useQuery({
    queryKey: ["website-comparisons", id],
    queryFn: () => api<Comparison[]>(`/api/websites/${id}/comparisons`),
    enabled: !!id,
  });
  const { data: thirdPartyRisk } = useQuery({
    queryKey: ["third-party-risk", id],
    queryFn: () => api<ThirdPartyRisk>(`/api/websites/${id}/third-party-risk`),
    enabled: !!id,
    refetchInterval: 5000,
  });

  const scanNow = useMutation({
    mutationFn: () => api<Scan>(`/api/websites/${id}/scan`, { method: "POST" }),
    onSuccess: (scan) => {
      toast.success("Scan started");
      navigate(`/scans/${scan.id}`);
    },
    onError: (err) => toast.error(err instanceof ApiError ? err.message : "Scan failed to start"),
  });
  const toggle = useMutation({
    mutationFn: (enable: boolean) =>
      api(`/api/websites/${id}/monitoring/${enable ? "start" : "pause"}`, { method: "POST" }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["website", id] }),
  });
  const remove = useMutation({
    mutationFn: () => api(`/api/websites/${id}`, { method: "DELETE" }),
    onSuccess: () => {
      toast.success("Website removed");
      navigate("/websites");
    },
    onError: (err) => toast.error(err instanceof ApiError ? err.message : "Could not remove website"),
  });
  const simulate = useMutation({
    mutationFn: () => api(`/api/demo/simulate-change`, { method: "POST", body: JSON.stringify({ website_id: id }) }),
    onSuccess: () => {
      toast.success("Demo security change applied through the monitoring pipeline");
      qc.invalidateQueries();
    },
    onError: (err) => toast.error(err instanceof ApiError ? err.message : "Demo control unavailable"),
  });
  const discover = useMutation({
    mutationFn: () => api<SubdomainDiscovery>(`/api/websites/${id}/subdomains`),
    onSuccess: (data) => {
      setSubdomains(data);
      setSelectedHosts([]);
      toast.success(`Found ${data.count} hostnames in public CT logs`);
    },
    onError: (err) => toast.error(err instanceof ApiError ? err.message : "CT lookup failed"),
  });
  const scanSelected = useMutation({
    mutationFn: () =>
      api<Scan[]>(`/api/websites/${id}/subdomains/scan`, {
        method: "POST",
        body: JSON.stringify({ hostnames: selectedHosts.slice(0, 10) }),
      }),
    onSuccess: (created) => {
      toast.success(`Started ${created.length} subdomain scan(s)`);
      if (created[0]) navigate(`/scans/${created[0].id}`);
    },
    onError: (err) => toast.error(err instanceof ApiError ? err.message : "Could not start subdomain scans"),
  });
  const explainVendors = useMutation({
    mutationFn: () =>
      api<ExplainSimple>("/api/ai/explain-third-party", {
        method: "POST",
        body: JSON.stringify({ scan_id: thirdPartyRisk?.scan_id }),
      }),
    onSuccess: (result) => setVendorExplanation(result),
    onError: (err) => toast.error(err instanceof ApiError ? err.message : "Could not explain vendor risk"),
  });

  if (!website) return <div className="text-slate-400">Loading…</div>;
  const latest = comparisons?.[0];
  const tlsTone =
    website.tls_days_remaining == null
      ? "text-slate-300"
      : website.tls_days_remaining <= 14
        ? "text-rose-300"
        : website.tls_days_remaining <= 45
          ? "text-amber-200"
          : "text-emerald-300";

  function toggleHost(host: string) {
    setSelectedHosts((prev) => (prev.includes(host) ? prev.filter((h) => h !== host) : [...prev, host].slice(0, 10)));
  }

  return (
    <div className="space-y-8">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          {website.demo_key && (
            <span className="mb-2 inline-block rounded-full border border-cyan-400/30 bg-cyan-400/10 px-3 py-1 text-xs text-cyan-200">
              Demo Environment
            </span>
          )}
          <h1 className="font-display text-4xl text-white">{website.name}</h1>
          <p className="text-slate-400">{website.url}</p>
          {website.stack_hints && <p className="mt-1 text-xs text-slate-500">Stack hints: {website.stack_hints}</p>}
        </div>
        <div className="flex flex-wrap gap-2">
          <button onClick={() => scanNow.mutate()} className="rounded-xl bg-cyan-400 px-4 py-2 font-semibold text-slate-950">
            Scan Now
          </button>
          <button onClick={() => toggle.mutate(!website.monitoring_enabled)} className="rounded-xl border border-white/15 px-4 py-2">
            {website.monitoring_enabled ? "Pause Monitoring" : "Start Monitoring"}
          </button>
          {website.demo_key && (
            <button onClick={() => simulate.mutate()} className="rounded-xl border border-amber-400/40 px-4 py-2 text-amber-200">
              Simulate Security Change
            </button>
          )}
          <button onClick={() => remove.mutate()} className="rounded-xl border border-rose-500/30 px-4 py-2 text-rose-300">
            Remove Website
          </button>
        </div>
      </div>
      <div className="grid gap-6 lg:grid-cols-3">
        <div className="glass rounded-3xl p-6 flex flex-col items-center">
          <ScoreRing score={website.current_score} />
          <p className="mt-3 text-sm text-slate-400">Status: {website.status}</p>
        </div>
        <div className="glass rounded-3xl p-6 space-y-2 text-sm lg:col-span-2">
          <Row label="Monitoring" value={website.monitoring_enabled ? `On · every ${website.monitoring_interval} min` : "Paused"} />
          <Row label="Last scan" value={formatDate(website.last_scan_at)} />
          <Row label="Next scan" value={formatDate(website.next_scan_at)} />
          <Row
            label="Uptime"
            value={website.last_uptime_ok === true ? "Up" : website.last_uptime_ok === false ? "Down" : "Unknown"}
          />
          <Row
            label="TLS expiry"
            value={
              website.tls_days_remaining == null
                ? "—"
                : website.tls_days_remaining < 0
                  ? "Expired"
                  : `${website.tls_days_remaining} days · ${formatDate(website.tls_expires_at)}`
            }
            valueClass={tlsTone}
          />
          <Row label="Open issues" value={String(website.open_issues)} />
          <Row label="Resolved issues" value={String(website.resolved_issues)} />
        </div>
      </div>
      {thirdPartyRisk && (
        <section className="glass rounded-3xl p-6">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <div className="flex items-center gap-2">
                <h2 className="font-display text-2xl text-white">Third-Party Risk</h2>
                <span
                  title="Vendor Risk is assessed independently from your site's own security score. It estimates exposure from external scripts, stylesheets, frames, and widgets."
                  className="cursor-help text-sm text-cyan-300"
                >
                  ⓘ
                </span>
              </div>
              <p className="mt-1 text-sm text-slate-400">
                External services can affect visitors even when your own website is secure.
              </p>
            </div>
            <button
              disabled={!thirdPartyRisk.scan_id || explainVendors.isPending}
              onClick={() => {
                setVendorExplanation(null);
                explainVendors.mutate();
              }}
              className="rounded-xl border border-cyan-400/40 px-4 py-2 text-sm text-cyan-200 disabled:opacity-40"
            >
              {explainVendors.isPending ? "Explaining…" : "Explain vendor risk"}
            </button>
          </div>
          <div className="mt-5 grid gap-3 md:grid-cols-3">
            <RiskMetric label="Your Security Score" value={website.current_score == null ? "—" : String(Math.round(website.current_score))} />
            <RiskMetric
              label="Vendor Risk Score"
              value={thirdPartyRisk.vendor_risk_score == null ? "—" : String(Math.round(thirdPartyRisk.vendor_risk_score))}
              tone={riskTone(thirdPartyRisk.risk_level)}
            />
            <RiskMetric
              label="Combined Exposure"
              value={thirdPartyRisk.status === "no_domains" ? "No inherited risk" : titleCase(thirdPartyRisk.combined_exposure)}
              tone={riskTone(thirdPartyRisk.combined_exposure)}
            />
          </div>
          {vendorExplanation && (
            <div className="mt-4 rounded-2xl border border-cyan-400/20 bg-cyan-400/5 p-4">
              {vendorExplanation.fallback_notice && <p className="mb-2 text-xs text-amber-200">{vendorExplanation.fallback_notice}</p>}
              <p className="text-sm text-slate-200">{vendorExplanation.plain_summary}</p>
              <p className="mt-2 text-xs text-slate-400">{vendorExplanation.why_it_matters}</p>
              <p className="mt-2 text-xs text-slate-400">{vendorExplanation.what_to_do}</p>
            </div>
          )}
          {thirdPartyRisk.status === "no_domains" ? (
            <p className="mt-5 rounded-2xl border border-emerald-400/20 bg-emerald-400/5 p-4 text-sm text-emerald-200">
              No third-party scripts detected. This scan found no inherited vendor risk.
            </p>
          ) : thirdPartyRisk.status === "unavailable" ? (
            <p className="mt-5 rounded-2xl border border-amber-400/20 bg-amber-400/5 p-4 text-sm text-amber-200">
              Third-party assessment is unavailable for the latest scan. Your primary scan result is still valid.
            </p>
          ) : (
            <div className="mt-5 overflow-x-auto rounded-2xl border border-white/10">
              <table className="w-full text-left text-sm">
                <thead className="text-xs text-slate-400">
                  <tr>
                    <th className="p-3">Domain</th>
                    <th className="p-3">Category</th>
                    <th className="p-3">Risk</th>
                    <th className="p-3">Issues</th>
                    <th className="p-3">Last checked</th>
                  </tr>
                </thead>
                <tbody>
                  {thirdPartyRisk.domains.map((vendor) => (
                    <VendorRow
                      key={vendor.domain}
                      vendor={vendor}
                      expanded={expandedVendor === vendor.domain}
                      onToggle={() => setExpandedVendor(expandedVendor === vendor.domain ? null : vendor.domain)}
                    />
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}
      <div className="glass rounded-3xl p-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="font-display text-2xl text-white">Subdomains (CT logs)</h2>
            <p className="text-sm text-slate-400">Read-only discovery via public Certificate Transparency. Scan only hosts you own.</p>
          </div>
          <button
            onClick={() => discover.mutate()}
            disabled={discover.isPending}
            className="rounded-xl border border-white/15 px-4 py-2 text-sm"
          >
            {discover.isPending ? "Looking up…" : "Discover subdomains"}
          </button>
        </div>
        {subdomains && (
          <div className="mt-4 space-y-3">
            <p className="text-xs text-slate-500">
              Showing {subdomains.count} hostnames for {subdomains.domain}. Select up to 10 scannable hosts.
            </p>
            <ul className="max-h-64 space-y-1 overflow-y-auto text-sm">
              {subdomains.subdomains.map((row) => (
                <li key={row.hostname} className="flex items-center justify-between gap-3 rounded-xl border border-white/5 px-3 py-2">
                  <label className="flex min-w-0 items-center gap-2">
                    <input
                      type="checkbox"
                      disabled={!row.scannable}
                      checked={selectedHosts.includes(row.hostname)}
                      onChange={() => toggleHost(row.hostname)}
                    />
                    <span className="truncate font-mono text-xs text-slate-200">{row.hostname}</span>
                  </label>
                  <span className={`shrink-0 text-xs ${row.scannable ? "text-emerald-300" : "text-slate-500"}`}>
                    {row.scannable ? "scannable" : row.block_reason || "blocked"}
                  </span>
                </li>
              ))}
            </ul>
            <button
              disabled={!selectedHosts.length || scanSelected.isPending}
              onClick={() => scanSelected.mutate()}
              className="rounded-xl bg-cyan-400 px-4 py-2 text-sm font-semibold text-slate-950 disabled:opacity-40"
            >
              Scan selected ({selectedHosts.length})
            </button>
          </div>
        )}
      </div>
      {latest && (
        <div className="glass rounded-3xl p-6">
          <h2 className="font-display text-2xl text-white">Score comparison</h2>
          <div className="mt-4 flex flex-wrap gap-8">
            <div>
              <div className="text-xs text-slate-400">Previous</div>
              <div className="font-display text-4xl">{latest.previous_score ?? "—"}</div>
            </div>
            <div>
              <div className="text-xs text-slate-400">Current</div>
              <div className="font-display text-4xl">{latest.current_score ?? "—"}</div>
            </div>
            <div>
              <div className="text-xs text-slate-400">Change</div>
              <div className={`font-display text-4xl ${latest.score_change < 0 ? "text-rose-400" : "text-emerald-400"}`}>
                {latest.score_change > 0 ? "+" : ""}
                {Math.round(latest.score_change)}
              </div>
            </div>
          </div>
          <div className="mt-6 grid gap-4 md:grid-cols-2">
            <div>
              <h3 className="text-rose-300">New</h3>
              {latest.new_findings.map((f) => (
                <div key={f.fingerprint} className="mt-2 text-sm">
                  <SeverityBadge severity={f.severity} /> {f.title}
                </div>
              ))}
              {!latest.new_findings.length && <p className="text-sm text-slate-500">None</p>}
            </div>
            <div>
              <h3 className="text-emerald-300">Resolved</h3>
              {latest.resolved_findings.map((f) => (
                <div key={f.fingerprint} className="mt-2 text-sm">
                  {f.title}
                </div>
              ))}
              {!latest.resolved_findings.length && <p className="text-sm text-slate-500">None</p>}
            </div>
          </div>
        </div>
      )}
      <div className="glass rounded-3xl p-6">
        <h2 className="font-display text-2xl text-white">Scan history</h2>
        <div className="mt-4 overflow-x-auto">
          <table className="w-full text-sm">
            <thead className="text-left text-slate-400">
              <tr>
                <th className="pb-2">Date</th>
                <th>Score</th>
                <th>Issues</th>
                <th>Type</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {scans?.map((s) => (
                <tr key={s.id} className="border-t border-white/5 cursor-pointer" onClick={() => navigate(`/scans/${s.id}`)}>
                  <td className="py-3">{formatDate(s.started_at)}</td>
                  <td>{s.score ?? "—"}</td>
                  <td>{s.vulnerability_count}</td>
                  <td className="capitalize">{s.scan_type}</td>
                  <td>{s.status}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

function Row({ label, value, valueClass }: { label: string; value: string; valueClass?: string }) {
  return (
    <div className="flex justify-between gap-4 border-b border-white/5 py-2">
      <span className="text-slate-400">{label}</span>
      <span className={valueClass || "text-white"}>{value}</span>
    </div>
  );
}

function VendorRow({
  vendor,
  expanded,
  onToggle,
}: {
  vendor: ThirdPartyRisk["domains"][number];
  expanded: boolean;
  onToggle: () => void;
}) {
  const issueTitles = vendor.issues.map((issue) => issue.title);
  return (
    <>
      <tr className="cursor-pointer border-t border-white/5 align-top hover:bg-white/[0.03]" onClick={onToggle}>
        <td className="p-3">
          <div className="font-mono text-xs text-cyan-100">{vendor.domain}</div>
          {vendor.observed_host !== vendor.domain && <div className="mt-1 text-xs text-slate-500">{vendor.observed_host}</div>}
        </td>
        <td className="p-3 text-slate-300">{thirdPartyCategoryLabel(vendor.category)}</td>
        <td className="p-3">
          <RiskBadge level={vendor.risk_level} />
        </td>
        <td className="max-w-xs p-3 text-xs text-slate-400">{issueTitles.length ? issueTitles.join(", ") : "No issues observed"}</td>
        <td className="whitespace-nowrap p-3 text-xs text-slate-500">{formatDate(vendor.last_checked_at)}</td>
      </tr>
      {expanded && (
        <tr className="border-t border-white/5">
          <td colSpan={5} className="p-4">
            <div className="space-y-3 rounded-2xl bg-black/20 p-4">
              <div className="grid gap-2 text-xs text-slate-400 sm:grid-cols-4">
                <span>HTTPS: {booleanLabel(vendor.https_enforced)}</span>
                <span>TLS: {booleanLabel(vendor.tls_valid)}</span>
                <span>HSTS: {booleanLabel(vendor.hsts_present)}</span>
                <span>Loaded {vendor.occurrence_count} time(s)</span>
              </div>
              {vendor.issues.length ? (
                vendor.issues.map((issue) => (
                  <div key={`${vendor.domain}-${issue.title}`} className="rounded-xl border border-white/10 p-4">
                    <SeverityBadge severity={issue.severity} />
                    <h3 className="mt-2 text-white">{issue.title}</h3>
                    <p className="mt-2 text-sm text-slate-400">{issue.description}</p>
                    <pre className="mt-3 overflow-x-auto rounded-lg bg-black/30 p-3 font-mono text-xs text-cyan-100">{issue.evidence}</pre>
                    <p className="mt-3 text-sm text-slate-400">
                      <span className="text-slate-200">Impact: </span>
                      {issue.impact}
                    </p>
                    <p className="mt-2 text-sm text-slate-400">
                      <span className="text-slate-200">Recommendation: </span>
                      {issue.recommendation}
                    </p>
                  </div>
                ))
              ) : (
                <p className="text-sm text-emerald-300">No specific vendor configuration issues were observed.</p>
              )}
            </div>
          </td>
        </tr>
      )}
    </>
  );
}

function RiskMetric({ label, value, tone = "text-white" }: { label: string; value: string; tone?: string }) {
  return (
    <div className="rounded-2xl border border-white/10 bg-black/20 p-4">
      <div className="text-xs text-slate-400">{label}</div>
      <div className={`mt-2 font-display text-2xl ${tone}`}>{value}</div>
    </div>
  );
}

function RiskBadge({ level }: { level: string }) {
  return <span className={`rounded-full border px-2 py-1 text-xs ${riskTone(level, true)}`}>{titleCase(level)}</span>;
}

function riskTone(level: string, badge = false) {
  const tones: Record<string, string> = {
    low: "text-emerald-300",
    medium: "text-amber-200",
    high: "text-orange-300",
    critical: "text-rose-300",
    unknown: "text-slate-400",
    none: "text-emerald-300",
  };
  const tone = tones[level] || tones.unknown;
  return badge ? `${tone} border-current bg-current/10` : tone;
}

function thirdPartyCategoryLabel(category: string) {
  const labels: Record<string, string> = {
    analytics: "Analytics",
    advertising: "Advertising",
    chat_support: "Chat / Support",
    cdn_font: "CDN / Font",
    payment: "Payment",
    unknown: "Unknown",
  };
  return labels[category] || "Unknown";
}

function booleanLabel(value: boolean | null) {
  return value == null ? "Unknown" : value ? "Yes" : "No";
}

function titleCase(value: string) {
  return value.replace(/_/g, " ").replace(/\b\w/g, (letter) => letter.toUpperCase());
}
