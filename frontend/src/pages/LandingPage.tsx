import { motion } from "framer-motion";
import { ArrowRight, Bell, Bot, Radar, Shield, ShieldCheck } from "lucide-react";
import { Link } from "react-router-dom";
import { ScoreRing } from "../components/ScoreRing";
import { SeverityBadge } from "../components/SeverityBadge";

export function LandingPage() {
  return (
    <div className="min-h-screen grid-bg text-slate-200">
      <header className="mx-auto flex max-w-6xl items-center justify-between px-6 py-6">
        <div className="flex items-center gap-2 font-display text-white">
          <Shield className="h-6 w-6 text-cyan-300" />
          SECURESIGHT AI
        </div>
        <div className="flex items-center gap-3 text-sm">
          <Link to="/login" className="text-slate-300 hover:text-white">
            Sign in
          </Link>
          <Link to="/register" className="rounded-xl bg-cyan-400 px-4 py-2 font-semibold text-slate-950">
            Start Monitoring
          </Link>
        </div>
      </header>

      <section className="mx-auto max-w-6xl px-6 pb-16 pt-10">
        <motion.div initial={{ opacity: 0, y: 16 }} animate={{ opacity: 1, y: 0 }} className="max-w-3xl">
          <p className="text-xs uppercase tracking-[0.35em] text-cyan-300">Scan. Monitor. Understand. Fix.</p>
          <h1 className="mt-4 font-display text-5xl md:text-7xl font-semibold leading-[1.05] text-white">
            Website security for teams without a security team.
          </h1>
          <p className="mt-6 max-w-xl text-lg text-slate-400">
            AI-powered security monitoring for small-business websites. Traditional scanners tell you what’s wrong.
            SecureSight watches for change, explains the risk, and shows you how to fix it.
          </p>
          <div className="mt-8 flex flex-wrap gap-3">
            <Link to="/register?next=/scan" className="inline-flex items-center gap-2 rounded-2xl bg-cyan-400 px-6 py-3 font-semibold text-slate-950">
              Scan Your Website <ArrowRight className="h-4 w-4" />
            </Link>
            <Link to="/register" className="inline-flex items-center gap-2 rounded-2xl border border-white/15 px-6 py-3 text-white">
              Start Monitoring
            </Link>
          </div>
          <p className="mt-4 text-xs text-slate-500">Only scan websites you own or are authorized to assess.</p>
        </motion.div>
      </section>

      <section className="mx-auto grid max-w-6xl gap-6 px-6 pb-20 md:grid-cols-3">
        <div className="glass rounded-3xl p-6 shadow-glow">
          <p className="text-xs uppercase tracking-widest text-slate-400">Security score</p>
          <div className="mt-4 flex justify-center">
            <ScoreRing score={78} />
          </div>
          <p className="mt-4 text-center text-sm text-slate-400">Needs Attention — 3 high findings</p>
        </div>
        <div className="glass rounded-3xl p-6 space-y-3">
          <p className="text-xs uppercase tracking-widest text-slate-400">Findings</p>
          {[
            ["high", "Missing Content Security Policy"],
            ["medium", "HSTS not configured"],
            ["low", "Cookie missing SameSite"],
          ].map(([sev, title]) => (
            <div key={title} className="rounded-2xl border border-white/10 p-3">
              <SeverityBadge severity={sev} />
              <div className="mt-2 text-sm text-white">{title}</div>
            </div>
          ))}
        </div>
        <div className="glass rounded-3xl p-6 space-y-4">
          <div className="flex items-center gap-2 text-cyan-300">
            <Bot className="h-4 w-4" /> AI Security Copilot
          </div>
          <div className="rounded-2xl bg-black/30 p-4 text-sm text-slate-300">
            “Fix CSP first. It accounts for most of your score drop and reduces XSS impact if a script injection ever appears.”
          </div>
          <div className="flex items-center gap-2 rounded-2xl border border-rose-500/20 bg-rose-500/10 p-3 text-sm">
            <Bell className="h-4 w-4 text-rose-300" />
            <span>New high finding on Demo Business</span>
          </div>
        </div>
      </section>

      <section className="mx-auto max-w-6xl px-6 pb-20">
        <h2 className="font-display text-3xl text-white">How it works</h2>
        <div className="mt-8 grid gap-4 md:grid-cols-4">
          {[
            [Radar, "SCAN", "Safe HTTPS, TLS, header, cookie, and redirect checks."],
            [Shield, "DETECT", "Fingerprinted findings and a deterministic security score."],
            [Bell, "ALERT", "In-app and email alerts when posture actually changes."],
            [Bot, "FIX", "AI explains the risk and gives remediation you can verify."],
          ].map(([Icon, title, body]) => (
            <div key={String(title)} className="glass rounded-2xl p-5">
              <Icon className="h-5 w-5 text-cyan-300" />
              <div className="mt-3 font-display text-lg text-white">{title as string}</div>
              <p className="mt-2 text-sm text-slate-400">{body as string}</p>
            </div>
          ))}
        </div>
      </section>

      <footer className="border-t border-white/10 px-6 py-10 text-sm text-slate-500">
        <div className="mx-auto flex max-w-6xl flex-col gap-3 md:flex-row md:items-center md:justify-between">
          <div className="flex items-center gap-2 text-slate-300">
            <ShieldCheck className="h-4 w-4 text-emerald-400" /> Authorized defensive security tool
          </div>
          <p>Non-destructive posture checks only. Never scan systems you do not own or have permission to assess.</p>
        </div>
      </footer>
    </div>
  );
}
