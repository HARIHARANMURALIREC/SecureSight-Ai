import { FormEvent, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { Eye, EyeOff, Shield } from "lucide-react";
import { toast } from "sonner";
import { useAuth } from "../hooks/useAuth";
import { ApiError } from "../services/api";

export function LoginPage() {
  const { login } = useAuth();
  const navigate = useNavigate();
  const [params] = useSearchParams();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [busy, setBusy] = useState(false);

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      await login(email, password);
      navigate(params.get("next") || "/dashboard");
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : "Could not sign in");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="min-h-screen grid-bg flex items-center justify-center px-4">
      <form onSubmit={onSubmit} className="glass w-full max-w-md rounded-3xl p-8">
        <div className="flex items-center gap-2 font-display text-white">
          <Shield className="h-5 w-5 text-cyan-300" /> SecureSight AI
        </div>
        <h1 className="mt-6 font-display text-3xl text-white">Welcome back</h1>
        <p className="mt-2 text-sm text-slate-400">Sign in to scan and monitor authorized websites.</p>
        <label className="mt-6 block text-xs text-slate-400">Email</label>
        <input className="mt-1 w-full rounded-xl border border-white/10 bg-black/30 px-3 py-2" value={email} onChange={(e) => setEmail(e.target.value)} type="text" autoComplete="username" required />
        <label className="mt-4 block text-xs text-slate-400">Password</label>
        <div className="relative mt-1">
          <input className="w-full rounded-xl border border-white/10 bg-black/30 px-3 py-2 pr-10" value={password} onChange={(e) => setPassword(e.target.value)} type={showPassword ? "text" : "password"} autoComplete="current-password" required />
          <button
            type="button"
            aria-label={showPassword ? "Hide password" : "Show password"}
            onClick={() => setShowPassword((visible) => !visible)}
            className="absolute inset-y-0 right-0 flex items-center px-3 text-slate-400 hover:text-white"
          >
            {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
          </button>
        </div>
        <button disabled={busy} className="mt-6 w-full rounded-xl bg-cyan-400 py-2.5 font-semibold text-slate-950">
          {busy ? "Signing in…" : "Sign in"}
        </button>
        <p className="mt-4 rounded-xl border border-white/10 bg-black/20 px-3 py-2 text-xs text-slate-400">
          Demo: <span className="text-slate-200">hariharanmurali81@gmail.com</span> / <span className="text-slate-200">DemoPass123!</span>
        </p>
        <p className="mt-4 text-sm text-slate-400">
          New here? <Link className="text-cyan-300" to="/register">Create an account</Link>
        </p>
      </form>
    </div>
  );
}

export function RegisterPage() {
  const { register } = useAuth();
  const navigate = useNavigate();
  const [params] = useSearchParams();
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [busy, setBusy] = useState(false);

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      await register(name, email, password);
      navigate(params.get("next") || "/dashboard");
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : "Could not register");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="min-h-screen grid-bg flex items-center justify-center px-4">
      <form onSubmit={onSubmit} className="glass w-full max-w-md rounded-3xl p-8">
        <div className="flex items-center gap-2 font-display text-white">
          <Shield className="h-5 w-5 text-cyan-300" /> SecureSight AI
        </div>
        <h1 className="mt-6 font-display text-3xl text-white">Create your workspace</h1>
        <p className="mt-2 text-sm text-slate-400">Monitor websites you own. Authorized use only.</p>
        <label className="mt-6 block text-xs text-slate-400">Name</label>
        <input className="mt-1 w-full rounded-xl border border-white/10 bg-black/30 px-3 py-2" value={name} onChange={(e) => setName(e.target.value)} required />
        <label className="mt-4 block text-xs text-slate-400">Email</label>
        <input className="mt-1 w-full rounded-xl border border-white/10 bg-black/30 px-3 py-2" value={email} onChange={(e) => setEmail(e.target.value)} type="email" required />
        <label className="mt-4 block text-xs text-slate-400">Password (min 8 characters)</label>
        <div className="relative mt-1">
          <input className="w-full rounded-xl border border-white/10 bg-black/30 px-3 py-2 pr-10" value={password} onChange={(e) => setPassword(e.target.value)} type={showPassword ? "text" : "password"} minLength={8} required />
          <button
            type="button"
            aria-label={showPassword ? "Hide password" : "Show password"}
            onClick={() => setShowPassword((visible) => !visible)}
            className="absolute inset-y-0 right-0 flex items-center px-3 text-slate-400 hover:text-white"
          >
            {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
          </button>
        </div>
        <button disabled={busy} className="mt-6 w-full rounded-xl bg-cyan-400 py-2.5 font-semibold text-slate-950">
          {busy ? "Creating…" : "Create account"}
        </button>
        <p className="mt-4 text-sm text-slate-400">
          Already registered? <Link className="text-cyan-300" to="/login">Sign in</Link>
        </p>
      </form>
    </div>
  );
}
