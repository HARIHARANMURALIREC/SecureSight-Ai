import { Bell, LayoutDashboard, Globe, Radar, Bot, Settings, Shield, LogOut, Plus, Sparkles } from "lucide-react";
import { NavLink, Outlet, useNavigate } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { useAuth } from "../hooks/useAuth";
import { api } from "../services/api";
import type { AlertItem } from "../types";
import { cn } from "../lib/utils";

const links = [
  { to: "/dashboard", label: "Dashboard", icon: LayoutDashboard },
  { to: "/scan", label: "Quick Scan", icon: Radar },
  { to: "/websites", label: "Websites", icon: Globe },
  { to: "/coach", label: "Coach", icon: Sparkles },
  { to: "/copilot", label: "Copilot", icon: Bot },
  { to: "/notifications", label: "Inbox", icon: Bell },
  { to: "/settings", label: "Settings", icon: Settings },
];

export function AppShell() {
  const { user, logout } = useAuth();
  const navigate = useNavigate();
  const { data: alerts } = useQuery({
    queryKey: ["notifications"],
    queryFn: () => api<AlertItem[]>("/api/notifications"),
    refetchInterval: 15000,
  });
  const unread = alerts?.filter((a) => !a.is_read).length ?? 0;

  return (
    <div className="min-h-screen grid-bg flex">
      <aside className="hidden md:flex w-64 flex-col border-r border-white/10 bg-black/30">
        <button onClick={() => navigate("/dashboard")} className="flex items-center gap-2 px-6 py-6 text-left">
          <Shield className="h-6 w-6 text-cyan-300" />
          <div>
            <div className="font-display text-lg tracking-wide text-white">SecureSight</div>
            <div className="text-[10px] uppercase tracking-[0.2em] text-cyan-300/80">AI</div>
          </div>
        </button>
        <nav className="flex-1 px-3 space-y-1">
          {links.map((link) => (
            <NavLink
              key={link.to}
              to={link.to}
              className={({ isActive }) =>
                cn(
                  "flex items-center gap-3 rounded-xl px-3 py-2.5 text-sm text-slate-300 hover:bg-white/5",
                  isActive && "bg-cyan-400/10 text-cyan-200",
                )
              }
            >
              <link.icon className="h-4 w-4" />
              {link.label}
              {link.to === "/notifications" && unread > 0 && (
                <span className="ml-auto rounded-full bg-rose-500 px-2 text-xs text-white">{unread}</span>
              )}
            </NavLink>
          ))}
        </nav>
        <div className="p-4 border-t border-white/10">
          <div className="text-sm text-white">{user?.name}</div>
          <div className="text-xs text-slate-500 truncate">{user?.email}</div>
          <button onClick={logout} className="mt-3 flex items-center gap-2 text-xs text-slate-400 hover:text-white">
            <LogOut className="h-3.5 w-3.5" /> Sign out
          </button>
        </div>
      </aside>
      <div className="flex-1 flex flex-col min-w-0">
        <header className="flex items-center justify-between border-b border-white/10 px-4 md:px-8 py-4 bg-black/20">
          <div className="md:hidden flex items-center gap-2 text-white font-display">
            <Shield className="h-5 w-5 text-cyan-300" /> SecureSight
          </div>
          <div className="hidden md:block text-sm text-slate-400">Scan → Detect → Alert → Explain → Fix → Rescan</div>
          <div className="flex items-center gap-2">
            <button
              onClick={() => navigate("/websites")}
              className="hidden sm:inline-flex items-center gap-2 rounded-xl border border-white/10 px-3 py-2 text-sm text-slate-200 hover:bg-white/5"
            >
              <Plus className="h-4 w-4" /> Add Website
            </button>
            <button
              onClick={() => navigate("/scan")}
              className="inline-flex items-center gap-2 rounded-xl bg-cyan-400 px-3 py-2 text-sm font-semibold text-slate-950"
            >
              <Radar className="h-4 w-4" /> Quick Scan
            </button>
          </div>
        </header>
        <main className="flex-1 p-4 md:p-8">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
