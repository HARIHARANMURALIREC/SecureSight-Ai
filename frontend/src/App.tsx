import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { Toaster } from "sonner";
import { AuthProvider } from "./hooks/useAuth";
import { ProtectedRoute } from "./components/ProtectedRoute";
import { AppShell } from "./layouts/AppShell";
import { LandingPage } from "./pages/LandingPage";
import { LoginPage, RegisterPage } from "./pages/AuthPages";
import { DashboardPage } from "./pages/DashboardPage";
import { ScanPage } from "./pages/ScanPage";
import { WebsitesPage } from "./pages/WebsitesPage";
import { WebsiteDetailPage } from "./pages/WebsiteDetailPage";
import { ScanDetailPage } from "./pages/ScanDetailPage";
import { VulnerabilityDetailPage } from "./pages/VulnerabilityDetailPage";
import { NotificationsPage } from "./pages/NotificationsPage";
import { CopilotPage } from "./pages/CopilotPage";
import { CoachPage } from "./pages/CoachPage";
import { SettingsPage } from "./pages/SettingsPage";

const queryClient = new QueryClient({
  defaultOptions: { queries: { retry: 1, refetchOnWindowFocus: false } },
});

export default function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <AuthProvider>
        <BrowserRouter future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
          <Routes>
            <Route path="/" element={<LandingPage />} />
            <Route path="/login" element={<LoginPage />} />
            <Route path="/register" element={<RegisterPage />} />
            <Route element={<ProtectedRoute />}>
              <Route element={<AppShell />}>
                <Route path="/dashboard" element={<DashboardPage />} />
                <Route path="/scan" element={<ScanPage />} />
                <Route path="/websites" element={<WebsitesPage />} />
                <Route path="/websites/:id" element={<WebsiteDetailPage />} />
                <Route path="/scans/:id" element={<ScanDetailPage />} />
                <Route path="/vulnerabilities/:id" element={<VulnerabilityDetailPage />} />
                <Route path="/notifications" element={<NotificationsPage />} />
                <Route path="/coach" element={<CoachPage />} />
                <Route path="/coach/:scanId" element={<CoachPage />} />
                <Route path="/copilot" element={<CopilotPage />} />
                <Route path="/settings" element={<SettingsPage />} />
              </Route>
            </Route>
            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
        </BrowserRouter>
        <Toaster theme="dark" position="top-right" />
      </AuthProvider>
    </QueryClientProvider>
  );
}
