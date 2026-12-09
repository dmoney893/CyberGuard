import { lazy, Suspense, useEffect, useState } from "react";
import { Navigate, Route, Routes, useLocation, useNavigate } from "react-router-dom";

import AlertNotifier from "./components/AlertNotifier";
import PageErrorBoundary from "./components/PageErrorBoundary";
import Sidebar from "./components/Sidebar/Sidebar";
import AuthModal from "./components/auth/AuthModal";
import AgentInstallModal from "./components/AgentInstallModal";

const Organization = lazy(() => import("./pages/Organization"));
const Dashboard = lazy(() => import("./pages/Dashboard"));
const WebsiteTracker = lazy(() => import("./pages/WebsiteTracker"));
const EmailScanner = lazy(() => import("./pages/EmailScanner"));
const SecurityChecker = lazy(() => import("./pages/SecurityChecker"));
const DeviceScanner = lazy(() => import("./pages/DeviceScanner"));
const SystemGuardian = lazy(() => import("./pages/SystemGuardian"));
const CyberAssistant = lazy(() => import("./pages/CyberAssistant"));
const News = lazy(() => import("./pages/News"));
const Reports = lazy(() => import("./pages/Reports"));
const Settings = lazy(() => import("./pages/Settings"));
const ResetPassword = lazy(() => import("./pages/ResetPassword"));

import { OrganizationPresenceProvider } from "./context/OrganizationPresenceContext";
import { useAuth } from "./context/AuthContext";

import "./App.css";

function App() {
  const { session, loading } = useAuth();
  const location = useLocation();
  const navigate = useNavigate();
  const isResetPage = location.pathname === "/reset-password";

  const [authModalOpen, setAuthModalOpen] = useState(false);
  const [authMode, setAuthMode] = useState<"login" | "signup">("login");

  const [agentModalOpen, setAgentModalOpen] = useState(false);
    useEffect(() => {
    if (!loading && session?.user.id) {
      setAuthModalOpen(false);
    }
  }, [loading, session?.user.id]);

  useEffect(() => {
    if (loading || !session?.user.id || isResetPage) {
      setAgentModalOpen(false);
      return;
    }

    const storageKey = `cyberguard-agent-prompt-${session.user.id}`;

    try {
      if (sessionStorage.getItem(storageKey) === "dismissed") {
        return;
      }
    } catch {
      // Continue even if session storage is unavailable.
    }

    setAgentModalOpen(true);
  }, [loading, session?.user.id, isResetPage]);

  const closeAgentModal = () => {
    setAgentModalOpen(false);
    setAuthModalOpen(false);

    if (session?.user.id) {
      try {
        sessionStorage.setItem(
          `cyberguard-agent-prompt-${session.user.id}`,
          "dismissed"
        );
      } catch {
      }

      navigate("/dashboard", { replace: true });
    }
  };

  const openLogin = () => {
    setAuthMode("login");
    setAuthModalOpen(true);
  };

  const openSignUp = () => {
    setAuthMode("signup");
    setAuthModalOpen(true);
  };

  return (
    <OrganizationPresenceProvider
      key={session?.user.id ?? "guest"}
      userId={session?.user.id ?? null}
    >
      <div className="app">
        {/* Desktop notifications for new Security Alerts (renders nothing) */}
        {session && (
          <AlertNotifier
            key={session.user.id}
            userId={session.user.id}
            accessToken={session.access_token}
          />
        )}

        <Sidebar onLogin={openLogin} onSignUp={openSignUp} />

        <main className="main-content">
          <PageErrorBoundary key={location.pathname}>
            <Suspense
              fallback={
                <div className="route-loading" role="status">
                  Loading page…
                </div>
              }
            >
              <Routes>
                {/* Default route */}
                <Route
                  path="/"
                  element={<Navigate to="/dashboard" replace />}
                />

                {/* CyberGuard Pages */}
                <Route path="/organization" element={<Organization />} />
                <Route path="/dashboard" element={<Dashboard />} />

                <Route path="/website-tracker" element={<WebsiteTracker />} />

                <Route path="/email-scanner" element={<EmailScanner />} />

                <Route path="/security-checker" element={<SecurityChecker />} />

                {/* Login Required */}
                <Route
                  path="/device-scanner"
                  element={
                    loading ? (
                      <div style={{ padding: "32px" }}>
                        <p>Loading...</p>
                      </div>
                    ) : session ? (
                      <DeviceScanner />
                    ) : (
                      <Navigate to="/dashboard" replace />
                    )
                  }
                />
                
                {/* System Guardian - Login Required */}
                <Route
                  path="/system-guardian"
                  element={
                    loading ? (
                      <div style={{ padding: "32px" }}>
                        <p>Loading...</p>
                      </div>
                    ) : session ? (
                      <SystemGuardian />
                    ) : (
                      <Navigate to="/dashboard" replace />
                    )
                  }
                />

                <Route path="/cyber-assistant" element={<CyberAssistant />} />

                <Route path="/news" element={<News />} />

                <Route path="/reports" element={<Reports />} />

                <Route path="/settings" element={<Settings />} />

                <Route path="/reset-password" element={<ResetPassword />} />

                {/* Unknown route */}
                <Route
                  path="*"
                  element={<Navigate to="/dashboard" replace />}
                />
              </Routes>
            </Suspense>
          </PageErrorBoundary>
        </main>

        {/* Authentication popup */}
        <AuthModal
          key={authMode}
          isOpen={authModalOpen}
          onClose={() => setAuthModalOpen(false)}
          startingMode={authMode}
        />

        <AgentInstallModal
          isOpen={agentModalOpen}
          onClose={closeAgentModal}
        />
      </div>
    </OrganizationPresenceProvider>
  );
}

export default App;