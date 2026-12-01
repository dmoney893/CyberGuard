
import { useState } from "react";
import { useNavigate } from "react-router-dom";
import {
  Globe,
  Mail,
  Bot,
  Search,
  LogIn,
  UserPlus,
  ShieldCheck,
  Monitor,
  Lock,
  Activity,
  Newspaper,
} from "lucide-react";

import AuthModal from "../auth/AuthModal";

function GuestDashboard() {
  const navigate = useNavigate();

  const [authModalOpen, setAuthModalOpen] = useState(false);
  const [authMode, setAuthMode] = useState<"login" | "signup">("login");

  const openLogin = () => {
    setAuthMode("login");
    setAuthModalOpen(true);
  };

  const openSignUp = () => {
    setAuthMode("signup");
    setAuthModalOpen(true);
  };

  const currentDate = new Date().toLocaleDateString("en-US", {
    weekday: "long",
    month: "long",
    day: "numeric",
    year: "numeric",
  });

  const currentHour = new Date().getHours();

  let greeting = "Good evening";

  if (currentHour < 12) {
    greeting = "Good morning";
  } else if (currentHour < 18) {
    greeting = "Good afternoon";
  }

  return (
    <div className="dashboard">
      <div className="dashboard-header">
        <div>
          <p className="dashboard-date">{currentDate}</p>

          <h1>{greeting}</h1>

          <p className="dashboard-subtitle">
            Welcome to your CyberGuard security dashboard.
          </p>
        </div>

        <div className="monitoring-status">
          <span className="monitoring-dot"></span>
          CyberGuard Active
        </div>
      </div>

      <div className="guest-login-card">
        <div className="guest-login-content">
          <div className="guest-shield-icon">
            <ShieldCheck size={26} />
          </div>

          <div>
            <h2>Sign in to save your activity</h2>

            <p>
              Log in or create an account to save scans and view your
              security history.
            </p>
          </div>
        </div>

        <div className="guest-login-buttons">
          <button
            className="guest-login-button"
            onClick={openLogin}
          >
            <LogIn size={16} />
            Log In
          </button>

          <button
            className="guest-signup-button"
            onClick={openSignUp}
          >
            <UserPlus size={16} />
            Sign Up
          </button>
        </div>
      </div>

      <section className="guest-tools-section">
        <h2 className="section-title">Quick Security Tools</h2>

        <p className="guest-section-description">
          Explore CyberGuard's security tools without creating an account.
        </p>

        <div className="guest-tools-grid">
          <div className="guest-tool-card">
            <div className="guest-tool-top">
              <Globe size={24} />
              <h3>Website Tracker</h3>
            </div>

            <p>
              Monitor websites you visit and check them for potential
              security risks.
            </p>

            <button
              className="guest-tool-button"
              onClick={() => navigate("/website-tracker")}
            >
              Open Website Tracker
            </button>
          </div>

          <div className="guest-tool-card">
            <div className="guest-tool-top">
              <Mail size={24} />
              <h3>Email Scanner</h3>
            </div>

            <p>
              Scan emails and sender information for signs of phishing.
            </p>

            <button
              className="guest-tool-button"
              onClick={() => navigate("/email-scanner")}
            >
              Scan an Email
            </button>
          </div>

          <div className="guest-tool-card">
            <div className="guest-tool-top">
              <Search size={24} />
              <h3>Security Checker</h3>
            </div>

            <p>
              Check files, passwords, phone numbers, email
              addresses, and data breaches.
            </p>

            <button
              className="guest-tool-button"
              onClick={() => navigate("/security-checker")}
            >
              Open Security Checker
            </button>
          </div>

          <div className="guest-tool-card">
            <div className="guest-tool-top">
              <Bot size={24} />
              <h3>Cyber Assistant</h3>
            </div>

            <p>
              Ask cybersecurity questions and get help understanding threats.
            </p>

            <button
              className="guest-tool-button"
              onClick={() => navigate("/cyber-assistant")}
            >
              Open Cyber Assistant
            </button>
          </div>

          <div className="guest-tool-card">
            <div className="guest-tool-top">
              <Newspaper size={24} />
              <h3>Cybersecurity News</h3>
            </div>

            <p>
              Stay informed about the latest cybersecurity threats,
              vulnerabilities, and industry news.
            </p>

            <button
              className="guest-tool-button"
              onClick={() => navigate("/news")}
            >
              View Latest News
            </button>
          </div>
        </div>
      </section>

      <section className="guest-tools-section guest-account-tools-section">
        <h2 className="section-title guest-account-section-title">
          <Lock size={20} />
          Account-Required Security Tools
        </h2>

        <p className="guest-section-description">
          Log in or create an account to unlock advanced device protection
          and system monitoring.
        </p>

        <div className="guest-tools-grid">
          <div className="guest-tool-card locked-tool-card">
            <div className="guest-tool-top">
              <Monitor size={24} />
              <h3>Device Scanner</h3>

              <span className="login-required-badge">
                <Lock size={12} />
                Login Required
              </span>
            </div>

            <p>
              Scan your Windows device for potential security threats.
            </p>

            <button
              className="guest-tool-button"
              onClick={openLogin}
            >
              <Lock size={15} />
              Log In to Use
            </button>
          </div>

          <div className="guest-tool-card locked-tool-card">
            <div className="guest-tool-top">
              <Activity size={24} />
              <h3>System Guardian</h3>

              <span className="login-required-badge">
                <Lock size={12} />
                Login Required
              </span>
            </div>

            <p>
              Monitor system performance, network activity, running
              processes, and startup applications.
            </p>

            <button
              className="guest-tool-button"
              onClick={openLogin}
            >
              <Lock size={15} />
              Log In to Use
            </button>
          </div>
        </div>
      </section>

      <AuthModal
        key={authMode}
        isOpen={authModalOpen}
        onClose={() => setAuthModalOpen(false)}
        startingMode={authMode}
      />
    </div>
  );
}

export default GuestDashboard;