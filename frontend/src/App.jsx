
import { useState } from "react";
import "./App.css";

const menuItems = [
  { id: "dashboard", icon: "⌂", label: "Dashboard" },
  { id: "website", icon: "◎", label: "Website Scanner" },
  { id: "email", icon: "✉", label: "Email Scanner" },
  { id: "document", icon: "▤", label: "Document Scanner" },
  { id: "history", icon: "◷", label: "Scan History" },
];

function App() {
  const [activePage, setActivePage] = useState("dashboard");
  const [backendStatus, setBackendStatus] = useState("Not checked");
  const [input, setInput] = useState("");
  const [notice, setNotice] = useState("");
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  async function checkBackend() {
    try {
      const response = await fetch("http://127.0.0.1:5000/");
      if (!response.ok) throw new Error("Backend unavailable");
      const data = await response.json();
      setBackendStatus(data.message);
    } catch {
      setBackendStatus("Backend connection failed");
    }
  }

  async function handleScan() {
    if (!input.trim()) {
      setError(
        activePage === "website"
          ? "Please enter a website URL."
          : "Please enter content to analyse."
      );
      setNotice("");
      setResult(null);
      return;
    }

    if (activePage !== "website") {
      setNotice("This scanner is not connected yet. It will be implemented in a later development step.");
      setError("");
      return;
    }

    setLoading(true);
    setError("");
    setNotice("");
    setResult(null);

    try {
      const response = await fetch("http://127.0.0.1:5000/analyze-url", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: input.trim() }),
      });

      const data = await response.json();

      if (!response.ok) {
        throw new Error(data.error || "URL analysis failed.");
      }

      setResult(data);
    } catch (err) {
      setError(err.message || "Unable to connect to the backend.");
    } finally {
      setLoading(false);
    }
  }

  function changePage(page) {
    setActivePage(page);
    setInput("");
    setNotice("");
    setResult(null);
    setError("");
  }

  const pageTitles = {
    dashboard: "Dashboard",
    website: "Website Scanner",
    email: "Email Scanner",
    document: "Document Scanner",
    history: "Scan History",
  };

  const registration = result?.domain_registration;

  return (
    <div className="app-layout">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-icon">T</div>
          <div>
            <h2>TrustVerse AI</h2>
            <span>AI SECURITY PLATFORM</span>
          </div>
        </div>

        <p className="menu-heading">MAIN MENU</p>

        <nav>
          {menuItems.map((item) => (
            <button
              key={item.id}
              className={`nav-item ${activePage === item.id ? "active" : ""}`}
              onClick={() => changePage(item.id)}
            >
              <span className="nav-icon">{item.icon}</span>
              {item.label}
            </button>
          ))}
        </nav>

        <div className="sidebar-bottom">
          <div className="security-status">
            <span className="status-dot"></span>
            System interface ready
          </div>
          <p>TrustVerse AI v1.0</p>
        </div>
      </aside>

      <main className="main-content">
        <header className="topbar">
          <div>
            <span className="breadcrumb">Workspace /</span>
            <h1>{pageTitles[activePage]}</h1>
          </div>
          <div className="profile">
            <span className="profile-avatar">U</span>
            <span>My Workspace</span>
          </div>
        </header>

        {activePage === "dashboard" && (
          <>
            <section className="welcome-section">
              <div>
                <p className="eyebrow">DIGITAL SECURITY OVERVIEW</p>
                <h2>Welcome to TrustVerse AI</h2>
                <p>
                  Analyse digital content and identify potential online risks
                  from one platform.
                </p>
              </div>
              <button
                className="primary-button"
                onClick={() => changePage("website")}
              >
                Start New Scan →
              </button>
            </section>

            <section className="stats-grid">
              <StatCard icon="◎" color="blue" title="Total Scans" />
              <StatCard icon="✓" color="green" title="Safe Content" />
              <StatCard icon="⚠" color="orange" title="Potential Risks" />
              <StatCard icon="◈" color="purple" title="Average Trust Score" />
            </section>

            <section className="section-heading">
              <div>
                <h2>Security Analysis Tools</h2>
                <p>Choose the type of content you want to verify.</p>
              </div>
            </section>

            <section className="tools-grid">
              <ToolCard
                icon="◎"
                title="Website Scanner"
                description="Check website URLs for suspicious patterns and phishing indicators."
                onClick={() => changePage("website")}
              />
              <ToolCard
                icon="✉"
                title="Email Scanner"
                description="Analyse email messages for suspicious language and scam indicators."
                onClick={() => changePage("email")}
              />
              <ToolCard
                icon="▤"
                title="Document Scanner"
                description="Upload PDF or image files for future text extraction and analysis."
                onClick={() => changePage("document")}
              />
            </section>

            <section className="backend-card">
              <div>
                <h3>Backend Connection</h3>
                <p>{backendStatus}</p>
              </div>
              <button className="secondary-button" onClick={checkBackend}>
                Test Connection
              </button>
            </section>
          </>
        )}

        {["website", "email", "document"].includes(activePage) && (
          <section className="scanner-panel">
            <p className="eyebrow">CONTENT VERIFICATION</p>
            <h2>{pageTitles[activePage]}</h2>

            <p className="scanner-description">
              {activePage === "website" &&
                "Enter a website URL to check suspicious patterns and retrieve domain registration information."}
              {activePage === "email" &&
                "Paste an email message to prepare it for spam and phishing analysis."}
              {activePage === "document" &&
                "Select a PDF or image document. File analysis will be connected later."}
            </p>

            {activePage === "document" ? (
              <input
                className="file-input"
                type="file"
                accept=".pdf,.png,.jpg,.jpeg"
                onChange={(e) => {
                  setInput(e.target.files[0]?.name || "");
                  setNotice("");
                  setError("");
                  setResult(null);
                }}
              />
            ) : (
              <textarea
                value={input}
                onChange={(e) => {
                  setInput(e.target.value);
                  setNotice("");
                  setError("");
                  setResult(null);
                }}
                placeholder={
                  activePage === "website"
                    ? "https://example.com"
                    : "Paste your email content here..."
                }
                rows={activePage === "website" ? 3 : 7}
              />
            )}

            <button
              className="primary-button"
              onClick={handleScan}
              disabled={loading}
            >
              {loading
                ? "Analysing..."
                : activePage === "website"
                  ? "Analyse Website →"
                  : "Prepare Analysis →"}
            </button>

            {notice && <p className="notice">{notice}</p>}
            {error && <p className="error-message">{error}</p>}

            {result && (
              <div className="analysis-result">
                <p className="eyebrow">URL ANALYSIS REPORT</p>
                <h3 className="result-domain">{result.domain}</h3>

                <div className="score-section">
                  <div>
                    <span className="score-number">{result.trust_score}</span>
                    <span className="score-total"> / 100</span>
                  </div>
                  <span
                    className={`risk-badge ${result.risk_level === "Low Risk"
                        ? "low"
                        : result.risk_level === "Medium Risk"
                          ? "medium"
                          : "high"
                      }`}
                  >
                    {result.risk_level}
                  </span>
                </div>

                {/* DOMAIN REGISTRATION REPORT */}
                <section className="rdap-section">
                  <div className="rdap-heading">
                    <div>
                      <p className="eyebrow">DOMAIN INTELLIGENCE</p>
                      <h3>Domain Registration Details</h3>
                    </div>
                    <span
                      className={`rdap-status ${registration?.status === "Retrieved"
                          ? "rdap-success"
                          : "rdap-warning"
                        }`}
                    >
                      {registration?.status || "Unknown"}
                    </span>
                  </div>

                  {registration?.status === "Retrieved" ? (
                    <div className="rdap-grid">
                      <RdapItem
                        label="Registrar"
                        value={registration.registrar}
                      />
                      <RdapItem
                        label="Registration Date"
                        value={
                          registration.creation_date
                            ? new Date(registration.creation_date).toLocaleDateString()
                            : "Not available"
                        }
                      />
                      <RdapItem
                        label="Expiration Date"
                        value={
                          registration.expiration_date
                            ? new Date(registration.expiration_date).toLocaleDateString()
                            : "Not available"
                        }
                      />
                      <RdapItem
                        label="Domain Status"
                        value={
                          registration.domain_status?.length
                            ? registration.domain_status.join(", ")
                            : "Not available"
                        }
                      />
                    </div>
                  ) : (
                    <p className="rdap-message">
                      {registration?.message ||
                        "Domain registration information is currently unavailable."}
                    </p>
                  )}

                  <div className="rdap-note">
                    RDAP provides public registration data. It does not
                    independently verify website ownership or website safety.
                  </div>
                </section>

                <h4>Security Checks</h4>
                <div className="checks-list">
                  {result.checks.map((check, index) => (
                    <div className="check-item" key={index}>
                      <span>{check.check}</span>
                      <span
                        className={
                          check.status === "Passed"
                            ? "check-passed"
                            : "check-warning"
                        }
                      >
                        {check.status === "Passed" ? "✓ " : "⚠ "}
                        {check.status}
                      </span>
                    </div>
                  ))}
                </div>

                <h4>Detected Issues</h4>
                <ul className="reasons-list">
                  {result.reasons.map((reason, index) => (
                    <li key={index}>{reason}</li>
                  ))}
                </ul>

                <div className="recommendation-box">
                  <strong>Recommendation</strong>
                  <p>{result.recommendation}</p>
                </div>

                <p className="disclaimer">{result.disclaimer}</p>
              </div>
            )}
          </section>
        )}

        {activePage === "history" && (
          <section className="scanner-panel">
            <p className="eyebrow">YOUR ACTIVITY</p>
            <h2>Scan History</h2>
            <p className="scanner-description">
              Your completed analysis reports will appear here once scan
              history is connected to the backend.
            </p>
            <div className="empty-state">
              <span>◷</span>
              <h3>No analysis history yet</h3>
              <p>Run your first scan to get started.</p>
              <button
                className="primary-button"
                onClick={() => changePage("website")}
              >
                Start a Scan
              </button>
            </div>
          </section>
        )}

        <footer>
          TrustVerse AI · AI-assisted digital content verification
        </footer>
      </main>
    </div>
  );
}

function StatCard({ icon, color, title }) {
  return (
    <div className="stat-card">
      <span className={`stat-icon ${color}`}>{icon}</span>
      <p>{title}</p>
      <h2>—</h2>
      <small>Waiting for analysis</small>
    </div>
  );
}

function RdapItem({ label, value }) {
  return (
    <div className="rdap-item">
      <span>{label}</span>
      <strong>{value || "Not available"}</strong>
    </div>
  );
}

function ToolCard({ icon, title, description, onClick }) {
  return (
    <button className="tool-card" onClick={onClick}>
      <span className="tool-icon">{icon}</span>
      <h3>{title}</h3>
      <p>{description}</p>
      <span className="tool-link">Open Scanner →</span>
    </button>
  );
}

export default App;
