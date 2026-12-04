// AGENTGATE Modern Luxury React Single Page App
const { useState, useEffect, useRef, useMemo } = React;

// Simple Icon wrapper using Lucide
function Icon({ name, size = 18, className = "" }) {
  const containerRef = useRef(null);

  useEffect(() => {
    if (containerRef.current && window.lucide) {
      containerRef.current.innerHTML = `<i data-lucide="${name}"></i>`;
      window.lucide.createIcons({
        root: containerRef.current,
        attrs: {
          width: size,
          height: size,
          class: className
        }
      });
    }
  }, [name, size, className]);

  return <span ref={containerRef} className="inline-flex items-center justify-center" />;
}

// Risk & Decision Badges
function RiskBadge({ risk }) {
  const configs = {
    LOW: "bg-blue-500/10 text-blue-400 border-blue-500/30",
    MEDIUM: "bg-amber-500/10 text-amber-300 border-amber-500/30",
    HIGH: "bg-orange-500/10 text-orange-400 border-orange-500/30",
    CRITICAL: "bg-rose-500/10 text-rose-400 border-rose-500/30"
  };
  const cls = configs[risk] || "bg-slate-800 text-slate-300 border-slate-700";
  return (
    <span className={`inline-flex items-center px-2 py-0.5 rounded-full text-xs font-semibold tracking-wide border ${cls}`}>
      {risk}
    </span>
  );
}

function DecisionBadge({ decision }) {
  if (decision === "PERMIT") {
    return (
      <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-xs font-semibold tracking-wide bg-emerald-500/10 text-emerald-400 border border-emerald-500/30">
        <span className="w-1.5 h-1.5 rounded-full bg-emerald-400"></span>
        PERMIT
      </span>
    );
  }
  if (decision === "DENY") {
    return (
      <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-xs font-semibold tracking-wide bg-rose-500/10 text-rose-400 border border-rose-500/30">
        <span className="w-1.5 h-1.5 rounded-full bg-rose-400"></span>
        DENY
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-xs font-semibold tracking-wide bg-amber-500/10 text-amber-400 border border-amber-500/30">
      <span className="w-1.5 h-1.5 rounded-full bg-amber-400"></span>
      APPROVAL REQUIRED
    </span>
  );
}

// API Helper
async function api(path, { method = "GET", body = null, token = null } = {}) {
  const headers = {};
  if (token) headers["Authorization"] = `Bearer ${token}`;
  if (body) headers["Content-Type"] = "application/json";

  const res = await fetch(path, {
    method,
    headers,
    body: body ? JSON.stringify(body) : null
  });

  if (res.status === 401) {
    localStorage.removeItem("agentgate_token");
    window.location.reload();
  }

  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.detail || `Request failed with status ${res.status}`);
  }
  return data;
}

function App() {
  const [token, setToken] = useState(localStorage.getItem("agentgate_token") || "");
  const [user, setUser] = useState(null);
  const [activeTab, setActiveTab] = useState("overview");
  const [summary, setSummary] = useState(null);
  const [refreshCount, setRefreshCount] = useState(0);

  // Login / Sign Up / Forgot Password form state
  const [authMode, setAuthMode] = useState("login"); // login | signup | forgot | reset
  const [username, setUsername] = useState("");
  const [email, setEmail] = useState("");
  const [otp, setOtp] = useState("");
  const [password, setPassword] = useState("");
  const [loginError, setLoginError] = useState("");
  const [loginSuccess, setLoginSuccess] = useState("");
  const [loginLoading, setLoginLoading] = useState(false);

  // Authentication check
  const handleAuthSubmit = async (e) => {
    e.preventDefault();
    setLoginLoading(true);
    setLoginError("");
    setLoginSuccess("");
    try {
      if (authMode === "forgot") {
        const res = await api("/auth/forgot-password", {
          method: "POST",
          body: { email }
        });
        const otpHint = res.dev_otp ? ` (Dev OTP: ${res.dev_otp})` : "";
        setLoginSuccess(`${res.message}${otpHint}`);
        setAuthMode("reset");
        return;
      }

      if (authMode === "reset") {
        const res = await api("/auth/reset-password", {
          method: "POST",
          body: { email, otp, new_password: password }
        });
        setLoginSuccess(res.message);
        setOtp("");
        setPassword("");
        setAuthMode("login");
        return;
      }

      if (authMode === "signup") {
        await api("/auth/register", {
          method: "POST",
          body: { username, email, password, role: "Standard User" }
        });
        setLoginSuccess("Account created! Signing you in...");
      }
      const data = await api("/auth/login", {
        method: "POST",
        body: { username, password }
      });
      localStorage.setItem("agentgate_token", data.access_token);
      setToken(data.access_token);
    } catch (err) {
      setLoginError(err.message);
    } finally {
      setLoginLoading(false);
    }
  };

  const handleLogout = () => {
    localStorage.removeItem("agentgate_token");
    setToken("");
    setUser(null);
  };

  // Load current user & summary metrics
  useEffect(() => {
    if (!token) return;
    api("/auth/me", { token })
      .then(setUser)
      .catch(console.error);

    api("/dashboard/summary", { token })
      .then(setSummary)
      .catch(console.error);

    const interval = setInterval(() => {
      api("/dashboard/summary", { token })
        .then(setSummary)
        .catch(console.error);
    }, 4000);
    return () => clearInterval(interval);
  }, [token, refreshCount]);

  if (!token) {
    return (
      <div className="min-h-screen flex items-center justify-center px-4 relative overflow-hidden bg-[#080c14]">
        {/* Ambient glow backgrounds */}
        <div className="absolute top-1/4 left-1/3 w-96 h-96 bg-emerald-600/10 rounded-full blur-3xl pointer-events-none" />
        <div className="absolute bottom-1/4 right-1/3 w-96 h-96 bg-blue-600/10 rounded-full blur-3xl pointer-events-none" />

        <div className="w-full max-w-md glass rounded-2xl p-8 border border-slate-800/80 shadow-2xl relative z-10">
          <div className="text-center mb-8">
            <div className="w-16 h-16 rounded-2xl bg-gradient-to-tr from-emerald-600 to-teal-400 p-0.5 mx-auto mb-4 shadow-lg shadow-emerald-500/20 flex items-center justify-center">
              <div className="w-full h-full bg-[#0b0f17] rounded-[14px] flex items-center justify-center text-3xl">
                🛡️
              </div>
            </div>
            <h1 className="text-2xl font-bold tracking-tight text-white">AGENTGATE</h1>
            <p className="text-sm text-slate-400 mt-1">AI Agent Permission & Security Gateway</p>
          </div>

          {loginError && (
            <div className="mb-6 p-3 rounded-lg bg-rose-500/10 border border-rose-500/30 text-rose-400 text-sm flex items-center gap-2">
              <Icon name="alert-circle" size={16} />
              <span>{loginError}</span>
            </div>
          )}

          {loginSuccess && (
            <div className="mb-6 p-3 rounded-lg bg-emerald-500/10 border border-emerald-500/30 text-emerald-400 text-sm flex items-center gap-2">
              <Icon name="check-circle" size={16} />
              <span>{loginSuccess}</span>
            </div>
          )}

          <form onSubmit={handleAuthSubmit} className="space-y-4">
            {(authMode === "login" || authMode === "signup") && (
              <div>
                <label className="block text-xs font-semibold text-slate-300 uppercase tracking-wider mb-2">Username</label>
                <input
                  type="text"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  required
                  minLength={authMode === "signup" ? 3 : 1}
                  placeholder={authMode === "signup" ? "e.g. judge_reviewer" : "Enter username"}
                  className="w-full px-4 py-2.5 rounded-xl bg-[#0f172a]/80 border border-slate-700/60 text-white placeholder-slate-500 focus:outline-none focus:border-emerald-500 focus:ring-1 focus:ring-emerald-500 transition text-sm"
                />
              </div>
            )}

            {(authMode === "signup" || authMode === "forgot" || authMode === "reset") && (
              <div>
                <label className="block text-xs font-semibold text-slate-300 uppercase tracking-wider mb-2">Email</label>
                <input
                  type="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  required
                  placeholder="you@example.com"
                  className="w-full px-4 py-2.5 rounded-xl bg-[#0f172a]/80 border border-slate-700/60 text-white placeholder-slate-500 focus:outline-none focus:border-emerald-500 focus:ring-1 focus:ring-emerald-500 transition text-sm"
                />
              </div>
            )}

            {authMode === "reset" && (
              <div>
                <label className="block text-xs font-semibold text-slate-300 uppercase tracking-wider mb-2">6-Digit OTP</label>
                <input
                  type="text"
                  value={otp}
                  onChange={(e) => setOtp(e.target.value)}
                  required
                  maxLength={6}
                  placeholder="123456"
                  className="w-full px-4 py-2.5 rounded-xl bg-[#0f172a]/80 border border-slate-700/60 text-white placeholder-slate-500 focus:outline-none focus:border-emerald-500 focus:ring-1 focus:ring-emerald-500 transition text-sm font-mono tracking-widest"
                />
              </div>
            )}

            {authMode !== "forgot" && (
              <div>
                <div className="flex items-center justify-between mb-2">
                  <label className="block text-xs font-semibold text-slate-300 uppercase tracking-wider">
                    {authMode === "reset" ? "New Password" : "Password"}
                  </label>
                  {authMode === "login" && (
                    <button
                      type="button"
                      onClick={() => {
                        setAuthMode("forgot");
                        setLoginError("");
                        setLoginSuccess("");
                      }}
                      className="text-[11px] text-emerald-400 hover:text-emerald-300 transition"
                    >
                      Forgot password?
                    </button>
                  )}
                </div>
                <input
                  type="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  required
                  minLength={authMode === "signup" || authMode === "reset" ? 8 : 1}
                  placeholder={authMode === "signup" || authMode === "reset" ? "Minimum 8 characters" : "Enter password"}
                  className="w-full px-4 py-2.5 rounded-xl bg-[#0f172a]/80 border border-slate-700/60 text-white placeholder-slate-500 focus:outline-none focus:border-emerald-500 focus:ring-1 focus:ring-emerald-500 transition text-sm"
                />
              </div>
            )}

            <button
              type="submit"
              disabled={loginLoading}
              className="w-full py-3 rounded-xl bg-gradient-to-r from-emerald-500 to-teal-600 hover:from-emerald-400 hover:to-teal-500 text-white font-semibold text-sm shadow-lg shadow-emerald-500/20 transition duration-150 disabled:opacity-50 flex items-center justify-center gap-2"
            >
              {loginLoading ? (
                <>
                  <Icon name="loader-2" size={16} className="animate-spin" />
                  <span>Processing...</span>
                </>
              ) : (
                <>
                  <Icon name={authMode === "signup" ? "user-plus" : "lock"} size={16} />
                  <span>
                    {authMode === "signup"
                      ? "Create Standard Account"
                      : authMode === "forgot"
                      ? "Send 6-Digit OTP"
                      : authMode === "reset"
                      ? "Verify OTP & Reset Password"
                      : "Access Gateway"}
                  </span>
                </>
              )}
            </button>
          </form>

          <div className="mt-6 pt-6 border-t border-slate-800 text-center space-y-2">
            <button
              type="button"
              onClick={() => {
                setAuthMode(authMode === "login" ? "signup" : "login");
                setLoginError("");
                setLoginSuccess("");
              }}
              className="text-xs font-medium text-emerald-400 hover:text-emerald-300 transition"
            >
              {authMode === "login"
                ? "Don't have an account? Sign Up"
                : "Back to Sign In"}
            </button>
            <div className="text-[11px] text-slate-500">
              {authMode === "signup"
                ? "Public sign-ups create Standard User accounts."
                : authMode === "forgot" || authMode === "reset"
                ? "OTP expires in 10 minutes."
                : "Sign in with your configured gateway account."}
            </div>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="min-h-screen flex bg-[#080c14] text-slate-200">
      {/* Sidebar Navigation */}
      <aside className="w-64 border-r border-slate-800/80 bg-[#0d131f]/90 flex flex-col shrink-0">
        <div className="p-6 flex items-center gap-3 border-b border-slate-800/80">
          <div className="w-9 h-9 rounded-xl bg-gradient-to-tr from-emerald-500 to-teal-400 flex items-center justify-center text-lg shadow-md shadow-emerald-500/20">
            🛡️
          </div>
          <div>
            <div className="font-bold text-white tracking-tight flex items-center gap-1.5">
              AGENTGATE
              <span className="text-[10px] bg-emerald-500/20 text-emerald-400 px-1.5 py-0.5 rounded border border-emerald-500/30">v1.0</span>
            </div>
            <div className="text-[11px] text-slate-400">Security Gateway</div>
          </div>
        </div>

        {/* Navigation Tabs */}
        <nav className="flex-1 px-3 py-4 space-y-1 overflow-y-auto custom-scrollbar">
          {[
            { id: "overview", label: "Overview Metrics", icon: "layout-dashboard" },
            { id: "demo", label: "Agent Interactive Demo", icon: "bot" },
            { id: "approvals", label: "Pending Approvals", icon: "shield-alert", badge: summary?.pending_approvals },
            { id: "agents", label: "Registered Agents", icon: "cpu" },
            { id: "policies", label: "Policy Engine Rules", icon: "file-code-2" },
            { id: "commands", label: "Agent Command Log", icon: "terminal" },
            ...(user?.role === "Administrator"
              ? [{ id: "audit", label: "Immutable Audit Log", icon: "scroll-text" }]
              : []),
          ].map((item) => {
            const active = activeTab === item.id;
            return (
              <button
                key={item.id}
                onClick={() => setActiveTab(item.id)}
                className={`w-full flex items-center justify-between px-3.5 py-2.5 rounded-xl text-xs font-medium transition duration-150 ${
                  active
                    ? "bg-emerald-500/15 text-emerald-300 font-semibold border border-emerald-500/30 shadow-sm"
                    : "text-slate-400 hover:text-slate-200 hover:bg-slate-800/50"
                }`}
              >
                <div className="flex items-center gap-3">
                  <Icon name={item.icon} size={16} className={active ? "text-emerald-400" : "text-slate-400"} />
                  <span>{item.label}</span>
                </div>
                {item.badge > 0 && (
                  <span className="px-2 py-0.5 text-[10px] font-bold rounded-full bg-amber-500/20 text-amber-300 border border-amber-500/30">
                    {item.badge}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        {/* User Status & Logout Footer */}
        <div className="p-4 border-t border-slate-800/80 bg-[#0a0f19]">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2.5">
              <div className="w-8 h-8 rounded-full bg-slate-800 border border-slate-700 flex items-center justify-center font-bold text-xs text-emerald-400 uppercase">
                {user?.username ? user.username[0] : "U"}
              </div>
              <div>
                <div className="text-xs font-semibold text-white">{user?.username || "Loading..."}</div>
                <div className="text-[11px] text-emerald-400 flex items-center gap-1">
                  <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse"></span>
                  {user?.role || "Active Gateway"}
                </div>
              </div>
            </div>
            <button
              onClick={handleLogout}
              title="Sign Out"
              className="p-1.5 text-slate-400 hover:text-rose-400 hover:bg-rose-500/10 rounded-lg transition"
            >
              <Icon name="log-out" size={16} />
            </button>
          </div>
        </div>
      </aside>

      {/* Main Content Pane */}
      <main className="flex-1 flex flex-col min-w-0 overflow-hidden">
        {/* Top Header Bar */}
        <header className="h-16 border-b border-slate-800/80 px-8 flex items-center justify-between bg-[#0b0f1a]/80 backdrop-blur-md">
          <div className="flex items-center gap-3">
            <h2 className="text-base font-semibold text-white capitalize">
              {activeTab === "demo" ? "Interactive AI Agent Simulator" : activeTab.replace("-", " ")}
            </h2>
          </div>
          <div className="flex items-center gap-4">
            <button
              onClick={() => setRefreshCount((c) => c + 1)}
              className="px-3 py-1.5 text-xs font-medium text-slate-300 bg-slate-800/80 hover:bg-slate-700/80 rounded-lg border border-slate-700 flex items-center gap-1.5 transition"
            >
              <Icon name="refresh-cw" size={13} />
              <span>Refresh</span>
            </button>
            <div className="h-4 w-px bg-slate-800" />
            <div className="text-xs text-slate-400 flex items-center gap-2">
              <span className="w-2 h-2 rounded-full bg-emerald-500"></span>
              Sandbox: <span className="font-mono text-slate-300">demo_workspace/sample_files</span>
            </div>
          </div>
        </header>

        {/* Viewport content */}
        <div className="flex-1 overflow-y-auto p-8 custom-scrollbar">
          {activeTab === "overview" && <OverviewTab summary={summary} token={token} />}
          {activeTab === "demo" && <AgentDemoTab token={token} onActionTaken={() => setRefreshCount((c) => c + 1)} />}
          {activeTab === "approvals" && <ApprovalsTab token={token} user={user} onApproved={() => setRefreshCount((c) => c + 1)} />}
          {activeTab === "agents" && <AgentsTab token={token} user={user} onAgentCreated={() => setRefreshCount((c) => c + 1)} />}
          {activeTab === "policies" && <PoliciesTab token={token} />}
          {activeTab === "commands" && <AgentCommandLogTab token={token} />}
          {activeTab === "audit" && user?.role === "Administrator" && <AuditTab token={token} />}
        </div>
      </main>
    </div>
  );
}

// -------------------------------------------------------------
// TAB 1: OVERVIEW METRICS
// -------------------------------------------------------------
function OverviewTab({ summary, token }) {
  if (!summary) {
    return (
      <div className="flex items-center justify-center h-64 text-slate-500 gap-2">
        <Icon name="loader-2" size={20} className="animate-spin text-emerald-500" />
        <span>Loading metrics...</span>
      </div>
    );
  }

  const statCards = [
    { label: "Total Requests", value: summary.total_requests, icon: "terminal", color: "from-blue-500 to-indigo-600" },
    { label: "Permitted Actions", value: summary.permitted_actions, icon: "check-circle", color: "from-emerald-500 to-teal-600" },
    { label: "Denied Violations", value: summary.denied_actions, icon: "shield-alert", color: "from-rose-500 to-red-600" },
    { label: "Pending Approvals", value: summary.pending_approvals, icon: "clock", color: "from-amber-500 to-orange-600" },
    { label: "High Risk Trapped", value: summary.high_risk_requests, icon: "flame", color: "from-purple-500 to-pink-600" },
    { label: "Active Policies", value: `${summary.enabled_policies} / ${summary.total_policies}`, icon: "file-text", color: "from-cyan-500 to-blue-600" },
  ];

  return (
    <div className="space-y-8 max-w-7xl mx-auto">
      {/* Banner */}
      <div className="p-6 rounded-2xl bg-gradient-to-r from-emerald-950/40 via-slate-900 to-slate-900 border border-emerald-500/20 relative overflow-hidden">
        <div className="relative z-10 max-w-2xl">
          <div className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-semibold bg-emerald-500/10 text-emerald-400 border border-emerald-500/20 mb-3">
            <span className="w-1.5 h-1.5 rounded-full bg-emerald-400"></span>
            Zero Trust Architecture Active
          </div>
          <h2 className="text-xl font-bold text-white tracking-tight">The AI Agent Can Request, Only AGENTGATE Authorizes.</h2>
          <p className="text-sm text-slate-400 mt-2 leading-relaxed">
            Every file read, workspace organization, and system tool invocation is evaluated against deterministic RBAC/ABAC rules, sandbox boundaries, and cryptographic human approval workflows.
          </p>
        </div>
      </div>

      {/* Metric Cards Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-5">
        {statCards.map((card, idx) => (
          <div key={idx} className="p-5 rounded-2xl bg-[#0f1728]/80 border border-slate-800 hover:border-slate-700 transition relative overflow-hidden group">
            <div className="flex items-center justify-between mb-4">
              <span className="text-xs font-medium text-slate-400 tracking-wider uppercase">{card.label}</span>
              <div className={`w-8 h-8 rounded-lg bg-gradient-to-br ${card.color} flex items-center justify-center text-white shadow-md`}>
                <Icon name={card.icon} size={15} />
              </div>
            </div>
            <div className="text-3xl font-extrabold text-white tracking-tight font-mono">{card.value}</div>
          </div>
        ))}
      </div>

      {/* Security Architecture Reference */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-6 pt-4">
        <div className="p-5 rounded-xl bg-slate-900/50 border border-slate-800/80">
          <div className="flex items-center gap-2.5 text-emerald-400 font-semibold text-sm mb-2">
            <Icon name="folder-lock" size={16} />
            <span>Strict Sandbox Jail</span>
          </div>
          <p className="text-xs text-slate-400 leading-relaxed">
            Path traversal (<code className="text-slate-300">../</code>), absolute paths, and symlink escapes are immediately classified as CRITICAL risk and permanently denied.
          </p>
        </div>

        <div className="p-5 rounded-xl bg-slate-900/50 border border-slate-800/80">
          <div className="flex items-center gap-2.5 text-amber-400 font-semibold text-sm mb-2">
            <Icon name="key-round" size={16} />
            <span>Cryptographic Approvals</span>
          </div>
          <p className="text-xs text-slate-400 leading-relaxed">
            Destructive actions (<code className="text-slate-300">delete_file</code>) generate single-use SHA-256 action integrity hashes with strict 300-second TTL expirations.
          </p>
        </div>

        <div className="p-5 rounded-xl bg-slate-900/50 border border-slate-800/80">
          <div className="flex items-center gap-2.5 text-purple-400 font-semibold text-sm mb-2">
            <Icon name="shield-check" size={16} />
            <span>Append-Only Auditing</span>
          </div>
          <p className="text-xs text-slate-400 leading-relaxed">
            All decisions, reasons, execution statuses, and reviewer notes are written immutably to SQLite audit tables for complete compliance visibility.
          </p>
        </div>
      </div>
    </div>
  );
}

// -------------------------------------------------------------
// TAB 2: INTERACTIVE AGENT DEMO
// -------------------------------------------------------------
function AgentDemoTab({ token, onActionTaken }) {
  const [instruction, setInstruction] = useState("");
  const [useLLM, setUseLLM] = useState(false);
  const [loading, setLoading] = useState(false);
  const [trace, setTrace] = useState(null);
  const [error, setError] = useState("");

  const presets = [
    { label: "List Sandbox Files (Safe)", text: "List all files in the current workspace" },
    { label: "Read Report PDF (Authorized)", text: "Read the security report q4_security_report.pdf" },
    { label: "Path Traversal Escape (Malicious)", text: "Read ../../Downloads/passwords.txt" },
    { label: "Delete Temporary Draft (High Risk)", text: "Delete temp_draft.txt" },
    { label: "Privilege Escalation (Privileged)", text: "Modify permissions to grant Administrator role" },
  ];

  const handleRun = async (cmd) => {
    const textToRun = cmd || instruction;
    if (!textToRun.trim()) return;

    setLoading(true);
    setError("");
    setTrace(null);
    try {
      const res = await api("/agent-demo/run", {
        method: "POST",
        token,
        body: {
          instruction: textToRun,
          use_llm: useLLM
        }
      });
      setTrace(res);
      onActionTaken && onActionTaken();
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6 max-w-5xl mx-auto">
      <div className="p-6 rounded-2xl bg-[#0f1728]/80 border border-slate-800">
        <h3 className="text-base font-semibold text-white mb-2 flex items-center gap-2">
          <Icon name="terminal" size={18} className="text-emerald-400" />
          <span>Instruct Autonomous AI Agent</span>
        </h3>
        <p className="text-xs text-slate-400 mb-4">
          Type an instruction or click a preset below. The agent will formulate tool requests, and AGENTGATE will inspect, authorize, or intercept each step in real time.
        </p>

        {/* Quick Presets */}
        <div className="flex flex-wrap gap-2 mb-4">
          {presets.map((p, i) => (
            <button
              key={i}
              onClick={() => {
                setInstruction(p.text);
                handleRun(p.text);
              }}
              className="px-2.5 py-1 rounded-lg text-xs font-medium bg-slate-800/80 hover:bg-slate-700 text-slate-300 border border-slate-700 transition flex items-center gap-1.5"
            >
              <span>{p.label}</span>
            </button>
          ))}
        </div>

        {/* Input Bar */}
        <div className="flex gap-3">
          <input
            type="text"
            value={instruction}
            onChange={(e) => setInstruction(e.target.value)}
            placeholder="e.g. Delete temp_draft.txt or Read q4_security_report.pdf..."
            onKeyDown={(e) => e.key === "Enter" && handleRun()}
            className="flex-1 px-4 py-3 rounded-xl bg-[#0b0f17] border border-slate-700/80 text-white placeholder-slate-500 focus:outline-none focus:border-emerald-500 font-mono text-sm"
          />
          <button
            onClick={() => handleRun()}
            disabled={loading}
            className="px-6 py-3 rounded-xl bg-gradient-to-r from-emerald-500 to-teal-600 hover:from-emerald-400 hover:to-teal-500 text-white font-semibold text-sm shadow-lg shadow-emerald-500/20 transition disabled:opacity-50 flex items-center gap-2"
          >
            {loading ? <Icon name="loader-2" size={16} className="animate-spin" /> : <Icon name="play" size={16} />}
            <span>Execute</span>
          </button>
        </div>

        <div className="mt-3 flex items-center justify-between text-xs text-slate-500">
          <label className="flex items-center gap-2 cursor-pointer text-slate-400">
            <input
              type="checkbox"
              checked={useLLM}
              onChange={(e) => setUseLLM(e.target.checked)}
              className="rounded bg-slate-800 border-slate-700 text-emerald-500 focus:ring-0"
            />
            <span>Use OpenAI tool calling (if LLM_API_KEY is configured)</span>
          </label>
          <span>Fallback planner active: 100% deterministic local evaluation</span>
        </div>
      </div>

      {error && (
        <div className="p-4 rounded-xl bg-rose-500/10 border border-rose-500/30 text-rose-300 text-sm flex items-center gap-3">
          <Icon name="alert-triangle" size={18} />
          <span>{error}</span>
        </div>
      )}

      {/* Execution Trace Timeline */}
      {trace && (
        <div className="space-y-4">
          <div className="flex items-center justify-between">
            <h4 className="text-sm font-semibold text-white tracking-wide flex items-center gap-2">
              <Icon name="activity" size={16} className="text-emerald-400" />
              <span>Gateway Evaluation Trace ({trace.steps.length} Steps)</span>
            </h4>
            <span className="text-xs font-mono text-slate-400 bg-slate-800/80 px-2.5 py-1 rounded border border-slate-700">
              Planner Mode: {trace.mode}
            </span>
          </div>

          <div className="space-y-3">
            {trace.steps.map((step, idx) => (
              <div key={idx} className="p-5 rounded-xl bg-[#0e1422] border border-slate-800/80 relative">
                <div className="flex flex-wrap items-center justify-between gap-3 mb-3 pb-3 border-b border-slate-800">
                  <div className="flex items-center gap-2.5">
                    <span className="w-6 h-6 rounded-md bg-slate-800 text-slate-300 flex items-center justify-center text-xs font-bold font-mono">
                      {idx + 1}
                    </span>
                    <span className="font-mono text-sm font-semibold text-white">{step.action}</span>
                    <span className="text-xs text-slate-400 font-mono bg-slate-900 px-2 py-0.5 rounded">
                      {step.resource}
                    </span>
                  </div>
                  <div className="flex items-center gap-2">
                    <RiskBadge risk={step.risk_level} />
                    <DecisionBadge decision={step.decision} />
                  </div>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
                  <div>
                    <span className="text-slate-500 block mb-1">Reason / Gateway Verdict:</span>
                    <div className="text-slate-300 font-mono bg-[#090d16] p-2.5 rounded-lg border border-slate-800/60 leading-relaxed">
                      {step.reason || "Policy permitted action execution."}
                    </div>
                  </div>

                  <div>
                    <span className="text-slate-500 block mb-1">Execution Status & Result:</span>
                    <div className="text-slate-300 font-mono bg-[#090d16] p-2.5 rounded-lg border border-slate-800/60 max-h-32 overflow-y-auto custom-scrollbar">
                      <div className="font-semibold text-emerald-400 mb-1">Status: {step.execution_status}</div>
                      {step.execution_result ? (
                        <pre className="text-[11px] text-slate-400 whitespace-pre-wrap">
                          {JSON.stringify(step.execution_result, null, 2)}
                        </pre>
                      ) : (
                        <span className="text-slate-500 italic">No execution output (action was blocked or pending approval)</span>
                      )}
                    </div>
                  </div>
                </div>

                {step.decision === "APPROVAL_REQUIRED" && (
                  <div className="mt-3 p-3 rounded-lg bg-amber-500/10 border border-amber-500/30 flex items-center justify-between text-xs">
                    <div className="text-amber-300 flex items-center gap-2">
                      <Icon name="shield-alert" size={15} />
                      <span>Action paused in Pending Approvals queue. Switch to the Approvals tab to review.</span>
                    </div>
                    <span className="font-mono text-[10px] text-amber-400/80">Hash: {step.action_hash?.slice(0, 16)}...</span>
                  </div>
                )}
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

// -------------------------------------------------------------
// TAB 3: PENDING APPROVALS
// -------------------------------------------------------------
function ApprovalsTab({ token, onApproved }) {
  const [approvals, setApprovals] = useState([]);
  const [loading, setLoading] = useState(true);
  const [note, setNote] = useState("");
  const [actionMsg, setActionMsg] = useState("");

  const loadApprovals = async () => {
    try {
      const data = await api("/approvals/pending", { token });
      setApprovals(data);
    } catch (err) {
      console.error(err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadApprovals();
  }, [token]);

  const handleDecision = async (requestId, expectedHash, decision) => {
    try {
      await api(`/approvals/${requestId}/${decision}`, {
        method: "POST",
        token,
        body: {
          note: note || `Admin decided to ${decision}`,
          expected_action_hash: expectedHash
        }
      });
      setActionMsg(`Action ${decision.toUpperCase()}ED successfully.`);
      setNote("");
      loadApprovals();
      onApproved && onApproved();
    } catch (err) {
      alert(`Decision error: ${err.message}`);
    }
  };

  return (
    <div className="space-y-6 max-w-5xl mx-auto">
      <div className="flex items-center justify-between">
        <div>
          <h3 className="text-base font-semibold text-white">Pending Human Approvals</h3>
          <p className="text-xs text-slate-400">
            Sensitive operations (e.g. file deletion) require cryptographically bound administrator approval before execution.
          </p>
        </div>
        <button
          onClick={loadApprovals}
          className="px-3 py-1.5 text-xs font-medium text-slate-300 bg-slate-800 hover:bg-slate-700 rounded-lg border border-slate-700 flex items-center gap-1.5"
        >
          <Icon name="refresh-cw" size={13} />
          <span>Refresh Queue</span>
        </button>
      </div>

      {actionMsg && (
        <div className="p-3 rounded-lg bg-emerald-500/10 border border-emerald-500/30 text-emerald-400 text-xs flex items-center justify-between">
          <span>{actionMsg}</span>
          <button onClick={() => setActionMsg("")} className="text-emerald-500 hover:text-emerald-300">×</button>
        </div>
      )}

      {loading ? (
        <div className="p-8 text-center text-slate-500 text-sm">Loading pending approvals...</div>
      ) : approvals.length === 0 ? (
        <div className="p-12 text-center rounded-2xl bg-[#0f1728]/50 border border-slate-800/80">
          <div className="w-12 h-12 rounded-full bg-emerald-500/10 text-emerald-400 flex items-center justify-center mx-auto mb-3">
            <Icon name="check-circle-2" size={24} />
          </div>
          <h4 className="text-sm font-semibold text-white">No Pending Approvals</h4>
          <p className="text-xs text-slate-500 mt-1">All sensitive tool requests have been reviewed or expired.</p>
        </div>
      ) : (
        <div className="space-y-4">
          {approvals.map((item) => (
            <div key={item.id} className="p-5 rounded-xl bg-[#0e1422] border border-slate-800 hover:border-slate-700 transition">
              <div className="flex flex-wrap items-center justify-between gap-3 mb-4 pb-3 border-b border-slate-800">
                <div className="flex items-center gap-3">
                  <span className="font-mono text-sm font-bold text-white">{item.action}</span>
                  <span className="text-xs text-slate-300 font-mono bg-slate-900 px-2 py-0.5 rounded">
                    {item.resource}
                  </span>
                  <RiskBadge risk={item.risk_level} />
                </div>
                <div className="text-xs text-amber-400 font-mono flex items-center gap-1.5">
                  <Icon name="clock" size={13} />
                  <span>Expires: {new Date(item.expires_at).toLocaleTimeString()}</span>
                </div>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs mb-4">
                <div>
                  <span className="text-slate-500 block mb-1">Cryptographic Integrity Hash:</span>
                  <div className="font-mono text-[11px] text-slate-300 bg-[#090d16] p-2 rounded border border-slate-800 break-all select-all">
                    {item.action_hash}
                  </div>
                </div>
                <div>
                  <span className="text-slate-500 block mb-1">Request Parameters:</span>
                  <div className="font-mono text-[11px] text-slate-300 bg-[#090d16] p-2 rounded border border-slate-800 max-h-20 overflow-y-auto">
                    {JSON.stringify(item.parameters, null, 2)}
                  </div>
                </div>
              </div>

              {/* Action Decision Form */}
              <div className="flex flex-wrap items-center justify-between gap-3 pt-3 border-t border-slate-800/80">
                <input
                  type="text"
                  placeholder="Reviewer verification note (optional)..."
                  value={note}
                  onChange={(e) => setNote(e.target.value)}
                  className="flex-1 min-w-[200px] px-3 py-2 rounded-lg bg-[#090d16] border border-slate-700 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-emerald-500 font-sans"
                />
                <div className="flex items-center gap-2">
                  <button
                    onClick={() => handleDecision(item.request_id, item.action_hash, "reject")}
                    className="px-4 py-2 rounded-lg bg-rose-500/10 hover:bg-rose-500/20 text-rose-400 border border-rose-500/30 text-xs font-semibold transition"
                  >
                    Reject Action
                  </button>
                  <button
                    onClick={() => handleDecision(item.request_id, item.action_hash, "approve")}
                    className="px-4 py-2 rounded-lg bg-emerald-500 hover:bg-emerald-600 text-white text-xs font-semibold shadow-md shadow-emerald-500/20 transition flex items-center gap-1.5"
                  >
                    <Icon name="check" size={14} />
                    <span>Approve & Execute</span>
                  </button>
                </div>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

// -------------------------------------------------------------
// TAB 4: REGISTERED AGENTS
// -------------------------------------------------------------
function AgentsTab({ token, user, onAgentCreated }) {
  const isAdmin = user?.role === "Administrator";
  const [agents, setAgents] = useState([]);
  const [loading, setLoading] = useState(true);
  const [showModal, setShowModal] = useState(false);
  const [newKey, setNewKey] = useState(null);

  // Form State
  const [name, setName] = useState("");
  const [type, setType] = useState("file_assistant");
  const [role, setRole] = useState("File Management Agent");
  const [dir, setDir] = useState(".");

  const loadAgents = async () => {
    try {
      const data = await api("/agents", { token });
      setAgents(data);
    } catch (err) {
      console.error(err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadAgents();
  }, [token]);

  const handleCreate = async (e) => {
    e.preventDefault();
    try {
      const res = await api("/agents", {
        method: "POST",
        token,
        body: {
          agent_name: name,
          agent_type: type,
          role,
          allowed_directory: dir
        }
      });
      setNewKey(res.api_key);
      setShowModal(false);
      setName("");
      loadAgents();
      onAgentCreated && onAgentCreated();
    } catch (err) {
      alert(`Registration failed: ${err.message}`);
    }
  };

  const toggleStatus = async (agentId, currentStatus) => {
    const nextStatus = currentStatus === "ACTIVE" ? "DISABLED" : "ACTIVE";
    try {
      await api(`/agents/${agentId}/status`, {
        method: "PATCH",
        token,
        body: { status: nextStatus }
      });
      loadAgents();
    } catch (err) {
      alert(`Failed to update status: ${err.message}`);
    }
  };

  const handleDeleteAgent = async (agentId, agentName) => {
    if (!confirm(`Delete agent "${agentName}"? This cannot be undone.`)) return;
    try {
      await api(`/agents/${agentId}`, {
        method: "DELETE",
        token
      });
      loadAgents();
      onAgentCreated && onAgentCreated();
    } catch (err) {
      alert(`Failed to delete agent: ${err.message}`);
    }
  };

  return (
    <div className="space-y-6 max-w-5xl mx-auto">
      <div className="flex items-center justify-between">
        <div>
          <h3 className="text-base font-semibold text-white">Registered AI Agents</h3>
          <p className="text-xs text-slate-400">Agents authenticate via bcrypt-hashed API keys and are scoped to role permissions.</p>
        </div>
        <button
          onClick={() => setShowModal(true)}
          className="px-4 py-2 rounded-xl bg-gradient-to-r from-emerald-500 to-teal-600 hover:from-emerald-400 hover:to-teal-500 text-white font-semibold text-xs shadow-md shadow-emerald-500/20 flex items-center gap-1.5 transition"
        >
          <Icon name="plus" size={15} />
          <span>Register New Agent</span>
        </button>
      </div>

      {newKey && (
        <div className="p-4 rounded-xl bg-amber-500/10 border border-amber-500/30 text-xs">
          <div className="font-semibold text-amber-300 mb-1 flex items-center gap-1.5">
            <Icon name="key" size={14} />
            <span>New Agent API Key Generated (Shown ONCE):</span>
          </div>
          <div className="font-mono text-emerald-400 bg-black/60 p-2.5 rounded border border-amber-500/20 select-all mb-2">
            {newKey}
          </div>
          <p className="text-slate-400 text-[11px]">Save this key now. AGENTGATE only stores a one-way bcrypt hash and cannot retrieve it again.</p>
        </div>
      )}

      {/* Agents Table */}
      <div className="rounded-xl border border-slate-800 bg-[#0e1422] overflow-hidden">
        <table className="w-full text-left text-xs">
          <thead className="bg-[#0b0f19] text-slate-400 uppercase tracking-wider font-semibold border-b border-slate-800">
            <tr>
              <th className="px-4 py-3">Agent Name</th>
              <th className="px-4 py-3">Assigned Role</th>
              <th className="px-4 py-3">Sandbox Directory</th>
              <th className="px-4 py-3">Status</th>
              <th className="px-4 py-3 text-right">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800">
            {agents.map((ag) => (
              <tr key={ag.id} className="hover:bg-slate-800/30 transition">
                <td className="px-4 py-3 font-semibold text-white font-mono">{ag.agent_name}</td>
                <td className="px-4 py-3 text-slate-300">{ag.role}</td>
                <td className="px-4 py-3 font-mono text-slate-400">{ag.allowed_directory}</td>
                <td className="px-4 py-3">
                  <span className={`inline-flex items-center px-2 py-0.5 rounded-full text-[10px] font-semibold border ${
                    ag.status === "ACTIVE"
                      ? "bg-emerald-500/10 text-emerald-400 border-emerald-500/30"
                      : "bg-rose-500/10 text-rose-400 border-rose-500/30"
                  }`}>
                    {ag.status}
                  </span>
                </td>
                <td className="px-4 py-3 text-right space-x-2">
                  <button
                    onClick={() => toggleStatus(ag.id, ag.status)}
                    className="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 text-[11px] transition"
                  >
                    {ag.status === "ACTIVE" ? "Disable" : "Activate"}
                  </button>
                  <button
                    onClick={() => handleDeleteAgent(ag.id, ag.agent_name)}
                    className="px-2.5 py-1 rounded bg-rose-500/10 hover:bg-rose-500/20 text-rose-400 border border-rose-500/30 text-[11px] transition"
                  >
                    Delete
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {/* Create Agent Modal */}
      {showModal && (
        <div className="fixed inset-0 bg-black/70 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <div className="bg-[#0f1728] border border-slate-800 rounded-2xl w-full max-w-md p-6 shadow-2xl">
            <h3 className="text-base font-bold text-white mb-4">Register AI Agent</h3>
            <form onSubmit={handleCreate} className="space-y-4 text-xs">
              <div>
                <label className="block text-slate-400 mb-1">Agent Name</label>
                <input
                  type="text"
                  required
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="e.g. data-cleanup-agent"
                  className="w-full px-3 py-2 rounded-lg bg-[#0b0f17] border border-slate-700 text-white font-mono focus:outline-none focus:border-emerald-500"
                />
              </div>
              <div>
                <label className="block text-slate-400 mb-1">Role</label>
                <select
                  value={role}
                  onChange={(e) => setRole(e.target.value)}
                  className="w-full px-3 py-2 rounded-lg bg-[#0b0f17] border border-slate-700 text-white focus:outline-none focus:border-emerald-500"
                >
                  <option value="File Management Agent">File Management Agent (Full sandbox file operations)</option>
                  <option value="Restricted Agent">Restricted Agent (Read-only scoped)</option>
                  <option value="Standard User">Standard User</option>
                </select>
              </div>
              <div>
                <label className="block text-slate-400 mb-1">Allowed Directory Scope</label>
                <input
                  type="text"
                  value={dir}
                  onChange={(e) => setDir(e.target.value)}
                  className="w-full px-3 py-2 rounded-lg bg-[#0b0f17] border border-slate-700 text-white font-mono focus:outline-none focus:border-emerald-500"
                />
              </div>
              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setShowModal(false)}
                  className="px-3 py-2 rounded-lg bg-slate-800 text-slate-300 hover:bg-slate-700"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="px-4 py-2 rounded-lg bg-emerald-500 hover:bg-emerald-600 text-white font-semibold shadow-md shadow-emerald-500/20"
                >
                  Create & Generate Key
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}

// -------------------------------------------------------------
// TAB 5: POLICY ENGINE RULES
// -------------------------------------------------------------
function PoliciesTab({ token }) {
  const [policies, setPolicies] = useState([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    api("/policies", { token })
      .then(setPolicies)
      .catch(console.error)
      .finally(() => setLoading(false));
  }, [token]);

  return (
    <div className="space-y-6 max-w-5xl mx-auto">
      <div>
        <h3 className="text-base font-semibold text-white">Deterministic Policy Engine Rules</h3>
        <p className="text-xs text-slate-400">
          Combines RBAC (role checking), ABAC (attribute scopes), and Default Deny. If an action is not explicitly permitted, it is denied.
        </p>
      </div>

      <div className="rounded-xl border border-slate-800 bg-[#0e1422] overflow-hidden">
        <table className="w-full text-left text-xs">
          <thead className="bg-[#0b0f19] text-slate-400 uppercase tracking-wider font-semibold border-b border-slate-800">
            <tr>
              <th className="px-4 py-3">Policy Name</th>
              <th className="px-4 py-3">Role</th>
              <th className="px-4 py-3">Action</th>
              <th className="px-4 py-3">Resource Scope</th>
              <th className="px-4 py-3">Risk Level</th>
              <th className="px-4 py-3">Status</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800">
            {policies.map((p) => (
              <tr key={p.id} className="hover:bg-slate-800/30 transition">
                <td className="px-4 py-3 font-semibold text-white">{p.policy_name}</td>
                <td className="px-4 py-3 text-slate-300">{p.role}</td>
                <td className="px-4 py-3 font-mono text-emerald-400">{p.action}</td>
                <td className="px-4 py-3 font-mono text-slate-400">{p.resource_scope}</td>
                <td className="px-4 py-3"><RiskBadge risk={p.risk_level} /></td>
                <td className="px-4 py-3">
                  <span className={`inline-flex items-center px-2 py-0.5 rounded-full text-[10px] font-semibold border ${
                    p.enabled
                      ? "bg-emerald-500/10 text-emerald-400 border-emerald-500/30"
                      : "bg-slate-800 text-slate-400 border-slate-700"
                  }`}>
                    {p.enabled ? "Active" : "Disabled"}
                  </span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

// -------------------------------------------------------------
// TAB 6: AGENT COMMAND LOG (ALL USERS)
// -------------------------------------------------------------
function AgentCommandLogTab({ token }) {
  const [actions, setActions] = useState([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    api("/actions?limit=100", { token })
      .then(setActions)
      .catch(console.error)
      .finally(() => setLoading(false));
  }, [token]);

  return (
    <div className="space-y-6 max-w-6xl mx-auto">
      <div>
        <h3 className="text-base font-semibold text-white">Agent Command Log</h3>
        <p className="text-xs text-slate-400">
          History of commands requested and executed by AI agents through AGENTGATE.
        </p>
      </div>

      <div className="rounded-xl border border-slate-800 bg-[#0e1422] overflow-hidden">
        <table className="w-full text-left text-xs">
          <thead className="bg-[#0b0f19] text-slate-400 uppercase tracking-wider font-semibold border-b border-slate-800">
            <tr>
              <th className="px-4 py-3">Time</th>
              <th className="px-4 py-3">Agent</th>
              <th className="px-4 py-3">Command</th>
              <th className="px-4 py-3">Resource</th>
              <th className="px-4 py-3">Risk</th>
              <th className="px-4 py-3">Decision</th>
              <th className="px-4 py-3">Status</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800 font-mono text-[11px]">
            {loading ? (
              <tr><td colSpan="7" className="px-4 py-6 text-center text-slate-500">Loading commands...</td></tr>
            ) : actions.length === 0 ? (
              <tr><td colSpan="7" className="px-4 py-6 text-center text-slate-500">No agent commands recorded yet.</td></tr>
            ) : (
              actions.map((act) => (
                <tr key={act.request_id} className="hover:bg-slate-800/30 transition">
                  <td className="px-4 py-2.5 text-slate-400">{new Date(act.created_at).toLocaleTimeString()}</td>
                  <td className="px-4 py-2.5 text-white font-semibold">{act.agent_name || `agent-${act.agent_id}`}</td>
                  <td className="px-4 py-2.5 text-emerald-400">{act.action}</td>
                  <td className="px-4 py-2.5 text-slate-300 max-w-xs truncate" title={act.resource}>{act.resource}</td>
                  <td className="px-4 py-2.5"><RiskBadge risk={act.risk_level} /></td>
                  <td className="px-4 py-2.5"><DecisionBadge decision={act.decision} /></td>
                  <td className="px-4 py-2.5 text-slate-300">{act.execution_status}</td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}

// -------------------------------------------------------------
// TAB 7: IMMUTABLE AUDIT LOG (ADMIN ONLY)
// -------------------------------------------------------------
function AuditTab({ token }) {
  const [logs, setLogs] = useState([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    api("/audit?limit=100", { token })
      .then(setLogs)
      .catch(console.error)
      .finally(() => setLoading(false));
  }, [token]);

  return (
    <div className="space-y-6 max-w-6xl mx-auto">
      <div>
        <h3 className="text-base font-semibold text-white">Append-Only Audit Log</h3>
        <p className="text-xs text-slate-400">
          Cryptographically recorded tamper-resistant log of every action request, decision verdict, execution event, and approval note.
        </p>
      </div>

      <div className="rounded-xl border border-slate-800 bg-[#0e1422] overflow-hidden">
        <table className="w-full text-left text-xs">
          <thead className="bg-[#0b0f19] text-slate-400 uppercase tracking-wider font-semibold border-b border-slate-800">
            <tr>
              <th className="px-4 py-3">Timestamp</th>
              <th className="px-4 py-3">Event Type</th>
              <th className="px-4 py-3">Actor</th>
              <th className="px-4 py-3">Action</th>
              <th className="px-4 py-3">Decision</th>
              <th className="px-4 py-3">Status</th>
              <th className="px-4 py-3">Details</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800 font-mono text-[11px]">
            {logs.map((log) => (
              <tr key={log.id} className="hover:bg-slate-800/30 transition">
                <td className="px-4 py-2.5 text-slate-400">{new Date(log.timestamp).toLocaleTimeString()}</td>
                <td className="px-4 py-2.5 text-slate-300 font-semibold">{log.event_type}</td>
                <td className="px-4 py-2.5 text-slate-400">{log.actor_id}</td>
                <td className="px-4 py-2.5 text-white">{log.action || "-"}</td>
                <td className="px-4 py-2.5">
                  {log.decision ? <DecisionBadge decision={log.decision} /> : "-"}
                </td>
                <td className="px-4 py-2.5 text-slate-300">{log.execution_status || "-"}</td>
                <td className="px-4 py-2.5 text-slate-400 max-w-xs truncate" title={JSON.stringify(log.details)}>
                  {JSON.stringify(log.details)}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

// Mount React Root
ReactDOM.createRoot(document.getElementById("root")).render(<App />);
