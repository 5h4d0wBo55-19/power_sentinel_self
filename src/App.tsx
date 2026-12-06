import React, { useCallback, useEffect, useState } from "react";
import { Globe, LogOut, RefreshCw, Shield } from "lucide-react";
import { AuthGate } from "./components/AuthGate";
import { EventLedger } from "./components/EventLedger";
import { PerformanceCore } from "./components/PerformanceCore";
import { RemediationPanel } from "./components/RemediationPanel";
import { TrafficScanner } from "./components/TrafficScanner";
import type { AuthUser, SentinelStateResponse } from "./types";

type NavSection = "overview" | "performance" | "traffic" | "ledger";

export default function App() {
  const [token, setToken] = useState<string | null>(null);
  const [user, setUser] = useState<AuthUser | null>(null);
  const [section, setSection] = useState<NavSection>("overview");
  const [state, setState] = useState<SentinelStateResponse | null>(null);
  const [urlInput, setUrlInput] = useState("https://example.com");
  const [urlError, setUrlError] = useState<string | null>(null);
  const [probing, setProbing] = useState(false);
  const [busyFault, setBusyFault] = useState<string | null>(null);

  const authHeaders = useCallback(
    (extra: Record<string, string> = {}) => ({
      ...extra,
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
    }),
    [token]
  );

  const fetchState = useCallback(async () => {
    if (!token) return;
    try {
      const res = await fetch("/api/state", { headers: authHeaders() });
      if (res.status === 401) {
        setToken(null);
        setUser(null);
        return;
      }
      if (!res.ok) return;
      const data = (await res.json()) as SentinelStateResponse;
      setState(data);
    } catch {
      // ignore transient poll error
    }
  }, [token, authHeaders]);

  useEffect(() => {
    if (!token) return;
    void fetchState();
    const timer = window.setInterval(() => {
      void fetchState();
    }, 1800);
    return () => window.clearInterval(timer);
  }, [token, fetchState]);

  async function safeJson(res: Response): Promise<Record<string, unknown>> {
    const text = await res.text();
    if (!text) return {};
    try {
      return JSON.parse(text) as Record<string, unknown>;
    } catch {
      return { error: `Unexpected server response (HTTP ${res.status})` };
    }
  }

  async function handleSetTarget(e: React.FormEvent) {
    e.preventDefault();
    setUrlError(null);
    setProbing(true);
    try {
      const res = await fetch("/api/target/set", {
        method: "POST",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({ url: urlInput.trim() }),
      });
      const data = await safeJson(res);
      if (!res.ok) {
        setUrlError(String(data.error || "Unable to monitor target URL."));
        return;
      }
      await fetchState();
    } catch {
      setUrlError("Failed to connect to SENTINEL backend.");
    } finally {
      setProbing(false);
    }
  }

  async function handlePreset(preset: "edgecommerce" | "url", url?: string) {
    setUrlError(null);
    setProbing(true);
    try {
      const body = preset === "edgecommerce" ? { preset: "edgecommerce" } : { url };
      if (url) setUrlInput(url);
      const res = await fetch("/api/target/set", {
        method: "POST",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify(body),
      });
      const data = await safeJson(res);
      if (!res.ok) {
        setUrlError(String(data.error || "Unable to switch target."));
        return;
      }
      await fetchState();
    } catch {
      setUrlError("Failed to connect to SENTINEL backend.");
    } finally {
      setProbing(false);
    }
  }

  async function handleProbeNow() {
    setProbing(true);
    try {
      await fetch("/api/probe", { method: "POST", headers: authHeaders() });
      await fetchState();
    } finally {
      setProbing(false);
    }
  }

  async function handleToggleMode() {
    await fetch("/api/mode", {
      method: "POST",
      headers: authHeaders({ "Content-Type": "application/json" }),
      body: "{}",
    });
    await fetchState();
  }

  async function handleInjectFault(fault: string) {
    setBusyFault(fault);
    try {
      await fetch("/api/fault", {
        method: "POST",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({ fault }),
      });
      await fetchState();
    } finally {
      setBusyFault(null);
    }
  }

  async function handleRecover(id: number) {
    await fetch(`/api/recover/${id}`, {
      method: "POST",
      headers: authHeaders(),
    });
    await fetchState();
  }

  async function handleTrafficScan(payload: { method: string; path: string; source_ip: string; payload: string }) {
    await fetch("/api/traffic/scan", {
      method: "POST",
      headers: authHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify(payload),
    });
    await fetchState();
  }

  function handleSignOut() {
    setToken(null);
    setUser(null);
    setState(null);
  }

  return (
    <div className="relative min-h-screen text-slate-100">
      <div className="sentinel-backdrop" aria-hidden="true" />

      {!token || !user ? (
        <AuthGate
          onAuthenticated={(newToken, authUser) => {
            setToken(newToken);
            setUser(authUser);
          }}
        />
      ) : (
        <div className="relative z-10 flex flex-col min-h-screen">
          {/* 3-Zone Top Bar Contract */}
          <header className="glass-panel border-b border-white/10 sticky top-0 z-30">
            <div className="max-w-7xl mx-auto px-6 py-3.5 flex items-center justify-between gap-8">
              <a
                href="#overview"
                onClick={(e) => {
                  e.preventDefault();
                  setSection("overview");
                }}
                className="font-display text-lg font-extrabold tracking-tight text-white whitespace-nowrap shrink-0"
              >
                SENTINEL
              </a>

              <nav className="hidden md:flex items-center gap-7 text-sm font-medium text-slate-300">
                {(
                  [
                    ["overview", "Overview"],
                    ["performance", "Performance"],
                    ["traffic", "Traffic Scanner"],
                    ["ledger", "Event Ledger"],
                  ] as const
                ).map(([key, label]) => (
                  <button
                    key={key}
                    type="button"
                    onClick={() => setSection(key)}
                    className={`whitespace-nowrap shrink-0 transition-colors cursor-pointer pb-0.5 ${
                      section === key
                        ? "text-cyan-300 border-b-2 border-cyan-400"
                        : "hover:text-white border-b-2 border-transparent"
                    }`}
                  >
                    {label}
                  </button>
                ))}
              </nav>

              <div className="shrink-0">
                <button
                  type="button"
                  onClick={handleSignOut}
                  className="px-4 py-2 rounded-lg bg-white/10 border border-white/15 text-xs font-semibold text-white hover:bg-rose-500/25 hover:border-rose-400/50 transition-colors inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 cursor-pointer"
                >
                  <LogOut className="w-3.5 h-3.5" />
                  <span>Sign Out</span>
                </button>
              </div>
            </div>
          </header>

          {/* Main Operational Workspace */}
          <main className="flex-1 max-w-7xl w-full mx-auto px-6 py-7 space-y-6">
            {/* Target URL Input & Workspace Control Strip */}
            <section className="glass-panel rounded-2xl p-5 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-4 text-xs text-slate-300">
                <div className="flex flex-wrap items-center gap-2">
                  <Shield className="w-4 h-4 text-cyan-400" />
                  <span className="font-medium text-white">{user.name}</span>
                  <span aria-hidden="true">·</span>
                  <span>{user.email}</span>
                  <span aria-hidden="true">·</span>
                  <span className="font-mono text-cyan-300">
                    Active Target: {state?.target_url || "Initializing..."}
                  </span>
                </div>

                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={handleToggleMode}
                    className={`px-3.5 py-1.5 rounded-lg text-xs font-semibold border transition-colors cursor-pointer whitespace-nowrap ${
                      state?.autonomous_mode
                        ? "bg-emerald-500/20 border-emerald-400/50 text-emerald-200"
                        : "bg-amber-500/20 border-amber-400/50 text-amber-200"
                    }`}
                  >
                    Mode: {state?.autonomous_mode ? "Autonomous" : "Supervised"}
                  </button>
                  <button
                    type="button"
                    onClick={handleProbeNow}
                    disabled={probing}
                    className="px-3.5 py-1.5 rounded-lg text-xs font-semibold bg-white/10 border border-white/15 text-white hover:bg-white/20 transition-colors inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap"
                  >
                    <RefreshCw className={`w-3.5 h-3.5 ${probing ? "animate-spin" : ""}`} />
                    <span>Probe Now</span>
                  </button>
                </div>
              </div>

              <form onSubmit={handleSetTarget} className="flex flex-col sm:flex-row gap-3">
                <div className="relative flex-1">
                  <Globe className="w-4 h-4 text-cyan-400 absolute left-3.5 top-1/2 -translate-y-1/2" />
                  <input
                    type="text"
                    value={urlInput}
                    onChange={(e) => setUrlInput(e.target.value)}
                    placeholder="Enter public URL to analyze (e.g. https://example.com)"
                    className="w-full glass-input rounded-xl pl-10 pr-4 py-3 text-sm text-white placeholder:text-slate-400"
                  />
                </div>
                <button
                  type="submit"
                  disabled={probing}
                  className="px-6 py-3 rounded-xl bg-gradient-to-r from-cyan-400 via-sky-400 to-emerald-400 text-slate-950 font-bold text-sm hover:brightness-110 transition-all disabled:opacity-60 cursor-pointer whitespace-nowrap shrink-0"
                >
                  {probing ? "Analyzing..." : "Monitor & Analyze URL"}
                </button>
              </form>

              <div className="flex flex-wrap items-center gap-2 text-xs">
                <span className="text-slate-400 mr-1">Quick Targets:</span>
                <button
                  type="button"
                  onClick={() => void handlePreset("edgecommerce")}
                  className={`px-3 py-1.5 rounded-lg border transition-colors cursor-pointer whitespace-nowrap ${
                    state?.target_mode === "edgecommerce"
                      ? "bg-rose-500/25 border-rose-400/60 text-white font-semibold"
                      : "bg-white/5 border-white/15 text-slate-300 hover:text-white"
                  }`}
                >
                  EdgeCommerce Python Microservice (Fault Demo)
                </button>
                <button
                  type="button"
                  onClick={() => void handlePreset("url", "https://example.com")}
                  className="px-3 py-1.5 rounded-lg bg-white/5 border border-white/15 text-slate-300 hover:text-white transition-colors cursor-pointer whitespace-nowrap"
                >
                  https://example.com
                </button>
                <button
                  type="button"
                  onClick={() => void handlePreset("url", "https://news.ycombinator.com")}
                  className="px-3 py-1.5 rounded-lg bg-white/5 border border-white/15 text-slate-300 hover:text-white transition-colors cursor-pointer whitespace-nowrap"
                >
                  https://news.ycombinator.com
                </button>
              </div>

              {urlError && (
                <div className="p-3 rounded-xl bg-rose-500/15 border border-rose-400/40 text-xs text-rose-200">
                  {urlError}
                </div>
              )}
            </section>

            {/* Mobile section switcher */}
            <div className="flex md:hidden items-center gap-1 p-1 rounded-xl glass-panel">
              {(
                [
                  ["overview", "Overview"],
                  ["performance", "Vitals"],
                  ["traffic", "Scanner"],
                  ["ledger", "Ledger"],
                ] as const
              ).map(([key, label]) => (
                <button
                  key={key}
                  type="button"
                  onClick={() => setSection(key)}
                  className={`flex-1 py-2 rounded-lg text-xs font-semibold ${
                    section === key ? "bg-cyan-400 text-slate-950" : "text-slate-300"
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>

            {/* Active Workspace Panels */}
            {(section === "overview" || section === "performance") && (
              <PerformanceCore
                performance={state?.analysis?.performance}
                timings={state?.analysis?.timings}
                series={
                  state?.series || {
                    timestamps: [],
                    lcp_ms: [],
                    tbt_ms: [],
                    si_ms: [],
                    efficiency_score: [],
                  }
                }
                aiDiagnosis={state?.ai_diagnosis || null}
                aiError={state?.ai_error || null}
                httpStatus={state?.analysis?.http_status}
              />
            )}

            {section === "overview" && (
              <RemediationPanel
                targetMode={state?.target_mode || "edgecommerce"}
                autonomousMode={state?.autonomous_mode ?? true}
                topology={state?.topology || null}
                activeIncident={state?.active_incident || null}
                host={state?.host || null}
                onInjectFault={handleInjectFault}
                onRecover={handleRecover}
                busyFault={busyFault}
              />
            )}

            {(section === "overview" || section === "traffic") && (
              <TrafficScanner
                tls={state?.analysis?.tls}
                securityFindings={state?.analysis?.security_findings || []}
                trafficScans={state?.traffic_scans || []}
                onRunScan={handleTrafficScan}
              />
            )}

            {(section === "overview" || section === "ledger") && (
              <EventLedger
                events={state?.events || []}
                incidents={state?.incidents || []}
                stats={state?.stats || { total_incidents: 0, resolved_incidents: 0, avg_mttr_seconds: 0 }}
              />
            )}
          </main>

          {/* Clean Footer */}
          <footer className="max-w-7xl w-full mx-auto px-6 py-5 border-t border-white/10 flex flex-wrap items-center justify-between gap-4 text-xs text-slate-400">
            <span>SENTINEL Autonomous Operations &amp; Performance Remediation</span>
            <span>Backends: TypeScript Express · Python 3.11 · Compiled C · SQLite · Gemini AI</span>
          </footer>
        </div>
      )}
    </div>
  );
}
