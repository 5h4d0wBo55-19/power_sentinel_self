import React from "react";
import { Activity, Cpu, Play, RotateCcw, ShieldAlert } from "lucide-react";
import type { IncidentRecord, TopologyData } from "../types";

interface RemediationPanelProps {
  targetMode: "edgecommerce" | "external";
  autonomousMode: boolean;
  topology: TopologyData | null;
  activeIncident: IncidentRecord | null;
  host: {
    engine: string;
    cpu_percent: number;
    memory_percent: number;
    memory_used_gb: number;
    memory_total_gb: number;
    load1: number;
  } | null;
  onInjectFault: (fault: string) => void;
  onRecover: (id: number) => void;
  busyFault: string | null;
}

const FAULTS = [
  { id: "db_pool_exhaustion", label: "DB Pool Exhaustion (503)" },
  { id: "auth_service_crash", label: "Auth Worker Crash (502)" },
  { id: "high_latency", label: "Latency Spike (LCP/SI)" },
  { id: "cache_corruption", label: "Cache Corrupt (500)" },
  { id: "memory_leak", label: "Memory Leak (TBT Spike)" },
];

const STEPS = [
  { key: "DETECT", label: "Detect" },
  { key: "INVESTIGATING", label: "AI RCA" },
  { key: "RECOVERING", label: "Recover" },
  { key: "VERIFYING", label: "Verify" },
  { key: "RESOLVED", label: "Verified" },
];

function stepIndex(phase: string | undefined): number {
  if (!phase) return -1;
  if (phase === "DETECTED") return 0;
  if (phase === "INVESTIGATING" || phase === "AWAITING_ACTION" || phase === "ADVISORY") return 1;
  if (phase === "RECOVERING") return 2;
  if (phase === "VERIFYING" || phase === "FAILED") return 3;
  if (phase === "RESOLVED") return 4;
  return 0;
}

export const RemediationPanel: React.FC<RemediationPanelProps> = ({
  targetMode,
  autonomousMode,
  topology,
  activeIncident,
  host,
  onInjectFault,
  onRecover,
  busyFault,
}) => {
  const currentIdx = stepIndex(activeIncident?.phase);
  const nodes = topology?.nodes || [];
  const edges = topology?.edges || [];
  const nodeMap: Record<string, { px: number; py: number; status: string; label: string }> = {};
  nodes.forEach((n) => {
    nodeMap[n.id] = {
      px: (n.x / 100) * 520 + 40,
      py: (n.y / 100) * 165 + 22,
      status: n.status,
      label: n.label,
    };
  });

  return (
    <section className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-stretch">
      {/* Left: Python DAG Topology & Chaos Fault Controls */}
      <div className="lg:col-span-6 glass-panel rounded-2xl p-6 flex flex-col justify-between">
        <div>
          <div className="flex items-center justify-between gap-2 mb-4">
            <div>
              <div className="text-xs text-cyan-300 font-medium">Python DAG Topology &amp; Host Telemetry</div>
              <h3 className="text-lg font-bold text-white mt-0.5">Infrastructure Dependency Graph</h3>
            </div>
            <span className="font-mono text-xs text-slate-300">
              Z-Score: {topology?.zscore ?? 0}
            </span>
          </div>

          <div className="rounded-xl bg-slate-950/60 border border-white/10 p-3">
            <svg viewBox="0 0 600 210" className="w-full h-52">
              <defs>
                <marker id="dag-arrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto">
                  <path d="M 0 1 L 10 5 L 0 9 z" fill="#00E5FF" />
                </marker>
              </defs>
              {edges.map(([src, dst]) => {
                const a = nodeMap[src];
                const b = nodeMap[dst];
                if (!a || !b) return null;
                const broken = b.status === "down" || b.status === "degraded";
                return (
                  <line
                    key={`${src}-${dst}`}
                    x1={a.px}
                    y1={a.py}
                    x2={b.px}
                    y2={b.py}
                    stroke={broken ? "#FF245B" : "rgba(148, 163, 184, 0.35)"}
                    strokeWidth={broken ? 2.2 : 1.4}
                    strokeDasharray={broken ? "6 4" : undefined}
                    markerEnd="url(#dag-arrow)"
                  />
                );
              })}
              {nodes.map((n) => {
                const p = nodeMap[n.id];
                const isDown = n.status === "down";
                const isDeg = n.status === "degraded";
                const stroke = isDown ? "#FF245B" : isDeg ? "#FFB800" : "#00E5FF";
                const fill = isDown ? "rgba(255, 36, 91, 0.25)" : isDeg ? "rgba(255, 184, 0, 0.2)" : "rgba(15, 23, 42, 0.9)";
                return (
                  <g key={n.id} transform={`translate(${p.px - 64}, ${p.py - 21})`}>
                    <rect width="128" height="42" rx="10" fill={fill} stroke={stroke} strokeWidth="1.5" />
                    <text x="14" y="18" fill="#F8FAFC" fontSize="11.5" fontWeight="600">
                      {n.label}
                    </text>
                    <text x="14" y="33" fill={stroke} fontSize="9.5" fontFamily="JetBrains Mono, monospace">
                      {n.status.toUpperCase()}
                    </text>
                  </g>
                );
              })}
            </svg>
          </div>

          <div className="mt-4 grid grid-cols-3 gap-4 text-xs pt-3 border-t border-white/10">
            <div>
              <div className="text-slate-400">Native CPU Load</div>
              <div className="font-mono text-sm font-bold text-white mt-0.5 flex items-center gap-1.5">
                <Cpu className="w-3.5 h-3.5 text-cyan-400" />
                {host ? `${host.cpu_percent}%` : "--"}
              </div>
            </div>
            <div>
              <div className="text-slate-400">Host Memory</div>
              <div className="font-mono text-sm font-bold text-white mt-0.5">
                {host ? `${host.memory_percent}% (${host.memory_used_gb}/${host.memory_total_gb} GB)` : "--"}
              </div>
            </div>
            <div>
              <div className="text-slate-400">Collector</div>
              <div className="font-mono text-xs text-emerald-300 mt-1 truncate">{host?.engine || "C + Node"}</div>
            </div>
          </div>
        </div>

        <div className="mt-5 pt-4 border-t border-white/10">
          <div className="flex items-center justify-between gap-2 mb-2.5">
            <span className="text-xs font-semibold text-rose-300">Controlled Fault Injection (Python Microservice)</span>
            {targetMode === "external" && (
              <span className="text-xs text-slate-400">Switches to EdgeCommerce Target</span>
            )}
          </div>
          <div className="flex flex-wrap gap-2">
            {FAULTS.map((f) => (
              <button
                key={f.id}
                type="button"
                disabled={busyFault !== null}
                onClick={() => onInjectFault(f.id)}
                className="px-3 py-1.5 rounded-lg text-xs font-mono font-medium bg-rose-500/15 border border-rose-400/35 text-rose-200 hover:bg-rose-500/30 hover:text-white transition-colors disabled:opacity-50 cursor-pointer whitespace-nowrap"
              >
                {busyFault === f.id ? "Injecting..." : f.label}
              </button>
            ))}
          </div>
        </div>
      </div>

      {/* Right: Autonomous Remediation Workflow */}
      <div className="lg:col-span-6 glass-panel rounded-2xl p-6 flex flex-col justify-between">
        <div>
          <div className="flex items-center justify-between gap-2 mb-4">
            <div>
              <div className="text-xs text-emerald-300 font-medium">Closed-Loop Remediation Pipeline</div>
              <h3 className="text-lg font-bold text-white mt-0.5">
                {activeIncident ? `${activeIncident.code} · ${activeIncident.severity}` : "Autonomous Operations Standby"}
              </h3>
            </div>
            <span className="font-mono text-xs text-slate-300">
              Mode: {autonomousMode ? "Autonomous" : "Supervised"}
            </span>
          </div>

          {/* 5-step pipeline */}
          <div className="grid grid-cols-5 gap-2 mb-5">
            {STEPS.map((st, idx) => {
              const done = activeIncident?.phase === "RESOLVED" || (currentIdx > idx && currentIdx !== -1);
              const active = activeIncident?.phase !== "RESOLVED" && currentIdx === idx;
              return (
                <div
                  key={st.key}
                  className={`text-center py-2.5 px-1 rounded-lg font-mono text-xs font-semibold border transition-colors ${
                    done
                      ? "bg-emerald-500/20 border-emerald-400/50 text-emerald-200"
                      : active
                      ? "bg-rose-500/25 border-rose-400 text-white"
                      : "bg-slate-950/50 border-white/10 text-slate-400"
                  }`}
                >
                  {st.label}
                </div>
              );
            })}
          </div>

          {activeIncident ? (
            <div className="rounded-xl bg-slate-950/55 border border-rose-400/35 p-5 space-y-3">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2 text-sm font-bold text-white">
                  <ShieldAlert className="w-4 h-4 text-rose-400 shrink-0" />
                  <span>{activeIncident.diagnosis?.action_label || activeIncident.recommended_action}</span>
                </div>
                <span className="font-mono text-xs text-cyan-300">Root: {activeIncident.root_node}</span>
              </div>

              <p className="text-xs text-slate-200 leading-relaxed">
                {activeIncident.verification_result || activeIncident.diagnosis?.root_cause || activeIncident.diagnosis?.summary}
              </p>

              <div className="pt-2 border-t border-white/10 flex flex-wrap items-center justify-between gap-3 text-xs font-mono text-slate-300">
                <span>Engine: {activeIncident.ai_engine}</span>
                <span>Blast Radius: {activeIncident.blast_radius?.join(", ") || "Isolated"}</span>
                {activeIncident.mttr_seconds != null && (
                  <span className="text-emerald-300">MTTR: {activeIncident.mttr_seconds}s</span>
                )}
              </div>

              {targetMode === "edgecommerce" &&
                (activeIncident.phase === "AWAITING_ACTION" || activeIncident.phase === "FAILED") && (
                  <div className="pt-2 flex justify-end">
                    <button
                      type="button"
                      onClick={() => onRecover(activeIncident.id)}
                      className="px-4 py-2 rounded-lg bg-gradient-to-r from-emerald-400 to-cyan-400 text-slate-950 text-xs font-bold flex items-center gap-1.5 hover:brightness-110 transition-all cursor-pointer"
                    >
                      <Play className="w-3.5 h-3.5" />
                      <span>Execute Recovery Playbook</span>
                    </button>
                  </div>
                )}
            </div>
          ) : (
            <div className="rounded-xl bg-slate-950/45 border border-white/10 p-6 flex flex-col items-center justify-center text-center min-h-[176px]">
              <Activity className="w-6 h-6 text-emerald-400 mb-2" />
              <div className="text-sm font-semibold text-white">All Monitored Nodes Healthy</div>
              <p className="text-xs text-slate-400 max-w-md mt-1 leading-relaxed">
                SENTINEL continuously evaluates probe latency, HTTP status, LCP/TBT/SI regressions, and Python DAG anomalies. Inject a fault or enter a slow target URL to trigger investigation.
              </p>
            </div>
          )}
        </div>

        <div className="mt-5 pt-4 border-t border-white/10 flex items-center justify-between text-xs text-slate-400">
          <span>3-Probe Post-Recovery Verification + Fallback Reset</span>
          {targetMode === "edgecommerce" && (
            <button
              type="button"
              onClick={() => activeIncident && onRecover(activeIncident.id)}
              disabled={!activeIncident || activeIncident.phase === "RESOLVED"}
              className="inline-flex items-center gap-1.5 text-cyan-300 hover:text-cyan-200 disabled:opacity-40 cursor-pointer"
            >
              <RotateCcw className="w-3.5 h-3.5" />
              <span>Verify Now</span>
            </button>
          )}
        </div>
      </div>
    </section>
  );
};
