import React, { useState } from "react";
import { History, ScrollText } from "lucide-react";
import type { IncidentRecord, LedgerEvent } from "../types";

interface EventLedgerProps {
  events: LedgerEvent[];
  incidents: IncidentRecord[];
  stats: {
    total_incidents: number;
    resolved_incidents: number;
    avg_mttr_seconds: number;
  };
}

export const EventLedger: React.FC<EventLedgerProps> = ({ events, incidents, stats }) => {
  const [filter, setFilter] = useState<"ALL" | "DETECT" | "RECOVER" | "NET-SCAN">("ALL");

  const filteredEvents = events.filter((ev) => {
    if (filter === "ALL") return true;
    if (filter === "DETECT") return ev.tag === "DETECT" || ev.tag === "AI-RCA" || ev.tag === "CHAOS";
    if (filter === "RECOVER") return ev.tag === "RECOVER" || ev.tag === "VERIFY" || ev.tag === "VERIFIED" || ev.tag === "FALLBACK";
    return ev.tag === "NET-SCAN";
  });

  return (
    <section className="space-y-6">
      {/* Real-Time Operations Event Ledger */}
      <div className="glass-panel rounded-2xl p-6">
        <div className="flex flex-wrap items-center justify-between gap-4 mb-4">
          <div>
            <div className="flex items-center gap-2 text-xs text-cyan-300 font-medium">
              <ScrollText className="w-4 h-4 text-cyan-400" />
              <span>Immutable Operations Log · SQLite Persisted</span>
            </div>
            <h3 className="text-lg font-bold text-white mt-0.5">Live Event Ledger</h3>
          </div>

          <div className="flex items-center gap-1 p-1 rounded-xl bg-slate-950/60 border border-white/10">
            {(["ALL", "DETECT", "RECOVER", "NET-SCAN"] as const).map((tab) => (
              <button
                key={tab}
                type="button"
                onClick={() => setFilter(tab)}
                className={`px-3 py-1.5 rounded-lg text-xs font-semibold transition-colors cursor-pointer whitespace-nowrap ${
                  filter === tab ? "bg-cyan-400 text-slate-950" : "text-slate-300 hover:text-white"
                }`}
              >
                {tab === "ALL" ? "All Events" : tab === "DETECT" ? "Detections & AI" : tab === "RECOVER" ? "Recoveries" : "Traffic Scans"}
              </button>
            ))}
          </div>
        </div>

        <div className="rounded-xl bg-slate-950/60 border border-white/10 divide-y divide-white/5 max-h-72 overflow-y-auto">
          {filteredEvents.length === 0 ? (
            <div className="p-6 text-center text-xs text-slate-400">No matching events recorded in ledger yet.</div>
          ) : (
            filteredEvents.map((ev) => {
              const tagColor =
                ev.severity === "critical"
                  ? "text-rose-400"
                  : ev.severity === "success"
                  ? "text-emerald-300"
                  : ev.severity === "warning"
                  ? "text-amber-300"
                  : "text-cyan-300";
              return (
                <div key={ev.id} className="px-4 py-2.5 flex flex-wrap sm:flex-nowrap items-baseline gap-3 text-xs">
                  <span className="font-mono text-slate-400 shrink-0">{ev.event_time}</span>
                  <span className={`font-mono font-bold w-20 shrink-0 ${tagColor}`}>{ev.tag}</span>
                  <span className="font-mono text-slate-400 w-24 shrink-0 truncate">{ev.source_lang}</span>
                  <span className="text-slate-100 flex-1 leading-relaxed">{ev.message}</span>
                </div>
              );
            })
          )}
        </div>
      </div>

      {/* Incident & Recovery MTTR Table */}
      <div className="glass-panel rounded-2xl p-6">
        <div className="flex flex-wrap items-center justify-between gap-4 mb-4">
          <div className="flex items-center gap-2">
            <History className="w-4 h-4 text-emerald-400" />
            <h3 className="text-base font-bold text-white">Incident &amp; Recovery History</h3>
          </div>
          <div className="flex items-center gap-5 text-xs font-mono text-slate-300">
            <span>Resolved: {stats.resolved_incidents} / {stats.total_incidents}</span>
            <span>Avg MTTR: {stats.avg_mttr_seconds}s</span>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-white/10 text-slate-400">
                <th className="py-2.5 pr-4 font-medium">Incident</th>
                <th className="py-2.5 pr-4 font-medium">Target</th>
                <th className="py-2.5 pr-4 font-medium">Root Node</th>
                <th className="py-2.5 pr-4 font-medium">Vitals Snapshot</th>
                <th className="py-2.5 pr-4 font-medium">Action Executed</th>
                <th className="py-2.5 pr-4 font-medium text-right">MTTR</th>
                <th className="py-2.5 text-right font-medium">Phase</th>
              </tr>
            </thead>
            <tbody>
              {incidents.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-8 text-center text-slate-400">
                    No incidents recorded yet. Inject a fault or probe a degraded URL to populate the ledger.
                  </td>
                </tr>
              ) : (
                incidents.map((inc) => {
                  const phaseCls =
                    inc.phase === "RESOLVED"
                      ? "text-emerald-300"
                      : inc.phase === "FAILED"
                      ? "text-rose-400"
                      : "text-amber-300";
                  return (
                    <tr key={inc.id} className="border-b border-white/5 hover:bg-white/[0.03]">
                      <td className="py-2.5 pr-4 font-mono font-bold text-white whitespace-nowrap">{inc.code}</td>
                      <td className="py-2.5 pr-4 font-mono text-slate-300 max-w-[180px] truncate">{inc.target_url}</td>
                      <td className="py-2.5 pr-4 font-mono text-rose-300 whitespace-nowrap">{inc.root_node}</td>
                      <td className="py-2.5 pr-4 font-mono text-cyan-200 whitespace-nowrap">
                        {inc.lcp_ms ? `LCP ${Math.round(inc.lcp_ms)} · TBT ${Math.round(inc.tbt_ms || 0)}` : "--"}
                      </td>
                      <td className="py-2.5 pr-4 font-mono text-slate-200 max-w-[200px] truncate">
                        {inc.action_taken || inc.recommended_action}
                      </td>
                      <td className="py-2.5 pr-4 font-mono text-right text-slate-200">
                        {inc.mttr_seconds != null ? `${inc.mttr_seconds}s` : "--"}
                      </td>
                      <td className={`py-2.5 text-right font-mono font-bold ${phaseCls}`}>{inc.phase}</td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>
    </section>
  );
};
