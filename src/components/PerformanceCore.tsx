import React from "react";
import { AlertTriangle, Gauge, Sparkles, Zap } from "lucide-react";
import type { AIDiagnosis, PerformanceData } from "../types";

interface PerformanceCoreProps {
  performance: PerformanceData | undefined;
  timings: {
    dns_ms: number;
    tcp_ms: number;
    tls_ms: number;
    ttfb_ms: number;
    download_ms: number;
    total_ms: number;
  } | undefined;
  series: {
    timestamps: string[];
    lcp_ms: number[];
    tbt_ms: number[];
    si_ms: number[];
    efficiency_score: number[];
  };
  aiDiagnosis: AIDiagnosis | null;
  aiError: string | null;
  httpStatus: number | undefined;
}

function ratingColor(rating: string | undefined) {
  if (rating === "good") return "text-emerald-300";
  if (rating === "needs-improvement") return "text-amber-300";
  return "text-rose-400";
}

function ratingBarColor(rating: string | undefined) {
  if (rating === "good") return "from-emerald-400 to-cyan-400";
  if (rating === "needs-improvement") return "from-amber-400 to-orange-500";
  return "from-rose-500 to-pink-500";
}

function ratingLabel(rating: string | undefined) {
  if (rating === "good") return "Optimal";
  if (rating === "needs-improvement") return "Needs Tuning";
  return "Critical";
}

function renderPolyline(values: number[], color: string, maxOverride?: number) {
  if (!values || values.length < 2) return null;
  const maxVal = maxOverride ?? Math.max(...values, 100);
  const minVal = 0;
  const pts = values
    .map((v, i) => {
      const x = (i / (values.length - 1)) * 600;
      const y = 110 - ((Math.min(v, maxVal) - minVal) / (maxVal - minVal || 1)) * 96;
      return `${x.toFixed(1)},${y.toFixed(1)}`;
    })
    .join(" ");
  return <polyline fill="none" stroke={color} strokeWidth="2.4" strokeLinecap="round" strokeLinejoin="round" points={pts} />;
}

export const PerformanceCore: React.FC<PerformanceCoreProps> = ({
  performance,
  timings,
  series,
  aiDiagnosis,
  aiError,
  httpStatus,
}) => {
  const score = performance?.efficiency_score ?? 0;
  const lcp = performance?.lcp_ms ?? 0;
  const tbt = performance?.tbt_ms ?? 0;
  const si = performance?.si_ms ?? 0;

  const scoreAccent =
    score >= 85 ? "text-emerald-300" : score >= 60 ? "text-amber-300" : "text-rose-400";

  const maxChartMs = Math.max(
    1500,
    ...(series.lcp_ms || [0]),
    ...(series.si_ms || [0]),
    ...(series.tbt_ms || [0])
  );

  return (
    <section className="space-y-6">
      {/* Primary Performance Power & Web Vitals Row */}
      <div className="glass-panel-bright rounded-2xl p-6 sm:p-7">
        <div className="flex flex-wrap items-center justify-between gap-4 pb-5 border-b border-white/10">
          <div>
            <div className="flex items-center gap-2 text-xs font-medium text-cyan-300">
              <Zap className="w-4 h-4 text-cyan-400" />
              <span>Priority Performance Analysis · Maximum Power Efficiency</span>
            </div>
            <h2 className="text-xl sm:text-2xl font-bold text-white mt-1">
              Core Web Vitals Telemetry (LCP, TBT, Speed Index)
            </h2>
          </div>

          <div className="flex items-center gap-6 text-sm">
            <div className="text-right">
              <div className="text-xs text-slate-400">HTTP Response</div>
              <div className={`font-mono font-bold text-lg ${httpStatus && httpStatus >= 400 ? "text-rose-400" : "text-emerald-300"}`}>
                {httpStatus || "--"}
              </div>
            </div>
            <div className="text-right">
              <div className="text-xs text-slate-400">Power Efficiency</div>
              <div className={`font-mono font-extrabold text-3xl ${scoreAccent}`}>
                {performance ? `${score}` : "--"}
                <span className="text-sm text-slate-400 font-normal">/100</span>
              </div>
            </div>
          </div>
        </div>

        {/* 3 High-Priority Core Vital Cards: TBT, SI, LCP */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-6 pt-6">
          {/* TBT */}
          <div className="rounded-xl bg-slate-950/45 border border-white/10 p-5 flex flex-col justify-between">
            <div>
              <div className="flex items-baseline justify-between gap-2">
                <span className="text-sm font-semibold text-slate-200">Total Blocking Time (TBT)</span>
                <span className={`text-xs font-mono font-semibold ${ratingColor(performance?.tbt_rating)}`}>
                  {ratingLabel(performance?.tbt_rating)}
                </span>
              </div>
              <div className="font-mono text-4xl font-extrabold text-white mt-3">
                {performance ? `${tbt}` : "--"} <span className="text-base font-normal text-slate-400">ms</span>
              </div>
              <div className="text-xs text-slate-400 mt-1">Target threshold &le; 200 ms · Main-thread responsiveness</div>

              <div className="w-full h-2 rounded-full bg-slate-800/90 mt-4 overflow-hidden">
                <div
                  className={`h-full rounded-full bg-gradient-to-r ${ratingBarColor(performance?.tbt_rating)} transition-all duration-300`}
                  style={{ width: `${Math.min(100, Math.max(8, (tbt / 800) * 100))}%` }}
                />
              </div>
            </div>

            <div className="mt-5 pt-4 border-t border-white/10 grid grid-cols-2 gap-y-2 text-xs">
              <span className="text-slate-400">Blocking Scripts</span>
              <span className="font-mono text-right text-slate-100">{performance?.tbt_breakdown.blocking_scripts ?? "--"}</span>
              <span className="text-slate-400">Inline JS Payload</span>
              <span className="font-mono text-right text-slate-100">{performance?.tbt_breakdown.inline_script_kb ?? "--"} KB</span>
              <span className="text-slate-400">3rd-Party Hosts</span>
              <span className="font-mono text-right text-slate-100">{performance?.tbt_breakdown.third_party_hosts ?? "--"}</span>
            </div>
          </div>

          {/* LCP */}
          <div className="rounded-xl bg-slate-950/45 border border-white/10 p-5 flex flex-col justify-between">
            <div>
              <div className="flex items-baseline justify-between gap-2">
                <span className="text-sm font-semibold text-slate-200">Largest Contentful Paint (LCP)</span>
                <span className={`text-xs font-mono font-semibold ${ratingColor(performance?.lcp_rating)}`}>
                  {ratingLabel(performance?.lcp_rating)}
                </span>
              </div>
              <div className="font-mono text-4xl font-extrabold text-white mt-3">
                {performance ? `${lcp}` : "--"} <span className="text-base font-normal text-slate-400">ms</span>
              </div>
              <div className="text-xs text-slate-400 mt-1">Target threshold &le; 2500 ms · Primary viewport render</div>

              <div className="w-full h-2 rounded-full bg-slate-800/90 mt-4 overflow-hidden">
                <div
                  className={`h-full rounded-full bg-gradient-to-r ${ratingBarColor(performance?.lcp_rating)} transition-all duration-300`}
                  style={{ width: `${Math.min(100, Math.max(8, (lcp / 4500) * 100))}%` }}
                />
              </div>
            </div>

            <div className="mt-5 pt-4 border-t border-white/10 grid grid-cols-2 gap-y-2 text-xs">
              <span className="text-slate-400">Server TTFB</span>
              <span className="font-mono text-right text-slate-100">{performance?.lcp_breakdown.ttfb_ms ?? "--"} ms</span>
              <span className="text-slate-400">Resource Load</span>
              <span className="font-mono text-right text-slate-100">{performance?.lcp_breakdown.resource_load_ms ?? "--"} ms</span>
              <span className="text-slate-400">Render Delay</span>
              <span className="font-mono text-right text-slate-100">{performance?.lcp_breakdown.render_delay_ms ?? "--"} ms</span>
            </div>
          </div>

          {/* Speed Index */}
          <div className="rounded-xl bg-slate-950/45 border border-white/10 p-5 flex flex-col justify-between">
            <div>
              <div className="flex items-baseline justify-between gap-2">
                <span className="text-sm font-semibold text-slate-200">Speed Index (SI)</span>
                <span className={`text-xs font-mono font-semibold ${ratingColor(performance?.si_rating)}`}>
                  {ratingLabel(performance?.si_rating)}
                </span>
              </div>
              <div className="font-mono text-4xl font-extrabold text-white mt-3">
                {performance ? `${si}` : "--"} <span className="text-base font-normal text-slate-400">ms</span>
              </div>
              <div className="text-xs text-slate-400 mt-1">Target threshold &le; 3400 ms · Visual completeness pace</div>

              <div className="w-full h-2 rounded-full bg-slate-800/90 mt-4 overflow-hidden">
                <div
                  className={`h-full rounded-full bg-gradient-to-r ${ratingBarColor(performance?.si_rating)} transition-all duration-300`}
                  style={{ width: `${Math.min(100, Math.max(8, (si / 6000) * 100))}%` }}
                />
              </div>
            </div>

            <div className="mt-5 pt-4 border-t border-white/10 grid grid-cols-2 gap-y-2 text-xs">
              <span className="text-slate-400">Payload Size</span>
              <span className="font-mono text-right text-slate-100">{performance?.si_breakdown.payload_kb ?? "--"} KB</span>
              <span className="text-slate-400">Stylesheets</span>
              <span className="font-mono text-right text-slate-100">{performance?.si_breakdown.stylesheets ?? "--"}</span>
              <span className="text-slate-400">Preload Hints</span>
              <span className="font-mono text-right text-slate-100">{performance?.si_breakdown.preload_hints ?? "--"}</span>
            </div>
          </div>
        </div>

        {/* Network Transport Waterfall Bar */}
        <div className="mt-6 pt-5 border-t border-white/10 flex flex-wrap items-center justify-between gap-4 text-xs">
          <div className="flex flex-wrap items-center gap-6">
            <div>
              <span className="text-slate-400">DNS </span>
              <span className="font-mono text-cyan-300 font-semibold">{timings?.dns_ms ?? "--"} ms</span>
            </div>
            <div>
              <span className="text-slate-400">TCP </span>
              <span className="font-mono text-sky-300 font-semibold">{timings?.tcp_ms ?? "--"} ms</span>
            </div>
            <div>
              <span className="text-slate-400">TLS </span>
              <span className="font-mono text-violet-300 font-semibold">{timings?.tls_ms ?? "--"} ms</span>
            </div>
            <div>
              <span className="text-slate-400">TTFB </span>
              <span className="font-mono text-emerald-300 font-semibold">{timings?.ttfb_ms ?? "--"} ms</span>
            </div>
            <div>
              <span className="text-slate-400">Total Probe </span>
              <span className="font-mono text-white font-semibold">{timings?.total_ms ?? "--"} ms</span>
            </div>
          </div>
          <div className="text-slate-400 font-mono">
            Samples: {series.timestamps.length}
          </div>
        </div>
      </div>

      {/* Real-Time Telemetry Trend + AI Performance Diagnosis */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-stretch">
        {/* Live Multi-Metric Trend Chart */}
        <div className="lg:col-span-6 glass-panel rounded-2xl p-6 flex flex-col justify-between">
          <div className="flex items-center justify-between gap-4 mb-4">
            <div>
              <div className="flex items-center gap-2 text-xs text-slate-400">
                <Gauge className="w-4 h-4 text-cyan-400" />
                <span>Real-Time Telemetry Stream</span>
              </div>
              <h3 className="text-lg font-bold text-white mt-0.5">LCP, TBT &amp; Speed Index Curve</h3>
            </div>
            <div className="flex items-center gap-4 text-xs font-mono">
              <span className="text-cyan-300">LCP</span>
              <span className="text-rose-400">TBT</span>
              <span className="text-amber-300">SI</span>
            </div>
          </div>

          <div className="rounded-xl bg-slate-950/60 border border-white/10 p-4">
            <svg viewBox="0 0 600 120" className="w-full h-36 overflow-visible">
              <line x1="0" y1="30" x2="600" y2="30" stroke="rgba(255,255,255,0.06)" strokeDasharray="4 4" />
              <line x1="0" y1="60" x2="600" y2="60" stroke="rgba(255,255,255,0.06)" strokeDasharray="4 4" />
              <line x1="0" y1="90" x2="600" y2="90" stroke="rgba(255,255,255,0.06)" strokeDasharray="4 4" />
              {renderPolyline(series.si_ms, "#FFB800", maxChartMs)}
              {renderPolyline(series.lcp_ms, "#00E5FF", maxChartMs)}
              {renderPolyline(series.tbt_ms, "#FF245B", maxChartMs)}
            </svg>
            <div className="flex items-center justify-between text-xs font-mono text-slate-400 mt-2">
              <span>{series.timestamps[0] || "--:--:--"}</span>
              <span>Scale 0 – {Math.round(maxChartMs)} ms</span>
              <span>{series.timestamps[series.timestamps.length - 1] || "--:--:--"}</span>
            </div>
          </div>
        </div>

        {/* Gemini AI Performance & Root Cause Diagnosis */}
        <div className="lg:col-span-6 glass-panel rounded-2xl p-6 flex flex-col justify-between">
          <div>
            <div className="flex items-center justify-between gap-2 mb-3">
              <div className="flex items-center gap-2 text-xs text-violet-300 font-medium">
                <Sparkles className="w-4 h-4 text-violet-400" />
                <span>AI Operational &amp; Performance Diagnosis</span>
              </div>
              <span className="text-xs font-mono text-slate-400">
                {aiDiagnosis?.engine || "Awaiting Probe"} · {aiDiagnosis?.confidence ?? 0}% conf
              </span>
            </div>

            {aiError && (
              <div className="mb-3 p-3 rounded-xl bg-amber-500/15 border border-amber-400/40 text-xs text-amber-200 flex items-start gap-2">
                <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5 text-amber-300" />
                <span>Gemini AI unavailable ({aiError}). Showing Python DAG &amp; Telemetry analysis.</span>
              </div>
            )}

            <p className="text-sm text-white font-medium leading-relaxed">
              {aiDiagnosis?.summary || "Probing target URL to synthesize performance and infrastructure diagnostics..."}
            </p>
            <p className="text-xs text-slate-300 mt-2 leading-relaxed">
              {aiDiagnosis?.performance_diagnosis || aiDiagnosis?.root_cause}
            </p>
          </div>

          <div className="mt-5 pt-4 border-t border-white/10 space-y-2.5 text-xs">
            <div className="flex gap-3">
              <span className="font-mono text-rose-400 font-semibold w-12 shrink-0">TBT</span>
              <span className="text-slate-200">{aiDiagnosis?.tbt_fix || "Minimize synchronous main-thread script evaluation."}</span>
            </div>
            <div className="flex gap-3">
              <span className="font-mono text-cyan-300 font-semibold w-12 shrink-0">LCP</span>
              <span className="text-slate-200">{aiDiagnosis?.lcp_fix || "Optimize TTFB and preload primary above-the-fold media."}</span>
            </div>
            <div className="flex gap-3">
              <span className="font-mono text-amber-300 font-semibold w-12 shrink-0">SI</span>
              <span className="text-slate-200">{aiDiagnosis?.si_fix || "Inline critical styles and defer non-critical render assets."}</span>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
};
