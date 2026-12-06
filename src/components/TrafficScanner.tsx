import React, { useState } from "react";
import { Lock, ScanSearch, ShieldAlert, ShieldCheck } from "lucide-react";
import type { SecurityFinding, TrafficScanRecord } from "../types";

interface TrafficScannerProps {
  tls: { enabled: boolean; protocol: string; cipher: string | null } | undefined;
  securityFindings: SecurityFinding[];
  trafficScans: TrafficScanRecord[];
  onRunScan: (payload: { method: string; path: string; source_ip: string; payload: string }) => Promise<void>;
}

const SAMPLE_PAYLOADS = [
  {
    label: "Clean JSON Request",
    method: "POST",
    path: "/api/orders",
    source_ip: "198.51.100.24",
    payload: '{"sku":"NODE-X1","qty":2,"region":"us-west"}',
  },
  {
    label: "Simulated SQLi + XSS Probe",
    method: "POST",
    path: "/api/login",
    source_ip: "203.0.113.91",
    payload: `{"user":"admin' OR 1=1 --","bio":"<script>fetch('https://bad.example')</script>"}`,
  },
  {
    label: "Simulated Path Traversal",
    method: "GET",
    path: "/assets/../../etc/passwd",
    source_ip: "192.0.2.155",
    payload: "GET /assets/../../etc/passwd HTTP/1.1",
  },
];

function verdictColor(verdict: string) {
  if (verdict === "CLEAN") return "text-emerald-300";
  if (verdict === "ADVISORY") return "text-amber-300";
  if (verdict === "SUSPICIOUS") return "text-orange-400";
  return "text-rose-400";
}

export const TrafficScanner: React.FC<TrafficScannerProps> = ({
  tls,
  securityFindings,
  trafficScans,
  onRunScan,
}) => {
  const [method, setMethod] = useState("POST");
  const [scanPath, setScanPath] = useState("/api/orders");
  const [sourceIp, setSourceIp] = useState("198.51.100.24");
  const [payload, setPayload] = useState('{"sku":"NODE-X1","qty":2}');
  const [scanning, setScanning] = useState(false);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setScanning(true);
    try {
      await onRunScan({ method, path: scanPath, source_ip: sourceIp, payload });
    } finally {
      setScanning(false);
    }
  }

  return (
    <section className="space-y-6">
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-stretch">
        {/* Left: Target Transport & Security Posture */}
        <div className="lg:col-span-5 glass-panel rounded-2xl p-6 flex flex-col justify-between">
          <div>
            <div className="flex items-center justify-between gap-2 mb-4">
              <div>
                <div className="flex items-center gap-2 text-xs text-emerald-300 font-medium">
                  <Lock className="w-4 h-4 text-emerald-400" />
                  <span>Transport &amp; Response Header Audit</span>
                </div>
                <h3 className="text-lg font-bold text-white mt-0.5">Incoming Data Safety Posture</h3>
              </div>
              <span className="font-mono text-xs text-cyan-300">
                {tls?.enabled ? tls.protocol : "HTTP Plaintext"}
              </span>
            </div>

            <div className="rounded-xl bg-slate-950/50 border border-white/10 p-4 mb-4 grid grid-cols-2 gap-3 text-xs">
              <div>
                <span className="text-slate-400 block">TLS Encryption</span>
                <span className={`font-mono font-semibold ${tls?.enabled ? "text-emerald-300" : "text-amber-300"}`}>
                  {tls?.enabled ? "Verified HTTPS" : "Unencrypted / Local"}
                </span>
              </div>
              <div>
                <span className="text-slate-400 block">Cipher Suite</span>
                <span className="font-mono text-slate-200 truncate block">{tls?.cipher || "N/A"}</span>
              </div>
            </div>

            {securityFindings.length === 0 ? (
              <div className="rounded-xl bg-emerald-500/10 border border-emerald-400/30 p-4 flex items-center gap-3 text-xs text-emerald-200">
                <ShieldCheck className="w-5 h-5 text-emerald-400 shrink-0" />
                <span>No missing critical response headers or unsafe DOM sinks detected on last target probe.</span>
              </div>
            ) : (
              <div className="space-y-2.5 max-h-60 overflow-y-auto pr-1">
                {securityFindings.map((f, idx) => (
                  <div key={`${f.title}-${idx}`} className="rounded-xl bg-slate-950/50 border border-white/10 p-3.5 text-xs">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-semibold text-white">{f.title}</span>
                      <span
                        className={`font-mono font-bold uppercase ${
                          f.severity === "critical" || f.severity === "high" ? "text-rose-400" : "text-amber-300"
                        }`}
                      >
                        {f.severity}
                      </span>
                    </div>
                    <p className="text-slate-300 mt-1">{f.recommendation}</p>
                  </div>
                ))}
              </div>
            )}
          </div>

          <div className="mt-4 pt-3 border-t border-white/10 text-xs text-slate-400">
            C Shannon Entropy + Python Regex Payload Inspector
          </div>
        </div>

        {/* Right: Interactive Incoming Packet Safety Scanner */}
        <div className="lg:col-span-7 glass-panel rounded-2xl p-6 flex flex-col justify-between">
          <div>
            <div className="flex flex-wrap items-center justify-between gap-2 mb-4">
              <div>
                <div className="flex items-center gap-2 text-xs text-cyan-300 font-medium">
                  <ScanSearch className="w-4 h-4 text-cyan-400" />
                  <span>Live Network &amp; Payload Inspection</span>
                </div>
                <h3 className="text-lg font-bold text-white mt-0.5">Scan Incoming Data Traffic</h3>
              </div>

              <div className="flex flex-wrap gap-2">
                {SAMPLE_PAYLOADS.map((sample) => (
                  <button
                    key={sample.label}
                    type="button"
                    onClick={() => {
                      setMethod(sample.method);
                      setScanPath(sample.path);
                      setSourceIp(sample.source_ip);
                      setPayload(sample.payload);
                    }}
                    className="px-2.5 py-1 rounded-lg text-xs bg-white/5 border border-white/15 text-slate-200 hover:bg-cyan-500/20 hover:border-cyan-400/50 transition-colors cursor-pointer whitespace-nowrap"
                  >
                    {sample.label}
                  </button>
                ))}
              </div>
            </div>

            <form onSubmit={handleSubmit} className="space-y-3">
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                <select
                  value={method}
                  onChange={(e) => setMethod(e.target.value)}
                  className="glass-input rounded-xl px-3 py-2.5 text-xs font-mono text-white"
                >
                  <option value="GET">GET</option>
                  <option value="POST">POST</option>
                  <option value="PUT">PUT</option>
                </select>
                <input
                  type="text"
                  value={scanPath}
                  onChange={(e) => setScanPath(e.target.value)}
                  placeholder="/api/orders"
                  className="glass-input rounded-xl px-3 py-2.5 text-xs font-mono text-white"
                />
                <input
                  type="text"
                  value={sourceIp}
                  onChange={(e) => setSourceIp(e.target.value)}
                  placeholder="Source IP"
                  className="glass-input rounded-xl px-3 py-2.5 text-xs font-mono text-white"
                />
              </div>

              <textarea
                rows={3}
                value={payload}
                onChange={(e) => setPayload(e.target.value)}
                placeholder="Paste incoming HTTP request payload or query parameters to inspect..."
                className="w-full glass-input rounded-xl p-3 text-xs font-mono text-slate-100 placeholder:text-slate-500"
              />

              <div className="flex justify-end">
                <button
                  type="submit"
                  disabled={scanning}
                  className="px-4 py-2 rounded-xl bg-gradient-to-r from-cyan-400 to-emerald-400 text-slate-950 text-xs font-bold hover:brightness-110 transition-all disabled:opacity-60 cursor-pointer"
                >
                  {scanning ? "Scanning Traffic..." : "Run Safety Scan (C + Python)"}
                </button>
              </div>
            </form>
          </div>
        </div>
      </div>

      {/* Scanned Traffic Stream Table */}
      <div className="glass-panel rounded-2xl p-6">
        <div className="flex items-center justify-between gap-2 mb-4">
          <div className="flex items-center gap-2">
            <ShieldAlert className="w-4 h-4 text-rose-400" />
            <h3 className="text-base font-bold text-white">Inspected Network Traffic Log</h3>
          </div>
          <span className="text-xs font-mono text-slate-400">{trafficScans.length} recent inspections</span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-white/10 text-slate-400">
                <th className="py-2.5 pr-4 font-medium">Time</th>
                <th className="py-2.5 pr-4 font-medium">Source IP</th>
                <th className="py-2.5 pr-4 font-medium">Request</th>
                <th className="py-2.5 pr-4 font-medium text-right">Bytes</th>
                <th className="py-2.5 pr-4 font-medium text-right">Entropy</th>
                <th className="py-2.5 pr-4 font-medium">Findings</th>
                <th className="py-2.5 text-right font-medium">Verdict</th>
              </tr>
            </thead>
            <tbody>
              {trafficScans.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-8 text-center text-slate-400">
                    No traffic scans logged yet. Probe a target URL or run a payload scan above.
                  </td>
                </tr>
              ) : (
                trafficScans.map((scan) => (
                  <tr key={scan.id} className="border-b border-white/5 hover:bg-white/[0.03]">
                    <td className="py-2.5 pr-4 font-mono text-slate-400 whitespace-nowrap">
                      {scan.scanned_at.slice(11, 19)}Z
                    </td>
                    <td className="py-2.5 pr-4 font-mono text-slate-200 whitespace-nowrap">{scan.source_ip}</td>
                    <td className="py-2.5 pr-4 font-mono text-cyan-200 max-w-xs truncate">
                      {scan.method} {scan.path}
                    </td>
                    <td className="py-2.5 pr-4 font-mono text-right text-slate-300">{scan.payload_bytes}</td>
                    <td className="py-2.5 pr-4 font-mono text-right text-slate-200">{scan.entropy.toFixed(2)}</td>
                    <td className="py-2.5 pr-4 text-slate-300 max-w-sm truncate">
                      {scan.findings?.length
                        ? scan.findings.map((f) => f.rule || f.title).join(", ")
                        : "Clean signature & header profile"}
                    </td>
                    <td className={`py-2.5 text-right font-mono font-bold ${verdictColor(scan.verdict)}`}>
                      {scan.verdict}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </section>
  );
};
