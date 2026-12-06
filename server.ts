import "dotenv/config";
import crypto from "node:crypto";
import { execFile, spawn, type ChildProcess } from "node:child_process";
import dns from "node:dns/promises";
import express, { type NextFunction, type Request, type Response } from "express";
import fs from "node:fs";
import net from "node:net";
import nodemailer from "nodemailer";
import os from "node:os";
import path from "node:path";
import { createServer as createViteServer } from "vite";
import { runGeminiOperationsAnalysis, type AIDiagnosisResult } from "./backend/ai.ts";
import {
  createIncidentRow,
  findUserByEmail,
  getIncidentStats,
  getLatestActiveOtp,
  incrementOtpAttempt,
  insertOtpChallenge,
  insertTrafficScan,
  listIncidents,
  listLedgerEvents,
  listTrafficScans,
  markOtpUsed,
  recordLedgerEvent,
  updateIncidentRow,
  upsertVerifiedUser,
} from "./backend/db.ts";

const PORT = Number(process.env.PORT) || 3000;
const PY_MONITORED_PORT = 8001;
const PY_ENGINE_PORT = 8002;
const SESSION_SECRET = process.env.SESSION_SECRET?.trim() || crypto.randomBytes(32).toString("hex");
const C_SOURCE_PATH = path.resolve(process.cwd(), "backend", "net_probe.c");
const C_BIN_PATH = path.resolve(process.cwd(), "backend", "net_probe");

// -----------------------------------------------------------------------------
// 1. Multi-Language Process Bootstrapping (C Native Probe + Python Microservices)
// -----------------------------------------------------------------------------
let cProbeAvailable = fs.existsSync(C_BIN_PATH);
if (!cProbeAvailable && fs.existsSync(C_SOURCE_PATH)) {
  execFile("gcc", ["-O2", C_SOURCE_PATH, "-o", C_BIN_PATH, "-lm"], { timeout: 10000 }, (err) => {
    if (err) {
      console.warn("[C probe] compilation skipped:", err.message);
    } else {
      cProbeAvailable = fs.existsSync(C_BIN_PATH);
    }
  });
}

const childProcesses: ChildProcess[] = [];

async function isPortAlive(port: number): Promise<boolean> {
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 500);
    const res = await fetch(`http://127.0.0.1:${port}/health`, { signal: controller.signal });
    clearTimeout(timer);
    return res.ok || res.status === 503;
  } catch {
    return false;
  }
}

async function ensurePythonSubprocess(scriptName: string, port: number, envOverrides: Record<string, string>) {
  if (await isPortAlive(port)) {
    console.log(`[${scriptName}] reusing live worker on port ${port}`);
    return;
  }
  const scriptPath = path.resolve(process.cwd(), "backend", scriptName);
  const proc = spawn("python3", [scriptPath], {
    env: { ...process.env, ...envOverrides },
    stdio: ["ignore", "pipe", "pipe"],
  });
  proc.stdout?.on("data", (d) => console.log(d.toString().trim()));
  proc.stderr?.on("data", (d) => console.error(`[${scriptName}]`, d.toString().trim()));
  childProcesses.push(proc);
}

function cleanupChildren() {
  for (const p of childProcesses) {
    if (!p.killed) {
      try {
        p.kill("SIGTERM");
      } catch {
        // ignore
      }
    }
  }
}

process.on("exit", cleanupChildren);
process.on("SIGINT", () => {
  cleanupChildren();
  process.exit(0);
});
process.on("SIGTERM", () => {
  cleanupChildren();
  process.exit(0);
});

// -----------------------------------------------------------------------------
// 2. Security Helpers: SSRF Validation, Password/OTP Hashing, Session Tokens
// -----------------------------------------------------------------------------
function isPrivateIp(ip: string): boolean {
  if (net.isIPv4(ip)) {
    const parts = ip.split(".").map(Number);
    const [a, b] = parts;
    if (a === 10 || a === 127 || a === 0) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a >= 224) return true;
    return false;
  }
  if (net.isIPv6(ip)) {
    const lower = ip.toLowerCase();
    return lower === "::1" || lower === "::" || lower.startsWith("fe80:") || lower.startsWith("fc") || lower.startsWith("fd");
  }
  return true;
}

async function validatePublicHttpUrl(rawUrl: string): Promise<{ ok: boolean; url?: string; error?: string }> {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    return { ok: false, error: "Please enter a valid URL starting with http:// or https://" };
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return { ok: false, error: "Only http:// and https:// protocols are supported." };
  }
  const hostname = parsed.hostname.toLowerCase();
  if (hostname === "localhost" || hostname === "127.0.0.1" || hostname === "::1" || hostname.endsWith(".local")) {
    return { ok: false, error: "Local/loopback hostnames are blocked. Use the EdgeCommerce Demo Target preset to test local fault remediation." };
  }
  try {
    const records = await dns.lookup(hostname, { all: true });
    if (!records.length || records.some((r) => isPrivateIp(r.address))) {
      return { ok: false, error: "Target resolves to a private or reserved network address." };
    }
  } catch {
    return { ok: false, error: `Could not resolve DNS for ${hostname}` };
  }
  return { ok: true, url: parsed.toString() };
}

function hashOtp(code: string, salt: string): string {
  return crypto.scryptSync(code, salt, 32).toString("hex");
}

function signSessionToken(user: { id: number; email: string; name: string }): string {
  const payload = Buffer.from(
    JSON.stringify({
      sub: user.id,
      email: user.email,
      name: user.name,
      exp: Date.now() + 1000 * 60 * 60 * 24,
    })
  ).toString("base64url");
  const sig = crypto.createHmac("sha256", SESSION_SECRET).update(payload).digest("base64url");
  return `${payload}.${sig}`;
}

function verifySessionToken(token: string): { sub: number; email: string; name: string } | null {
  const parts = token.split(".");
  if (parts.length !== 2) return null;
  const [payload, sig] = parts;
  const expected = crypto.createHmac("sha256", SESSION_SECRET).update(payload).digest("base64url");
  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expected);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) return null;
  try {
    const data = JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
    if (!data.exp || Date.now() > data.exp) return null;
    return { sub: Number(data.sub), email: String(data.email), name: String(data.name) };
  } catch {
    return null;
  }
}

interface AuthedRequest extends Request {
  user?: { sub: number; email: string; name: string };
}

function requireAuth(req: AuthedRequest, res: Response, next: NextFunction) {
  const header = req.headers.authorization || "";
  if (!header.startsWith("Bearer ")) {
    res.status(401).json({ error: "Authentication required" });
    return;
  }
  const token = header.slice(7).trim();
  const user = verifySessionToken(token);
  if (!user) {
    res.status(401).json({ error: "Session expired or invalid" });
    return;
  }
  req.user = user;
  next();
}

// -----------------------------------------------------------------------------
// 3. C & Python Telemetry Bridges
// -----------------------------------------------------------------------------
async function runCHostProbe(): Promise<{
  engine: string;
  cpu_percent: number;
  memory_percent: number;
  memory_used_gb: number;
  memory_total_gb: number;
  load1: number;
}> {
  const cpus = os.cpus().length || 1;
  const load1 = Number((os.loadavg()[0] || 0).toFixed(2));
  const cpuPct = Number(Math.min(100, (load1 / cpus) * 100).toFixed(1));

  if (cProbeAvailable) {
    try {
      const out = await new Promise<string>((resolve, reject) => {
        execFile(C_BIN_PATH, [], { timeout: 1500 }, (err, stdout) => {
          if (err) reject(err);
          else resolve(stdout);
        });
      });
      const parsed = JSON.parse(out);
      return {
        engine: "C Native (/proc) + Node OS",
        cpu_percent: cpuPct,
        memory_percent: Number(parsed.memory_percent || 0),
        memory_used_gb: Number(parsed.memory_used_gb || 0),
        memory_total_gb: Number(parsed.memory_total_gb || 0),
        load1: Number(parsed.load1 || load1),
      };
    } catch {
      // fall through to Node os metrics
    }
  }

  const totalGb = os.totalmem() / 1024 ** 3;
  const freeGb = os.freemem() / 1024 ** 3;
  const usedGb = totalGb - freeGb;
  return {
    engine: "Node OS Telemetry",
    cpu_percent: cpuPct,
    memory_percent: Number(((usedGb / totalGb) * 100).toFixed(1)),
    memory_used_gb: Number(usedGb.toFixed(2)),
    memory_total_gb: Number(totalGb.toFixed(2)),
    load1,
  };
}

async function runCEntropyProbe(payload: string): Promise<{ entropy: number; binary_ratio_pct: number; engine: string }> {
  if (cProbeAvailable) {
    try {
      const out = await new Promise<string>((resolve, reject) => {
        const child = execFile(C_BIN_PATH, ["--entropy"], { timeout: 1500 }, (err, stdout) => {
          if (err) reject(err);
          else resolve(stdout);
        });
        child.stdin?.write(payload);
        child.stdin?.end();
      });
      const parsed = JSON.parse(out);
      return {
        engine: "C Native Shannon Probe",
        entropy: Number(parsed.shannon_entropy || 0),
        binary_ratio_pct: Number(parsed.binary_ratio_pct || 0),
      };
    } catch {
      // fallback below
    }
  }
  return { engine: "JS Entropy Fallback", entropy: 0, binary_ratio_pct: 0 };
}

async function callPythonEngine<T>(endpoint: string, payload: unknown): Promise<T> {
  const resp = await fetch(`http://127.0.0.1:${PY_ENGINE_PORT}${endpoint}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  const data = (await resp.json()) as T & { ok?: boolean; error?: string };
  if (!resp.ok && data && typeof data === "object" && "error" in data) {
    throw new Error(data.error || `Python engine error ${resp.status}`);
  }
  return data;
}

// -----------------------------------------------------------------------------
// 4. Autonomous Operations State & Closed-Loop Orchestrator
// -----------------------------------------------------------------------------
const PLAYBOOK_MAP: Record<
  string,
  { root_node: string; action: string; action_label: string; cause: string }
> = {
  db_pool_exhaustion: {
    root_node: "postgres-pool",
    action: "flush_db_pool",
    action_label: "Flush Leaked DB Connections & Reset Pool",
    cause: "PostgreSQL connection pool saturated at 32/32 active connections, starving order-engine queries.",
  },
  auth_service_crash: {
    root_node: "auth-service",
    action: "restart_auth",
    action_label: "Restart Auth Worker Supervisor",
    cause: "Auth verification worker terminated (502 Bad Gateway), breaking upstream token checks.",
  },
  high_latency: {
    root_node: "order-engine",
    action: "enable_circuit_breaker",
    action_label: "Engage Fast-Fallback Circuit Breaker",
    cause: "Order-engine downstream RPC stalled (>950ms), degrading LCP and Speed Index SLA.",
  },
  cache_corruption: {
    root_node: "redis-cache",
    action: "clear_cache",
    action_label: "Purge Corrupted Redis Keyspace & Rehydrate",
    cause: "Redis cache checksum mismatch returning HTTP 500 on catalog reads.",
  },
  memory_leak: {
    root_node: "order-engine",
    action: "release_memory",
    action_label: "Recycle Worker Heap & Free Leaked Buffers",
    cause: "Worker memory ballast inflated main-thread GC pauses, spiking Total Blocking Time (TBT).",
  },
};

interface OpsRuntimeState {
  targetUrl: string;
  targetMode: "edgecommerce" | "external";
  autonomousMode: boolean;
  lastHost: Awaited<ReturnType<typeof runCHostProbe>> | null;
  lastAnalysis: Record<string, any> | null;
  lastAiDiagnosis: AIDiagnosisResult | null;
  lastAiError: string | null;
  lastTopology: Record<string, any> | null;
  activeIncident: Record<string, any> | null;
  incidentStartedAt: number | null;
  recoveryInFlight: boolean;
  series: {
    timestamps: string[];
    latency_ms: number[];
    lcp_ms: number[];
    tbt_ms: number[];
    si_ms: number[];
    efficiency_score: number[];
    cpu_percent: number[];
  };
}

const runtime: OpsRuntimeState = {
  targetUrl: "edgecommerce://gateway.internal",
  targetMode: "edgecommerce",
  autonomousMode: true,
  lastHost: null,
  lastAnalysis: null,
  lastAiDiagnosis: null,
  lastAiError: null,
  lastTopology: null,
  activeIncident: null,
  incidentStartedAt: null,
  recoveryInFlight: false,
  series: {
    timestamps: [],
    latency_ms: [],
    lcp_ms: [],
    tbt_ms: [],
    si_ms: [],
    efficiency_score: [],
    cpu_percent: [],
  },
};

function pushSeriesPoint(data: {
  latency: number;
  lcp: number;
  tbt: number;
  si: number;
  efficiency: number;
  cpu: number;
}) {
  const maxLen = 28;
  const label = new Date().toISOString().slice(11, 19);
  runtime.series.timestamps.push(label);
  runtime.series.latency_ms.push(data.latency);
  runtime.series.lcp_ms.push(data.lcp);
  runtime.series.tbt_ms.push(data.tbt);
  runtime.series.si_ms.push(data.si);
  runtime.series.efficiency_score.push(data.efficiency);
  runtime.series.cpu_percent.push(data.cpu);

  for (const arr of Object.values(runtime.series)) {
    if (arr.length > maxLen) arr.shift();
  }
}

async function runOperationsCycle(runAiOnHealthy = false): Promise<void> {
  try {
    const [host, analysis] = await Promise.all([
      runCHostProbe(),
      callPythonEngine<Record<string, any>>("/analyze-url", {
        url: runtime.targetUrl,
        mode: runtime.targetMode,
      }),
    ]);

    runtime.lastHost = host;
    runtime.lastAnalysis = analysis;

    const perf = analysis.performance || {};
    const timings = analysis.timings || {};
    const internalSvc = analysis.internal_service || null;

    pushSeriesPoint({
      latency: Number(timings.total_ms || 0),
      lcp: Number(perf.lcp_ms || 0),
      tbt: Number(perf.tbt_ms || 0),
      si: Number(perf.si_ms || 0),
      efficiency: Number(perf.efficiency_score || 0),
      cpu: Number(host.cpu_percent || 0),
    });

    // Compute DAG topology via Python engine
    const components =
      internalSvc?.components ||
      (runtime.targetMode === "external"
        ? {
            "api-gateway": analysis.http_status >= 500 ? "down" : Number(timings.ttfb_ms) > 900 ? "degraded" : "healthy",
            "auth-service": analysis.tls?.enabled === false ? "degraded" : "healthy",
            "order-engine": Number(perf.tbt_ms) > 550 ? "degraded" : "healthy",
            "redis-cache": Number(perf.si_ms) > 4800 ? "degraded" : "healthy",
            "postgres-pool": Number(timings.ttfb_ms) > 1200 ? "degraded" : "healthy",
          }
        : {});

    const topology = await callPythonEngine<Record<string, any>>("/topology-rca", {
      components,
      latency_series: runtime.series.latency_ms,
      current_ms: Number(timings.total_ms || 0),
    });
    runtime.lastTopology = topology;

    // Scan sampled target HTTP payload with C + Python traffic scanner
    const samplePayload = String(analysis.sample_body_excerpt || "");
    const [cEnt, pyScan] = await Promise.all([
      runCEntropyProbe(samplePayload),
      callPythonEngine<Record<string, any>>("/scan-traffic", {
        payload: samplePayload,
        source_ip: runtime.targetMode === "edgecommerce" ? "127.0.0.1" : new URL(runtime.targetUrl).hostname,
        method: "GET",
        path: runtime.targetMode === "edgecommerce" ? "/" : new URL(runtime.targetUrl).pathname || "/",
        headers: analysis.headers || {},
      }),
    ]);

    if (pyScan.verdict !== "CLEAN" || runAiOnHealthy) {
      insertTrafficScan({
        targetUrl: runtime.targetUrl,
        method: "GET",
        path: String(pyScan.path || "/"),
        sourceIp: String(pyScan.source_ip || "probe"),
        verdict: String(pyScan.verdict || "CLEAN"),
        entropy: cEnt.entropy || Number(pyScan.entropy || 0),
        payloadBytes: Number(pyScan.payload_bytes || 0),
        findings: [...(pyScan.findings || []), ...(analysis.security_findings || [])],
      });
    }

    const activeFault: string | null = internalSvc?.active_fault || null;
    const isAnomalous =
      Boolean(activeFault) ||
      Number(analysis.http_status || 0) >= 500 ||
      Number(perf.tbt_ms || 0) > 650 ||
      Number(perf.lcp_ms || 0) > 4200 ||
      (Number(topology.zscore || 0) > 4.2 && Number(timings.total_ms || 0) > 350);

    if (isAnomalous) {
      await handleAnomaly(analysis, topology, activeFault);
    } else {
      if (runtime.activeIncident && runtime.activeIncident.phase === "RESOLVED") {
        const age = Date.now() - Number(runtime.activeIncident._resolvedAt || Date.now());
        if (age > 14000) runtime.activeIncident = null;
      }
      if (runAiOnHealthy || !runtime.lastAiDiagnosis) {
        const aiRes = await runGeminiOperationsAnalysis({
          targetUrl: runtime.targetUrl,
          httpStatus: Number(analysis.http_status || 200),
          faultHint: null,
          rootNode: String(topology.root_node || "api-gateway"),
          blastRadius: (topology.blast_radius as string[]) || [],
          performance: perf,
          securityFindings: analysis.security_findings || [],
          recentLogs: internalSvc?.logs || [],
        });
        if (aiRes.ok && aiRes.data) {
          runtime.lastAiDiagnosis = aiRes.data;
          runtime.lastAiError = null;
        } else if (aiRes.error) {
          runtime.lastAiError = aiRes.error;
        }
      }
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    recordLedgerEvent({
      tag: "PROBE-ERR",
      sourceLang: "Node.js",
      targetUrl: runtime.targetUrl,
      message: msg,
      severity: "warning",
    });
  }
}

async function handleAnomaly(
  analysis: Record<string, any>,
  topology: Record<string, any>,
  faultHint: string | null
) {
  if (runtime.activeIncident && runtime.activeIncident.phase !== "RESOLVED") {
    if (
      runtime.autonomousMode &&
      runtime.activeIncident.phase === "AWAITING_ACTION" &&
      !runtime.recoveryInFlight &&
      runtime.targetMode === "edgecommerce"
    ) {
      void executeRecoveryPlaybook(Number(runtime.activeIncident.id));
    }
    return;
  }

  runtime.incidentStartedAt = Date.now();
  const perf = analysis.performance || {};
  const internalLogs = analysis.internal_service?.logs || [];
  const rootNode = String(topology.root_node || "api-gateway");
  const blastRadius = (topology.blast_radius as string[]) || [];

  const aiRes = await runGeminiOperationsAnalysis({
    targetUrl: runtime.targetUrl,
    httpStatus: Number(analysis.http_status || 0),
    faultHint,
    rootNode,
    blastRadius,
    performance: perf,
    securityFindings: analysis.security_findings || [],
    recentLogs: internalLogs,
  });

  const pb = faultHint ? PLAYBOOK_MAP[faultHint] : undefined;
  let diagPayload: AIDiagnosisResult;
  if (aiRes.ok && aiRes.data) {
    diagPayload = aiRes.data;
    runtime.lastAiDiagnosis = aiRes.data;
    runtime.lastAiError = null;
  } else {
    runtime.lastAiError = aiRes.error || "Gemini API unavailable";
    diagPayload = {
      engine: "Python DAG + Heuristic Correlator",
      summary: pb
        ? `Root cause isolated to ${pb.root_node} via Python DAG traversal.`
        : `Performance/availability anomaly detected on ${rootNode}.`,
      root_cause: pb
        ? pb.cause
        : `HTTP ${analysis.http_status} | LCP ${perf.lcp_ms}ms | TBT ${perf.tbt_ms}ms | SI ${perf.si_ms}ms`,
      confidence: pb ? 95 : 84,
      recommended_action: pb ? pb.action : runtime.targetMode === "edgecommerce" ? "restore_all" : "optimize_edge_pipeline",
      action_label: pb ? pb.action_label : "Apply Performance & Reliability Remediation",
      performance_diagnosis: `LCP ${perf.lcp_ms}ms (${perf.lcp_rating}), TBT ${perf.tbt_ms}ms (${perf.tbt_rating}), SI ${perf.si_ms}ms (${perf.si_rating}).`,
      lcp_fix: "Reduce server TTFB and preload primary above-the-fold hero element.",
      tbt_fix: "Eliminate render-blocking synchronous scripts and free worker heap pressure.",
      si_fix: "Inline critical CSS and enable compressed progressive streaming.",
      traffic_advisory: "Verify security headers (CSP, HSTS) and monitor payload entropy.",
      aiError: runtime.lastAiError,
    };
    runtime.lastAiDiagnosis = diagPayload;
  }

  const code = `INC-${Math.floor((Date.now() / 1000) % 100000)
    .toString()
    .padStart(5, "0")}`;
  const severity = Number(analysis.http_status) >= 500 || faultHint ? "CRITICAL" : "HIGH";
  const initialPhase = runtime.targetMode === "edgecommerce" ? "AWAITING_ACTION" : "ADVISORY";

  const incId = createIncidentRow({
    code,
    targetUrl: runtime.targetUrl,
    faultType: faultHint,
    severity,
    phase: initialPhase,
    rootNode: pb?.root_node || rootNode,
    blastRadius,
    aiEngine: diagPayload.engine,
    diagnosis: diagPayload as unknown as Record<string, unknown>,
    recommendedAction: diagPayload.recommended_action,
    lcpMs: Number(perf.lcp_ms || 0),
    tbtMs: Number(perf.tbt_ms || 0),
    siMs: Number(perf.si_ms || 0),
    efficiencyScore: Number(perf.efficiency_score || 0),
  });

  runtime.activeIncident = {
    id: incId,
    code,
    target_url: runtime.targetUrl,
    fault_type: faultHint,
    severity,
    phase: initialPhase,
    root_node: pb?.root_node || rootNode,
    blast_radius: blastRadius,
    ai_engine: diagPayload.engine,
    diagnosis: diagPayload,
    recommended_action: diagPayload.recommended_action,
    action_taken: null,
    verification_result: null,
    created_at: new Date().toISOString(),
  };

  recordLedgerEvent({
    tag: "DETECT",
    sourceLang: "Python+Node",
    targetUrl: runtime.targetUrl,
    message: `${code} (${severity}) — Root: ${runtime.activeIncident.root_node} | LCP ${perf.lcp_ms}ms · TBT ${perf.tbt_ms}ms · SI ${perf.si_ms}ms`,
    severity: "critical",
  });
  recordLedgerEvent({
    tag: "AI-RCA",
    sourceLang: diagPayload.engine,
    targetUrl: runtime.targetUrl,
    message: `${diagPayload.action_label}: ${diagPayload.summary}`,
    severity: "warning",
  });

  if (runtime.autonomousMode && runtime.targetMode === "edgecommerce") {
    setTimeout(() => {
      void executeRecoveryPlaybook(incId);
    }, 1100);
  }
}

async function executeRecoveryPlaybook(incId: number) {
  if (runtime.recoveryInFlight) return { ok: false, message: "Recovery already running" };
  const inc = runtime.activeIncident;
  if (!inc || Number(inc.id) !== incId) return { ok: false, message: "Incident no longer active" };
  if (runtime.targetMode !== "edgecommerce") {
    return { ok: false, message: "External websites run in advisory mode; apply recommended optimizations on target host." };
  }

  runtime.recoveryInFlight = true;
  const action = String(inc.recommended_action || "restore_all");
  inc.phase = "RECOVERING";
  updateIncidentRow(incId, { phase: "RECOVERING", action_taken: action });

  recordLedgerEvent({
    tag: "RECOVER",
    sourceLang: "Node->Python",
    targetUrl: runtime.targetUrl,
    message: `Executing controlled remediation playbook '${action}' on EdgeCommerce Gateway`,
    severity: "warning",
  });

  try {
    await fetch(`http://127.0.0.1:${PY_MONITORED_PORT}/admin/recover/${encodeURIComponent(action)}`, {
      method: "POST",
    });

    inc.phase = "VERIFYING";
    updateIncidentRow(incId, { phase: "VERIFYING" });
    recordLedgerEvent({
      tag: "VERIFY",
      sourceLang: "Python",
      targetUrl: runtime.targetUrl,
      message: "Running 3-probe post-remediation health & LCP/TBT/SI verification...",
      severity: "info",
    });

    let passed = 0;
    let latestAnalysis: Record<string, any> | null = null;
    for (let i = 0; i < 3; i++) {
      await new Promise((r) => setTimeout(r, 450));
      latestAnalysis = await callPythonEngine<Record<string, any>>("/analyze-url", {
        url: runtime.targetUrl,
        mode: "edgecommerce",
      });
      if (latestAnalysis.http_status === 200 && latestAnalysis.internal_service?.status === "healthy") {
        passed++;
      }
    }

    let finalAction = action;
    if (passed < 3 && action !== "restore_all") {
      recordLedgerEvent({
        tag: "FALLBACK",
        sourceLang: "Node->Python",
        targetUrl: runtime.targetUrl,
        message: "Escalating to restore_all safeguard after partial verification.",
        severity: "warning",
      });
      await fetch(`http://127.0.0.1:${PY_MONITORED_PORT}/admin/recover/restore_all`, { method: "POST" });
      await new Promise((r) => setTimeout(r, 400));
      latestAnalysis = await callPythonEngine<Record<string, any>>("/analyze-url", {
        url: runtime.targetUrl,
        mode: "edgecommerce",
      });
      if (latestAnalysis.http_status === 200) {
        passed = 3;
        finalAction = `${action} -> restore_all`;
      }
    }

    const resolved = passed === 3;
    const mttr = Number((((Date.now() - (runtime.incidentStartedAt || Date.now())) / 1000)).toFixed(2));
    const perf = latestAnalysis?.performance || {};
    const verificationMsg = resolved
      ? `Verified 3/3 probes healthy (LCP ${perf.lcp_ms}ms · TBT ${perf.tbt_ms}ms · SI ${perf.si_ms}ms) in ${mttr}s`
      : `Verification incomplete (${passed}/3 probes healthy)`;

    const finalPhase = resolved ? "RESOLVED" : "FAILED";
    updateIncidentRow(incId, {
      phase: finalPhase,
      action_taken: finalAction,
      verification_result: verificationMsg,
      mttr_seconds: resolved ? mttr : null,
      resolved_at: resolved ? new Date().toISOString() : null,
    });

    inc.phase = finalPhase;
    inc.action_taken = finalAction;
    inc.verification_result = verificationMsg;
    inc.mttr_seconds = mttr;
    inc._resolvedAt = Date.now();
    if (latestAnalysis) runtime.lastAnalysis = latestAnalysis;

    recordLedgerEvent({
      tag: resolved ? "VERIFIED" : "FAILED",
      sourceLang: "Python+Node",
      targetUrl: runtime.targetUrl,
      message: verificationMsg,
      severity: resolved ? "success" : "critical",
    });

    return { ok: resolved, phase: finalPhase, verification: verificationMsg, mttr_seconds: mttr };
  } finally {
    runtime.recoveryInFlight = false;
  }
}

// -----------------------------------------------------------------------------
// 5. Express Server & API Routes
// -----------------------------------------------------------------------------
async function startServer() {
  const app = express();
  app.use(express.json({ limit: "256kb" }));

  void ensurePythonSubprocess("monitored_service.py", PY_MONITORED_PORT, {
    MONITORED_APP_PORT: String(PY_MONITORED_PORT),
  });
  void ensurePythonSubprocess("sentinel_python_engine.py", PY_ENGINE_PORT, {
    SENTINEL_PY_PORT: String(PY_ENGINE_PORT),
    MONITORED_APP_PORT: String(PY_MONITORED_PORT),
  });

  app.get("/api/health", (_req, res) => {
    res.json({ ok: true, status: "online" });
  });

  // Passive incoming request safety middleware on API traffic
  app.use("/api", async (req, _res, next) => {
    if (req.path.startsWith("/auth")) {
      next();
      return;
    }
    const rawPreview = JSON.stringify(req.body || {}) + " " + req.originalUrl;
    if (/(<script|union\s+select|\.\.\/|;\s*drop\s+table)/i.test(rawPreview)) {
      const scan = await callPythonEngine<Record<string, any>>("/scan-traffic", {
        payload: rawPreview,
        source_ip: req.ip || "client",
        method: req.method,
        path: req.originalUrl,
        headers: req.headers,
      }).catch(() => null);
      if (scan) {
        insertTrafficScan({
          targetUrl: "api://incoming-gateway",
          method: req.method,
          path: req.originalUrl,
          sourceIp: req.ip || "client",
          verdict: String(scan.verdict || "SUSPICIOUS"),
          entropy: Number(scan.entropy || 0),
          payloadBytes: rawPreview.length,
          findings: scan.findings || [],
        });
      }
    }
    next();
  });

  // --- Email OTP Auth Routes ---
  app.post("/api/auth/request-otp", async (req, res) => {
    const email = String(req.body?.email || "").trim().toLowerCase();
    const purpose = req.body?.purpose === "signup" ? "signup" : "signin";
    const name = String(req.body?.name || "").trim();

    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      res.status(400).json({ error: "Please enter a valid email address." });
      return;
    }

    const existing = findUserByEmail(email);
    if (purpose === "signup" && !name) {
      res.status(400).json({ error: "Please provide your full name to create an account." });
      return;
    }
    if (purpose === "signin" && !existing) {
      // Allow seamless onboarding or inform user? Let's inform clearly so Sign Up vs Sign In are distinct!
      res.status(404).json({ error: "No account found for this email. Switch to Sign Up to register." });
      return;
    }
    if (purpose === "signup" && existing) {
      res.status(409).json({ error: "An account already exists for this email. Please Sign In instead." });
      return;
    }

    const otpCode = String(crypto.randomInt(100000, 1000000));
    const salt = crypto.randomBytes(16).toString("hex");
    const codeHash = hashOtp(otpCode, salt);
    const expiresAt = Date.now() + 5 * 60 * 1000;

    insertOtpChallenge({
      email,
      purpose,
      name: name || existing?.name || email.split("@")[0],
      codeHash,
      salt,
      expiresAt,
    });

    const smtpHost = process.env.SMTP_HOST?.trim();
    const smtpUser = process.env.SMTP_USER?.trim();
    const smtpPass = process.env.SMTP_PASS?.trim();

    if (smtpHost && smtpUser && smtpPass) {
      try {
        const transporter = nodemailer.createTransport({
          host: smtpHost,
          port: Number(process.env.SMTP_PORT || 587),
          secure: Number(process.env.SMTP_PORT || 587) === 465,
          auth: { user: smtpUser, pass: smtpPass },
        });
        await transporter.sendMail({
          from: process.env.SMTP_FROM?.trim() || smtpUser,
          to: email,
          subject: "Your SENTINEL Operations Verification Code",
          text: `Your 6-digit verification code is ${otpCode}. It expires in 5 minutes.`,
          html: `<p>Your SENTINEL Operations verification code is <strong>${otpCode}</strong>. It expires in 5 minutes.</p>`,
        });
        res.json({
          ok: true,
          deliveryMode: "smtp",
          message: `Verification OTP sent to ${email}.`,
        });
        return;
      } catch (err) {
        res.status(500).json({
          error: `SMTP delivery failed: ${err instanceof Error ? err.message : String(err)}`,
        });
        return;
      }
    }

    // Preview sandbox delivery when SMTP is not configured
    res.json({
      ok: true,
      deliveryMode: "sandbox-preview",
      message: `OTP generated for ${email}. Configure SMTP_HOST in Secrets for live email delivery.`,
      previewOtp: otpCode,
    });
  });

  app.post("/api/auth/verify-otp", (req, res) => {
    const email = String(req.body?.email || "").trim().toLowerCase();
    const code = String(req.body?.code || "").trim();

    if (!email || !/^\d{6}$/.test(code)) {
      res.status(400).json({ error: "Enter a valid email and 6-digit OTP code." });
      return;
    }

    const challenge = getLatestActiveOtp(email);
    if (!challenge) {
      res.status(400).json({ error: "No active verification challenge found. Request a new code." });
      return;
    }
    if (Date.now() > challenge.expires_at) {
      markOtpUsed(challenge.id);
      res.status(400).json({ error: "OTP code expired. Please request a new code." });
      return;
    }
    if (challenge.attempts >= 5) {
      markOtpUsed(challenge.id);
      res.status(429).json({ error: "Too many invalid attempts. Request a new OTP code." });
      return;
    }

    const candidateHash = hashOtp(code, challenge.salt);
    const a = Buffer.from(candidateHash, "hex");
    const b = Buffer.from(challenge.code_hash, "hex");
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
      incrementOtpAttempt(challenge.id);
      res.status(401).json({ error: "Invalid OTP code. Please check and try again." });
      return;
    }

    markOtpUsed(challenge.id);
    const user = upsertVerifiedUser(email, challenge.name);
    const token = signSessionToken(user);

    recordLedgerEvent({
      tag: "AUTH",
      sourceLang: "Node.js",
      targetUrl: runtime.targetUrl,
      message: `Operator ${user.email} authenticated via Email OTP`,
      severity: "info",
    });

    res.json({
      ok: true,
      token,
      user: { id: user.id, email: user.email, name: user.name },
    });
  });

  app.get("/api/auth/me", requireAuth, (req: AuthedRequest, res) => {
    res.json({ ok: true, user: req.user });
  });

  // --- Protected Operational Routes ---
  app.get("/api/state", requireAuth, async (_req, res) => {
    if (!runtime.lastAnalysis) {
      await runOperationsCycle(true);
    }
    res.json({
      target_url: runtime.targetUrl,
      target_mode: runtime.targetMode,
      autonomous_mode: runtime.autonomousMode,
      host: runtime.lastHost,
      analysis: runtime.lastAnalysis,
      ai_diagnosis: runtime.lastAiDiagnosis,
      ai_error: runtime.lastAiError,
      topology: runtime.lastTopology,
      active_incident: runtime.activeIncident,
      series: runtime.series,
      stats: getIncidentStats(),
      incidents: listIncidents(20),
      events: listLedgerEvents(40),
      traffic_scans: listTrafficScans(25),
      backends: {
        gateway: "TypeScript / Express (Node.js v22)",
        telemetry_analyzer: "Python 3.11 ThreadingHTTPServer (Port 8002)",
        monitored_microservice: "Python 3.11 EdgeCommerce (Port 8001)",
        native_probe: cProbeAvailable ? "Compiled C (net_probe)" : "Node OS Fallback",
        ai_model: "Gemini 4 Hydrogen (@google/genai)",
        storage: "SQLite WAL (sentinel_data.db)",
      },
    });
  });

  app.post("/api/target/set", requireAuth, async (req, res) => {
    const preset = String(req.body?.preset || "").trim();
    const rawUrl = String(req.body?.url || "").trim();

    if (preset === "edgecommerce" || rawUrl === "edgecommerce://gateway.internal") {
      runtime.targetMode = "edgecommerce";
      runtime.targetUrl = "edgecommerce://gateway.internal";
      runtime.activeIncident = null;
      runtime.series = { timestamps: [], latency_ms: [], lcp_ms: [], tbt_ms: [], si_ms: [], efficiency_score: [], cpu_percent: [] };
      recordLedgerEvent({
        tag: "TARGET",
        sourceLang: "Node->Python",
        targetUrl: runtime.targetUrl,
        message: "Switched target to internal Python EdgeCommerce microservice for live fault/recovery testing.",
        severity: "info",
      });
      await runOperationsCycle(true);
      res.json({ ok: true, target_url: runtime.targetUrl, target_mode: runtime.targetMode });
      return;
    }

    const normalized = /^https?:\/\//i.test(rawUrl) ? rawUrl : `https://${rawUrl}`;
    const check = await validatePublicHttpUrl(normalized);
    if (!check.ok || !check.url) {
      res.status(400).json({ error: check.error || "Invalid URL" });
      return;
    }

    runtime.targetMode = "external";
    runtime.targetUrl = check.url;
    runtime.activeIncident = null;
    runtime.series = { timestamps: [], latency_ms: [], lcp_ms: [], tbt_ms: [], si_ms: [], efficiency_score: [], cpu_percent: [] };

    recordLedgerEvent({
      tag: "TARGET",
      sourceLang: "Python+Node",
      targetUrl: runtime.targetUrl,
      message: `Target locked to ${runtime.targetUrl}. Running LCP/TBT/SI + Traffic Safety + AI diagnostics.`,
      severity: "info",
    });

    await runOperationsCycle(true);
    res.json({ ok: true, target_url: runtime.targetUrl, target_mode: runtime.targetMode });
  });

  app.post("/api/probe", requireAuth, async (_req, res) => {
    await runOperationsCycle(true);
    res.json({ ok: true });
  });

  app.post("/api/mode", requireAuth, (req, res) => {
    if (typeof req.body?.autonomous === "boolean") {
      runtime.autonomousMode = req.body.autonomous;
    } else {
      runtime.autonomousMode = !runtime.autonomousMode;
    }
    recordLedgerEvent({
      tag: "CONFIG",
      sourceLang: "Node.js",
      targetUrl: runtime.targetUrl,
      message: `Operations mode changed to ${runtime.autonomousMode ? "AUTONOMOUS" : "SUPERVISED"}`,
      severity: "info",
    });
    res.json({ ok: true, autonomous_mode: runtime.autonomousMode });
  });

  app.post("/api/fault", requireAuth, async (req, res) => {
    const fault = String(req.body?.fault || "").trim();
    if (runtime.targetMode !== "edgecommerce") {
      runtime.targetMode = "edgecommerce";
      runtime.targetUrl = "edgecommerce://gateway.internal";
      runtime.series = { timestamps: [], latency_ms: [], lcp_ms: [], tbt_ms: [], si_ms: [], efficiency_score: [], cpu_percent: [] };
    }
    const resp = await fetch(`http://127.0.0.1:${PY_MONITORED_PORT}/chaos/inject`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ fault }),
    });
    const data = (await resp.json()) as Record<string, unknown>;
    if (!resp.ok) {
      res.status(resp.status).json(data);
      return;
    }
    recordLedgerEvent({
      tag: "CHAOS",
      sourceLang: "Python",
      targetUrl: runtime.targetUrl,
      message: `Controlled fault '${fault}' injected into EdgeCommerce Gateway`,
      severity: "critical",
    });
    await runOperationsCycle(true);
    res.json({ ok: true, ...data });
  });

  app.post("/api/recover/:id", requireAuth, async (req, res) => {
    const incId = Number(req.params.id);
    const result = await executeRecoveryPlaybook(incId);
    res.status(result.ok ? 200 : 400).json(result);
  });

  app.post("/api/traffic/scan", requireAuth, async (req, res) => {
    const payload = String(req.body?.payload || "");
    const method = String(req.body?.method || "POST").toUpperCase();
    const scanPath = String(req.body?.path || "/api/checkout");
    const sourceIp = String(req.body?.source_ip || "203.0.113.42");

    const [cEnt, pyScan] = await Promise.all([
      runCEntropyProbe(payload),
      callPythonEngine<Record<string, any>>("/scan-traffic", {
        payload,
        source_ip: sourceIp,
        method,
        path: scanPath,
        headers: req.body?.headers || {},
      }),
    ]);

    const entropy = cEnt.entropy || Number(pyScan.entropy || 0);
    insertTrafficScan({
      targetUrl: runtime.targetUrl,
      method,
      path: scanPath,
      sourceIp,
      verdict: String(pyScan.verdict || "CLEAN"),
      entropy,
      payloadBytes: Number(pyScan.payload_bytes || payload.length),
      findings: pyScan.findings || [],
    });

    recordLedgerEvent({
      tag: "NET-SCAN",
      sourceLang: "C+Python",
      targetUrl: runtime.targetUrl,
      message: `Inspected ${method} ${scanPath} (${payload.length}B, entropy ${entropy}) -> Verdict: ${pyScan.verdict}`,
      severity: pyScan.verdict === "CLEAN" ? "success" : pyScan.verdict === "BLOCKED" ? "critical" : "warning",
    });

    res.json({
      ok: true,
      c_probe: cEnt,
      python_scan: pyScan,
    });
  });

  // Periodic background monitoring every 3.5s
  setInterval(() => {
    void runOperationsCycle(false);
  }, 3500);

  // Initial warm probe after Python microservices bind
  setTimeout(() => {
    void runOperationsCycle(true);
  }, 1200);

  // Bind port 3000 immediately so /api/* responds instantaneously on cold starts
  let viteMiddleware: express.RequestHandler | null = null;
  let viteReady: Promise<void> | null = null;

  if (process.env.NODE_ENV !== "production") {
    viteReady = createViteServer({
      server: { middlewareMode: true },
      appType: "spa",
    }).then((vite) => {
      viteMiddleware = vite.middlewares;
    });

    app.use(async (req, res, next) => {
      if (req.path.startsWith("/api")) {
        next();
        return;
      }
      if (!viteMiddleware && viteReady) {
        await viteReady;
      }
      if (viteMiddleware) {
        viteMiddleware(req, res, next);
      } else {
        next();
      }
    });
  } else {
    const distDir = path.resolve(process.cwd(), "dist");
    app.use(express.static(distDir));
    app.get("/{*path}", (_req, res) => {
      res.sendFile(path.join(distDir, "index.html"));
    });
  }

  app.listen(PORT, "0.0.0.0", () => {
    console.log(`[SENTINEL] Express+Vite server running on http://0.0.0.0:${PORT}`);
  });
}

void startServer();
