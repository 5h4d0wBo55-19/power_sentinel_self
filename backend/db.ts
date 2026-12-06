import { DatabaseSync } from "node:sqlite";
import path from "node:path";

const DB_FILE = path.resolve(process.cwd(), "sentinel_data.db");

export const db = new DatabaseSync(DB_FILE);

db.exec(`
  PRAGMA journal_mode = WAL;

  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    created_at TEXT NOT NULL,
    last_login_at TEXT
  );

  CREATE TABLE IF NOT EXISTS otp_challenges (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT NOT NULL,
    purpose TEXT NOT NULL,
    name TEXT NOT NULL,
    code_hash TEXT NOT NULL,
    salt TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    used INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    code TEXT NOT NULL,
    target_url TEXT NOT NULL,
    fault_type TEXT,
    severity TEXT NOT NULL,
    phase TEXT NOT NULL,
    root_node TEXT NOT NULL,
    blast_radius TEXT NOT NULL,
    ai_engine TEXT NOT NULL,
    diagnosis TEXT NOT NULL,
    recommended_action TEXT NOT NULL,
    action_taken TEXT,
    verification_result TEXT,
    mttr_seconds REAL,
    lcp_ms REAL,
    tbt_ms REAL,
    si_ms REAL,
    efficiency_score REAL,
    created_at TEXT NOT NULL,
    resolved_at TEXT
  );

  CREATE TABLE IF NOT EXISTS events_ledger (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_time TEXT NOT NULL,
    tag TEXT NOT NULL,
    source_lang TEXT NOT NULL,
    target_url TEXT NOT NULL,
    message TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'info'
  );

  CREATE TABLE IF NOT EXISTS traffic_scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scanned_at TEXT NOT NULL,
    target_url TEXT NOT NULL,
    method TEXT NOT NULL,
    path TEXT NOT NULL,
    source_ip TEXT NOT NULL,
    verdict TEXT NOT NULL,
    entropy REAL NOT NULL,
    payload_bytes INTEGER NOT NULL,
    findings_json TEXT NOT NULL
  );
`);

export interface UserRow {
  id: number;
  email: string;
  name: string;
  created_at: string;
  last_login_at: string | null;
}

export function findUserByEmail(email: string): UserRow | undefined {
  return db.prepare("SELECT * FROM users WHERE email = ?").get(email) as UserRow | undefined;
}

export function upsertVerifiedUser(email: string, name: string): UserRow {
  const now = new Date().toISOString();
  const existing = findUserByEmail(email);
  if (existing) {
    db.prepare("UPDATE users SET last_login_at = ?, name = COALESCE(NULLIF(?, ''), name) WHERE id = ?").run(
      now,
      name,
      existing.id
    );
    return findUserByEmail(email)!;
  }
  db.prepare("INSERT INTO users (email, name, created_at, last_login_at) VALUES (?, ?, ?, ?)").run(
    email,
    name || email.split("@")[0],
    now,
    now
  );
  return findUserByEmail(email)!;
}

export function insertOtpChallenge(params: {
  email: string;
  purpose: string;
  name: string;
  codeHash: string;
  salt: string;
  expiresAt: number;
}) {
  db.prepare("UPDATE otp_challenges SET used = 1 WHERE email = ? AND used = 0").run(params.email);
  db.prepare(
    "INSERT INTO otp_challenges (email, purpose, name, code_hash, salt, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)"
  ).run(
    params.email,
    params.purpose,
    params.name,
    params.codeHash,
    params.salt,
    params.expiresAt,
    new Date().toISOString()
  );
}

export interface OtpRow {
  id: number;
  email: string;
  purpose: string;
  name: string;
  code_hash: string;
  salt: string;
  expires_at: number;
  attempts: number;
  used: number;
}

export function getLatestActiveOtp(email: string): OtpRow | undefined {
  return db
    .prepare("SELECT * FROM otp_challenges WHERE email = ? AND used = 0 ORDER BY id DESC LIMIT 1")
    .get(email) as OtpRow | undefined;
}

export function incrementOtpAttempt(id: number) {
  db.prepare("UPDATE otp_challenges SET attempts = attempts + 1 WHERE id = ?").run(id);
}

export function markOtpUsed(id: number) {
  db.prepare("UPDATE otp_challenges SET used = 1 WHERE id = ?").run(id);
}

export function recordLedgerEvent(params: {
  tag: string;
  sourceLang: string;
  targetUrl: string;
  message: string;
  severity?: string;
}) {
  const now = new Date().toISOString().slice(11, 19) + "Z";
  db.prepare(
    "INSERT INTO events_ledger (event_time, tag, source_lang, target_url, message, severity) VALUES (?, ?, ?, ?, ?, ?)"
  ).run(now, params.tag, params.sourceLang, params.targetUrl, params.message, params.severity || "info");
}

export function listLedgerEvents(limit = 50) {
  return db.prepare("SELECT * FROM events_ledger ORDER BY id DESC LIMIT ?").all(limit);
}

export function createIncidentRow(params: {
  code: string;
  targetUrl: string;
  faultType: string | null;
  severity: string;
  phase: string;
  rootNode: string;
  blastRadius: string[];
  aiEngine: string;
  diagnosis: Record<string, unknown>;
  recommendedAction: string;
  lcpMs?: number;
  tbtMs?: number;
  siMs?: number;
  efficiencyScore?: number;
}): number {
  const res = db
    .prepare(
      `INSERT INTO incidents (
        code, target_url, fault_type, severity, phase, root_node, blast_radius,
        ai_engine, diagnosis, recommended_action, lcp_ms, tbt_ms, si_ms, efficiency_score, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    )
    .run(
      params.code,
      params.targetUrl,
      params.faultType,
      params.severity,
      params.phase,
      params.rootNode,
      JSON.stringify(params.blastRadius),
      params.aiEngine,
      JSON.stringify(params.diagnosis),
      params.recommendedAction,
      params.lcpMs ?? null,
      params.tbtMs ?? null,
      params.siMs ?? null,
      params.efficiencyScore ?? null,
      new Date().toISOString()
    );
  return Number(res.lastInsertRowid);
}

export function updateIncidentRow(
  id: number,
  fields: {
    phase?: string;
    action_taken?: string;
    verification_result?: string;
    mttr_seconds?: number | null;
    resolved_at?: string | null;
  }
) {
  const entries = Object.entries(fields).filter(([, v]) => v !== undefined);
  if (!entries.length) return;
  const sets = entries.map(([k]) => `${k} = ?`).join(", ");
  const vals = entries.map(([, v]) => v);
  db.prepare(`UPDATE incidents SET ${sets} WHERE id = ?`).run(...vals, id);
}

export function listIncidents(limit = 25) {
  const rows = db.prepare("SELECT * FROM incidents ORDER BY id DESC LIMIT ?").all(limit) as Array<Record<string, unknown>>;
  return rows.map((r) => ({
    ...r,
    blast_radius: safeJson(r.blast_radius as string, []),
    diagnosis: safeJson(r.diagnosis as string, {}),
  }));
}

export function getIncidentStats() {
  const total = (db.prepare("SELECT COUNT(*) as c FROM incidents").get() as { c: number }).c;
  const resolved = (db.prepare("SELECT COUNT(*) as c FROM incidents WHERE phase = 'RESOLVED'").get() as { c: number }).c;
  const avg = (
    db.prepare("SELECT AVG(mttr_seconds) as m FROM incidents WHERE mttr_seconds IS NOT NULL").get() as { m: number | null }
  ).m;
  return {
    total_incidents: total,
    resolved_incidents: resolved,
    avg_mttr_seconds: avg != null ? Number(avg.toFixed(2)) : 0,
  };
}

export function insertTrafficScan(params: {
  targetUrl: string;
  method: string;
  path: string;
  sourceIp: string;
  verdict: string;
  entropy: number;
  payloadBytes: number;
  findings: unknown[];
}) {
  db.prepare(
    `INSERT INTO traffic_scans (scanned_at, target_url, method, path, source_ip, verdict, entropy, payload_bytes, findings_json)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(
    new Date().toISOString(),
    params.targetUrl,
    params.method,
    params.path,
    params.sourceIp,
    params.verdict,
    params.entropy,
    params.payloadBytes,
    JSON.stringify(params.findings)
  );
}

export function listTrafficScans(limit = 30) {
  const rows = db.prepare("SELECT * FROM traffic_scans ORDER BY id DESC LIMIT ?").all(limit) as Array<Record<string, unknown>>;
  return rows.map((r) => ({
    ...r,
    findings: safeJson(r.findings_json as string, []),
  }));
}

function safeJson<T>(raw: string | null | undefined, fallback: T): T {
  if (!raw) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}
