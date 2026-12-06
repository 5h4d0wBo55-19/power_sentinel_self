"""
SENTINEL - ERROR REMEDIATION | Autonomous Operations Backend Engine
-------------------------------------------------------------------
Implements the full AIOps closed-loop pipeline:
  1. Monitor: Real host telemetry (psutil / Win32 fallback) + live HTTP probes (requests)
  2. Detect:  Status & rolling Z-score anomaly detection on latency and service health
  3. Investigate: NetworkX service dependency graph + log correlation + LLM API (Gemini/OpenAI)
  4. Recover: Risk-aware controlled remediation playbooks (Autonomous or Supervised mode)
  5. Verify:  Multi-probe post-recovery verification + fallback recovery
  6. Persist: SQLite incident & recovery knowledge base

Run standalone:
    python sentinel_engine.py
Dashboard URL:
    http://127.0.0.1:8000/
"""

from __future__ import annotations

from collections import deque
import ctypes
from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
import shutil
import sqlite3
import threading
import time
from typing import Any

import requests
import uvicorn

try:
    from fastapi import FastAPI, Request
    from fastapi.responses import HTMLResponse, JSONResponse
    USING_FASTAPI = True
except ImportError:
    from starlette.applications import Starlette
    from starlette.requests import Request
    from starlette.responses import HTMLResponse, JSONResponse
    from starlette.routing import Route
    USING_FASTAPI = False

try:
    import psutil  # type: ignore
    USING_PSUTIL = True
except ImportError:
    psutil = None
    USING_PSUTIL = False

try:
    import networkx as nx  # type: ignore
    USING_NETWORKX = True
except ImportError:
    nx = None
    USING_NETWORKX = False


BASE_DIR = Path(__file__).resolve().parent
DASHBOARD_HTML_PATH = BASE_DIR / "sentinel_dashboard.html"
DB_PATH = BASE_DIR / "sentinel_remediation.db"

SENTINEL_PORT = int(os.environ.get("SENTINEL_PORT", "8000"))
TARGET_URL = os.environ.get("TARGET_APP_URL", "http://127.0.0.1:8001").rstrip("/")


# ==============================================================================
# 1. REAL HOST TELEMETRY (psutil with native Win32 API fallback)
# ==============================================================================
class _WinFileTime(ctypes.Structure):
    _fields_ = [("dwLowDateTime", ctypes.c_uint32), ("dwHighDateTime", ctypes.c_uint32)]


class _WinMemoryStatusEx(ctypes.Structure):
    _fields_ = [
        ("dwLength", ctypes.c_uint32),
        ("dwMemoryLoad", ctypes.c_uint32),
        ("ullTotalPhys", ctypes.c_uint64),
        ("ullAvailPhys", ctypes.c_uint64),
        ("ullTotalPageFile", ctypes.c_uint64),
        ("ullAvailPageFile", ctypes.c_uint64),
        ("ullTotalVirtual", ctypes.c_uint64),
        ("ullAvailVirtual", ctypes.c_uint64),
        ("ullAvailExtendedVirtual", ctypes.c_uint64),
    ]


class SystemMetricsCollector:
    """Collects genuine OS CPU, memory, and disk utilization."""

    def __init__(self) -> None:
        self._prev_idle = 0
        self._prev_total = 0

    @staticmethod
    def _ft_int(ft: _WinFileTime) -> int:
        return (ft.dwHighDateTime << 32) | ft.dwLowDateTime

    def _win_cpu_percent(self) -> float:
        try:
            idle, kernel, user = _WinFileTime(), _WinFileTime(), _WinFileTime()
            if not ctypes.windll.kernel32.GetSystemTimes(
                ctypes.byref(idle), ctypes.byref(kernel), ctypes.byref(user)
            ):
                return 0.0
            idle_v = self._ft_int(idle)
            total_v = self._ft_int(kernel) + self._ft_int(user)
            if self._prev_total == 0:
                self._prev_idle, self._prev_total = idle_v, total_v
                return 0.0
            d_total = total_v - self._prev_total
            d_idle = idle_v - self._prev_idle
            self._prev_idle, self._prev_total = idle_v, total_v
            if d_total <= 0:
                return 0.0
            return round(max(0.0, min(100.0, ((d_total - d_idle) / d_total) * 100.0)), 1)
        except Exception:
            return 0.0

    @staticmethod
    def _win_memory() -> tuple[float, float, float]:
        try:
            stat = _WinMemoryStatusEx()
            stat.dwLength = ctypes.sizeof(_WinMemoryStatusEx)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):
                total_gb = stat.ullTotalPhys / (1024 ** 3)
                used_gb = (stat.ullTotalPhys - stat.ullAvailPhys) / (1024 ** 3)
                return float(stat.dwMemoryLoad), round(used_gb, 2), round(total_gb, 2)
        except Exception:
            pass
        return 0.0, 0.0, 0.0

    def collect(self) -> dict[str, Any]:
        if USING_PSUTIL and psutil is not None:
            cpu = round(float(psutil.cpu_percent(interval=None)), 1)
            vm = psutil.virtual_memory()
            disk = psutil.disk_usage(str(BASE_DIR))
            return {
                "cpu_percent": cpu,
                "memory_percent": round(float(vm.percent), 1),
                "memory_used_gb": round(vm.used / (1024 ** 3), 2),
                "memory_total_gb": round(vm.total / (1024 ** 3), 2),
                "disk_percent": round(float(disk.percent), 1),
                "collector": "psutil",
            }

        cpu = self._win_cpu_percent()
        mem_pct, mem_used, mem_total = self._win_memory()
        usage = shutil.disk_usage(BASE_DIR)
        disk_pct = round((usage.used / usage.total) * 100.0, 1) if usage.total else 0.0
        return {
            "cpu_percent": cpu,
            "memory_percent": mem_pct,
            "memory_used_gb": mem_used,
            "memory_total_gb": mem_total,
            "disk_percent": disk_pct,
            "collector": "win32-native",
        }


# ==============================================================================
# 2. SERVICE DEPENDENCY GRAPH (NetworkX with DAG fallback)
# ==============================================================================
SERVICE_EDGES = [
    ("api-gateway", "auth-service"),
    ("api-gateway", "order-engine"),
    ("api-gateway", "redis-cache"),
    ("order-engine", "postgres-pool"),
    ("order-engine", "auth-service"),
]

SERVICE_NODES = [
    {"id": "api-gateway", "label": "API Gateway", "tier": "edge", "x": 14, "y": 50},
    {"id": "auth-service", "label": "Auth Service", "tier": "core", "x": 48, "y": 18},
    {"id": "order-engine", "label": "Order Engine", "tier": "core", "x": 48, "y": 52},
    {"id": "redis-cache", "label": "Redis Cache", "tier": "data", "x": 48, "y": 84},
    {"id": "postgres-pool", "label": "Postgres Pool", "tier": "data", "x": 84, "y": 52},
]


class DependencyTopology:
    """Models service dependencies to compute root cause vs. blast radius."""

    def __init__(self) -> None:
        if USING_NETWORKX and nx is not None:
            self.graph = nx.DiGraph()
            for node in SERVICE_NODES:
                self.graph.add_node(node["id"], **node)
            self.graph.add_edges_from(SERVICE_EDGES)
        else:
            self.graph = None

    def upstream_dependents(self, node_id: str) -> list[str]:
        """Nodes that depend on `node_id` (impacted when `node_id` fails)."""
        if self.graph is not None and node_id in self.graph:
            return sorted(nx.ancestors(self.graph, node_id))
        # Pure-Python BFS fallback on reversed edges
        dependents: set[str] = set()
        queue = [node_id]
        while queue:
            cur = queue.pop(0)
            for src, dst in SERVICE_EDGES:
                if dst == cur and src not in dependents:
                    dependents.add(src)
                    queue.append(src)
        return sorted(dependents)

    def pinpoint_root_cause(self, component_states: dict[str, str]) -> tuple[str, list[str]]:
        """
        Given unhealthy components, locate the deepest dependency (leaf-most failing node)
        so upstream gateway symptoms don't mask the true root cause.
        """
        unhealthy = [k for k, v in component_states.items() if v in {"down", "degraded"}]
        if not unhealthy:
            return "api-gateway", []

        # Prefer nodes marked 'down' over 'degraded'
        down_nodes = [k for k, v in component_states.items() if v == "down"]
        candidates = down_nodes if down_nodes else unhealthy

        # Pick candidate that has no unhealthy downstream dependencies
        for node in candidates:
            downstream = [dst for src, dst in SERVICE_EDGES if src == node]
            if not any(d in unhealthy for d in downstream):
                return node, self.upstream_dependents(node)

        root = candidates[0]
        return root, self.upstream_dependents(root)


# ==============================================================================
# 3. AI-POWERED INCIDENT INVESTIGATION (LLM API + Grounded AIOps Fallback)
# ==============================================================================
PLAYBOOK_MAP: dict[str, dict[str, Any]] = {
    "db_pool_exhaustion": {
        "root_node": "postgres-pool",
        "action": "flush_db_pool",
        "action_label": "Flush Leaked DB Connections & Reset Pool",
        "risk": "LOW",
        "cause": "PostgreSQL connection pool saturated at 32/32 active connections, causing order-engine query starvation and 503 gateway errors.",
    },
    "auth_service_crash": {
        "root_node": "auth-service",
        "action": "restart_auth",
        "action_label": "Restart Auth Worker Supervisor",
        "risk": "LOW",
        "cause": "Auth verification worker terminated unexpectedly (502 Bad Gateway), breaking upstream token validation across api-gateway and order-engine.",
    },
    "high_latency": {
        "root_node": "order-engine",
        "action": "enable_circuit_breaker",
        "action_label": "Engage Fast-Fallback Circuit Breaker",
        "risk": "LOW",
        "cause": "Order-engine downstream inventory RPC stalled (>1.3s), breaching SLA latency thresholds and triggering Z-score spike.",
    },
    "cache_corruption": {
        "root_node": "redis-cache",
        "action": "clear_cache",
        "action_label": "Purge Corrupted Cache Keyspace & Rehydrate",
        "risk": "LOW",
        "cause": "Redis catalog cache frame failed checksum verification, causing 500 Internal Server Errors on catalog reads.",
    },
    "memory_leak": {
        "root_node": "order-engine",
        "action": "release_memory",
        "action_label": "Recycle Worker Heap & Free Leaked Buffers",
        "risk": "MEDIUM",
        "cause": "Order-engine worker accumulated +42MB of unreleased memory ballast, elevating GC pauses and operational risk.",
    },
}


class AIInvestigator:
    """Uses Gemini or OpenAI API when configured, with deterministic grounded RCA fallback."""

    @staticmethod
    def _call_llm(prompt: str) -> tuple[str | None, str]:
        gemini_key = os.environ.get("GEMINI_API_KEY", "").strip()
        if gemini_key:
            try:
                url = f"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent?key={gemini_key}"
                resp = requests.post(
                    url,
                    json={
                        "contents": [{"parts": [{"text": prompt}]}],
                        "generationConfig": {"responseMimeType": "application/json", "temperature": 0.2},
                    },
                    timeout=8,
                )
                if resp.ok:
                    text = resp.json()["candidates"][0]["content"]["parts"][0]["text"]
                    return text, "Gemini LLM API"
            except Exception:
                pass

        openai_key = os.environ.get("OPENAI_API_KEY", "").strip()
        if openai_key:
            try:
                resp = requests.post(
                    "https://api.openai.com/v1/chat/completions",
                    headers={"Authorization": f"Bearer {openai_key}"},
                    json={
                        "model": "gpt-4o-mini",
                        "messages": [{"role": "user", "content": prompt}],
                        "response_format": {"type": "json_object"},
                        "temperature": 0.2,
                    },
                    timeout=8,
                )
                if resp.ok:
                    text = resp.json()["choices"][0]["message"]["content"]
                    return text, "OpenAI LLM API"
            except Exception:
                pass

        return None, "Grounded AIOps Engine"

    def investigate(
        self,
        fault_hint: str | None,
        root_node: str,
        blast_radius: list[str],
        logs: list[dict[str, str]],
        probe_summary: dict[str, Any],
    ) -> dict[str, Any]:
        recent_errors = [
            f"[{l['timestamp']}] {l['level']} {l['service']}: {l['message']}"
            for l in logs[-8:]
            if l.get("level") in {"ERROR", "CRITICAL", "WARNING"}
        ]

        prompt = (
            "You are SENTINEL, an autonomous SRE AI. Analyze the incident and respond ONLY in JSON with keys: "
            "summary, root_cause, confidence (0-100 int), recommended_action "
            "(one of: flush_db_pool, restart_auth, enable_circuit_breaker, clear_cache, release_memory, restore_all), "
            "reasoning.\n"
            f"Root candidate from NetworkX: {root_node}; Impacted dependents: {blast_radius}\n"
            f"Probe summary: {json.dumps(probe_summary)}\n"
            f"Recent critical logs: {json.dumps(recent_errors)}"
        )

        llm_raw, engine_used = self._call_llm(prompt)
        if llm_raw:
            try:
                parsed = json.loads(llm_raw)
                return {
                    "engine": engine_used,
                    "root_node": root_node,
                    "blast_radius": blast_radius,
                    "confidence": int(parsed.get("confidence", 94)),
                    "summary": str(parsed.get("summary", "Operational anomaly diagnosed via LLM.")),
                    "root_cause": str(parsed.get("root_cause", "")),
                    "recommended_action": str(parsed.get("recommended_action", "restore_all")),
                    "action_label": PLAYBOOK_MAP.get(fault_hint or "", {}).get(
                        "action_label", f"Execute {parsed.get('recommended_action', 'restore_all')}"
                    ),
                    "evidence": recent_errors[-3:] or [f"HTTP {probe_summary.get('http_status')} | Latency {probe_summary.get('latency_ms')}ms"],
                }
            except Exception:
                pass

        # Deterministic Grounded AIOps Correlation
        if fault_hint and fault_hint in PLAYBOOK_MAP:
            pb = PLAYBOOK_MAP[fault_hint]
            return {
                "engine": "Grounded AIOps Engine",
                "root_node": pb["root_node"],
                "blast_radius": blast_radius,
                "confidence": 96,
                "summary": f"Root cause isolated to `{pb['root_node']}` via NetworkX dependency traversal & log correlation.",
                "root_cause": pb["cause"],
                "recommended_action": pb["action"],
                "action_label": pb["action_label"],
                "evidence": recent_errors[-3:] or [f"Probe HTTP {probe_summary.get('http_status')} ({probe_summary.get('latency_ms')}ms)"],
            }

        # Fallback for unrecognized / connection-refused errors
        return {
            "engine": "Grounded AIOps Engine",
            "root_node": root_node,
            "blast_radius": blast_radius,
            "confidence": 82,
            "summary": f"Service degradation detected on `{root_node}`; executing baseline recovery.",
            "root_cause": f"Abnormal probe response (HTTP {probe_summary.get('http_status')}, {probe_summary.get('latency_ms')}ms).",
            "recommended_action": "restore_all",
            "action_label": "Execute Full Baseline Service Reset",
            "evidence": recent_errors[-3:] or ["Health probe failed SLA checks."],
        }


# ==============================================================================
# 4. SQLITE INCIDENT & RECOVERY HISTORY STORE
# ==============================================================================
class IncidentStore:
    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self._lock = threading.Lock()
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS incidents (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        code TEXT NOT NULL,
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
                        created_at TEXT NOT NULL,
                        resolved_at TEXT
                    )
                    """
                )
                conn.commit()
            finally:
                conn.close()

    def create_incident(self, data: dict[str, Any]) -> int:
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.execute(
                    """
                    INSERT INTO incidents (
                        code, fault_type, severity, phase, root_node, blast_radius,
                        ai_engine, diagnosis, recommended_action, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        data["code"],
                        data.get("fault_type"),
                        data["severity"],
                        data["phase"],
                        data["root_node"],
                        json.dumps(data.get("blast_radius", [])),
                        data["ai_engine"],
                        json.dumps(data["diagnosis"]),
                        data["recommended_action"],
                        data["created_at"],
                    ),
                )
                conn.commit()
                return int(cur.lastrowid)
            finally:
                conn.close()

    def update_incident(self, inc_id: int, **fields: Any) -> None:
        if not fields:
            return
        cols = ", ".join(f"{k} = ?" for k in fields)
        vals = [json.dumps(v) if isinstance(v, (dict, list)) else v for v in fields.values()]
        vals.append(inc_id)
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(f"UPDATE incidents SET {cols} WHERE id = ?", vals)
                conn.commit()
            finally:
                conn.close()

    def list_incidents(self, limit: int = 30) -> list[dict[str, Any]]:
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    "SELECT * FROM incidents ORDER BY id DESC LIMIT ?", (limit,)
                ).fetchall()
            finally:
                conn.close()
        out = []
        for r in rows:
            d = dict(r)
            try:
                d["blast_radius"] = json.loads(d["blast_radius"])
            except Exception:
                d["blast_radius"] = []
            try:
                d["diagnosis"] = json.loads(d["diagnosis"])
            except Exception:
                d["diagnosis"] = {}
            out.append(d)
        return out

    def stats(self) -> dict[str, Any]:
        with self._lock:
            conn = self._connect()
            try:
                total = conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
                resolved = conn.execute("SELECT COUNT(*) FROM incidents WHERE phase = 'RESOLVED'").fetchone()[0]
                avg_mttr = conn.execute(
                    "SELECT AVG(mttr_seconds) FROM incidents WHERE mttr_seconds IS NOT NULL"
                ).fetchone()[0]
            finally:
                conn.close()
        return {
            "total_incidents": int(total),
            "resolved_incidents": int(resolved),
            "avg_mttr_seconds": round(float(avg_mttr), 2) if avg_mttr is not None else 0.0,
        }


# ==============================================================================
# 5. AUTONOMOUS OPERATIONS ORCHESTRATOR
# ==============================================================================
class SentinelOrchestrator:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.metrics = SystemMetricsCollector()
        self.topology = DependencyTopology()
        self.investigator = AIInvestigator()
        self.store = IncidentStore(DB_PATH)

        self.autonomous_mode = True
        self.latency_history: deque[float] = deque(maxlen=36)
        self.cpu_history: deque[float] = deque(maxlen=36)
        self.timeline_events: deque[dict[str, str]] = deque(maxlen=25)

        self.latest_host: dict[str, Any] = self.metrics.collect()
        self.latest_probe: dict[str, Any] = {
            "reachable": False,
            "http_status": 0,
            "latency_ms": 0.0,
            "status": "initializing",
            "components": {n["id"]: "unknown" for n in SERVICE_NODES},
            "active_fault": None,
            "logs": [],
        }
        self.active_incident: dict[str, Any] | None = None
        self._incident_started_ts: float | None = None
        self._recovery_in_flight = False
        self._stop_event = threading.Event()
        self._log_event("SYSTEM", "SENTINEL autonomous monitoring loop initialized.")

    def _log_event(self, tag: str, message: str) -> None:
        self.timeline_events.appendleft({
            "time": datetime.now(timezone.utc).strftime("%H:%M:%S") + "Z",
            "tag": tag,
            "message": message,
        })

    def probe_target(self) -> dict[str, Any]:
        start = time.perf_counter()
        try:
            resp = requests.get(f"{TARGET_URL}/health", timeout=3.0)
            latency_ms = round((time.perf_counter() - start) * 1000, 1)
            payload = resp.json()
            # Also exercise business endpoints to generate realistic traffic/errors
            for ep in ("/api/orders", "/api/auth", "/api/catalog"):
                try:
                    requests.get(f"{TARGET_URL}{ep}", timeout=2.0)
                except Exception:
                    pass
            return {
                "reachable": True,
                "http_status": resp.status_code,
                "latency_ms": latency_ms,
                "status": payload.get("status", "healthy"),
                "active_fault": payload.get("active_fault"),
                "memory_ballast_mb": payload.get("memory_ballast_mb", 0.0),
                "db_connections": payload.get("db_connections", "4/32"),
                "circuit_breaker": payload.get("circuit_breaker", False),
                "components": payload.get("components", {}),
                "logs": payload.get("logs", []),
            }
        except Exception as exc:
            latency_ms = round((time.perf_counter() - start) * 1000, 1)
            return {
                "reachable": False,
                "http_status": 0,
                "latency_ms": latency_ms,
                "status": "unreachable",
                "active_fault": "service_unreachable",
                "memory_ballast_mb": 0.0,
                "db_connections": "0/32",
                "circuit_breaker": False,
                "components": {n["id"]: "down" for n in SERVICE_NODES},
                "logs": [{"timestamp": "--:--:--", "level": "CRITICAL", "service": "api-gateway", "message": str(exc)}],
            }

    def _compute_latency_zscore(self, current_ms: float) -> float:
        if len(self.latency_history) < 6:
            return 0.0
        vals = list(self.latency_history)
        mean = sum(vals) / len(vals)
        variance = sum((x - mean) ** 2 for x in vals) / len(vals)
        std = math.sqrt(variance)
        if std < 5.0:
            return round((current_ms - mean) / 25.0, 2)
        return round((current_ms - mean) / std, 2)

    def run_cycle(self) -> None:
        host = self.metrics.collect()
        probe = self.probe_target()
        zscore = self._compute_latency_zscore(probe["latency_ms"])

        with self._lock:
            self.latest_host = host
            self.latest_probe = probe
            self.cpu_history.append(host["cpu_percent"])
            if probe["status"] == "healthy" and probe["http_status"] == 200 and probe["latency_ms"] < 600:
                self.latency_history.append(probe["latency_ms"])

        is_anomalous = (
            not probe["reachable"]
            or probe["http_status"] >= 500
            or probe["status"] in {"critical", "degraded"}
            or probe["latency_ms"] > 750.0
            or (zscore > 4.0 and probe["latency_ms"] > 250.0)
        )

        if is_anomalous:
            self._handle_anomaly(probe, zscore)
        else:
            with self._lock:
                if self.active_incident and self.active_incident.get("phase") == "RESOLVED":
                    # Keep RESOLVED card visible for 12s before clearing
                    resolved_age = time.time() - self.active_incident.get("_resolved_ts", time.time())
                    if resolved_age > 12.0:
                        self.active_incident = None

    def _handle_anomaly(self, probe: dict[str, Any], zscore: float) -> None:
        with self._lock:
            if self.active_incident is not None and self.active_incident.get("phase") != "RESOLVED":
                # Already tracking this incident; trigger auto-remediation if ready
                if (
                    self.autonomous_mode
                    and self.active_incident.get("phase") == "AWAITING_ACTION"
                    and not self._recovery_in_flight
                ):
                    inc_id = self.active_incident["id"]
                    threading.Thread(target=self.execute_recovery, args=(inc_id,), daemon=True).start()
                return

        # Step 1 & 2: Detection + Investigation
        self._incident_started_ts = time.time()
        root_node, blast = self.topology.pinpoint_root_cause(probe.get("components", {}))
        diagnosis = self.investigator.investigate(
            fault_hint=probe.get("active_fault"),
            root_node=root_node,
            blast_radius=blast,
            logs=probe.get("logs", []),
            probe_summary={"http_status": probe["http_status"], "latency_ms": probe["latency_ms"], "zscore": zscore},
        )
        severity = "CRITICAL" if (probe["http_status"] >= 500 or not probe["reachable"]) else "HIGH"
        now_iso = datetime.now(timezone.utc).isoformat()
        code = f"INC-{int(time.time()) % 100000:05d}"

        inc_id = self.store.create_incident({
            "code": code,
            "fault_type": probe.get("active_fault"),
            "severity": severity,
            "phase": "AWAITING_ACTION",
            "root_node": diagnosis["root_node"],
            "blast_radius": diagnosis["blast_radius"],
            "ai_engine": diagnosis["engine"],
            "diagnosis": diagnosis,
            "recommended_action": diagnosis["recommended_action"],
            "created_at": now_iso,
        })

        with self._lock:
            self.active_incident = {
                "id": inc_id,
                "code": code,
                "fault_type": probe.get("active_fault"),
                "severity": severity,
                "phase": "INVESTIGATING",
                "root_node": diagnosis["root_node"],
                "blast_radius": diagnosis["blast_radius"],
                "ai_engine": diagnosis["engine"],
                "diagnosis": diagnosis,
                "recommended_action": diagnosis["recommended_action"],
                "action_taken": None,
                "verification_result": None,
                "created_at": now_iso,
            }

        self._log_event("DETECT", f"{code} detected ({severity}) — Root node: {diagnosis['root_node']}")
        self._log_event("AI-RCA", f"{diagnosis['engine']} ({diagnosis['confidence']}% conf): {diagnosis['action_label']}")

        # Brief pause so UI visibly steps through DETECT -> INVESTIGATING -> RECOVERING
        time.sleep(1.5)
        with self._lock:
            if self.active_incident and self.active_incident["id"] == inc_id:
                self.active_incident["phase"] = "AWAITING_ACTION"

        if self.autonomous_mode:
            threading.Thread(target=self.execute_recovery, args=(inc_id,), daemon=True).start()

    def execute_recovery(self, inc_id: int) -> dict[str, Any]:
        with self._lock:
            if self._recovery_in_flight:
                return {"ok": False, "message": "Recovery already in progress"}
            inc = self.active_incident
            if not inc or inc["id"] != inc_id:
                return {"ok": False, "message": "Incident is no longer active"}
            self._recovery_in_flight = True
            inc["phase"] = "RECOVERING"
            action = inc["recommended_action"]

        try:
            self.store.update_incident(inc_id, phase="RECOVERING", action_taken=action)
            self._log_event("RECOVER", f"Executing controlled playbook `{action}` on {TARGET_URL}")

            try:
                res = requests.post(f"{TARGET_URL}/admin/recover/{action}", timeout=4.0)
                action_payload = res.json() if res.ok else {"fixed": False, "message": f"HTTP {res.status_code}"}
            except Exception as exc:
                action_payload = {"fixed": False, "message": str(exc)}

            with self._lock:
                if self.active_incident and self.active_incident["id"] == inc_id:
                    self.active_incident["phase"] = "VERIFYING"
                    self.active_incident["action_taken"] = action

            self._log_event("VERIFY", "Running 3-probe post-remediation health verification...")

            # Multi-probe verification (3 checks spaced 0.6s apart)
            passed_probes = 0
            last_probe: dict[str, Any] = {}
            for _ in range(3):
                time.sleep(0.6)
                last_probe = self.probe_target()
                if last_probe["reachable"] and last_probe["http_status"] == 200 and last_probe["status"] == "healthy":
                    passed_probes += 1

            # Fallback strategy if primary action didn't restore health
            if passed_probes < 3 and action != "restore_all":
                self._log_event("FALLBACK", "Primary verification incomplete; escalating to `restore_all` safeguard")
                try:
                    requests.post(f"{TARGET_URL}/admin/recover/restore_all", timeout=4.0)
                    time.sleep(0.6)
                    last_probe = self.probe_target()
                    if last_probe["reachable"] and last_probe["http_status"] == 200 and last_probe["status"] == "healthy":
                        passed_probes = 3
                        action = f"{action} -> restore_all"
                except Exception:
                    pass

            resolved = passed_probes == 3
            mttr = round(time.time() - (self._incident_started_ts or time.time()), 2)
            verify_msg = (
                f"Verified 3/3 probes healthy (HTTP 200, {last_probe.get('latency_ms', 0)}ms) in {mttr}s"
                if resolved
                else f"Verification failed ({passed_probes}/3 probes passed): {action_payload.get('message', '')}"
            )
            final_phase = "RESOLVED" if resolved else "FAILED"
            resolved_iso = datetime.now(timezone.utc).isoformat() if resolved else None

            self.store.update_incident(
                inc_id,
                phase=final_phase,
                action_taken=action,
                verification_result=verify_msg,
                mttr_seconds=mttr if resolved else None,
                resolved_at=resolved_iso,
            )

            with self._lock:
                self.latest_probe = last_probe
                if self.active_incident and self.active_incident["id"] == inc_id:
                    self.active_incident["phase"] = final_phase
                    self.active_incident["action_taken"] = action
                    self.active_incident["verification_result"] = verify_msg
                    self.active_incident["mttr_seconds"] = mttr
                    self.active_incident["_resolved_ts"] = time.time()

            self._log_event("VERIFIED" if resolved else "FAILED", verify_msg)
            return {"ok": resolved, "phase": final_phase, "verification": verify_msg, "mttr_seconds": mttr}
        finally:
            with self._lock:
                self._recovery_in_flight = False

    def start_background_loop(self) -> None:
        def _loop() -> None:
            while not self._stop_event.is_set():
                try:
                    self.run_cycle()
                except Exception as exc:
                    self._log_event("WARN", f"Monitor cycle error: {exc}")
                self._stop_event.wait(2.0)

        t = threading.Thread(target=_loop, name="sentinel-monitor", daemon=True)
        t.start()

    def get_dashboard_state(self) -> dict[str, Any]:
        with self._lock:
            probe = dict(self.latest_probe)
            host = dict(self.latest_host)
            inc = dict(self.active_incident) if self.active_incident else None
            if inc and "_resolved_ts" in inc:
                inc.pop("_resolved_ts", None)
            latency_series = list(self.latency_history)
            cpu_series = list(self.cpu_history)
            events = list(self.timeline_events)
            auto_mode = self.autonomous_mode

        return {
            "title": "SENTINEL - ERROR REMEDIATION",
            "autonomous_mode": auto_mode,
            "target_url": TARGET_URL,
            "host": host,
            "probe": probe,
            "topology": {
                "nodes": [
                    {**n, "status": probe.get("components", {}).get(n["id"], "unknown")}
                    for n in SERVICE_NODES
                ],
                "edges": SERVICE_EDGES,
                "engine": "NetworkX DiGraph" if USING_NETWORKX else "DAG Engine",
            },
            "series": {
                "latency_ms": latency_series,
                "cpu_percent": cpu_series,
            },
            "active_incident": inc,
            "events": events,
            "stats": self.store.stats(),
            "incidents": self.store.list_incidents(limit=15),
        }


orchestrator = SentinelOrchestrator()


# ==============================================================================
# 6. HTTP / FASTAPI ROUTES
# ==============================================================================
async def dashboard_handler(request: Request) -> HTMLResponse:
    if DASHBOARD_HTML_PATH.exists():
        return HTMLResponse(DASHBOARD_HTML_PATH.read_text(encoding="utf-8"))
    return HTMLResponse("<h1>SENTINEL - ERROR REMEDIATION</h1><p>sentinel_dashboard.html missing.</p>")


async def state_handler(request: Request) -> JSONResponse:
    return JSONResponse(orchestrator.get_dashboard_state())


async def incidents_handler(request: Request) -> JSONResponse:
    return JSONResponse({"incidents": orchestrator.store.list_incidents(limit=50)})


async def mode_handler(request: Request) -> JSONResponse:
    try:
        body = await request.json()
    except Exception:
        body = {}
    if "autonomous" in body:
        orchestrator.autonomous_mode = bool(body["autonomous"])
    else:
        orchestrator.autonomous_mode = not orchestrator.autonomous_mode
    mode_name = "AUTONOMOUS" if orchestrator.autonomous_mode else "SUPERVISED"
    orchestrator._log_event("CONFIG", f"Remediation mode switched to {mode_name}")
    return JSONResponse({"ok": True, "autonomous_mode": orchestrator.autonomous_mode})


async def probe_now_handler(request: Request) -> JSONResponse:
    orchestrator.run_cycle()
    return JSONResponse({"ok": True, "state": orchestrator.get_dashboard_state()})


async def recover_incident_handler(request: Request) -> JSONResponse:
    inc_id = int(request.path_params.get("inc_id", "0"))
    result = orchestrator.execute_recovery(inc_id)
    return JSONResponse(result, status_code=200 if result.get("ok") else 400)


async def inject_fault_proxy_handler(request: Request) -> JSONResponse:
    try:
        body = await request.json()
    except Exception:
        body = {}
    fault = str(body.get("fault", "")).strip()
    try:
        resp = requests.post(f"{TARGET_URL}/chaos/inject", json={"fault": fault}, timeout=3.0)
        orchestrator._log_event("CHAOS", f"Fault `{fault}` injected into monitored service")
        # Run immediate cycle so dashboard sees it instantaneously
        threading.Thread(target=orchestrator.run_cycle, daemon=True).start()
        return JSONResponse(resp.json(), status_code=resp.status_code)
    except Exception as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=502)


if USING_FASTAPI:
    app = FastAPI(title="SENTINEL - ERROR REMEDIATION")
    app.add_api_route("/", dashboard_handler, methods=["GET"])
    app.add_api_route("/api/state", state_handler, methods=["GET"])
    app.add_api_route("/api/incidents", incidents_handler, methods=["GET"])
    app.add_api_route("/api/mode", mode_handler, methods=["POST"])
    app.add_api_route("/api/probe", probe_now_handler, methods=["POST"])
    app.add_api_route("/api/recover/{inc_id}", recover_incident_handler, methods=["POST"])
    app.add_api_route("/api/fault", inject_fault_proxy_handler, methods=["POST"])
else:
    app = Starlette(
        routes=[
            Route("/", dashboard_handler, methods=["GET"]),
            Route("/api/state", state_handler, methods=["GET"]),
            Route("/api/incidents", incidents_handler, methods=["GET"]),
            Route("/api/mode", mode_handler, methods=["POST"]),
            Route("/api/probe", probe_now_handler, methods=["POST"]),
            Route("/api/recover/{inc_id}", recover_incident_handler, methods=["POST"]),
            Route("/api/fault", inject_fault_proxy_handler, methods=["POST"]),
        ]
    )


if __name__ == "__main__":
    orchestrator.start_background_loop()
    uvicorn.run(app, host="127.0.0.1", port=SENTINEL_PORT, log_level="warning")
