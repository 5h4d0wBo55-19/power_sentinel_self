#!/usr/bin/env python3
"""
SENTINEL Autonomous Operations | Monitored Python Microservice ("EdgeCommerce Gateway")
Pure-stdlib ThreadingHTTPServer implementation with controlled fault injection and
remediation hooks. Runs on 127.0.0.1:8001 by default.
"""

from __future__ import annotations

from collections import deque
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import threading
import time
from typing import Any

PORT = int(os.environ.get("MONITORED_APP_PORT", "8001"))


class OperationalState:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.started_at = time.time()
        self.request_count = 0
        self.error_count = 0
        self.active_fault: str | None = None
        self.fault_injected_at: str | None = None
        self.circuit_breaker_enabled = False
        self.memory_ballast: list[bytearray] = []
        self.db_connections_in_use = 4
        self.db_pool_max = 32
        self.logs: deque[dict[str, str]] = deque(maxlen=150)
        self.add_log("INFO", "api-gateway", f"EdgeCommerce Gateway initialized on port {PORT}")
        self.add_log("INFO", "postgres-pool", "Primary connection pool ready (4/32 active)")
        self.add_log("INFO", "auth-service", "JWT verification worker healthy")
        self.add_log("INFO", "redis-cache", "Edge cache hydrated (checksum OK)")

    def add_log(self, level: str, service: str, message: str) -> None:
        entry = {
            "timestamp": datetime.now(timezone.utc).strftime("%H:%M:%S.%f")[:-3] + "Z",
            "level": level,
            "service": service,
            "message": message,
        }
        with self._lock:
            self.logs.append(entry)

    def inject_fault(self, fault_type: str) -> dict[str, Any]:
        valid = {
            "db_pool_exhaustion",
            "auth_service_crash",
            "high_latency",
            "cache_corruption",
            "memory_leak",
        }
        if fault_type not in valid:
            return {"ok": False, "error": f"Unknown fault type: {fault_type}"}

        with self._lock:
            self.active_fault = fault_type
            self.fault_injected_at = datetime.now(timezone.utc).isoformat()
            self.circuit_breaker_enabled = False
            if fault_type == "db_pool_exhaustion":
                self.db_connections_in_use = self.db_pool_max
            elif fault_type == "memory_leak":
                self.memory_ballast = [bytearray(4 * 1024 * 1024) for _ in range(6)]
                for buf in self.memory_ballast:
                    buf[0] = 1
                    buf[-1] = 1

        fault_logs = {
            "db_pool_exhaustion": (
                "CRITICAL",
                "postgres-pool",
                "FATAL: Connection pool exhausted (32/32 active, 18 queued); order-engine queries timing out",
            ),
            "auth_service_crash": (
                "CRITICAL",
                "auth-service",
                "Worker process exited (SIGSEGV); JWT token validation returning 502 Bad Gateway",
            ),
            "high_latency": (
                "WARNING",
                "order-engine",
                "Downstream inventory RPC stalled (>1450ms p99); LCP/SI SLA latency threshold breached",
            ),
            "cache_corruption": (
                "ERROR",
                "redis-cache",
                "Deserialization checksum mismatch on catalog keyspace; serving 500 Internal Server Error",
            ),
            "memory_leak": (
                "CRITICAL",
                "order-engine",
                "Unbounded worker buffer allocation detected (+24MB RSS spike); main-thread TBT GC pause >420ms",
            ),
        }
        lvl, svc, msg = fault_logs[fault_type]
        self.add_log(lvl, svc, msg)
        return {"ok": True, "active_fault": fault_type, "injected_at": self.fault_injected_at}

    def execute_recovery(self, action: str) -> dict[str, Any]:
        with self._lock:
            current = self.active_fault

            if action == "flush_db_pool":
                fixed = current in (None, "db_pool_exhaustion")
                if current == "db_pool_exhaustion":
                    self.active_fault = None
                    self.db_connections_in_use = 4
                msg = "Flushed leaked connections; postgres-pool restored (4/32 active)" if fixed else "Flushed DB pool, but root fault persists"
                svc = "postgres-pool"
            elif action == "restart_auth":
                fixed = current in (None, "auth_service_crash")
                if current == "auth_service_crash":
                    self.active_fault = None
                msg = "Restarted auth-service worker supervisor; JWT validation online" if fixed else "Restarted auth-service, fault elsewhere"
                svc = "auth-service"
            elif action == "enable_circuit_breaker":
                fixed = current in (None, "high_latency")
                if current == "high_latency":
                    self.active_fault = None
                    self.circuit_breaker_enabled = True
                msg = "Circuit breaker engaged on stalled inventory RPC; fast-fallback active (<18ms)" if fixed else "Circuit breaker toggled; root fault remains"
                svc = "order-engine"
            elif action == "clear_cache":
                fixed = current in (None, "cache_corruption")
                if current == "cache_corruption":
                    self.active_fault = None
                msg = "Purged corrupted redis-cache keyspace and rehydrated clean snapshot" if fixed else "Cleared redis-cache, fault elsewhere"
                svc = "redis-cache"
            elif action == "release_memory":
                self.memory_ballast.clear()
                fixed = current in (None, "memory_leak")
                if current == "memory_leak":
                    self.active_fault = None
                msg = "Recycled worker heap and freed leaked buffer allocations" if fixed else "Triggered heap trim, unrelated fault active"
                svc = "order-engine"
            elif action == "restore_all":
                self.active_fault = None
                self.db_connections_in_use = 4
                self.circuit_breaker_enabled = False
                self.memory_ballast.clear()
                msg = "Executed full service baseline reset across all components"
                svc = "api-gateway"
                fixed = True
            else:
                return {"ok": False, "fixed": False, "message": f"Unknown recovery action: {action}"}

        self.add_log("INFO" if fixed else "WARNING", svc, msg)
        return {"ok": True, "fixed": fixed, "action": action, "message": msg, "active_fault": self.active_fault}

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            fault = self.active_fault
            uptime = round(time.time() - self.started_at, 1)
            components = {
                "api-gateway": "degraded" if fault in {"auth_service_crash", "high_latency", "db_pool_exhaustion"} else "healthy",
                "auth-service": "down" if fault == "auth_service_crash" else "healthy",
                "order-engine": "degraded" if fault in {"high_latency", "memory_leak", "db_pool_exhaustion"} else "healthy",
                "postgres-pool": "down" if fault == "db_pool_exhaustion" else "healthy",
                "redis-cache": "down" if fault == "cache_corruption" else "healthy",
            }
            overall = (
                "healthy"
                if fault is None
                else ("critical" if fault in {"db_pool_exhaustion", "auth_service_crash", "cache_corruption"} else "degraded")
            )
            return {
                "service": "EdgeCommerce Gateway",
                "status": overall,
                "active_fault": fault,
                "fault_injected_at": self.fault_injected_at,
                "uptime_sec": uptime,
                "request_count": self.request_count,
                "error_count": self.error_count,
                "db_connections": f"{self.db_connections_in_use}/{self.db_pool_max}",
                "circuit_breaker": self.circuit_breaker_enabled,
                "memory_ballast_mb": round(sum(len(b) for b in self.memory_ballast) / (1024 * 1024), 1),
                "components": components,
                "logs": list(self.logs)[-30:],
            }


STATE = OperationalState()


class GatewayHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send_json(self, code: int, data: dict[str, Any]) -> None:
        raw = json.dumps(data).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(raw)

    def _send_html(self, code: int, html: str) -> None:
        raw = html.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "public, max-age=60" if STATE.active_fault != "cache_corruption" else "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "SAMEORIGIN")
        self.end_headers()
        self.wfile.write(raw)

    def _read_json(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0") or 0)
        if length <= 0 or length > 65536:
            return {}
        try:
            return json.loads(self.rfile.read(length).decode("utf-8"))
        except Exception:
            return {}

    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]
        if path == "/":
            with STATE._lock:
                STATE.request_count += 1
                fault = STATE.active_fault
            if fault == "high_latency":
                time.sleep(0.95)
            # Reflect blocking scripts / degraded payload when memory_leak or cache_corruption is active
            extra_scripts = ""
            if fault == "memory_leak":
                extra_scripts = "<script>/* heavy hydration chunk */</script>" * 6
            html = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>EdgeCommerce Gateway</title>
  <link rel="stylesheet" href="/assets/main.css" />
  {extra_scripts}
</head>
<body>
  <main>
    <h1>EdgeCommerce Gateway</h1>
    <img src="/assets/hero.webp" alt="EdgeCommerce Hero" width="1200" height="630" />
  </main>
</body>
</html>"""
            self._send_html(500 if fault == "cache_corruption" else 200, html)
            return

        if path == "/health":
            start = time.perf_counter()
            with STATE._lock:
                STATE.request_count += 1
                fault = STATE.active_fault
            if fault == "high_latency":
                time.sleep(0.95)
            snap = STATE.snapshot()
            snap["probe_latency_ms"] = round((time.perf_counter() - start) * 1000, 2)
            if fault in {"db_pool_exhaustion", "auth_service_crash", "cache_corruption"}:
                with STATE._lock:
                    STATE.error_count += 1
                self._send_json(503, snap)
            else:
                self._send_json(200, snap)
            return

        if path == "/api/orders":
            with STATE._lock:
                STATE.request_count += 1
                fault = STATE.active_fault
            if fault == "high_latency":
                time.sleep(0.85)
            if fault == "db_pool_exhaustion":
                with STATE._lock:
                    STATE.error_count += 1
                STATE.add_log("ERROR", "order-engine", "GET /api/orders failed: DB pool timeout (503)")
                self._send_json(503, {"error": "Database connection pool exhausted", "code": 503})
                return
            if fault == "auth_service_crash":
                with STATE._lock:
                    STATE.error_count += 1
                self._send_json(502, {"error": "Upstream auth-service unreachable", "code": 502})
                return
            self._send_json(200, {
                "orders": [
                    {"id": "ORD-9041", "status": "fulfilled", "amount_usd": 149.0},
                    {"id": "ORD-9042", "status": "processing", "amount_usd": 84.5},
                ],
                "circuit_breaker": STATE.circuit_breaker_enabled,
            })
            return

        if path == "/api/auth":
            with STATE._lock:
                STATE.request_count += 1
                fault = STATE.active_fault
            if fault == "auth_service_crash":
                with STATE._lock:
                    STATE.error_count += 1
                STATE.add_log("ERROR", "auth-service", "GET /api/auth failed: worker offline (502)")
                self._send_json(502, {"error": "Auth worker crashed", "code": 502})
                return
            self._send_json(200, {"authenticated": True, "issuer": "sentinel-edge-auth", "latency_ms": 4.2})
            return

        if path == "/api/catalog":
            with STATE._lock:
                STATE.request_count += 1
                fault = STATE.active_fault
            if fault == "cache_corruption":
                with STATE._lock:
                    STATE.error_count += 1
                STATE.add_log("ERROR", "redis-cache", "GET /api/catalog failed: corrupted cache frame (500)")
                self._send_json(500, {"error": "Corrupted cache checksum", "code": 500})
                return
            self._send_json(200, {"items": [{"sku": "NODE-X1", "stock": 42}, {"sku": "MESH-R4", "stock": 19}]})
            return

        if path == "/logs":
            with STATE._lock:
                logs = list(STATE.logs)[-40:]
            self._send_json(200, {"logs": logs})
            return

        self._send_json(404, {"error": "Not found"})

    def do_POST(self) -> None:
        path = self.path.split("?", 1)[0]
        if path == "/chaos/inject":
            body = self._read_json()
            fault = str(body.get("fault", "")).strip()
            res = STATE.inject_fault(fault)
            self._send_json(200 if res.get("ok") else 400, res)
            return

        if path == "/chaos/clear":
            res = STATE.execute_recovery("restore_all")
            self._send_json(200, res)
            return

        if path.startswith("/admin/recover/"):
            action = path.split("/admin/recover/", 1)[1].strip("/")
            res = STATE.execute_recovery(action)
            self._send_json(200 if res.get("ok") else 400, res)
            return

        self._send_json(404, {"error": "Not found"})


class ReusableThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True


if __name__ == "__main__":
    server = ReusableThreadingHTTPServer(("127.0.0.1", PORT), GatewayHandler)
    print(f"[python-monitored-service] listening on 127.0.0.1:{PORT}", flush=True)
    server.serve_forever()
