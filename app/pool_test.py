# """
# pool_test.py - one-shot test of the DB connection pool.

# Run from the app folder (the one with api.py), inside your venv:
#     python pool_test.py
# Options:
#     --skip-load        skip the load/measurement step
#     --total 300        number of /v2/score events in the load step
#     --parallel 20      concurrent requests in the load step

# Stop any running copy of the app first (this script starts its own on port 8765).
# It needs a portal login with role ADMIN or SUPERADMIN (asked at start).
# """
# import argparse
# import getpass
# import os
# import subprocess
# import sys
# import threading
# import time
# import uuid
# from collections import Counter
# from concurrent.futures import ThreadPoolExecutor
# from datetime import datetime, timezone

# import psycopg2
# import requests
# from dotenv import dotenv_values

# APP_DIR = os.path.dirname(os.path.abspath(__file__))
# PORT = 8765
# BASE = f"http://127.0.0.1:{PORT}"

# # .env values, with real environment variables taking priority (same as the app)
# ENV = {
#     k: v
#     for k, v in {**dotenv_values(os.path.join(APP_DIR, ".env")), **os.environ}.items()
#     if v is not None
# }
# for _name in ("DB_HOST", "DB_PORT", "DB_NAME", "DB_USER", "DB_PASSWORD", "FRAUD_API_KEY"):
#     if not ENV.get(_name):
#         sys.exit(f"Missing {_name}: run this from the app folder that contains .env")

# RESULTS: list[tuple[str, bool]] = []


# def check(name: str, ok: bool, detail=""):
#     RESULTS.append((name, bool(ok)))
#     tail = f"  -> {detail}" if detail != "" else ""
#     print(f"  [{'PASS' if ok else 'FAIL'}] {name}{tail}")


# # ---------------------------------------------------------------- database helpers
# def q(sql, params=None):
#     conn = psycopg2.connect(
#         host=ENV["DB_HOST"], port=ENV["DB_PORT"], dbname=ENV["DB_NAME"],
#         user=ENV["DB_USER"], password=ENV["DB_PASSWORD"],
#         application_name="pool-test", connect_timeout=5,
#     )
#     conn.autocommit = True
#     try:
#         with conn.cursor() as cur:
#             cur.execute(sql, params)
#             return cur.fetchall() if cur.description else []
#     finally:
#         conn.close()


# def engine_count() -> int:
#     return q("SELECT count(*) FROM pg_stat_activity WHERE application_name = 'fraud-engine'")[0][0]


# def wait_no_engine(timeout=20) -> None:
#     end = time.time() + timeout
#     while time.time() < end and engine_count() > 0:
#         time.sleep(0.5)


# # ---------------------------------------------------------------- app process helper
# class App:
#     """Runs uvicorn as a child process with extra env vars and captures its log."""

#     def __init__(self, overrides: dict):
#         env = {**os.environ, **overrides, "PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8"}
#         self.lines: list[str] = []
#         self.proc = subprocess.Popen(
#             [sys.executable, "-m", "uvicorn", "api:app", "--host", "127.0.0.1",
#              "--port", str(PORT), "--log-level", "warning"],
#             cwd=APP_DIR, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
#             text=True, encoding="utf-8", errors="replace", bufsize=1,
#         )
#         threading.Thread(target=self._pump, daemon=True).start()

#     def _pump(self):
#         for line in self.proc.stdout:
#             self.lines.append(line.rstrip())

#     def log_text(self) -> str:
#         return "\n".join(self.lines)

#     def wait_ready(self, timeout=120):
#         end = time.time() + timeout
#         while time.time() < end:
#             if self.proc.poll() is not None:
#                 raise RuntimeError("app exited early:\n" + "\n".join(self.lines[-25:]))
#             try:
#                 if requests.get(f"{BASE}/health", timeout=2).status_code == 200:
#                     return
#             except requests.RequestException:
#                 pass
#             time.sleep(0.5)
#         raise RuntimeError("app did not become ready in time")

#     def stop(self):
#         if self.proc.poll() is None:
#             self.proc.terminate()
#             try:
#                 self.proc.wait(10)
#             except subprocess.TimeoutExpired:
#                 self.proc.kill()
#         wait_no_engine()


# # ---------------------------------------------------------------- api helpers
# def login(user, password) -> str:
#     r = requests.post(f"{BASE}/auth/login", json={"username": user, "password": password}, timeout=20)
#     if r.status_code != 200:
#         raise RuntimeError(f"login failed ({r.status_code}): {r.text[:200]}")
#     return r.json()["token"]


# def pool_stats(token) -> dict:
#     for _ in range(8):   # retry: with a tiny pool the stats call itself can get a 503
#         r = requests.get(f"{BASE}/v2/admin/db/pool-stats",
#                          headers={"Authorization": f"Bearer {token}"}, timeout=15)
#         if r.status_code == 200:
#             return r.json().get("pool", {})
#         time.sleep(0.3)
#     return {}


# def run_scenario(title, overrides, user, password, fn):
#     print(f"\n=== {title} ===")
#     app = None
#     try:
#         app = App(overrides)
#         app.wait_ready()
#         token = login(user, password)
#         fn(app, token)
#     except Exception as exc:
#         check(f"{title}: scenario ran without errors", False, str(exc)[:300])
#     finally:
#         if app:
#             app.stop()


# # ---------------------------------------------------------------- preflight
# def preflight():
#     print("=== Preflight ===")
#     n = engine_count()
#     if n > 0:
#         sys.exit(f"{n} 'fraud-engine' connection(s) already open: stop your running app first.")
#     check("no other copy of the app is connected", True)

#     src = open(os.path.join(APP_DIR, "storage", "db_pool.py"), encoding="utf-8").read()
#     check("Fix 1 applied (dead-connection retry loop)", "range(state.min_conn + 2)" in src,
#           "" if "range(state.min_conn + 2)" in src else "change range(2) to range(state.min_conn + 2) in _checkout")

#     # keepalives / app name: open one pooled connection in this process and read its settings
#     os.environ.update(ENV)
#     sys.path.insert(0, APP_DIR)
#     from storage import db_pool
#     conn = db_pool.get_db_connection()
#     try:
#         p = conn.get_dsn_parameters()
#         ok = (p.get("keepalives_idle") == "30" and p.get("keepalives_interval") == "10"
#               and p.get("keepalives_count") == "3" and p.get("application_name") == "fraud-engine")
#         check("TCP keepalives and application_name are set on connections", ok, p if not ok else "")
#     finally:
#         db_pool.release_db_connection(conn)
#         db_pool.close_pool()
#     wait_no_engine()


# # ---------------------------------------------------------------- scenarios
# def scenario_normal(app, token):
#     log = app.log_text()
#     check("startup log shows the pool created", "[DB_POOL] created" in log)
#     ready = [l for l in app.lines if "[DB_POOL] ready" in l]
#     check("startup log shows the sizing line", bool(ready), ready[0] if ready else "")

#     min_conn = int(ENV.get("DB_POOL_MIN") or 5)
#     before = engine_count()
#     for _ in range(20):
#         requests.get(f"{BASE}/health/deep", timeout=15)
#     after = engine_count()
#     check(f"min connections stay open (DB_POOL_MIN={min_conn})", before == min_conn and after == min_conn,
#           f"before={before} after={after}")


# def scenario_exhaustion(app, token):
#     headers = {"Authorization": f"Bearer {token}"}

#     def hit(_):
#         try:
#             return requests.get(f"{BASE}/fraud/events/kpis", headers=headers, timeout=30).status_code
#         except requests.RequestException:
#             return -1

#     codes = Counter()
#     with ThreadPoolExecutor(30) as ex:
#         codes.update(ex.map(hit, range(150)))
#     check("some requests got a clean 503", codes[503] > 0, dict(codes))
#     check("no 500 errors", codes[500] == 0)
#     check("some requests still succeeded", codes[200] > 0)
#     s = pool_stats(token)
#     check("pool-stats shows timeouts > 0", s.get("timeouts", 0) > 0, f"timeouts={s.get('timeouts')}")
#     check("log shows DB_POOL_EXHAUSTED", "DB_POOL_EXHAUSTED" in app.log_text())


# def scenario_stale(app, token):
#     time.sleep(3)   # let the pooled connections age past DB_POOL_VALIDATE_AFTER_SECONDS=1
#     killed = q(
#         "SELECT count(*) FROM (SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
#         "WHERE application_name = 'fraud-engine' AND pid <> pg_backend_pid()) t"
#     )[0][0]
#     check("killed the app's pooled connections on the Postgres side", killed >= 1, f"killed={killed}")
#     r = requests.get(f"{BASE}/fraud/events/kpis", headers={"Authorization": f"Bearer {token}"}, timeout=30)
#     check("next request still succeeds (dead connections replaced)", r.status_code == 200,
#           f"status={r.status_code}" + ("  (is Fix 1 applied?)" if r.status_code == 503 else ""))
#     s = pool_stats(token)
#     check("pool-stats shows stale_discards > 0", s.get("stale_discards", 0) > 0,
#           f"stale_discards={s.get('stale_discards')}")


# def make_event() -> dict:
#     return {
#         "correlationId": str(uuid.uuid4()), "transactionId": str(uuid.uuid4()),
#         "eventId": str(uuid.uuid4()), "subjectId": str(uuid.uuid4()),
#         "sessionId": str(uuid.uuid4()), "actorType": "citizen", "actionTaxonomy": "auth",
#         "eventTime": datetime.now(timezone.utc).isoformat(), "environment": "sandbox",
#         "securityPayload": {"srcIp": f"10.0.{uuid.uuid4().int % 250}.{uuid.uuid4().int % 250 + 1}",
#                             "deviceId": f"dev-{uuid.uuid4().hex[:8]}"},
#         "success": True,
#     }


# def make_load_scenario(total, parallel):
#     def scenario_load(app, token):
#         headers = {"X-API-Key": ENV["FRAUD_API_KEY"], "Content-Type": "application/json"}

#         def send(_):
#             try:
#                 return requests.post(f"{BASE}/v2/score", json=make_event(), headers=headers, timeout=60).status_code
#             except requests.RequestException:
#                 return -1

#         started = time.time()
#         codes = Counter()
#         with ThreadPoolExecutor(parallel) as ex:
#             codes.update(ex.map(send, range(total)))
#         secs = time.time() - started
#         print(f"  sent {total} events in {secs:.1f}s ({total / secs:.0f}/s): {dict(codes)}")
#         check("no 5xx during load", not any(c >= 500 or c == -1 for c in codes), dict(codes))
#         if codes[429]:
#             print("  note: 429 = your rate limit (AUTH 1200/min), not a pool problem")

#         time.sleep(1)   # let the background profile/baseline updates finish
#         s = pool_stats(token)
#         print("  pool-stats:", s)
#         if s:
#             print(f"  -> peak_in_use {s['peak_in_use']} of max {s['max']}; "
#                   f"timeouts {s['timeouts']}; avg_wait_ms {s['avg_wait_ms']}; max_wait_ms {s['max_wait_ms']}")
#             if s["timeouts"] > 0 or s["avg_wait_ms"] > 50:
#                 print("  -> pool is tight: consider raising DB_POOL_MAX (within your Postgres budget)")
#             elif s["peak_in_use"] < s["max"] / 2:
#                 print("  -> pool is generous: DB_POOL_MAX could be lower")
#             else:
#                 print("  -> pool size looks about right")
#     return scenario_load


# # ---------------------------------------------------------------- main
# def main():
#     ap = argparse.ArgumentParser()
#     ap.add_argument("--skip-load", action="store_true")
#     ap.add_argument("--total", type=int, default=300)
#     ap.add_argument("--parallel", type=int, default=20)
#     args = ap.parse_args()

#     user = input("Portal username (ADMIN or SUPERADMIN): ").strip().lower()
#     password = getpass.getpass("Portal password: ")

#     preflight()
#     run_scenario("Test 1-2: normal start, min connections", {}, user, password, scenario_normal)
#     run_scenario("Test 4: pool exhaustion gives 503",
#                  {"DB_POOL_MIN": "1", "DB_POOL_MAX": "1", "DB_POOL_WAIT_SECONDS": "0.01"},
#                  user, password, scenario_exhaustion)
#     run_scenario("Test 5: dead connections are replaced",
#                  {"DB_POOL_VALIDATE_AFTER_SECONDS": "1"}, user, password, scenario_stale)
#     if not args.skip_load:
#         run_scenario(f"Test 6: load measurement ({args.total} events)", {}, user, password,
#                      make_load_scenario(args.total, args.parallel))

#     failed = [n for n, ok in RESULTS if not ok]
#     print("\n=== Summary ===")
#     print(f"{len(RESULTS) - len(failed)} passed, {len(failed)} failed")
#     for n in failed:
#         print("  FAILED:", n)
#     sys.exit(1 if failed else 0)


# if __name__ == "__main__":
#     main()



#------------------------redis-pool test-----------------------------------------------------
import sys
import time
from storage.redis_client import redis_client

interval = float(sys.argv[1]) if len(sys.argv) > 1 else 0.1

while True:
    t = time.perf_counter()
    try:
        n = redis_client.incr("bt:counter")
        result = f"ok ({n})"
    except Exception as e:
        result = f"FAIL {e.args[0] if e.args else type(e).__name__}"
    ms = (time.perf_counter() - t) * 1000
    print(f"{time.strftime('%H:%M:%S')}  {result:<24} {ms:8.1f} ms  circuit_open={redis_client.circuit_open}", flush=True)
    time.sleep(interval)