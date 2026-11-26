import os, sys, time, uuid, json
from datetime import datetime, timezone
import psycopg2, requests
from dotenv import load_dotenv

load_dotenv()
BASE = os.getenv("BASE_URL", "http://127.0.0.1:8080")
EXPECT = sys.argv[1] if len(sys.argv) > 1 else "shadow"   # shadow | live
assert EXPECT in ("shadow", "live")
shadow = EXPECT == "shadow"

conn = psycopg2.connect(host=os.environ["DB_HOST"], port=os.environ["DB_PORT"],
                        dbname=os.environ["DB_NAME"], user=os.environ["DB_USER"],
                        password=os.environ["DB_PASSWORD"])
conn.autocommit = True
cur = conn.cursor()

HEADERS = {"X-API-Key": os.environ["FRAUD_API_KEY"], "Content-Type": "application/json"}
RESULTS = []

def check(name, ok, detail=""):
    RESULTS.append(ok)
    print(f"  [{'PASS' if ok else 'FAIL'}] {name} {detail}")

def send(subject, success, exception_code=None):
    eid = str(uuid.uuid4())
    body = {
        "correlationId": str(uuid.uuid4()), "transactionId": str(uuid.uuid4()),
        "eventId": eid, "subjectId": subject, "sessionId": str(uuid.uuid4()),
        "actorType": "citizen", "actionTaxonomy": "auth",
        "eventTime": datetime.now(timezone.utc).isoformat(), "environment": "sandbox",
        "securityPayload": {"srcIp": "10.9.9.9", "deviceId": f"dev-{uuid.uuid4().hex[:8]}"},
        "success": success,
    }
    if exception_code:
        body["exceptionCode"] = exception_code
    r = requests.post(f"{BASE}/v2/score", json=body, headers=HEADERS, timeout=30)
    assert r.status_code == 200, f"/v2/score returned {r.status_code}: {r.text[:300]}"
    return eid

def decision(eid):
    cur.execute("""
        SELECT score, pre_profile_score, profile_amplifier, triggered_rules,
               features->>'deviation_score', active_liveness_suggestion
        FROM event_decisions WHERE event_id = %s""", (eid,))
    return cur.fetchone()

# ---------------- Test 1: baseline ----------------
print(f"\nMode under test: {EXPECT.upper()}")
print("\nTest 1: baseline scoring")
sub_a = str(uuid.uuid4())
cur.execute("""INSERT INTO subscriber_feature_baseline
    (subscriber_id, service, feature_name, mean, m2, sample_count)
    VALUES (%s,'auth','user_fail_count',0,0.19,20)""", (sub_a,))
ev_a = send(sub_a, success=False)
score, pre, amp, rules, dev, live = decision(ev_a)
print(f"  score={score} pre_profile={pre} rules={rules} deviation_score={dev}")
check("deviation_score is stored in features", dev is not None and float(dev) == 100.0)
if shadow:
    check("BASELINE_BEHAVIOR_ANOMALY NOT in triggered_rules", "BASELINE_BEHAVIOR_ANOMALY" not in rules)
    check("score is not lifted by baseline (score == 0 or only odd-hour 15)", score in (0, 15))
else:
    check("BASELINE_BEHAVIOR_ANOMALY in triggered_rules", "BASELINE_BEHAVIOR_ANOMALY" in rules)
    check("score includes baseline weight (>= 60)", score >= 60)

# ---------------- Test 2: profile amplifier + liveness ----------------
print("\nTest 2: profile amplifier and liveness suggestion")
sub_b = str(uuid.uuid4())
cur.execute("""INSERT INTO subscriber_identity_risk_profile
    (subscriber_id, composite_score, risk_trend, auth_score, profile_status,
     confidence, effective_events, highest_risk_level, total_events)
    VALUES (%s, 90, 'STABLE', 90, 'ESTABLISHED', 1.0, 10, 'CRITICAL', 10)""", (sub_b,))
ev_b = send(sub_b, success=True, exception_code="AUTH_BIOMETRIC_VERIFICATION_FAILED")
score, pre, amp, rules, dev, live = decision(ev_b)
print(f"  score={score} pre_profile={pre} profile_amplifier={amp} liveness={live}")
check("computed profile_amplifier (1.6) is stored", float(amp) == 1.6)
if shadow:
    check("final score == pre_profile_score (amplifier not applied)", score == pre)
    check("liveness not suggested from history", live["active_liveness_suggested"] is False)
else:
    check("final score == int(pre_profile_score * 1.6)", score == min(100, int(pre * 1.6)))
    check("liveness suggested from historical CRITICAL",
          live["reason"] in ("HISTORICAL_CRITICAL_PROFILE", "CURRENT_EVENT_CRITICAL"))

# ---------------- Test 3: learning still happens ----------------
print("\nTest 3: learning continues (background job)")
time.sleep(3)
cur.execute("SELECT profile_update_status, baseline_update_status FROM subscriber_events WHERE event_id=%s", (ev_a,))
print("  statuses for event A:", cur.fetchone())
cur.execute("SELECT profile_update_status, baseline_update_status FROM subscriber_events WHERE event_id=%s", (ev_a,))
ps, bs = cur.fetchone()
check("profile_update_status == UPDATED", ps == "UPDATED")
check("baseline_update_status == UPDATED", bs == "UPDATED")
cur.execute("SELECT sample_count FROM subscriber_feature_baseline WHERE subscriber_id=%s AND feature_name='user_fail_count'", (sub_a,))
check("baseline sample_count grew 20 -> 21", cur.fetchone()[0] == 21)
cur.execute("SELECT event_count FROM subscriber_service_risk_profile WHERE subscriber_id=%s AND service='auth'", (sub_a,))
row = cur.fetchone()
check("service risk profile row was written", row is not None and row[0] == 1)
cur.execute("SELECT 1 FROM subscriber_feature_baseline WHERE subscriber_id=%s AND feature_name IN ('deviation_score','max_zscore')", (sub_a,))
check("derived features were NOT learned into baselines", cur.fetchone() is None)

# cleanup of learnable rows (subscriber_events and event_decisions are append-only)
for sub in (sub_a, sub_b):
    for t in ("subscriber_feature_baseline", "subscriber_service_risk_profile", "subscriber_identity_risk_profile"):
        cur.execute(f"DELETE FROM {t} WHERE subscriber_id=%s", (sub,))

print(f"\n{sum(RESULTS)} passed, {len(RESULTS) - sum(RESULTS)} failed")
sys.exit(0 if all(RESULTS) else 1)