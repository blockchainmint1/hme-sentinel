#!/usr/bin/env python3
"""Offline self-test for drill.py. A stand-in `aws` answers from a scenario file; nothing
contacts AWS. Run: python3 cutoff/drill/selftest.py"""
import json, os, subprocess, sys, tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
FAKE = r'''#!/usr/bin/env python3
import json, os, sys
scenario = json.load(open(os.environ["DRILL_SCENARIO"]))
key = " ".join(sys.argv[1:3])
count_file = os.environ["DRILL_SCENARIO"] + ".calls"
calls = json.load(open(count_file)) if os.path.exists(count_file) else {}
n = calls.get(key, 0); calls[key] = n + 1; json.dump(calls, open(count_file, "w"))
answer = scenario.get(key)
if answer is None: print("unmodelled " + key, file=sys.stderr); sys.exit(2)
if isinstance(answer, list): answer = answer[min(n, len(answer) - 1)]
if isinstance(answer, dict) and "ERROR" in answer: print(answer["ERROR"], file=sys.stderr); sys.exit(254)
print(json.dumps(answer))
'''
KEY = "arn:aws:kms:us-east-1:111122223333:key/11111111-1111-1111-1111-111111111111"
TOPIC = "arn:aws:sns:us-east-1:111122223333:drill"
STACK = "arn:aws:cloudformation:us-east-1:111122223333:stack/s/1"
now = datetime.now(timezone.utc).replace(second=0, microsecond=0)
minute = lambda back: (now - timedelta(minutes=back)).strftime("%Y-%m-%dT%H:%M:%S+00:00")


def metric_data(ticks, work):
    return {"MetricDataResults": [
        {"Id": "ticks", "Timestamps": [minute(b) for b in ticks], "Values": [1.0] * len(ticks)},
        {"Id": "work", "Timestamps": [minute(b) for b, _ in work], "Values": [v for _, v in work]}]}


def alarms(state="OK"):
    names = ["a1", "a2", "a3", "a4"]
    return ({"StackResources": [{"ResourceType": "AWS::CloudWatch::Alarm", "PhysicalResourceId": n, "LogicalResourceId": n, "ResourceStatus": "CREATE_COMPLETE"} for n in names]},
            {"MetricAlarms": [{"AlarmName": n, "StateValue": state if n == "a2" else "OK", "ActionsEnabled": True, "AlarmActions": [TOPIC],
                               "Namespace": "HMESentinel" if n in ("a1", "a2") else "AWS/Lambda", "MetricName": "m", "Dimensions": [{"Name": "App", "Value": "demo"}] if n in ("a1", "a2") else []} for n in names]})


def item(state, rev):
    return {"Item": {"pk": {"S": "state"}, "rev": {"N": str(rev)}, "body": {"S": json.dumps(state)}}}


def history(bodies):
    return {"Items": [{"pk": {"S": f"history#{i + 1}"}, "rev": {"N": str(i + 1)}, "body": {"S": json.dumps(b)}} for i, b in enumerate(bodies)]}


def run(scenario, *args):
    with tempfile.TemporaryDirectory() as tmp:
        fake = Path(tmp) / "aws"; fake.write_text(FAKE); fake.chmod(0o700)
        path = Path(tmp) / "scenario.json"; path.write_text(json.dumps(scenario))
        env = {**os.environ, "PATH": f"{tmp}:{os.environ['PATH']}", "DRILL_SCENARIO": str(path), "DRILL_POLL_SECONDS": "0"}
        r = subprocess.run([sys.executable, str(HERE / "drill.py"), *args], env=env, capture_output=True, text=True)
        calls = json.load(open(str(path) + ".calls")) if os.path.exists(str(path) + ".calls") else {}
        return r, calls


failures, total = [], [0]
def check(name, ok, r):
    total[0] += 1
    print("PASS" if ok else "FAIL", name)
    if not ok: failures.append(name); print(r.stdout[-400:], r.stderr[-400:])


res, al = alarms()
healthy = metric_data([1, 2, 3, 4], [(1, 0.0), (2, 0.0), (3, 0.0), (4, 0.0)])
base = {"cloudformation describe-stack-resources": res, "cloudwatch describe-alarms": al, "cloudwatch describe-alarm-history": {"AlarmHistoryItems": []}}
r, _ = run({**base, "cloudwatch get-metric-data": healthy}, "metrics", "demo", STACK, TOPIC)
check("metrics: healthy passes", r.returncode == 0, r)
r, _ = run({**base, "cloudwatch get-metric-data": metric_data([1, 2, 3, 4], [(1, 0.0), (2, 0.0), (4, 0.0)])}, "metrics", "demo", STACK, TOPIC)
check("metrics: a minute missing from the companion series stops", r.returncode == 1 and "STOP" in r.stderr, r)
r, _ = run({**base, "cloudwatch get-metric-data": metric_data([1, 2, 3], [])}, "metrics", "demo", STACK, TOPIC)
check("metrics: no UnfinishedWork series stops", r.returncode == 1 and "STOP" in r.stderr, r)
r, _ = run({**base, "cloudwatch get-metric-data": metric_data([1, 3, 4, 5], [(1, 0.0), (3, 0.0), (4, 0.0), (5, 0.0)])}, "metrics", "demo", STACK, TOPIC)
check("metrics: a gap in the last three minutes stops", r.returncode == 1 and "consecutive" in r.stderr, r)
r, _ = run({**base, "cloudwatch get-metric-data": metric_data([1, 2, 3], [(1, 0.0), (2, 1.0), (3, 0.0)])}, "metrics", "demo", STACK, TOPIC)
check("metrics: unfinished work above zero stops", r.returncode == 1, r)
r, _ = run({**base, "cloudwatch describe-alarms": alarms("ALARM")[1], "cloudwatch get-metric-data": healthy}, "metrics", "demo", STACK, TOPIC)
check("metrics: an alarm not OK stops", r.returncode == 1 and "not OK" in r.stderr, r)
r, _ = run({**base, "cloudwatch get-metric-data": {"ERROR": "AccessDenied"}}, "metrics", "demo", STACK, TOPIC)
check("metrics: a failed read stops", r.returncode == 1 and "STOP" in r.stderr, r)

sev = {"status": "severed", "id": "abc"}; down = {"status": "stood-down", "id": "abc"}
r, _ = run({"dynamodb get-item": item(down, 2), "dynamodb scan": history([sev, down])}, "record", "t", "--status", "stood-down", "--id", "abc")
check("record: matching history passes", r.returncode == 0, r)
r, _ = run({"dynamodb get-item": item(down, 2), "dynamodb scan": history([sev, sev])}, "record", "t")
check("record: latest history entry differing stops", r.returncode == 1 and "does not match" in r.stderr, r)
r, _ = run({"dynamodb get-item": item(down, 3), "dynamodb scan": history([sev, down])}, "record", "t")
check("record: a missing revision in history stops", r.returncode == 1, r)
r, _ = run({"dynamodb get-item": {"Item": {"pk": {"S": "state"}, "body": {"S": "{}"}}}}, "record", "t")
check("record: no revision stops", r.returncode == 1 and "malformed" in r.stderr, r)

r, calls = run({"dynamodb get-item": [item(sev, 1), {"ERROR": "ThrottlingException"}, item(down, 2)]}, "wait-record", "t", "--status", "stood-down", "--id", "abc")
check("wait-record: a failed read stops at once, no further polling", r.returncode == 1 and calls.get("dynamodb get-item") == 2, r)
r, _ = run({"dynamodb get-item": [item(sev, 1), item(sev, 1), item(down, 2)]}, "wait-record", "t", "--status", "stood-down", "--id", "abc")
check("wait-record: reaches the expected status", r.returncode == 0, r)
r, _ = run({"dynamodb get-item": [item(sev, 1), item({"status": "destroying", "id": "abc"}, 2)]}, "wait-record", "t", "--status", "stood-down", "--id", "abc")
check("wait-record: the wrong destination stops", r.returncode == 1, r)
r, _ = run({"dynamodb get-item": item({"status": "severed", "id": "other"}, 1)}, "wait-record", "t", "--status", "stood-down", "--id", "abc")
check("wait-record: another incident stops", r.returncode == 1, r)
r, _ = run({"dynamodb get-item": item(sev, 1)}, "wait-record", "t", "--status", "stood-down", "--id", "abc", "--timeout", "0")
check("wait-record: the bound stops", r.returncode == 1 and "still severed" in r.stderr, r)

when = datetime.now(timezone.utc) + timedelta(days=7) - timedelta(minutes=3)
z = when.strftime("%Y-%m-%dT%H:%M:%S.") + f"{when.microsecond // 1000:03d}Z"
des = {"status": "destroying", "id": "abc", "deletion": {KEY: {"date": z, "claims": 1}}}
kms = lambda d: {"KeyMetadata": {"Arn": KEY, "KeyState": "PendingDeletion", "DeletionDate": d}}
ok = {"dynamodb get-item": item(des, 3), "dynamodb scan": history([sev, sev, des])}
r, _ = run({**ok, "kms describe-key": kms(when.isoformat())}, "check-destroy", "t", KEY, "abc")
check("check-destroy: same instant in two notations passes", r.returncode == 0, r)
r, _ = run({**ok, "kms describe-key": kms(when.timestamp())}, "check-destroy", "t", KEY, "abc")
check("check-destroy: epoch notation passes", r.returncode == 0, r)
r, _ = run({**ok, "kms describe-key": kms((when + timedelta(hours=1)).isoformat())}, "check-destroy", "t", KEY, "abc")
check("check-destroy: a different date stops", r.returncode == 1 and "not the one KMS holds" in r.stderr, r)
r, _ = run({**ok, "kms describe-key": {"KeyMetadata": {"Arn": KEY, "KeyState": "Disabled"}}}, "check-destroy", "t", KEY, "abc")
check("check-destroy: a key not pending deletion stops", r.returncode == 1, r)
r, _ = run({"dynamodb get-item": item({"status": "stood-down", "id": "abc"}, 3), "kms describe-key": kms(when.isoformat())}, "check-destroy", "t", KEY, "abc")
check("check-destroy: a stood-down record stops", r.returncode == 1, r)

with tempfile.TemporaryDirectory() as tmp:
    good = Path(tmp) / "g"; good.write_text("RUN=1\nKEY=arn:aws:kms:us-east-1:1:key/a-b\n")
    bad = Path(tmp) / "b"; bad.write_text("RUN=1\nX=$(rm -rf ~)\n")
    r, _ = run({}, "validate-record", str(good)); check("validate-record: plain lines pass", r.returncode == 0, r)
    r, _ = run({}, "validate-record", str(bad)); check("validate-record: a line with shell syntax stops", r.returncode == 1, r)

print(f"{total[0] - len(failures)} passed, {len(failures)} failed")
sys.exit(1 if failures else 0)
