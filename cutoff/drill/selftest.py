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


def metric_data(ticks, work, status="Complete"):
    return {"MetricDataResults": [
        {"Id": "ticks", "StatusCode": status, "Timestamps": [minute(b) for b in ticks], "Values": [1.0] * len(ticks)},
        {"Id": "work", "StatusCode": status, "Timestamps": [minute(b) for b, _ in work], "Values": [v for _, v in work]}]}


WATCHES = {
    "MissedTickAlarm": ("HMESentinel", "TickCompleted", "App", "demo", "breaching"),
    "UnfinishedWorkAlarm": ("HMESentinel", "UnfinishedWork", "App", "demo", "ignore"),
    "FunctionErrorAlarm": ("AWS/Lambda", "Errors", "FunctionName", "hme-sentinel-demo-cutoff", "notBreaching"),
    "DeliveryFailureAlarm": ("AWS/SQS", "ApproximateNumberOfMessagesVisible", "QueueName", "hme-sentinel-demo-cutoff-undelivered", "notBreaching"),
}


def alarms(change=None):
    """The stack's resources and its four alarms; `change(alarm_by_logical_id)` spoils one."""
    by = {logical: {"AlarmName": f"name-{logical}", "StateValue": "OK", "ActionsEnabled": True, "AlarmActions": [TOPIC], "Namespace": ns, "MetricName": m,
                    "Dimensions": [{"Name": dim, "Value": value}], "TreatMissingData": missing} for logical, (ns, m, dim, value, missing) in WATCHES.items()}
    if change:
        change(by)
    resources = [{"ResourceType": "AWS::CloudWatch::Alarm", "PhysicalResourceId": f"name-{logical}", "LogicalResourceId": logical, "ResourceStatus": "CREATE_COMPLETE"} for logical in WATCHES]
    resources.append({"ResourceType": "AWS::Lambda::Function", "PhysicalResourceId": "hme-sentinel-demo-cutoff", "LogicalResourceId": "Function", "ResourceStatus": "CREATE_COMPLETE"})
    resources.append({"ResourceType": "AWS::SQS::Queue", "PhysicalResourceId": "https://sqs.us-east-1.amazonaws.com/111122223333/hme-sentinel-demo-cutoff-undelivered", "LogicalResourceId": "DeliveryFailures", "ResourceStatus": "CREATE_COMPLETE"})
    return {"StackResources": resources}, {"MetricAlarms": list(by.values())}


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
def spoiled(change):
    return run({**base, "cloudwatch describe-alarms": alarms(change)[1], "cloudwatch get-metric-data": healthy}, "metrics", "demo", STACK, TOPIC)[0]
r = spoiled(lambda by: by["UnfinishedWorkAlarm"].update(StateValue="ALARM"))
check("metrics: an alarm not OK stops", r.returncode == 1 and "not OK" in r.stderr, r)
r = spoiled(lambda by: by["MissedTickAlarm"].update(MetricName="Other"))
check("metrics: an alarm watching another metric stops", r.returncode == 1 and "does not watch" in r.stderr, r)
r = spoiled(lambda by: by["DeliveryFailureAlarm"].update(Dimensions=[{"Name": "QueueName", "Value": "unrelated"}]))
check("metrics: an alarm watching another queue stops", r.returncode == 1 and "does not watch" in r.stderr, r)
r = spoiled(lambda by: by["FunctionErrorAlarm"].update(Dimensions=[{"Name": "FunctionName", "Value": "other-function"}]))
check("metrics: an alarm watching another function stops", r.returncode == 1 and "does not watch" in r.stderr, r)
r = spoiled(lambda by: by["UnfinishedWorkAlarm"].update(TreatMissingData="notBreaching"))
check("metrics: the wrong treatment of missing data stops", r.returncode == 1 and "missing data" in r.stderr, r)
r = spoiled(lambda by: by["MissedTickAlarm"].update(AlarmActions=[TOPIC, "arn:aws:sns:us-east-1:111122223333:other"]))
check("metrics: a second notification target stops", r.returncode == 1 and "exactly the drill topic" in r.stderr, r)
r = spoiled(lambda by: by["MissedTickAlarm"].update(ActionsEnabled=False))
check("metrics: actions switched off stops", r.returncode == 1, r)
r, _ = run({**base, "cloudwatch get-metric-data": metric_data([8, 9, 10], [(8, 0.0), (9, 0.0), (10, 0.0)])}, "metrics", "demo", STACK, TOPIC)
check("metrics: healthy minutes only at the start of the window (12:00 to 12:02 of a window ending 12:10) stop as not fresh", r.returncode == 1 and "NOT FRESH" in r.stderr, r)
r, _ = run({**base, "cloudwatch get-metric-data": metric_data([1, 2, 3], [(1, 0.0), (2, 0.0), (3, 0.0)])}, "metrics", "demo", STACK, TOPIC)
check("metrics: a sequence ending in the last finished minute (12:09) passes", r.returncode == 0 and "fresh" in r.stdout, r)
r, _ = run({**base, "cloudwatch get-metric-data": metric_data([2, 3, 4], [(2, 0.0), (3, 0.0), (4, 0.0)])}, "metrics", "demo", STACK, TOPIC)
check("metrics: just inside the allowance (12:08) passes", r.returncode == 0, r)
r, _ = run({**base, "cloudwatch get-metric-data": metric_data([3, 4, 5], [(3, 0.0), (4, 0.0), (5, 0.0)])}, "metrics", "demo", STACK, TOPIC)
check("metrics: just outside the allowance (12:07) stops as not fresh, not as healthy", r.returncode == 1 and "NOT FRESH" in r.stderr and "healthy minute" not in r.stdout, r)
r, _ = run({**base, "cloudwatch get-metric-data": metric_data([1, 2, 3], [(1, 0.0), (2, 0.0), (3, 0.0)], "PartialData")}, "metrics", "demo", STACK, TOPIC)
check("metrics: partial data stops", r.returncode == 1 and "not Complete" in r.stderr, r)
r, _ = run({**base, "cloudwatch get-metric-data": {**healthy, "NextToken": "more"}}, "metrics", "demo", STACK, TOPIC)
check("metrics: an answer that continues elsewhere stops", r.returncode == 1, r)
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

late = {**des, "lateClear": True}
r, _ = run({"dynamodb get-item": item(late, 4), "dynamodb scan": history([sev, sev, des, late])}, "record", "t", "--status", "destroying", "--id", "abc", "--late-clear")
check("record: the late-clear flag is found", r.returncode == 0, r)
r, _ = run({"dynamodb get-item": item(des, 3), "dynamodb scan": history([sev, sev, des])}, "record", "t", "--status", "destroying", "--id", "abc", "--late-clear")
check("record: a missing late-clear flag stops", r.returncode == 1 and "came late" in r.stderr, r)

todo = {n: [] for n in ("disable", "users", "pause", "notices", "alerts")}
clean = {**late, "todo": todo}
def reconciled(record):
    return run({"dynamodb get-item": item(record, 4), "dynamodb scan": history([sev, sev, des, record]), "kms describe-key": kms(when.isoformat())}, "reconciled", "t", KEY, "abc")[0]
check("reconciled: a clean, dated, once-claimed incident passes", reconciled(clean).returncode == 0, reconciled(clean))
check("reconciled: a halt stops", reconciled({**clean, "halted": "late all-clear"}).returncode == 1, reconciled(clean))
check("reconciled: owed work stops", reconciled({**clean, "todo": {**todo, "notices": ["destroy"]}}).returncode == 1, reconciled(clean))
check("reconciled: an unresolved error stops", reconciled({**clean, "errors": ["schedule deletion: timeout"]}).returncode == 1, reconciled(clean))
check("reconciled: two claims stop", reconciled({**clean, "deletion": {KEY: {"date": z, "claims": 2}}}).returncode == 1, reconciled(clean))
check("reconciled: a second key in the deletion record stops", reconciled({**clean, "deletion": {KEY: {"date": z, "claims": 1}, KEY[:-1] + "2": {"date": z, "claims": 1}}}).returncode == 1, reconciled(clean))

closed = {"status": "watching", "seen": [], "resetOf": {"id": "abc", "reason": "drill over", "resolved": {}, "waived": {}}}
r, _ = run({"dynamodb get-item": item(closed, 5), "dynamodb scan": history([sev, sev, des, clean, closed])}, "record", "t", "--status", "watching", "--reset-of", "abc", "--rev", "5")
check("record: a clean reset at the expected revision passes", r.returncode == 0, r)
r, _ = run({"dynamodb get-item": item(closed, 5), "dynamodb scan": history([sev, sev, des, clean, closed])}, "record", "t", "--status", "watching", "--reset-of", "abc", "--rev", "6")
check("record: another revision stops", r.returncode == 1, r)
r, _ = run({"dynamodb get-item": item({**closed, "halted": "x"}, 5), "dynamodb scan": history([sev, sev, des, clean, {**closed, "halted": "x"}])}, "record", "t", "--status", "watching", "--reset-of", "abc")
check("record: watching that still carries incident fields stops", r.returncode == 1, r)
r, _ = run({"dynamodb get-item": item(closed, 5), "dynamodb scan": history([sev, sev, des, clean, closed])}, "record", "t", "--status", "watching", "--reset-of", "other")
check("record: a reset of another incident stops", r.returncode == 1, r)

RUNID = "1798000000"
START = [f"RUN={RUNID}", f"APP=drill-{RUNID}", "ACCOUNT=111122223333", "REGION=us-east-1"]
CREATED = START + [f"KEY={KEY}", f"USER_ARN=arn:aws:iam::111122223333:user/sentinel-drill-{RUNID}", "AKID=AKIAIOSFODNN7EXAMPLE", f"TOPIC=arn:aws:sns:us-east-1:111122223333:sentinel-drill-{RUNID}"]
with tempfile.TemporaryDirectory() as tmp:
    def record_file(lines, *args):
        path = Path(tmp) / "r"; path.write_text("\n".join(lines) + "\n")
        return run({}, "validate-record", str(path), *args)[0]
    r = record_file(CREATED, "--phase", "created", "--export")
    check("validate-record: a complete record passes and exports exactly its values", r.returncode == 0 and r.stdout.splitlines() == [f"{l.partition('=')[0]}='{l.partition('=')[2]}'" for l in CREATED], r)
    check("validate-record: with no phase named, judged by its furthest name", record_file(CREATED).returncode == 0, r)
    check("validate-record: a duplicated name stops", record_file(CREATED + [f"APP=drill-{RUNID}"], "--phase", "created").returncode == 1, r)
    check("validate-record: an unfamiliar name stops", record_file(CREATED + ["PATH=/tmp"], "--phase", "created").returncode == 1, r)
    check("validate-record: shell syntax in a value stops", record_file(START[:3] + ["REGION=$(rm -rf ~)"], "--phase", "start").returncode == 1, r)
    check("validate-record: a missing value for the phase stops", record_file(CREATED[:-1], "--phase", "created").returncode == 1, r)
    check("validate-record: a name from a later phase stops", record_file(CREATED + ["ID=abc123"], "--phase", "created").returncode == 1, r)
    check("validate-record: a resource from another run stops", record_file(CREATED[:-1] + ["TOPIC=arn:aws:sns:us-east-1:111122223333:sentinel-drill-1797000000"], "--phase", "created").returncode == 1, r)
    check("validate-record: a resource in another account stops", record_file(CREATED[:4] + [KEY.replace("111122223333", "999922223333").join(["KEY=", ""])] + CREATED[5:], "--phase", "created").returncode == 1, r)

# Absent evidence must not pass as agreement (alarm fields and the two resources the alarms point at).
for field in ("TreatMissingData", "Dimensions", "Namespace", "AlarmActions"):
    r = spoiled(lambda by, field=field: by["UnfinishedWorkAlarm"].pop(field))
    check(f"metrics: an alarm returned without {field} stops as incomplete", r.returncode == 1 and "INCOMPLETE" in r.stderr and "all four" not in r.stdout, r)
for logical in ("Function", "DeliveryFailures"):
    without = {"StackResources": [x for x in res["StackResources"] if x["LogicalResourceId"] != logical]}
    r, _ = run({**base, "cloudformation describe-stack-resources": without, "cloudwatch get-metric-data": healthy}, "metrics", "demo", STACK, TOPIC)
    check(f"metrics: a stack listing without {logical} stops as incomplete", r.returncode == 1 and "INCOMPLETE" in r.stderr and "all four" not in r.stdout, r)

# Coverage of a whole interval: every expected minute, in both metrics.
stamp = lambda back: (now - timedelta(minutes=back)).strftime("%Y-%m-%dT%H:%MZ")
def cover(ticks, work, *extra, start=30, tick_values=None):
    data = metric_data(ticks, work)
    if tick_values: data["MetricDataResults"][0]["Values"] = tick_values
    return run({"cloudwatch get-metric-data": data}, "coverage", "demo", "--from", stamp(start), *extra)[0]
full = list(range(30, 2, -1))  # minutes 30 to 3 back: the 28 minutes of an interval ending two minutes ago
r = cover(full, [(b, 0.0) for b in full])
check("coverage: a fully healthy 28-minute run passes, every minute listed", r.returncode == 0 and "all 28 expected minutes" in r.stdout and r.stdout.count("TickCompleted=1.0  UnfinishedWork=0.0") == 28, r)
gap = [b for b in full if b != 17]
r = cover(gap, [(b, 0.0) for b in gap])
check("coverage: one middle minute missing from both metrics is named and stops", r.returncode == 1 and "NOT COVERED" in r.stderr and f"TickCompleted missing: {(now - timedelta(minutes=17)):%H:%M}Z" in r.stdout and f"UnfinishedWork missing: {(now - timedelta(minutes=17)):%H:%M}Z" in r.stdout, r)
r = run({**base, "cloudwatch get-metric-data": metric_data([10, 9, 8, 6, 5, 4, 3, 2, 1], [(b, 0.0) for b in (10, 9, 8, 6, 5, 4, 3, 2, 1)])}, "metrics", "demo", STACK, TOPIC)[0]
check("metrics: a minute missing from both series earlier in its window still passes, and its last line claims recent health only", r.returncode == 0 and "recent health only" in r.stdout, r)
r = cover(full, [(b, 2.0 if b == 25 else 0.0) for b in full])
check("coverage: an early minute with unfinished work is named and stops", r.returncode == 1 and f"UnfinishedWork aboveZero: {(now - timedelta(minutes=25)):%H:%M}Z=2.0" in r.stdout, r)
r = cover(full + [12], [(b, 0.0) for b in full])
check("coverage: a repeated sample is named and stops", r.returncode == 1 and f"TickCompleted duplicate: {(now - timedelta(minutes=12)):%H:%M}Z" in r.stdout, r)
r = cover(full, [(b, 0.0) for b in full], tick_values=[2.0 if b == 9 else 1.0 for b in full])
check("coverage: two ticks in one minute are named as abnormal and stop", r.returncode == 1 and "TickCompleted abnormal:" in r.stdout and "=2.0" in r.stdout, r)
r = cover(full + [40], [(b, 0.0) for b in full])
check("coverage: a sample outside the interval is named and stops", r.returncode == 1 and "TickCompleted outside: 2" in r.stdout, r)
r = cover(full, [(b, 0.0) for b in full], "--to", stamp(1))
check("coverage: an interval ending inside the unsettled minutes is PENDING, and nothing is judged", r.returncode == 1 and "PENDING" in r.stderr and "coverage:" not in r.stdout and "NOT COVERED" not in r.stderr, r)
r = cover(list(range(30, 10, -1)), [(b, 0.0) for b in range(30, 10, -1)], "--to", stamp(10))
check("coverage: a stated end is honoured (20 minutes)", r.returncode == 0 and "all 20 expected minutes" in r.stdout, r)
r = run({"cloudwatch get-metric-data": metric_data(full, [(b, 0.0) for b in full])}, "coverage", "demo", "--from", "12:10")[0]
check("coverage: a start that is not a full UTC minute stamp stops", r.returncode == 1 and "UTC minute" in r.stderr, r)
r = run({"cloudwatch get-metric-data": metric_data(full, [(b, 0.0) for b in full], "PartialData")}, "coverage", "demo", "--from", stamp(30))[0]
check("coverage: partial data stops", r.returncode == 1 and "not Complete" in r.stderr, r)
with tempfile.TemporaryDirectory() as tmp:
    out = os.path.join(tmp, "coverage.json")
    r = cover(gap, [(b, 0.0) for b in gap], "--export", out)
    saved = json.load(open(out))
    check("coverage: the export holds the reconciliation and the raw answer, also when it fails", r.returncode == 1 and saved["report"]["complete"] is False and len(saved["report"]["ticks"]["missing"]) == 1 and "MetricDataResults" in saved["answer"], r)
    r = cover(full, [(b, 0.0) for b in full], "--export", out)
    check("coverage: an export never overwrites an earlier one", r.returncode != 0 and json.load(open(out)) == saved, r)

print(f"{total[0] - len(failures)} passed, {len(failures)} failed")
sys.exit(1 if failures else 0)
