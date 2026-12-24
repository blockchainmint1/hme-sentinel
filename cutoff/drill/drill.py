#!/usr/bin/env python3
"""Checks for the cutoff drill. Each one reads from AWS, prints what it saw, and exits 1
with a line starting STOP on anything missing, malformed, unexpected or unreadable.
None of them changes anything.

  drill.py validate-record FILE
  drill.py resources STACK_ID
  drill.py metrics APP STACK_ID TOPIC_ARN
  drill.py record TABLE [--status S] [--id ID]
  drill.py wait-record TABLE --status S --id ID [--timeout 240]
  drill.py wait-key KEY_ARN --state STATE [--timeout 300]
  drill.py check-destroy TABLE KEY_ARN ID
"""
import argparse, json, os, re, subprocess, sys, time
from datetime import datetime, timedelta, timezone

POLL_SECONDS = float(os.environ.get("DRILL_POLL_SECONDS", "10"))


def stop(message):
    print(f"STOP: {message}", file=sys.stderr)
    sys.exit(1)


def aws(*args):
    """Run one read-only AWS CLI call and return its parsed JSON. Any failure stops the drill."""
    run = subprocess.run(["aws", *args, "--output", "json"], capture_output=True, text=True)
    if run.returncode != 0:
        stop(f"aws {args[0]} {args[1]} failed: {run.stderr.strip()[:300]}")
    try:
        return json.loads(run.stdout) if run.stdout.strip() else {}
    except ValueError:
        stop(f"aws {args[0]} {args[1]} did not return JSON")


def instant(value):
    """A UTC instant from an ISO string or an epoch number, as the CLI may print either."""
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(value, timezone.utc)
    if isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    stop(f"not a time: {value!r}")


def read_record(table):
    """The current record as (revision, state, body text), or (0, None, None) when there is none."""
    item = aws("dynamodb", "get-item", "--table-name", table, "--key", '{"pk":{"S":"state"}}', "--consistent-read").get("Item")
    if item is None:
        return 0, None, None
    rev, body = item.get("rev", {}).get("N"), item.get("body", {}).get("S")
    if not isinstance(rev, str) or not re.fullmatch(r"[1-9][0-9]*", rev) or not isinstance(body, str):
        stop("the record is malformed (no valid revision or body)")
    try:
        state = json.loads(body)
    except ValueError:
        stop("the record's body is not JSON")
    if not isinstance(state, dict) or not isinstance(state.get("status"), str):
        stop("the record has no status")
    return int(rev), state, body


def summary(rev, state):
    if state is None:
        return "no record (watching)"
    keep = {k: state.get(k) for k in ("status", "id", "at", "deadline", "halted", "lateClear", "deletion", "stoodDownAt") if state.get(k) is not None}
    return f"revision {rev}: {json.dumps(keep, sort_keys=True)}"


def cmd_validate_record(a):
    try:
        lines = open(a.file).read().splitlines()
    except OSError as e:
        stop(f"cannot read {a.file}: {e}")
    bad = [l for l in lines if not re.fullmatch(r"[A-Z][A-Z0-9_]*=[A-Za-z0-9:/._@+=,-]*", l)]
    if bad or not lines:
        stop(f"{a.file} has {len(bad)} line(s) that are not NAME=value with plain characters; do not load it")
    print(f"{a.file}: {len(lines)} plain NAME=value lines")


def cmd_resources(a):
    if not a.stack_id.startswith("arn:"):
        stop("give the full stack id (arn:...), not the stack name")
    stack = aws("cloudformation", "describe-stacks", "--stack-name", a.stack_id)["Stacks"][0]
    if stack["StackId"] != a.stack_id:
        stop("the stack id read back differs")
    print(f"STACK_STATUS={stack['StackStatus']}")
    found = aws("cloudformation", "describe-stack-resources", "--stack-name", a.stack_id)["StackResources"]
    for r in sorted(found, key=lambda r: r["LogicalResourceId"]):
        print(f"# {r['ResourceType']:32} {r['LogicalResourceId']:28} {r.get('PhysicalResourceId', '?')} {r['ResourceStatus']}")
    by = {r["LogicalResourceId"]: r.get("PhysicalResourceId") for r in found}
    if by.get("StateTable"):
        t = aws("dynamodb", "describe-table", "--table-name", by["StateTable"])["Table"]
        print(f"TABLE={t['TableName']}\nTABLE_ARN={t['TableArn']}\nTABLE_ID={t['TableId']}")
    if by.get("DeliveryFailures"):
        print(f"QUEUE_URL={by['DeliveryFailures']}")
    if by.get("Function"):
        print(f"FUNCTION={by['Function']}")
    if by.get("Role"):
        print(f"ROLE={by['Role']}")
    if by.get("LogGroup"):
        print(f"LOG_GROUP={by['LogGroup']}")


def cmd_metrics(a):
    end = datetime.now(timezone.utc).replace(second=0, microsecond=0)  # the minute in progress is left out
    start = end - timedelta(minutes=10)
    dims = [{"Name": "App", "Value": a.app}]
    query = [
        {"Id": "ticks", "MetricStat": {"Metric": {"Namespace": "HMESentinel", "MetricName": "TickCompleted", "Dimensions": dims}, "Period": 60, "Stat": "Sum"}},
        {"Id": "work", "MetricStat": {"Metric": {"Namespace": "HMESentinel", "MetricName": "UnfinishedWork", "Dimensions": dims}, "Period": 60, "Stat": "Maximum"}},
    ]
    got = aws("cloudwatch", "get-metric-data", "--metric-data-queries", json.dumps(query),
              "--start-time", start.strftime("%Y-%m-%dT%H:%M:%SZ"), "--end-time", end.strftime("%Y-%m-%dT%H:%M:%SZ"))
    series = {}
    for r in got.get("MetricDataResults", []):
        series[r["Id"]] = {instant(t): v for t, v in zip(r.get("Timestamps", []), r.get("Values", []))}
    if set(series) != {"ticks", "work"}:
        stop("one of the two metric series was not returned")
    ticks, work = series["ticks"], series["work"]
    for t in sorted(set(ticks) | set(work)):
        print(f"{t:%H:%M}Z  TickCompleted={ticks.get(t, 'MISSING')}  UnfinishedWork={work.get(t, 'MISSING')}")
    if not ticks:
        stop("no TickCompleted data: the function's metric line is not being read as a metric")
    if set(ticks) != set(work):
        stop("the two metrics do not cover the same minutes: one series is missing where the other is present")
    good = [t for t in ticks if ticks[t] > 0 and work[t] == 0]
    if len(good) < 3:
        stop(f"only {len(good)} minute(s) with a completed tick and zero unfinished work; three are needed")
    recent = sorted(ticks)[-3:]
    if any(t not in good for t in recent) or recent[-1] - recent[0] != timedelta(minutes=2):
        stop("the last three minutes are not consecutive healthy ticks")
    print(f"metrics: {len(good)} healthy minute(s), the last three consecutive")

    found = aws("cloudformation", "describe-stack-resources", "--stack-name", a.stack_id)["StackResources"]
    names = sorted(r["PhysicalResourceId"] for r in found if r["ResourceType"] == "AWS::CloudWatch::Alarm")
    if len(names) != 4:
        stop(f"the stack has {len(names)} alarms, not four")
    alarms = aws("cloudwatch", "describe-alarms", "--alarm-names", *names).get("MetricAlarms", [])
    if sorted(x["AlarmName"] for x in alarms) != names:
        stop("not every alarm of the stack could be read")
    for x in alarms:
        d = {i["Name"]: i["Value"] for i in x.get("Dimensions", [])}
        print(f"alarm {x['AlarmName']}: {x['StateValue']} since {x.get('StateUpdatedTimestamp')}, {x['Namespace']}/{x['MetricName']} {d}, missing data: {x.get('TreatMissingData')}")
        if x["StateValue"] != "OK":
            stop(f"alarm {x['AlarmName']} is {x['StateValue']}, not OK")
        if x.get("ActionsEnabled") is not True or x.get("AlarmActions") != [a.topic_arn]:
            stop(f"alarm {x['AlarmName']} does not notify the drill topic, or its actions are off")
        if x["Namespace"] == "HMESentinel" and d != {"App": a.app}:
            stop(f"alarm {x['AlarmName']} watches {d}, not this app")
        history = aws("cloudwatch", "describe-alarm-history", "--alarm-name", x["AlarmName"], "--history-item-type", "StateUpdate", "--max-items", "10").get("AlarmHistoryItems", [])
        for h in history:
            print(f"    {h.get('Timestamp')}  {h.get('HistorySummary')}")
    print("alarms: all four OK, enabled, and notifying the drill topic")


def check_history(table, rev, body):
    scan = aws("dynamodb", "scan", "--table-name", table, "--consistent-read",
               "--filter-expression", "begins_with(pk, :h)", "--expression-attribute-values", '{":h":{"S":"history#"}}')
    if scan.get("NextToken") or scan.get("LastEvaluatedKey"):
        stop("the history did not fit one read; check it by hand")
    entries = {}
    for item in scan.get("Items", []):
        n = int(item["rev"]["N"])
        if n in entries:
            stop(f"two history entries for revision {n}")
        entries[n] = item["body"]["S"]
    if sorted(entries) != list(range(1, rev + 1)):
        stop(f"history holds revisions {sorted(entries)}, expected 1 to {rev} with none missing")
    if entries[rev] != body:
        stop("the history entry for the current revision does not match the current record")
    print(f"history: {rev} entries, revisions 1 to {rev}, the latest identical to the current record")


def cmd_record(a):
    rev, state, body = read_record(a.table)
    print(summary(rev, state))
    if state is None:
        if a.status or a.id:
            stop("there is no record")
        return
    if a.status and state["status"] != a.status:
        stop(f"status is {state['status']}, expected {a.status}")
    if a.id and state.get("id") != a.id:
        stop(f"incident id is {state.get('id')}, expected {a.id}")
    check_history(a.table, rev, body)


def cmd_wait_record(a):
    deadline = time.monotonic() + a.timeout
    while True:
        rev, state, _ = read_record(a.table)  # a failed or malformed read stops here, at once
        print(f"{datetime.now(timezone.utc):%H:%M:%S}Z  {summary(rev, state)}")
        if state is None:
            stop("the record disappeared")
        if state.get("id") != a.id:
            stop(f"the record is for incident {state.get('id')}, not {a.id}")
        if state["status"] == a.status:
            return
        if state["status"] != "severed":
            stop(f"the incident went to {state['status']}, not {a.status}")
        if time.monotonic() > deadline:
            stop(f"still {state['status']} after {a.timeout} seconds")
        time.sleep(POLL_SECONDS)


def key_state(arn):
    meta = aws("kms", "describe-key", "--key-id", arn)["KeyMetadata"]
    if meta.get("Arn") != arn:
        stop("KMS answered for a different key")
    return meta["KeyState"], meta.get("DeletionDate")


def cmd_wait_key(a):
    deadline = time.monotonic() + a.timeout
    while True:
        state, date = key_state(a.key_arn)
        print(f"{datetime.now(timezone.utc):%H:%M:%S}Z  {state} {date or ''}")
        if state == a.state:
            return
        if time.monotonic() > deadline:
            stop(f"key is still {state} after {a.timeout} seconds")
        time.sleep(POLL_SECONDS)


def cmd_check_destroy(a):
    state, date = key_state(a.key_arn)
    if state != "PendingDeletion" or date is None:
        stop(f"key is {state}, not PendingDeletion with a date")
    rev, record, body = read_record(a.table)
    print(summary(rev, record))
    if record is None or record["status"] != "destroying" or record.get("id") != a.id:
        stop("the record is not this incident in destroying")
    entry = (record.get("deletion") or {}).get(a.key_arn) or {}
    if not entry.get("date"):
        stop("the record holds no deletion date for the key yet")
    kms_time, saved_time = instant(date), instant(entry["date"])
    print(f"KMS deletion date {kms_time.isoformat()}  recorded {saved_time.isoformat()}  claims {entry.get('claims')}")
    if abs((kms_time - saved_time).total_seconds()) >= 1:
        stop("the recorded deletion date is not the one KMS holds")
    days = (kms_time - datetime.now(timezone.utc)).total_seconds() / 86400
    if not 6.9 <= days <= 7.01:
        stop(f"deletion is {days:.2f} days out, not seven")
    check_history(a.table, rev, body)
    print("destroy: key pending deletion, same instant in KMS and in the record, same incident")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="command", required=True)
    s = sub.add_parser("validate-record"); s.add_argument("file"); s.set_defaults(run=cmd_validate_record)
    s = sub.add_parser("resources"); s.add_argument("stack_id"); s.set_defaults(run=cmd_resources)
    s = sub.add_parser("metrics"); s.add_argument("app"); s.add_argument("stack_id"); s.add_argument("topic_arn"); s.set_defaults(run=cmd_metrics)
    s = sub.add_parser("record"); s.add_argument("table"); s.add_argument("--status"); s.add_argument("--id"); s.set_defaults(run=cmd_record)
    s = sub.add_parser("wait-record"); s.add_argument("table"); s.add_argument("--status", required=True); s.add_argument("--id", required=True); s.add_argument("--timeout", type=int, default=240); s.set_defaults(run=cmd_wait_record)
    s = sub.add_parser("wait-key"); s.add_argument("key_arn"); s.add_argument("--state", required=True); s.add_argument("--timeout", type=int, default=300); s.set_defaults(run=cmd_wait_key)
    s = sub.add_parser("check-destroy"); s.add_argument("table"); s.add_argument("key_arn"); s.add_argument("id"); s.set_defaults(run=cmd_check_destroy)
    a = p.parse_args()
    a.run(a)


if __name__ == "__main__":
    main()
