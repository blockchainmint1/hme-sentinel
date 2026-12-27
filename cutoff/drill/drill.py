#!/usr/bin/env python3
"""Checks for the cutoff drill. Each one reads from AWS, prints what it saw, and exits 1
with a line starting STOP on anything missing, malformed, unexpected or unreadable.
None of them changes anything.

  drill.py validate-record FILE --phase PHASE [--export]
  drill.py resources STACK_ID
  drill.py metrics APP STACK_ID TOPIC_ARN
  drill.py record TABLE [--status S] [--id ID] [--late-clear] [--rev N] [--reset-of ID]
  drill.py reconciled TABLE KEY_ARN ID
  drill.py wait-record TABLE --status S --id ID [--timeout 240]
  drill.py wait-key KEY_ARN --state STATE [--timeout 300]
  drill.py check-destroy TABLE KEY_ARN ID
"""
import argparse, json, os, re, subprocess, sys, time
from datetime import datetime, timedelta, timezone

FRESH_MINUTES = 2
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


# The run record, phase by phase. Each phase adds names; a name is accepted only in this shape.
ARN = r"arn:aws:[a-z0-9-]+:[a-z0-9-]*:[0-9]{12}:[A-Za-z0-9:/._-]+"
PHASES = [
    ("start", {"RUN": r"[0-9]{9,11}", "APP": r"drill-[0-9]{9,11}", "ACCOUNT": r"[0-9]{12}", "REGION": r"[a-z]{2}(-[a-z]+)+-[0-9]"}),
    ("created", {"KEY": r"arn:aws:kms:[a-z0-9-]+:[0-9]{12}:key/[0-9a-f-]{36}", "USER_ARN": r"arn:aws:iam::[0-9]{12}:user/sentinel-drill-[0-9]{9,11}",
                 "AKID": r"[A-Z0-9]{16,128}", "TOPIC": r"arn:aws:sns:[a-z0-9-]+:[0-9]{12}:sentinel-drill-[0-9]{9,11}"}),
    ("stack", {"STACK_ID": r"arn:aws:cloudformation:[a-z0-9-]+:[0-9]{12}:stack/hme-sentinel-drill-[0-9]{9,11}-cutoff/[0-9a-f-]{36}"}),
    ("resources", {"STACK_STATUS": r"CREATE_COMPLETE", "TABLE": r"hme-sentinel-drill-[0-9]{9,11}-cutoff-record", "TABLE_ARN": ARN, "TABLE_ID": r"[0-9a-f-]{36}",
                   "QUEUE_URL": r"https://[a-z0-9.-]+/[0-9]{12}/hme-sentinel-drill-[0-9]{9,11}-cutoff-undelivered", "FUNCTION": r"hme-sentinel-drill-[0-9]{9,11}-cutoff",
                   "ROLE": r"hme-sentinel-drill-[0-9]{9,11}-cutoff", "LOG_GROUP": r"/aws/lambda/hme-sentinel-drill-[0-9]{9,11}-cutoff"}),
    ("test2", {"ID": r"[0-9a-f]{6,32}"}),
    ("test3", {"ID3": r"[0-9a-f]{6,32}"}),
]


def read_run_record(path, phase):
    """The record's values for a phase, or stop. Unknown names, duplicates, malformed or missing
    values, a value from another run, or a name the phase has not reached yet all stop."""
    names = [p for p, _ in PHASES]
    if phase is None:
        # No phase named: judge the file against the furthest phase any of its names belongs to.
        try:
            present = {line.partition("=")[0] for line in open(path).read().splitlines()}
        except OSError as e:
            stop(f"cannot read {path}: {e}")
        phase = ([p for p, group in PHASES if present & set(group)] or ["start"])[-1]
    if phase not in names:
        stop(f"unknown phase {phase}; one of {', '.join(names)}")
    reached = PHASES[: names.index(phase) + 1]
    known = {k: v for _, group in PHASES for k, v in group.items()}
    allowed = {k for _, group in reached for k in group}
    try:
        lines = open(path).read().splitlines()
    except OSError as e:
        stop(f"cannot read {path}: {e}")
    values = {}
    for line in lines:
        name, eq, value = line.partition("=")
        if not eq or name not in known:
            stop(f"{path}: unfamiliar line {line[:40]!r}; do not load it")
        if name in values:
            stop(f"{path}: {name} appears twice; do not load it")
        if name not in allowed:
            stop(f"{path}: {name} belongs to a later phase than {phase}; do not load it")
        if not re.fullmatch(known[name], value):
            stop(f"{path}: {name} has an unexpected value; do not load it")
        values[name] = value
    missing = sorted(allowed - set(values))
    if missing:
        stop(f"{path}: missing for phase {phase}: {', '.join(missing)}")
    run = values["RUN"]
    for name, value in values.items():
        if name == "APP" and value != f"drill-{run}":
            stop(f"{path}: APP is not this run's")
        if "drill-" in value and f"drill-{run}" not in value:
            stop(f"{path}: {name} names another run")
        if name in ("KEY", "USER_ARN", "TOPIC", "STACK_ID", "TABLE_ARN", "QUEUE_URL") and values["ACCOUNT"] not in value:
            stop(f"{path}: {name} is in another account")
    return values


def cmd_validate_record(a):
    values = read_run_record(a.file, getattr(a, "phase", None))
    print(f"{a.file}: {len(values)} values, complete and well formed", file=sys.stderr)
    if getattr(a, "export", False):
        # Every value has passed a strict pattern with no quote, space or shell character in it.
        for name, value in values.items():
            print(f"{name}='{value}'")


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
    lists, _ = metric_series(a.app, start, end)
    series = {}
    for name, pairs in lists.items():
        if len({t for t, _ in pairs}) != len(pairs):
            stop(f"metric series {name} is malformed or repeated")
        series[name] = dict(pairs)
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
    if any(t >= end or t < start for t in ticks):
        stop("a sample lies outside the window asked for")
    # CloudWatch can take a minute or two to show a sample. The allowance for that is fixed here:
    # the newest sample must be from one of the last FRESH_MINUTES finished minutes.
    age = int((end - recent[-1]).total_seconds() // 60)
    print(f"latest sample {recent[-1]:%H:%M}Z; window ended {end:%H:%M}Z; allowance {FRESH_MINUTES} minutes")
    if age > FRESH_MINUTES:
        stop(f"NOT FRESH: the latest sample is {age} minutes before the window's end. The earlier minutes look healthy, but the recent ones are silent or still pending. This is not a healthy result; wait two minutes and run the check again")
    print(f"metrics: {len(good)} healthy minute(s), the last three consecutive and fresh. This shows recent health only; `coverage` accounts for a whole interval")

    found = aws("cloudformation", "describe-stack-resources", "--stack-name", a.stack_id)["StackResources"]
    function, queue = f"hme-sentinel-{a.app}-cutoff", f"hme-sentinel-{a.app}-cutoff-undelivered"
    by_logical = {r["LogicalResourceId"]: r.get("PhysicalResourceId") for r in found}
    # Absent evidence is not agreement: both resources must be listed, by these names.
    for logical in ("Function", "DeliveryFailures"):
        if not by_logical.get(logical):
            stop(f"INCOMPLETE: the stack listing has no {logical}; the alarms' targets cannot be confirmed")
    if by_logical["Function"] != function or str(by_logical["DeliveryFailures"]).rsplit("/", 1)[-1] != queue:
        stop("the stack's function or queue is not the one this app's alarms should watch")
    # Each alarm, by its place in the template: what it must watch, on which resource, and how it treats silence.
    expected = {
        "MissedTickAlarm": ("HMESentinel", "TickCompleted", {"App": a.app}, "breaching"),
        "UnfinishedWorkAlarm": ("HMESentinel", "UnfinishedWork", {"App": a.app}, "ignore"),
        "FunctionErrorAlarm": ("AWS/Lambda", "Errors", {"FunctionName": function}, "notBreaching"),
        "DeliveryFailureAlarm": ("AWS/SQS", "ApproximateNumberOfMessagesVisible", {"QueueName": queue}, "notBreaching"),
    }
    in_stack = {r["LogicalResourceId"]: r["PhysicalResourceId"] for r in found if r["ResourceType"] == "AWS::CloudWatch::Alarm"}
    if set(in_stack) != set(expected) or len(set(in_stack.values())) != 4:
        stop(f"the stack's alarms are {sorted(in_stack)}, not the four expected")
    alarms = {x["AlarmName"]: x for x in aws("cloudwatch", "describe-alarms", "--alarm-names", *sorted(in_stack.values())).get("MetricAlarms", [])}
    if set(alarms) != set(in_stack.values()):
        stop("not every alarm of the stack could be read")
    for logical, (namespace, metric, dimensions, missing) in expected.items():
        x = alarms[in_stack[logical]]
        for field in ("Namespace", "MetricName", "Dimensions", "TreatMissingData", "StateValue", "ActionsEnabled", "AlarmActions"):
            if field not in x:
                stop(f"INCOMPLETE: alarm {logical} came back without {field}; nothing is assumed for a field that was not returned")
        d = {i["Name"]: i["Value"] for i in x.get("Dimensions", [])}
        print(f"alarm {logical} ({x['AlarmName']}): {x['StateValue']} since {x.get('StateUpdatedTimestamp')}, {x.get('Namespace')}/{x.get('MetricName')} {d}, missing data: {x.get('TreatMissingData')}")
        if (x.get("Namespace"), x.get("MetricName"), d) != (namespace, metric, dimensions):
            stop(f"alarm {logical} does not watch {namespace}/{metric} {dimensions}")
        if x["TreatMissingData"] != missing:
            stop(f"alarm {logical} treats missing data as {x['TreatMissingData']}, not {missing}")
        if x["StateValue"] != "OK":
            stop(f"alarm {logical} is {x['StateValue']}, not OK")
        if x.get("ActionsEnabled") is not True or x.get("AlarmActions") != [a.topic_arn]:
            stop(f"alarm {logical} does not notify exactly the drill topic, or its actions are off")
        history = aws("cloudwatch", "describe-alarm-history", "--alarm-name", x["AlarmName"], "--history-item-type", "StateUpdate", "--max-items", "10").get("AlarmHistoryItems", [])
        for h in history:
            print(f"    {h.get('Timestamp')}  {h.get('HistorySummary')}")
    print("alarms: all four OK and enabled; for each, the namespace, metric, dimensions, missing-data rule and actions were returned and compared")


def metric_series(app, start, end):
    """Both metrics, minute by minute, for [start, end). Stops on anything but two complete, well-formed series."""
    dims = [{"Name": "App", "Value": app}]
    query = [
        {"Id": "ticks", "MetricStat": {"Metric": {"Namespace": "HMESentinel", "MetricName": "TickCompleted", "Dimensions": dims}, "Period": 60, "Stat": "Sum"}},
        {"Id": "work", "MetricStat": {"Metric": {"Namespace": "HMESentinel", "MetricName": "UnfinishedWork", "Dimensions": dims}, "Period": 60, "Stat": "Maximum"}},
    ]
    got = aws("cloudwatch", "get-metric-data", "--metric-data-queries", json.dumps(query),
              "--start-time", start.strftime("%Y-%m-%dT%H:%M:%SZ"), "--end-time", end.strftime("%Y-%m-%dT%H:%M:%SZ"))
    if got.get("NextToken"):
        stop("the metric data did not fit one answer")
    series = {}
    for r in got.get("MetricDataResults", []):
        if r.get("StatusCode") != "Complete":
            stop(f"metric series {r.get('Id')} is {r.get('StatusCode')}, not Complete")
        times, values = r.get("Timestamps", []), r.get("Values", [])
        if len(times) != len(values) or r.get("Id") in series:
            stop(f"metric series {r.get('Id')} is malformed or repeated")
        series[r["Id"]] = [(instant(t), v) for t, v in zip(times, values)]
    if set(series) != {"ticks", "work"}:
        stop("one of the two metric series was not returned")
    return series, got


COVER_MAX_MINUTES = 180


def cmd_coverage(a):
    """Every minute of a stated interval, reconciled against both metrics. Unlike `metrics`, which
    shows only that the last few minutes are healthy, this accounts for each expected minute."""
    stamp = r"\d{4}-\d\d-\d\dT\d\d:\d\dZ"
    for name, value in (("--from", a.start), ("--to", a.end)):
        if value is not None and not re.fullmatch(stamp, value):
            stop(f"{name} must be a UTC minute like 2026-01-31T12:10Z")
    parse = lambda v: datetime.strptime(v, "%Y-%m-%dT%H:%MZ").replace(tzinfo=timezone.utc)
    now = datetime.now(timezone.utc).replace(second=0, microsecond=0)
    start = parse(a.start)
    # The interval ends before the minutes CloudWatch may not have shown yet.
    latest = now - timedelta(minutes=FRESH_MINUTES)
    end = parse(a.end) if a.end else latest
    if end > latest:
        stop(f"PENDING: the interval ends at {end:%H:%M}Z but samples are only settled up to {latest:%H:%M}Z. Nothing was judged; wait and run it again")
    minutes = int((end - start).total_seconds() // 60)
    if minutes < 1:
        stop("the interval is empty")
    if minutes > COVER_MAX_MINUTES:
        stop(f"the interval is {minutes} minutes; at most {COVER_MAX_MINUTES} are reconciled in one run")
    series, raw = metric_series(a.app, start, end)
    expected = [start + timedelta(minutes=i) for i in range(minutes)]
    report = {"app": a.app, "from": a.start, "to": end.strftime("%Y-%m-%dT%H:%MZ"), "expectedMinutes": minutes}
    table = {}
    for name in ("ticks", "work"):
        seen = {}
        for t, v in series[name]:
            seen.setdefault(t, []).append(v)
        table[name] = seen
        report[name] = {
            "missing": [f"{t:%H:%M}Z" for t in expected if t not in seen],
            "duplicate": sorted(f"{t:%H:%M}Z" for t, vs in seen.items() if len(vs) > 1),
            "outside": sorted(f"{t:%Y-%m-%dT%H:%MZ}" for t in seen if t < start or t >= end),
        }
    report["ticks"]["abnormal"] = [f"{t:%H:%M}Z={v}" for t in expected for v in table["ticks"].get(t, []) if v != 1]
    report["work"]["aboveZero"] = [f"{t:%H:%M}Z={v}" for t in expected for v in table["work"].get(t, []) if v != 0]
    show = lambda vs: "MISSING" if not vs else ",".join(str(v) for v in vs)
    for t in expected:
        print(f"{t:%H:%M}Z  TickCompleted={show(table['ticks'].get(t))}  UnfinishedWork={show(table['work'].get(t))}")
    print(f"interval {a.start} to {report['to']} (end not included): {minutes} expected minute(s)")
    problems = 0
    for name, label, keys in (("ticks", "TickCompleted", ("missing", "duplicate", "outside", "abnormal")), ("work", "UnfinishedWork", ("missing", "duplicate", "outside", "aboveZero"))):
        for key in keys:
            found = report[name][key]
            problems += len(found)
            print(f"  {label} {key}: {', '.join(found) if found else 'none'}")
    report["complete"] = problems == 0
    if a.export:
        with open(a.export, "x") as out:
            json.dump({"report": report, "answer": raw}, out, indent=1, default=str)
        print(f"exported to {a.export}")
    if problems:
        stop(f"NOT COVERED: {problems} minute(s) or sample(s) listed above are missing, repeated, outside the interval or not the healthy value")
    print(f"coverage: all {minutes} expected minutes present once in both metrics, one tick each, unfinished work zero throughout")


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
    if a.late_clear and state.get("lateClear") is not True:
        stop("the record does not say the all-clear came late")
    if a.rev and rev != a.rev:
        stop(f"revision is {rev}, expected {a.rev}")
    if a.reset_of:
        closed = state.get("resetOf") or {}
        if closed.get("id") != a.reset_of or set(state) - {"status", "seen", "resetOf"}:
            stop("the record is not a clean reset of that incident")
        print(f"reset of {closed.get('id')}: reason {closed.get('reason')!r}, resolved {closed.get('resolved')}, waived {closed.get('waived')}")
    check_history(a.table, rev, body)
    print(f"REV={rev}")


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


def cmd_reconciled(a):
    """Before a reset: this incident, nothing halted, nothing owed, and the key as recorded."""
    rev, record, body = read_record(a.table)
    print(summary(rev, record))
    if record is None or record.get("id") != a.id or record["status"] != "destroying":
        stop("the record is not this incident in destroying")
    if record.get("halted"):
        stop(f"the incident is halted: {record['halted']}")
    todo = record.get("todo")
    names = ("disable", "users", "pause", "notices", "alerts")
    if not isinstance(todo, dict) or any(not isinstance(todo.get(n), list) for n in names):
        stop("the record's work lists are malformed")
    owed = {n: todo[n] for n in names if todo[n]}
    if owed:
        stop(f"work is still owed: {owed}")
    if record.get("errors"):
        stop(f"the record carries unresolved errors: {record['errors']}")
    deletion = record.get("deletion") or {}
    if set(deletion) != {a.key_arn}:
        stop("the deletion record is not exactly the drill key")
    entry = deletion[a.key_arn]
    state, date = key_state(a.key_arn)
    if state != "PendingDeletion" or not entry.get("date") or entry.get("claims") != 1:
        stop(f"key is {state}; record has date {entry.get('date')} and claims {entry.get('claims')}")
    if abs((instant(date) - instant(entry["date"])).total_seconds()) >= 1:
        stop("the recorded deletion date is not the one KMS holds")
    check_history(a.table, rev, body)
    print(f"reconciled: nothing halted, nothing owed, one claim, key pending deletion on the recorded date\nREV={rev}")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="command", required=True)
    s = sub.add_parser("validate-record"); s.add_argument("file"); s.add_argument("--phase"); s.add_argument("--export", action="store_true"); s.set_defaults(run=cmd_validate_record)
    s = sub.add_parser("resources"); s.add_argument("stack_id"); s.set_defaults(run=cmd_resources)
    s = sub.add_parser("metrics"); s.add_argument("app"); s.add_argument("stack_id"); s.add_argument("topic_arn"); s.set_defaults(run=cmd_metrics)
    s = sub.add_parser("coverage"); s.add_argument("app"); s.add_argument("--from", dest="start", required=True); s.add_argument("--to", dest="end"); s.add_argument("--export"); s.set_defaults(run=cmd_coverage)
    s = sub.add_parser("record"); s.add_argument("table"); s.add_argument("--status"); s.add_argument("--id"); s.add_argument("--late-clear", action="store_true"); s.add_argument("--rev", type=int); s.add_argument("--reset-of"); s.set_defaults(run=cmd_record)
    s = sub.add_parser("reconciled"); s.add_argument("table"); s.add_argument("key_arn"); s.add_argument("id"); s.set_defaults(run=cmd_reconciled)
    s = sub.add_parser("wait-record"); s.add_argument("table"); s.add_argument("--status", required=True); s.add_argument("--id", required=True); s.add_argument("--timeout", type=int, default=240); s.set_defaults(run=cmd_wait_record)
    s = sub.add_parser("wait-key"); s.add_argument("key_arn"); s.add_argument("--state", required=True); s.add_argument("--timeout", type=int, default=300); s.set_defaults(run=cmd_wait_key)
    s = sub.add_parser("check-destroy"); s.add_argument("table"); s.add_argument("key_arn"); s.add_argument("id"); s.set_defaults(run=cmd_check_destroy)
    a = p.parse_args()
    a.run(a)


if __name__ == "__main__":
    main()
