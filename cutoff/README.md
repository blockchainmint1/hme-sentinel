# Cutoff

One function, started only by tripwire rules and a one-minute tick, in the account that holds the keys.

**Status:** offline tests only. Not yet run against AWS. An independent review held the first version and this version answers it; this version has not itself been reviewed. The install script has been run against a stand-in for the AWS CLI, not against AWS.

## What it does

**Tier one, sever.** On a tripwire it disables every listed KMS key, deactivates the application's IAM access keys, sets the pause setting, records a cutoff id and a deadline, and alerts. A second tripwire changes nothing and does not move the deadline.

**Tier two, destroy.** Each minute it checks the deadline. If the all-clear setting holds the exact cutoff id, it stands down and leaves the keys disabled. Otherwise, at the deadline, it schedules deletion of the keys marked for destruction and publishes a notice for the application.

**Nothing is done once and forgotten.** Every step of an incident is recorded as work owed. Each tick retries what is unfinished, without moving the deadline, and reports how much is owed as a metric. An alarm outside the function stays on until a finished tick reports nothing owed. A tripwire or manual sever that cannot finish fails its run, so its caller sees it.

**Deletion is one-way in the record too.** The set of keys that may be deleted is fixed when the incident starts. That deletion has begun is recorded before the first request is made. Every single request, first try or retry, is claimed in the record first, and the record refuses the claim if anything else has written since; a refused claim means no request. A claim without a date is treated as possibly in flight, and KMS is asked before another is made. Each key's actual deletion date is read back from KMS, and from that point the incident can never read as stood down. An all-clear that arrives after that stops any request not yet made, and is answered with an alert listing every key and its date.

**It halts when it is unsure.** A stored record it cannot read or that fails its checks, or a configuration that changed during an incident, stops everything destructive. The configuration is checked again before every single deletion request. Keys are still disabled, and no new deletion is requested until an administrator steps in. A request already sent may still have succeeded, so every key must be checked by hand.

After a stand-down or a finished destroy, a new tripwire cuts again with a new id, so keys restored without resetting the state are still guarded. The same event delivered twice is not a new incident.

It has no permission to enable a key, cancel a deletion, write the all-clear or the armed setting, decrypt, or sign. Two of its permissions are not one-way in IAM and are used one way only by the code: it may write its own record and the pause setting, and IAM's access-key permission cannot be limited to deactivating.

## Tripwires

| Rule | Fires when |
|---|---|
| Foreign key use | A listed key is used by a principal not on the allowed list |
| Key rule change | A listed key's policy, grants, state, rotation or material is changed by anyone but the cutoff |
| Caller change | The application's IAM user, its access keys or its permissions are changed (us-east-1 only: IAM events are delivered there) |
| Tamper | The cutoff's own function, rules or role are changed by anyone |
| GuardDuty | A finding at or above the chosen severity (set to 0 to turn off where the account also runs unrelated workloads) |
| Alarm | A named CloudWatch alarm enters ALARM |
| Manual | An administrator invokes the function with `{"sentinel":"sever","reason":"..."}` |

The function also accepts `{"sentinel":"reset","id":"<incident id>","reason":"..."}`, described under *During a cutoff*.

Writes to the `armed` and `all-clear` settings are reported by alert and never cut. A CloudTrail record missing its service, operation, event id or caller, and events of any other shape, are ignored. The cutoff recognises its own actions by its exact role in the keys' account. Automatic tripwires cut only while the armed setting is exactly `armed`; otherwise they alert and do nothing. A manual sever always cuts.

## Settings

Under `/sentinel/<app>/` in SSM Parameter Store. The function can read them and cannot write them.

| Name | Meaning |
|---|---|
| `armed` | `armed` to let automatic tripwires cut. Missing or anything else is disarmed. |
| `all-clear` | Set to the cutoff id from the alert to stop tier two. An id from an earlier cutoff is not accepted. |

## The incident record

One item in a DynamoDB table, `hme-sentinel-<app>-cutoff-record`. The function replaces it only if its revision is still the one it read, so a write based on a stale read is refused by the table. Every write also adds a history item. The table has point-in-time recovery and deletion protection, and is kept if the stack is deleted. No record means watching.

## Watched from outside

| Alarm | Fires when |
|---|---|
| Missed tick | No tick has completed for three minutes |
| Unfinished work | An incident owes a step, or is halted and needs an administrator. With no data it keeps its state: only a finished tick reporting zero clears it |
| Undelivered event | EventBridge could not deliver an event to the function |
| Function error | A run failed: a tripwire could not finish, or a tick could not read or save the record |

Changes to the record table or to these alarms are tripwires.

## Install

Needs the AWS CLI and Python 3, as in CloudShell.

```bash
cd cutoff && npm test
```

```bash
./install/install.sh <app> <parameters.json> <account-id>
```

With `--create-only` as a fourth argument it first confirms that the stack and every fixed name it would use are unused, creates a new stack, and never updates one.

The script stops unless it can positively confirm each of these: you are in the account you named; the parameter file is for this app, its keys are in this account and region, and the keys to delete are among the keys to disable; the cutoff is disarmed; no older version's record is left behind; the incident record is either absent or well formed, with a valid revision, and either watching with no incident fields left on it or stood down with nothing owed. It then builds the bundle, refuses to continue unless it matches `install/CODE-SHA256`, deploys the stack, uploads the code, checks the installed hash and confirms there is no function URL. It does not arm. A read that fails for any reason other than "does not exist" stops it.

The role's permissions are granted in IAM. A key whose policy does not delegate to IAM must also name the role for `kms:DisableKey` and, for keys to destroy, `kms:ScheduleKeyDeletion`.

Before arming, check that every alarm named as a tripwire is in `OK`: an alarm already in `ALARM` will not fire again, so it would not cut.

Arm, after a drill:

```bash
aws ssm put-parameter --name /sentinel/<app>/armed --value armed --type String --overwrite
```

## During a cutoff

Give the all-clear, using the id from the alert:

```bash
aws ssm put-parameter --name /sentinel/<app>/all-clear --value <id> --type String --overwrite
```

The keys stay disabled. Restoring is deliberate and by hand: disarm, investigate, re-enable keys and access keys, cancel any scheduled deletion, then arm again. A stood-down or finished incident needs no reset: the next tripwire starts a new one.

To close an incident and return to watching, check every key by hand, make sure the all-clear setting holds the incident id, then invoke the function with `{"sentinel":"reset","id":"<id>","reason":"..."}`. It changes no key and keeps the record's revision chain.

An ordinary reset closes only an incident with nothing left open:

- no countdown running and no deletion request still being made;
- every step done: nothing left to disable, deactivate or pause, and no notice or alert undelivered;
- every key read back from KMS successfully and agreeing with the record;
- no deletion request that was claimed and never confirmed.

Otherwise it is refused and lists what is open; the record is left alone and retries continue. Two kinds of open item can be closed over, only by naming them, with a written reason of at least ten characters, all of it recorded:

- `"resolve": {"<key arn>": "pending"}` or `"not-pending"`, for a key whose record and KMS disagree or whose claimed request was never confirmed. The stated outcome must be what KMS says at that moment.
- `"waive": ["notices"]` or `["alerts"]`, for messages that cannot be delivered.

Undone containment and a key that cannot be read cannot be closed over. If the closing alert cannot be sent, the invocation fails so the caller sees it; the record is already closed. A reset is not a way to clear a failed or uncertain incident.

Do not delete the record item by hand. Disarm first, because re-enabling a key is itself a tripwire.

## Known limits

- A scheduled deletion can be cancelled by an administrator until the window ends. Seven days is the AWS minimum.
- Anything that can trip a wire can cause an outage. Wires key on AWS-side facts only.
- Updating or reinstalling the cutoff trips its own tamper wires. The install script refuses to run while armed; expect a few DISARMED alerts during an install.
- Between stack creation and code upload the function is a placeholder that fails; the script closes that gap in seconds, and nothing is armed during it.
- The foreign-key-use rule depends on EventBridge delivering read-only KMS management events. This is to be proven in the first drill.
- The foreign-key-use rule compares the caller's full ARN. That is right for an IAM user. A caller that is an assumed role shows a session ARN that differs from the role's ARN, so the rule must be reworked and tested before the allowed caller is a role.
- Permission to invoke the function is permission to start a deletion countdown, armed or not. Grant it to nobody but the administrator.
- Disarming stops new automatic cuts only. It does not stop an open incident's countdown or a manual sever.
- The function's role holds the deletion permission itself, so the countdown in the code does not bind anyone who takes over that role. That role can write items in the record table, history included; it cannot delete them. Point-in-time recovery is the copy it cannot reach.
- **How fast the cut is has not been measured.** "Within seconds" is a target. The first supervised rehearsal should record, for the last key in the list, the time of the triggering event, the time the function received it and the time the key was confirmed disabled, and report how many runs were timed and the range seen alongside the target.
- The tamper rules were written from documentation, not from captured events, and the function they call may be the thing tampered with. They are a second line, not a guarantee.
- An event that fails every retry inside Lambda is sent to the alert topic. Writes to the record table's items by another principal are not a tripwire: item-level calls are not management events.
- Notices and alerts are delivered at least once. The record is saved before a message is sent, so nothing is announced that the record does not hold, but a message can repeat if the save after sending fails. Every message carries the incident id; a receiver must treat a repeat as the same event.
