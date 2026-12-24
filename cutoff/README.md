# Cutoff

One function, started only by tripwire rules and a one-minute tick, in the account that holds the keys.

**Status:** offline tests only. Not yet run against AWS, not yet reviewed. The install script and template have been linted, not executed.

## What it does

**Tier one, sever.** On a tripwire it disables every listed KMS key, deactivates the application's IAM access keys, sets the pause setting, records a cutoff id and a deadline, and alerts. A second tripwire changes nothing and does not move the deadline.

**Tier two, destroy.** Each minute it checks the deadline. If the all-clear setting holds the exact cutoff id, it stands down and leaves the keys disabled. Otherwise, at the deadline, it schedules deletion of the keys marked for destruction and publishes a notice for the application.

A second tripwire inside the window changes nothing. After a stand-down or a destroy, a new tripwire cuts again with a new id, so keys restored without resetting the state are still guarded.

It has no permission to enable a key, cancel a deletion, clear a pause, write the all-clear or the armed setting, decrypt, or sign.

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

Writes to the `armed` and `all-clear` settings are reported by alert and never cut. Events of any other shape are ignored. Automatic tripwires cut only while the armed setting is exactly `armed`; otherwise they alert and do nothing. A manual sever always cuts.

## Settings

All under `/sentinel/<app>/` in SSM Parameter Store. The function reads them; only an administrator writes `armed` and `all-clear`.

| Name | Meaning |
|---|---|
| `armed` | `armed` to let automatic tripwires cut. Missing or anything else is disarmed. |
| `all-clear` | Set to the cutoff id from the alert to stop tier two. An id from an earlier cutoff is not accepted. |
| `state` | Written by the function. Absent means watching. |

## Install

Needs the AWS CLI and Python 3, as in CloudShell.

```bash
cd cutoff && npm test
```

```bash
./install/install.sh <app> <parameters.json>
```

The script builds the bundle, refuses to continue unless it matches `install/CODE-SHA256`, deploys the stack, uploads the code and checks the installed hash. It does not arm.

The role's permissions are granted in IAM. A key whose policy does not delegate to IAM must also name the role for `kms:DisableKey` and, for keys to destroy, `kms:ScheduleKeyDeletion`.

Arm, after a drill:

```bash
aws ssm put-parameter --name /sentinel/<app>/armed --value armed --type String --overwrite
```

## During a cutoff

Give the all-clear, using the id from the alert:

```bash
aws ssm put-parameter --name /sentinel/<app>/all-clear --value <id> --type String --overwrite
```

The keys stay disabled. Restoring is deliberate and by hand: disarm, investigate, re-enable keys and access keys, cancel any scheduled deletion, delete the `state` setting, then arm again. Disarm first, because re-enabling a key is itself a tripwire.

## Known limits

- A scheduled deletion can be cancelled by an administrator until the window ends. Seven days is the AWS minimum.
- Anything that can trip a wire can cause an outage. Wires key on AWS-side facts only.
- Updating or reinstalling the cutoff trips its own tamper wires. The install script refuses to run while armed; expect a few DISARMED alerts during an install.
- Between stack creation and code upload the function is a placeholder that fails; the script closes that gap in seconds, and nothing is armed during it.
- The foreign-key-use rule depends on EventBridge delivering read-only KMS management events. This is to be proven in the first drill.
