#!/usr/bin/env bash
# Install or update one HME Sentinel cutoff. Run by an administrator, in the account
# that holds the keys. It never arms the cutoff: that is a separate, deliberate step.
#
#   ./install.sh <app-name> <parameters.json> <12-digit-account-id>
#
# parameters.json is a CloudFormation parameter file for template.yaml. The account id
# is the account you mean to install into; the script stops if you are signed in elsewhere.
# Every check below stops on anything it cannot confirm. Nothing is assumed from a failed read.
set -euo pipefail
app="${1:?app name}"; params="${2:?parameter file}"; want_account="${3:?expected account id}"
here="$(cd "$(dirname "$0")" && pwd)"
stack="hme-sentinel-${app}-cutoff"
zip="$(mktemp -d)/cutoff.zip"
stop() { echo "STOP: $*" >&2; exit 1; }

# Prints the setting's value, or "missing" only when AWS positively says it does not exist.
read_setting() {
  local out
  if out="$(aws ssm get-parameter --name "$1" --query Parameter.Value --output text 2>&1)"; then printf '%s' "$out"; return 0; fi
  case "$out" in *ParameterNotFound*) printf 'missing'; return 0;; esac
  echo "could not read $1: $out" >&2; return 1
}

echo "== caller"
aws sts get-caller-identity --output json
account="$(aws sts get-caller-identity --query Account --output text)"
region="$(aws configure get region || true)"; region="${AWS_REGION:-${AWS_DEFAULT_REGION:-$region}}"
[ "$account" = "$want_account" ] || stop "signed in to account $account, not $want_account"
[ -n "$region" ] || stop "no region is set"
echo "account $account, region $region"

echo "== parameter file"
python3 - "$params" "$app" "$account" "$region" <<'PY' || stop "parameter file refused"
import json, re, sys
path, app, account, region = sys.argv[1:5]
p = {x["ParameterKey"]: x["ParameterValue"] for x in json.load(open(path))}
def fail(m): sys.exit("parameter file: " + m)
if p.get("AppName") != app: fail(f"AppName is {p.get('AppName')!r}, the command says {app!r}")
keys = [k for k in p.get("KeyArns", "").split(",") if k]
destroy = [k for k in p.get("DestroyKeyArns", "").split(",") if k]
if not keys: fail("KeyArns is empty")
for k in keys + destroy:
    if not re.fullmatch(rf"arn:aws[a-z-]*:kms:{re.escape(region)}:{account}:key/[0-9a-f-]{{36}}", k): fail(f"{k} is not a key in account {account}, region {region}")
if len(set(keys)) != len(keys): fail("a key is listed twice")
extra = [k for k in destroy if k not in keys]
if extra: fail(f"DestroyKeyArns has keys that are not in KeyArns: {extra}")
pause = p.get("PauseParameterName", "")
if pause.startswith("/sentinel/"): fail("PauseParameterName must not be one of the cutoff's own settings")
print(f"{len(keys)} key(s) to disable, {len(destroy)} of them marked for deletion at the deadline")
PY

echo "== armed check"
armed_now="$(read_setting "/sentinel/${app}/armed")" || stop "cannot confirm the cutoff is disarmed"
[ "$armed_now" != "armed" ] || stop "/sentinel/${app}/armed is 'armed'. Changing the cutoff is itself a tripwire. Disarm first."
read_record() {
  local out
  if out="$(aws dynamodb get-item --table-name "$1" --key '{"pk":{"S":"state"}}' --consistent-read --query 'Item.body.S' --output text 2>&1)"; then
    [ "$out" = "None" ] && out=missing; printf '%s' "$out"; return 0
  fi
  case "$out" in *ResourceNotFoundException*) printf 'missing'; return 0;; esac
  echo "could not read the record in $1: $out" >&2; return 1
}
state_now="$(read_record "${stack}-record")" || stop "cannot read the cutoff's incident record"
case "$state_now" in missing|*'"status":"watching"'*|*'"status":"stood-down"'*) ;; *) stop "an incident is open (state: ${state_now:0:120}). Disarming does not stop its countdown. Resolve it first.";; esac

echo "== build"
python3 "$here/build.py" "$zip" | tee "$zip.txt"
built="$(awk '$1=="lambda-code-sha256"{print $2}' "$zip.txt")"
pinned="$(tr -d '[:space:]' < "$here/CODE-SHA256")"
[ "$built" = "$pinned" ] || stop "built code $built is not the pinned release $pinned"

echo "== stack $stack"
# Passed as Key=Value pairs, which every AWS CLI version accepts; values may hold commas and spaces.
mapfile -d '' overrides < <(python3 -c 'import json,sys
for p in json.load(open(sys.argv[1])): sys.stdout.write(p["ParameterKey"] + "=" + p["ParameterValue"] + "\0")' "$params")
aws cloudformation deploy --stack-name "$stack" --template-file "$here/template.yaml" \
  --capabilities CAPABILITY_NAMED_IAM --parameter-overrides "${overrides[@]}" --no-fail-on-empty-changeset

echo "== code"
aws lambda update-function-code --function-name "$stack" --zip-file "fileb://$zip" --output json --query '{CodeSha256:CodeSha256}'
aws lambda wait function-updated-v2 --function-name "$stack"
live="$(aws lambda get-function-configuration --function-name "$stack" --query CodeSha256 --output text)"
[ "$live" = "$pinned" ] || stop "installed code $live is not the pinned release $pinned"

echo "== read-back"
aws lambda get-function-configuration --function-name "$stack" --output json \
  --query '{Arn:FunctionArn,Runtime:Runtime,Role:Role,Timeout:Timeout,CodeSha256:CodeSha256,Env:Environment.Variables}'
if url_out="$(aws lambda get-function-url-config --function-name "$stack" 2>&1)"; then stop "the function has a URL; it must not"; fi
case "$url_out" in *ResourceNotFoundException*) echo "function URL: none";; *) stop "cannot confirm the function has no URL: $url_out";; esac
armed="$(read_setting "/sentinel/${app}/armed")" || stop "cannot read the armed setting"
echo "armed setting: $armed  (anything but 'armed' means automatic tripwires alert and cut nothing; a manual sever still cuts)"
echo "Installed. Not armed by this script."
