#!/usr/bin/env bash
# Install or update one HME Sentinel cutoff. Run by an administrator, in the account
# that holds the keys. It never arms the cutoff: that is a separate, deliberate step.
#
#   ./install.sh <app-name> <parameters.json>
#
# parameters.json is a CloudFormation parameter file for template.yaml.
set -euo pipefail
app="${1:?app name}"; params="${2:?parameter file}"
here="$(cd "$(dirname "$0")" && pwd)"
stack="hme-sentinel-${app}-cutoff"
zip="$(mktemp -d)/cutoff.zip"

echo "== caller"
aws sts get-caller-identity --output json

echo "== armed check"
armed_now="$(aws ssm get-parameter --name "/sentinel/${app}/armed" --query Parameter.Value --output text 2>/dev/null || echo missing)"
if [ "$armed_now" = "armed" ]; then echo "STOP: /sentinel/${app}/armed is 'armed'. Changing the cutoff is itself a tripwire. Disarm first."; exit 1; fi

echo "== build"
python3 "$here/build.py" "$zip" | tee "$zip.txt"
built="$(awk '$1=="lambda-code-sha256"{print $2}' "$zip.txt")"
pinned="$(tr -d '[:space:]' < "$here/CODE-SHA256")"
if [ "$built" != "$pinned" ]; then echo "STOP: built code $built is not the pinned release $pinned"; exit 1; fi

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
if [ "$live" != "$pinned" ]; then echo "STOP: installed code $live is not the pinned release $pinned"; exit 1; fi

echo "== read-back"
aws lambda get-function-configuration --function-name "$stack" --output json \
  --query '{Runtime:Runtime,Role:Role,Timeout:Timeout,CodeSha256:CodeSha256,Env:Environment.Variables}'
if aws lambda get-function-url-config --function-name "$stack" >/dev/null 2>&1; then echo "STOP: the function has a URL; it must not"; exit 1; fi
armed="$(aws ssm get-parameter --name "/sentinel/${app}/armed" --query Parameter.Value --output text 2>/dev/null || echo missing)"
echo "armed setting: $armed  (anything but 'armed' means tripwires alert and cut nothing)"
echo "Installed. Not armed by this script."
