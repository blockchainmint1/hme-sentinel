#!/bin/bash
set -euo pipefail
if [[ "${AWS_EXECUTION_ENV:-}" != "CloudShell" ]]; then
  echo 'STOP: run this only in the administrator’s AWS CloudShell after the auditor clears this exact package.'
  exit 1
fi
if [[ $# -lt 3 ]]; then
  echo 'Usage: ./production.sh <block> <workdir> <G1-workdir-or-dash> [confirmation]'
  exit 1
fi
HERE="$(cd "$(dirname "$0")" && pwd)"
if [[ -e "$HERE/EXAMPLE-BUILD.txt" || ! -f "$HERE/RELEASE.json" || ! -f "$HERE/deployment.json" ]]; then
  echo 'STOP: this folder is not a release package (example build, or not built by package.mjs).'
  exit 1
fi
if [[ -n "${SIGNER_DEPLOYMENT_FILE:-}" || -n "${SIGNER_FUNCTION_DIR:-}" || -n "${MOCK_AWS_DIR:-}" ]]; then
  echo 'STOP: test overrides are set in this shell. Open a fresh CloudShell.'
  exit 1
fi
exec node "$HERE/operator.mjs" production "$@"
