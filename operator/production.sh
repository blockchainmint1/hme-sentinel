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
exec node "$HERE/operator.mjs" production "$@"
