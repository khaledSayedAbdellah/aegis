#!/usr/bin/env bash
# Writes or updates the pull request comment. Never fails the job.
# Usage: comment.sh <aegis.json> <project path>
set -uo pipefail

scripts="$(cd "$(dirname "$0")" && pwd)"
. "$scripts/python.sh"
if [ -z "$python" ]; then
  echo "::warning title=aegis::No pull request comment: Python is not installed."
  exit 0
fi
"$python" "$scripts/comment.py" "$1" "$2"
exit 0
