#!/bin/sh
# Linux / macOS: runs the five policies (about 7 minutes) and prints the summary table.
cd "$(dirname "$0")" && mkdir -p data
for m in none naive ipban reputation raise; do
  echo "=== $m ==="
  MODE=$m LABEL=nat_$m docker compose up --build --quiet-pull --exit-code-from edge --attach edge 2>&1 | grep -E "RESULT|attacker\]"
  docker compose down -t 1 >/dev/null 2>&1
done
python3 summarize.py
