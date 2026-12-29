#!/usr/bin/env bash
# SentinelNet Analyzer desktop launcher.
# Starts the localhost dashboard if it is not already running, then opens
# the browser. Safe to click repeatedly: it never starts a second copy.
set -uo pipefail
cd "$(dirname "$0")"
URL="http://127.0.0.1:8765/"
if ! curl -s -m 2 "${URL}api/health" >/dev/null 2>&1; then
  nohup python3 -m sentinelnet serve --port 8765 >> dashboard.log 2>&1 &
  for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
    curl -s -m 2 "${URL}api/health" >/dev/null 2>&1 && break
    sleep 0.5
  done
fi
if command -v xdg-open >/dev/null 2>&1; then
  xdg-open "${URL}" >/dev/null 2>&1 &
else
  echo "SentinelNet Analyzer is running at ${URL}"
fi
