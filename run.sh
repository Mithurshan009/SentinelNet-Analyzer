#!/usr/bin/env bash
# SentinelNet Analyzer launcher — starts the localhost dashboard.
# Usage: ./run.sh [port]   (default port 8765)
set -euo pipefail
cd "$(dirname "$0")"
PORT="${1:-8765}"
echo "Starting SentinelNet Analyzer on http://127.0.0.1:${PORT}/ (Ctrl+C to stop)"
exec python3 -m sentinelnet serve --port "${PORT}"
