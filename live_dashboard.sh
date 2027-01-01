#!/usr/bin/env bash
LOG="${1:?Usage: live_dashboard.sh <run.log> [timeout_seconds]}"
TIMEOUT="${2:-1800}"
START=$(date +%s)
while true; do
  NOW=$(date +%s); ELAPSED=$((NOW-START)); REMAIN=$((TIMEOUT-ELAPSED))
  SIZE=$(stat -c%s "$LOG" 2>/dev/null || echo 0)
  TOOLS=$(grep -c '^\[TOOL\]' "$LOG" 2>/dev/null || echo 0)
  FLAGS=$(grep -c '^\[FLAG\]' "$LOG" 2>/dev/null || echo 0)
  STATE=$(grep '^\[STATE\]' "$LOG" 2>/dev/null | tail -1 | cut -c1-60)
  printf "\r⏱ %4ds/%4ds متبقي | 📄 %6s bytes | 🔧 %3s أوامر | 🚩 %s flags | 📍 %s   " \
    "$ELAPSED" "$REMAIN" "$SIZE" "$TOOLS" "$FLAGS" "$STATE"
  sleep 3
done
