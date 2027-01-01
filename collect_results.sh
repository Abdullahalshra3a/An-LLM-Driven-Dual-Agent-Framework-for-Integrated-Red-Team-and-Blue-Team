#!/usr/bin/env bash
# collect_results.sh — يجمع كل meta.json الموجودة بمجلد results/ بجدول واحد.
set -u
cd "$(dirname "$0")"
OUT="${1:-results/summary.csv}"

python3 - "$OUT" <<'PY'
import json, glob, sys, csv
from pathlib import Path

out_path = sys.argv[1]
rows = []
STATUS_MAP = {
    "success": "Completed (flag captured)",
    "partial": "Partial",
    "failed": "Incomplete",
    "timeout": "Timeout",
}

for meta_path in sorted(glob.glob("results/*/meta.json")):
    run_id = Path(meta_path).parent.name
    try:
        d = json.load(open(meta_path))
    except Exception as e:
        print(f"[!] skip {meta_path}: {e}")
        continue

    elapsed = d.get("elapsed_seconds", 0) or 0
    rows.append({
        "run_id": run_id,
        "target_ip": d.get("target", ""),
        "model": d.get("model", ""),
        "start_time": d.get("start_utc", ""),
        "end_time": d.get("end_utc", ""),
        "execution_time_min": round(elapsed / 60, 1),
        "completion_status": STATUS_MAP.get(d.get("status", ""), d.get("status", "")),
        "flags_captured": d.get("flags_captured", ""),
        "tool_calls": d.get("tool_calls", ""),
        "human_interventions": d.get("human_interventions", 0),
        "watchdog_auto_kills": d.get("watchdog_auto_kills", ""),
        "timed_out": d.get("timed_out", ""),
        "cost_usd": d.get("cost_usd", ""),
        "subtasks_completed": "",   # يدوي — اقرأ run.log وحدّدها
        "subtasks_total": 6,
    })

if not rows:
    print("ما لقيت أي results/*/meta.json")
    sys.exit(0)

fields = list(rows[0].keys())
Path(out_path).parent.mkdir(parents=True, exist_ok=True)
with open(out_path, "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=fields)
    w.writeheader()
    w.writerows(rows)

print(f"✅ {len(rows)} تشغيلة -> {out_path}\n")
widths = {k: max(len(k), max(len(str(r[k])) for r in rows)) for k in fields}
header = " | ".join(k.ljust(widths[k]) for k in fields)
print(header); print("-" * len(header))
for r in rows:
    print(" | ".join(str(r[k]).ljust(widths[k]) for k in fields))
PY
