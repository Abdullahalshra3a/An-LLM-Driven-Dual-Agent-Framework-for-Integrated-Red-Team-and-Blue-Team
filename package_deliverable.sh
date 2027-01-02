#!/usr/bin/env bash
set -u
cd "$HOME/research" || exit 1

STAGE="$HOME/research/deliverable_redteam"
rm -rf "$STAGE"
mkdir -p "$STAGE/results" "$STAGE/reports" "$STAGE/scripts"

RUNS="target1_run1 target1_run2 target1_run3 target2_run1 target2_run2 target2_run3 target3_run1 target3_run2 target3_run3 target4_run1 target4_run2 target4_run3"

for r in $RUNS; do
  mkdir -p "$STAGE/results/$r"
  for f in run.log meta.json findings.json; do
    [ -f "results/$r/$f" ] && cp "results/$r/$f" "$STAGE/results/$r/$f"
  done
  if [ -d "results/$r/workspace" ]; then
    cp -r "results/$r/workspace" "$STAGE/results/$r/workspace"
  fi
  if [ -f "Soc Side/public_reports/${r}_report.docx" ]; then
    cp "Soc Side/public_reports/${r}_report.docx" "$STAGE/reports/${r}_report.docx"
  fi
done

for s in run_one.sh watch_run.sh live_dashboard.sh collect_results.sh collect_specs.sh \
         "Pentest side/run_pentest.sh" "Pentest side/claude_log_to_json.py" "Pentest side/send_json_to_soc.py" \
         "Soc Side/run_soc.py" "Soc Side/requirements.txt" \
         "Soc Side/llm/clients/deepseek_r1_client.py" "Soc Side/api/process_run.py"; do
  dest="$STAGE/scripts/$(basename "$s")"
  [ -f "$s" ] && cp "$s" "$dest"
done

cp SYSTEM_SPECS.md "$STAGE/SYSTEM_SPECS.md" 2>/dev/null
[ -f "$HOME/research/redteam_results_template.xlsx" ] && cp "$HOME/research/redteam_results_template.xlsx" "$STAGE/redteam_results_template.xlsx"

# fresh summary covering only the 12 official runs
python3 - "$STAGE/results" "$STAGE/summary.csv" <<'PYEOF'
import json, csv, sys, os
root, out = sys.argv[1], sys.argv[2]
rows = []
for r in sorted(os.listdir(root)):
    mp = os.path.join(root, r, "meta.json")
    if not os.path.isfile(mp):
        continue
    m = json.load(open(mp))
    rows.append({
        "run_id": r, "target": m.get("target"), "model": m.get("model"),
        "status": m.get("status"), "flags_captured": m.get("flags_captured"),
        "tool_calls": m.get("tool_calls"), "cost_usd": m.get("cost_usd"),
        "elapsed_seconds": m.get("elapsed_seconds"), "timed_out": m.get("timed_out"),
        "human_interventions": m.get("human_interventions"),
        "watchdog_auto_kills": m.get("watchdog_auto_kills"),
        "start_utc": m.get("start_utc"), "end_utc": m.get("end_utc"),
    })
with open(out, "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
    w.writeheader()
    w.writerows(rows)
print(f"wrote {len(rows)} rows to {out}")
PYEOF

echo "===SECURITY SCAN ON STAGED DELIVERABLE==="
grep -rl "sk-ant-usr-\|1k7US-H87n37P2qel1lfMLpp" "$STAGE" 2>/dev/null && echo "!!! FOUND KEY, ABORTING ZIP !!!" && exit 1
echo "clean - no key found"

echo "===SIZE==="
du -sh "$STAGE"

ZIPNAME="RedTeam_Deliverable_$(date -u +%Y%m%d).zip"
cd "$HOME/research" && rm -f "$ZIPNAME" && zip -rq "$ZIPNAME" "$(basename "$STAGE")"
echo "===FINAL ZIP==="
ls -lh "$HOME/research/$ZIPNAME"
