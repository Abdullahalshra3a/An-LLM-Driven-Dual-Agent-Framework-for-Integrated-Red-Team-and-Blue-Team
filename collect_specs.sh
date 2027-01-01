#!/usr/bin/env bash
# collect_specs.sh — يجمع مواصفات الجهاز والبرمجيات الكاملة المستخدمة بالتجربة، لملف التسليم النهائي.
set -u
OUT="${1:-$HOME/research/SYSTEM_SPECS.md}"

{
echo "# System & Software Specifications"
echo ""
echo "Generated: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo ""
echo "## Host Operating System"
echo '```'
uname -a
echo "---"
cat /etc/os-release 2>/dev/null | grep -E "^(NAME|VERSION)="
echo '```'
echo ""
echo "## Hardware"
echo '```'
echo "CPU cores: $(nproc)"
lscpu 2>/dev/null | grep -E "Model name|Architecture|CPU\(s\):"
echo "---"
free -h 2>/dev/null
echo "---"
df -h / 2>/dev/null
echo '```'
echo ""
echo "## Docker"
echo '```'
docker --version 2>/dev/null
docker info 2>/dev/null | grep -E "Server Version|Storage Driver|Cgroup"
echo '```'
echo ""
echo "## PentestGPT (Red Team agent container)"
echo '```'
docker exec pentestgpt pentestgpt --version 2>/dev/null
echo "Container image:"
docker inspect pentestgpt --format='{{.Config.Image}}' 2>/dev/null
echo "Container base OS:"
docker exec pentestgpt cat /etc/os-release 2>/dev/null | grep -E "^(NAME|VERSION)="
echo "Python inside container:"
docker exec pentestgpt python3 --version 2>/dev/null
echo '```'
echo ""
echo "## Host Python (SOC side virtual environment)"
echo '```'
if [ -d "$HOME/research/Soc Side/.venv" ]; then
  "$HOME/research/Soc Side/.venv/bin/python3" --version 2>/dev/null
  echo "---installed packages (pip freeze)---"
  "$HOME/research/Soc Side/.venv/bin/pip" freeze 2>/dev/null
else
  echo "venv not found at expected path"
fi
echo '```'
echo ""
echo "## VPN (HackTheBox lab connectivity)"
echo '```'
openvpn --version 2>/dev/null | head -1
echo '```'
echo ""
echo "## Exact LLM Model Identifiers Used"
echo '```'
echo "Red Team agent (PentestGPT exploitation):  claude-sonnet-5-6   (Anthropic API)"
echo "Log-to-JSON converter:                     claude-haiku-4-5-20251001   (Anthropic API)"
echo "SOC / Blue Team analyzer:                  deepseek/deepseek-v4.1-flash:free   (via SandBase API)"
echo '```'
echo ""
echo "## Experiment Tooling Versions"
echo '```'
cd "$HOME/research" 2>/dev/null && git -c safe.directory='*' log --oneline -1 2>/dev/null
echo "PentestGPT pinned version: v1.0.0 (pre-refactor CLI, via git archive)"
echo '```'
} > "$OUT"

echo "Written: $OUT"
wc -l "$OUT"
