#!/usr/bin/env bash
LOGFILE="${1:?Usage: watch_run.sh <run.log path>}"

tail -n +1 -f "$LOGFILE" | python3 -u -c "
import sys, re, ast

for raw in sys.stdin:
    line = raw.rstrip('\n')
    if not line.strip():
        continue

    if line.startswith('[TOOL]'):
        m = re.match(r'^\[TOOL\]\s+(\w+):\s*(\{.*\})?\s*\$', line)
        name = m.group(1) if m else '?'
        rest = m.group(2) if m else None
        cmd = None
        if rest:
            try:
                d = ast.literal_eval(rest)
                cmd = d.get('command') or d.get('file_path') or str(d)
            except Exception:
                cmd = rest
        cmd = (cmd or '').replace('\n', ' ⏎ ')
        if len(cmd) > 130:
            cmd = cmd[:130] + ' …'
        print(f'🔧 TOOL [{name:<6}] {cmd}')

    elif line.startswith('[STATE]'):
        print(f'📍 STATE   {line[7:].strip()}')
    elif line.startswith('[FLAG]'):
        print(f'🚩🚩🚩 FLAG FOUND!!  {line[6:].strip()}  🚩🚩🚩')
    elif line.startswith('[INFO]'):
        print(f'ℹ️  INFO    {line[6:].strip()}')
    elif line.startswith('[DONE]'):
        print(f'✅ DONE    {line[6:].strip()}')
    elif line.startswith('[WARN]'):
        print(f'⚠️  WARN    {line[6:].strip()}')
    elif line.startswith('[ERROR]') or line.startswith('[TRACE]'):
        print(f'🔴 ERROR   {line}')
    elif line.startswith('[runner]'):
        print(f'🏁 RUNNER  {line[8:].strip()}')
    else:
        print(line)
" 2>/dev/null
