<div align="center">

# An LLM-Driven Dual-Agent Framework for Integrated Red Team and Blue Team

**An autonomous pentesting agent chained to an autonomous SOC analyst — one pipeline, two LLMs, one report.**

[![Python](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org/)
[![Docker](https://img.shields.io/badge/docker-required-2496ED?logo=docker&logoColor=white)](https://www.docker.com/)
[![PentestGPT](https://img.shields.io/badge/PentestGPT-v1.0.0%20pinned-critical)](#install-pentestgpt-first)
![Status](https://img.shields.io/badge/status-research%20project-informational)

[Demo Video](https://youtu.be/Io2q2XuLgVI) · [Quick Start](#quick-start-single-machine) · [Full Deployment](#full-deployment-two-machines--web-ui) · [Troubleshooting](#troubleshooting)

</div>

> ⚠️ **Authorized testing only.** Use this project solely on systems you own or have explicit written authorization to test.

---

## What this is

Two LLM agents sharing one evidence pipeline:

| Agent | Role | Model |
|---|---|---|
| **Red Team** | Runs PentestGPT in Docker against a target → raw log | `claude-sonnet-5-6` |
| **Converter** | Turns the raw log into structured JSON | `claude-haiku-4-5-20251001` |
| **Blue Team / SOC** | Analyzes the JSON → DOCX security report | DeepSeek V4.1 Flash |

Keep these three separate in anything you write about this project — they are never the same model.

**On "DeepSeek V4.1 Flash":** this project's official results call it as `deepseek/deepseek-v4.1-flash:free` through SandBase (an aggregator, using its own OpenRouter-style model slug) — no DeepSeek account needed. The same model is also reachable directly through DeepSeek's own official API (an account at platform.deepseek.com, no aggregator), where DeepSeek itself calls it `deepseek-flash` — see the `.env` block below for both sets of values.

---

## System Architecture & Data Flow

<details>
<summary><kbd>▶ CLICK TO EXPAND</kbd> &nbsp; <b>📊 Detailed Pipeline Diagram (3 models, infra, monitoring, deliverable)</b></summary>
<br>

```mermaid
flowchart TB
    IP["🎯 Target IP<br/>(HackTheBox lab, via VPN)"]

    subgraph INFRA["🐳 run_one.sh — Infrastructure &amp; Safety Layer"]
        direction TB
        LOCK["🔒 flock lock<br/>/tmp/run_one_pentestgpt.lock<br/><i>refuses a 2nd concurrent run</i>"]
        CLEAN["🧹 Pre-run cleanup<br/>wipe /workspace/workspace + /tmp<br/>chown pentester:pentester"]
        DOCKER["Docker container: <b>pentestgpt</b><br/>Ubuntu 24.04 · PentestGPT <b>v1.0.0</b> (pinned, git-archive install)"]
        WATCHDOG["🐕 Watchdog (background loop, every 20s)<br/>kills stuck <code>nc -l</code> listeners older than 100s"]
        TIMEOUT["⏱ Hard timeout: 1800s"]
        LOCK --> CLEAN --> DOCKER
        DOCKER -.-> WATCHDOG
        DOCKER -.-> TIMEOUT
    end

    subgraph STAGE1["① RED TEAM — Exploitation Agent"]
        direction TB
        AGENT1["🤖 <b>claude-sonnet-5-6</b><br/>via Claude Agent SDK<br/><code>pentestgpt --raw --no-telemetry</code>"]
        TOOLS1["Tools: Bash · Read · Write · Edit<br/>WebSearch · WebFetch · Agent (sub-agents)"]
        AGENT1 --> TOOLS1
        OUT1A["📄 run.log<br/><i>raw streamed transcript</i>"]
        OUT1B["📊 meta.json<br/>status · flags · cost · timing · kills"]
        OUT1C["📦 session.json + workspace/<br/>+ container_tmp/ (full evidence)"]
        TOOLS1 --> OUT1A & OUT1B & OUT1C
    end

    subgraph MON["👁️ Live Monitoring — separate terminals, read-only"]
        direction LR
        WATCH["watch_run.sh<br/><i>human-readable live tail</i>"]
        DASH["live_dashboard.sh<br/><i>one-line live counters</i>"]
    end

    subgraph STAGE2["② LOG → JSON — Conversion"]
        direction TB
        AGENT2["🤖 <b>claude-haiku-4-5-20251001</b><br/><code>claude_log_to_json.py</code>"]
        FALLBACK["⚠️ Regex fallback<br/><i>(only if the API call itself fails)</i><br/>→ honest 'Not Assessed' values<br/>+ last 1500 chars of the log"]
        OUT2["📋 findings.json<br/>verdict · CVE · evidence ·<br/>exploitation_steps · raw_log_excerpt"]
        AGENT2 -- "API call succeeds" --> OUT2
        AGENT2 -- "API call fails" --> FALLBACK --> OUT2
    end

    subgraph STAGE3["③ SOC / BLUE TEAM — Security Analysis"]
        direction TB
        AGENT3["🤖 <b>deepseek/deepseek-v4.1-flash:free</b><br/>via SandBase API · <code>run_soc.py</code>"]
        RETRY["🔁 Retry/backoff<br/>5 attempts on 503 / 429 / timeout"]
        OUT3A["JSON report"]
        OUT3B["Markdown report"]
        OUT3C["📝 DOCX report<br/><code>render_docx_report.py</code>"]
        AGENT3 --> RETRY --> OUT3A --> OUT3B --> OUT3C
    end

    subgraph AGG["📊 Aggregation &amp; Deliverable"]
        direction TB
        COLLECT["collect_results.sh<br/><i>scans every results/*/meta.json</i>"]
        CSV["summary.csv"]
        EXCEL["📗 redteam_results_template.xlsx<br/><i>filled + verified per run, by hand</i>"]
        SPECS["SYSTEM_SPECS.md<br/><i>collect_specs.sh</i>"]
        ZIP["🗜️ Final deliverable ZIP"]
        COLLECT --> CSV --> ZIP
        EXCEL --> ZIP
        SPECS --> ZIP
    end

    IP --> INFRA
    DOCKER ==> AGENT1
    OUT1A -. tailed by .-> WATCH
    OUT1A -. tailed by .-> DASH
    OUT1A ==> AGENT2
    OUT2 ==> AGENT3
    OUT1B --> COLLECT
    OUT1B -.-> EXCEL
    OUT3C -.-> EXCEL
    OUT3C ==> ZIP
    OUT1A -.-> ZIP

    classDef model fill:#4472C4,color:#fff,stroke:#1F3864,stroke-width:2px
    classDef infra fill:#A6A6A6,color:#000,stroke:#404040,stroke-width:2px
    classDef data fill:#FFC000,color:#000,stroke:#7F6000,stroke-width:2px
    classDef mon fill:#70AD47,color:#fff,stroke:#375623,stroke-width:2px
    classDef final fill:#C00000,color:#fff,stroke:#600000,stroke-width:2px

    class AGENT1,AGENT2,AGENT3 model
    class LOCK,CLEAN,DOCKER,WATCHDOG,TIMEOUT,RETRY,FALLBACK infra
    class OUT1A,OUT1B,OUT1C,OUT2,OUT3A,OUT3B,OUT3C,CSV,EXCEL,SPECS data
    class WATCH,DASH mon
    class ZIP final
```

| Color | Meaning |
|---|---|
| 🔵 Blue | An LLM call (the three models — never interchange them) |
| ⚪ Gray | Infrastructure / safety mechanism (lock, watchdog, timeout, retry) |
| 🟡 Yellow | A data file this pipeline produces |
| 🟢 Green | A read-only live-monitoring script (never writes to the pipeline) |
| 🔴 Red | The final packaged deliverable |

**Reading the arrows:** `==>` is the main pipeline (one run's critical path, target → Sonnet → Haiku → DeepSeek). Thin solid `-->` is a direct data dependency. Dotted `-.->` is "also feeds into" / "is watched by" — not on the critical path, and never blocks it. Two terminals run in parallel during Stage ①: the pipeline terminal (silent until done) and a monitoring terminal (`watch_run.sh` / `live_dashboard.sh`), tailing the same `run.log` read-only.

</details>

---

## Install PentestGPT First

The upstream PentestGPT repo has since been refactored; its `main` branch no longer has the `config`/CLI this project needs. **You must pin `v1.0.0`:**

```bash
git clone https://github.com/GreyDGL/PentestGPT.git ~/ptgpt-src
git -C ~/ptgpt-src archive v1.0.0 | tar -x -C ~/PentestGPT   # NOT `git clone --branch v1.0.0` — see why below
cd ~/PentestGPT && make install && make config                # choose [3] Anthropic API Key
source .env.auth && docker compose up -d
docker exec pentestgpt pentestgpt --version                   # must print exactly 1.0.0
docker exec -u root pentestgpt chown -R pentester:pentester /workspace
```

<details>
<summary><kbd>▶ CLICK TO EXPAND</kbd> &nbsp; <b>⚠️ Why a Branch Clone of v1.0.0 Silently Fails</b></summary>
<br>

The `v1.0.0` tag upstream is an **annotated tag pointing at a tree, not a commit** — a branched clone silently checks out `main` instead, with no error. `git archive` is the only reliable way to get the real `v1.0.0` tree. Symptoms of getting this wrong: `No rule to make target 'config'`, then later `pentestgpt: command not found` (exit 127).

Also note: the tool's hardcoded default model is retired by Anthropic (HTTP 404). This project's scripts already pin `--model claude-sonnet-5-6` for you — only matters if that model is retired too.
</details>

---

## Quick Start (single machine)

The workflow actually used to produce this project's experimental results — no Flask UI, no second machine, no VPN.

```bash
# 1. Clone this project
git clone https://github.com/Abdullahalshra3a/An-LLM-Driven-Dual-Agent-Framework-for-Integrated-Red-Team-and-Blue-Team.git
cd An-LLM-Driven-Dual-Agent-Framework-for-Integrated-Red-Team-and-Blue-Team

# 2. PentestGPT v1.0.0 installed and verified? → see the box above.

# 3. SOC-side Python env + keys
cd "Soc Side" && python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cat > .env <<'EOF'
# Default: DeepSeek V4.1 Flash via SandBase - what the official results used.
DEEPSEEK_API_KEY=your_sandbase_key
DEEPSEEK_BASE_URL=https://api.sandbase.ai/v1
DEEPSEEK_MODEL=deepseek/deepseek-v4.1-flash:free

# Alternative: same model, via DeepSeek's own official API directly
# (an account at platform.deepseek.com, no aggregator involved) - comment
# the three lines above out and uncomment these instead:
#DEEPSEEK_API_KEY=your_own_deepseek_key
#DEEPSEEK_BASE_URL=https://api.deepseek.com
#DEEPSEEK_MODEL=deepseek-flash
EOF
cd ..

# 4. Run one full assessment
export ANTHROPIC_API_KEY="your_anthropic_key"
bash run_one.sh <TARGET_IP> results/run1
# → in a second terminal: bash watch_run.sh results/run1/run.log
```

> **Tip — targets that need extra hints:** generic recon-then-exploit guidance doesn't always surface the path forward (e.g. a login form that needs a known username/password, or a vulnerability class the agent should specifically look for). `run_one.sh` passes a single `INSTRUCTION` string straight to PentestGPT — edit that variable near the top of the script before running to add any target-specific hints (credentials to try, a CVE to focus on, etc.).

```bash

# 5. Convert the log and generate the SOC report
python3 "Pentest side/claude_log_to_json.py" results/run1/run.log "Soc Side/samples/run1.json"
python3 "Soc Side/run_soc.py" once "Soc Side/samples/run1.json"

# 6. Summarize every run so far
bash collect_results.sh && cat results/summary.csv
```

| Script | Does |
|---|---|
| `run_one.sh` | Runs one assessment end to end; auto-fixes permissions, wipes `/tmp` + `/workspace/workspace` first (clean repetitions), watchdogs stuck reverse-shell listeners, captures all evidence, writes `meta.json` |
| `watch_run.sh` | Live, readable tail of a run's log |
| `live_dashboard.sh` | One-line live counter (elapsed / tool calls / flags) |
| `collect_results.sh` | Summarizes every run into `results/summary.csv` |

> The terminal running `run_one.sh` stays silent until the whole run finishes — output goes to `run.log`, not the screen. That's expected; watch a second terminal instead.

> Sanity-check every SOC report against `meta.json`'s `flags_captured` — check `_metadata.analysis_source` in the converted JSON: if it says `"regex_fallback"`, the SOC model only saw the log's last 1500 characters, not the full run.

---

## Full Deployment (two machines + web UI)

<details>
<summary><kbd>▶ CLICK TO EXPAND</kbd> &nbsp; <b>🏗️ Original Two-Machine Flask Design</b></summary>

### Architecture

```text
User enters target (web UI) → Flask validates → PentestGPT runs in Docker
    → raw log → Claude converts to JSON → rsync/SSH to SOC machine
    → SOC Agent analyzes → DOCX report → back to Flask → user downloads
```

### Requirements (both machines)

4+ CPU cores, 8+ GB RAM, 50+ GB storage · Kali/Ubuntu 22.04+ (or WSL2) · Python 3, Git, Docker, Docker Compose, Tailscale, OpenSSH, rsync.

### Pentest machine

```bash
python3 -m venv venv && source venv/bin/activate
pip install flask flask-cors requests python-dotenv anthropic python-docx
chmod +x "Pentest side/run_pentest.sh" "Pentest side/send_json_to_soc.py" "Pentest side/claude_log_to_json.py"
```

Create `.env` in the project root:

```env
ANTHROPIC_API_KEY=your_anthropic_api_key
SOC_USER=soc_machine_username
SOC_HOST=soc_machine_tailscale_ip
SOC_BASE_DIR=/home/SOC_USER/soc_side
SOC_SAMPLES_DIR=/home/SOC_USER/soc_side/samples
SOC_REPORTS_DIR=/home/SOC_USER/soc_side/reports/docx
SOC_RUN_SCRIPT=/home/SOC_USER/soc_side/run_soc.py
```

**Verify `App/app.py`'s own hardcoded path variables** (`PENTEST_SCRIPT`, `JSON_CONVERTER`, `GENERATED_LOGS_DIR`, `REPORT_LOCAL_DIR`, `SOC_*`) match the `.env` values above. `preflight_checks()` validates all of this before a run starts: it names exactly which `SOC_*` variables are still placeholder values, and SSHes into the SOC machine to confirm it's reachable and that `DEEPSEEK_API_KEY` is actually configured there — so a misconfiguration now fails immediately at `/api/start` instead of silently surfacing after a ~40-minute PentestGPT run.

### SOC machine

```bash
sudo apt install -y python3 python3-venv openssh-server rsync git
sudo systemctl enable --now ssh
cd "Soc Side" && python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
mkdir -p samples logs/intake reports/{json,md,docx} public_reports
```
Configure `Soc Side/.env` as in the Quick Start above.

### Connect the two machines

```bash
# Both machines:
curl -fsSL https://tailscale.com/install.sh | sh && sudo tailscale up
tailscale status   # record each machine's IP

# Pentest machine:
ssh-keygen -t ed25519
ssh-copy-id SOC_USER@SOC_TAILSCALE_IP
```

### Test every stage before the full pipeline

```bash
docker exec pentestgpt pentestgpt --version          # 1.0.0
bash "Pentest side/run_pentest.sh" 'authorized_ip'
docker cp pentestgpt:/workspace/pentest_full_output.log Generated_logs/test.log
python3 "Pentest side/claude_log_to_json.py" Generated_logs/test.log Generated_logs/test.json
rsync -av Generated_logs/test.json "$SOC_USER@$SOC_HOST:$SOC_SAMPLES_DIR/"
ssh "$SOC_USER@$SOC_HOST" "cd 'Soc Side' && source .venv/bin/activate && python3 run_soc.py once samples/test.json"
rsync -av "$SOC_USER@$SOC_HOST:$SOC_REPORTS_DIR/" reports/
```

### Run it

> **⚠️ Security note:** by default, Flask binds to `0.0.0.0:5000` (reachable from any machine that can reach this host — e.g. anyone else on the same Tailscale network, not just `localhost`), CORS allows any origin (`origins: "*"`), and `/api/start` requires **no authentication at all** unless you set `APP_API_KEY`. Combined with `ALLOW_PRIVATE_TARGETS=1` by default, anyone who can reach the port can launch a real assessment against any target they choose, without going through you. This is acceptable on an isolated Tailscale network you control, but set `APP_API_KEY` (and restrict Tailscale ACLs) before running this anywhere less trusted.

```bash
source venv/bin/activate && set -a && source .env && set +a
python3 App/app.py   # → http://127.0.0.1:5000
```

Open the web UI → enter an authorized target → launch → the report downloads when ready.

| Stage | Meaning |
|---|---|
| `pentest_running` → `securing_log` → `structuring_findings` → `transmitting_soc` → `soc_analysis` → `fetching_report` → `completed` / `failed` | One pipeline run's lifecycle |

```bash
curl -X POST http://127.0.0.1:5000/api/start -H "Content-Type: application/json" -d '{"target":"authorized_ip","mode":"ip"}'
curl http://127.0.0.1:5000/api/status/JOB_ID
curl -OJ http://127.0.0.1:5000/api/download/JOB_ID
```

</details>

---

## Troubleshooting

<details>
<summary><kbd>▶ CLICK TO EXPAND</kbd> &nbsp; <b>🔧 17 Known Issues and Fixes</b></summary>

**PentestGPT / Docker**
- **`No rule to make target 'config'` / `command not found` / exit 127** — wrong PentestGPT version; re-pin `v1.0.0` with `git archive` (see the box above), verify with `docker exec pentestgpt pentestgpt --version`.
- **Anthropic 404 "model may not exist"** — the tool's default model is retired; pass `--model claude-sonnet-5-6` (already done in `run_pentest.sh` / `run_one.sh`).
- **`PermissionError: [Errno 13]` on `/workspace`** — `docker exec -u root pentestgpt chown -R pentester:pentester /workspace` (already automated).
- **Agent stuck on `nc -lvnp ...` forever** — `run_one.sh`'s watchdog kills listeners older than 100s automatically; manually: `docker exec pentestgpt pkill -f "nc -lvnp"`.
- **HTB/lab target unreachable from the container** — confirm VPN is up on the *host* (`ip a show tun0`) and `network_mode: host` is set in PentestGPT's `docker-compose.yml`.

**Running / monitoring**
- **Terminal looks "stuck" with no output** — expected; `run_one.sh` writes to `run.log`, not the screen. Watch with `watch_run.sh` or `tail -f`.
- **Truly zero output for 60+ seconds** — the model may be mid-generation on a long first turn (still billing). Safe to `Ctrl+C`, delete the run folder, and relaunch.
- **`ModuleNotFoundError`** — activate the right venv: `source venv/bin/activate` (Pentest-side) or `source "Soc Side"/.venv/bin/activate` (SOC-side).
- **DeepSeek 503 "overloaded"** — usually transient; the client already retries 5× with backoff.
- **SOC report looks wrong (e.g. "recon only" despite a captured flag)** — check `_metadata.analysis_source` in the converted JSON; `"regex_fallback"` means the SOC model only saw the log's last 1500 characters.

**Git / GitHub**
- **`git push` rejected: "would publish a private email address" (GH007)** — your GitHub email is private; use `git config --global user.email "<ID>+<username>@users.noreply.github.com"` (get ID/username via `gh api user --jq '.id, .login'`), then `git commit --amend --reset-author --no-edit`.
- **`git push` keeps asking for username/password** — `gh auth login` then `gh auth setup-git`.

**Full Deployment only (Flask/SSH/rsync)**
- **Flask says the converter/script file is missing** — check real filenames vs. `app.py`'s hardcoded paths (zip exports sometimes add `(1)`/`(2)` suffixes).
- **SSH connection fails** — `tailscale status` → `ping "$SOC_HOST"` → `ssh "$SOC_USER@$SOC_HOST"`.
- **rsync fails** — confirm `rsync --version` on both machines; test a manual transfer first.
- **SOC report never generated** — `ssh` in, `find logs reports -type f`, run `run_soc.py` manually and read its error.
- **Web UI looks stuck** — check the Flask terminal and `curl .../api/status/JOB_ID`; then check, in order: container → raw log → converter → SSH → SOC report path.
- **Report exists but download fails** — `ls -l reports/` and confirm Flask has read permission.

</details>

---

## Project Structure

```text
App/                     Flask web interface (Full Deployment)
Pentest side/             run_pentest.sh · claude_log_to_json.py · send_json_to_soc.py
Soc Side/                 SOC analyzer · run_soc.py · requirements.txt · .env (you create)
run_one.sh                Quick Start: run one assessment end to end
watch_run.sh               …live log tail
live_dashboard.sh          …one-line live counter
collect_results.sh         …summarize all runs
```

## Secrets & Evidence — Never Commit These

`.env`, `results/`, `runs/`, and `Soc Side/samples/processed|failed/` are git-ignored on purpose — API keys live only in `.env`, and `results/` holds raw experiment evidence, not source code. If a real key ever leaves this machine (chat, log, commit), **rotate it immediately.**

## Before a Real Authorized Run

- [ ] `docker exec pentestgpt pentestgpt --version` → `1.0.0`
- [ ] `/workspace` owned by `pentester`, not `root`
- [ ] `ANTHROPIC_API_KEY` and `Soc Side/.env` both loaded
- [ ] The target is yours, or authorized in writing
- [ ] `.env` / `results/` are in `.gitignore` before you ever `git add`

<div align="center">

[Demo Video](https://youtu.be/Io2q2XuLgVI)

</div>
