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
| **Blue Team / SOC** | Analyzes the JSON → DOCX security report | `deepseek/deepseek-v4.1-flash:free` (via SandBase) |

Keep these three separate in anything you write about this project — they are never the same model.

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
<summary><b>Why <code>git clone --branch v1.0.0</code> silently fails</b></summary>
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
DEEPSEEK_API_KEY=your_sandbase_key
DEEPSEEK_BASE_URL=https://api.sandbase.ai/v1
DEEPSEEK_MODEL=deepseek/deepseek-v4.1-flash:free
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
<summary><b>Click to expand — original two-machine Flask design</b></summary>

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

**Verify `App/app.py`'s own hardcoded path variables** (`PENTEST_SCRIPT`, `JSON_CONVERTER`, `GENERATED_LOGS_DIR`, `REPORT_LOCAL_DIR`, `SOC_*`) match the `.env` values above — left as placeholders, Flask silently looks in the wrong place.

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
<summary><b>Click to expand — 17 known issues and fixes</b></summary>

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
