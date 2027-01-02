"""
AI Security Assessment Platform - Flask Backend + Frontend  v7.0
=================================================================

WHAT'S FIXED IN v7.0:
  OK STEP 1 now runs run_one.sh (the same engine used for every official
     CLI assessment) instead of run_pentest.sh, so the web UI gets the
     same lock, workspace/tmp wipe, stuck-listener watchdog, hard timeout,
     --raw clean output, and full evidence capture (session.json,
     workspace/, container_tmp/) as the CLI - nothing is CLI-only anymore.
  OK Live flags/tool-calls/cost/watchdog-kill counters during the run.
  OK Evidence bundle download, independent of whether later SOC steps
     succeed.
  OK /api/runs (+ CSV) lists every assessment - CLI and GUI alike - from
     results/, and /api/specs exposes collect_specs.sh on demand.
  OK Clear "machine busy" signal instead of a generic failure when
     run_one.sh's lock is already held by another run.
  OK All features from v6.1 retained.

Pipeline flow:
  STEP 1 -> bash run_one.sh <target> <out_dir> <model> <timeout>
            (lock, wipe, watchdog, hard timeout, evidence capture,
             meta.json/run.log - all written straight into out_dir)
  STEP 2 -> python3 claude_log_to_json.py <out_dir>/run.log <out_dir>/<run_name>_findings.json
  STEP 3 -> rsync JSON to SOC machine               (SOC_USER@SOC_HOST)
  STEP 4 -> ssh -T -> python3 run_soc.py on SOC     (generates DOCX)
  STEP 5 -> rsync DOCX back to pentest machine      (soc_report/ or your preferred location)
  STEP 6 -> Flask serves DOCX / the full evidence bundle for download

Install:
  pip install flask flask-cors python-dotenv requests

Run:
  python3 app.py
  Then open http://localhost:5000 in any browser.
"""

import os
import sys
import ast
import secrets
import uuid
import subprocess
import threading
import time
import logging
import queue
import json
import shlex
import shutil
import signal
import ipaddress
import re
import hmac
import csv
import io
import contextlib
from datetime import datetime
from pathlib import Path

try:
    import fcntl
except ImportError:
    fcntl = None

try:
    import msvcrt
except ImportError:
    msvcrt = None

from flask import Flask, jsonify, request, send_file, Response, stream_with_context
from flask_cors import CORS
import requests

# Flask setup
app = Flask(__name__)
CORS(app, resources={r"/api/*": {"origins": "*"}})
logging.getLogger("werkzeug").setLevel(logging.WARNING)

# ANSI COLORS (terminal only)
class C:
    RESET = "\033[0m";  BOLD = "\033[1m";   DIM  = "\033[2m"
    BRED  = "\033[91m"; BGREEN = "\033[92m"; BYELLOW = "\033[93m"
    BBLUE = "\033[94m"; BMAGENTA = "\033[95m"; BWHITE = "\033[97m"
    CYAN  = "\033[36m"; BG_RED = "\033[41m"

# Strips the C.* codes above (and any ANSI color the tailed run.log content
# itself carries) before anything reaches the browser - a <pre> element
# shows them as literal garbage text, it does not interpret them.
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def _strip_ansi(text):
    return _ANSI_RE.sub("", text)


LOG_LOCK  = threading.Lock()
JOBS_LOCK = threading.RLock()
SSE_LOCK  = threading.Lock()
PERSIST_LOCK = threading.Lock()

def ts():
    return datetime.now().strftime("%H:%M:%S")

def log(job_id, level, msg, sub=False):
    short  = job_id[:8] if job_id else "--------"
    indent = "    |  " if sub else ""
    PFX = {
        "step":  f"{C.BOLD}{C.BBLUE}[STEP]{C.RESET}",
        "cmd":   f"{C.DIM}{C.CYAN}[ CMD]{C.RESET}",
        "out":   f"{C.DIM}[ OUT]{C.RESET}",
        "ok":    f"{C.BOLD}{C.BGREEN}[  OK]{C.RESET}",
        "warn":  f"{C.BOLD}{C.BYELLOW}[WARN]{C.RESET}",
        "error": f"{C.BOLD}{C.BRED}[ ERR]{C.RESET}",
        "fatal": f"{C.BOLD}{C.BG_RED}{C.BWHITE}[FAIL]{C.RESET}",
        "retry": f"{C.BOLD}{C.BYELLOW}[ RTY]{C.RESET}",
        "info":  f"{C.DIM}[INFO]{C.RESET}",
        "beat":  f"{C.DIM}{C.CYAN}[BEAT]{C.RESET}",
        "tool":  f"{C.BOLD}{C.CYAN}[TOOL]{C.RESET}",
        "flag":  f"{C.BOLD}{C.BGREEN}[FLAG]{C.RESET}",
    }
    prefix = PFX.get(level, PFX["info"])
    line = f"{C.DIM}{ts()}{C.RESET}  {prefix}  {C.DIM}[{short}]{C.RESET}  {indent}{msg}"
    with LOG_LOCK:
        print(line, flush=True)
    if job_id:
        _job_push_log(job_id, level, (f"  {msg}" if sub else msg))

def log_banner(title, color=C.BBLUE, job_id=None):
    with LOG_LOCK:
        print(f"\n{C.BOLD}{color}{title}{C.RESET}\n", flush=True)
    if job_id:
        _job_push_log(job_id, "banner", title)

def log_success(t, job_id=None): log_banner(f"OK  {t}", C.BGREEN, job_id=job_id)
def log_fail(t, job_id=None):    log_banner(f"FAIL  {t}", C.BRED, job_id=job_id)

# PATH CONFIGURATION

# Please edit the necessary paths and names before launching the app

APP_DIR            = Path(__file__).resolve().parent
REPO_ROOT          = APP_DIR.parent
ENV_FILE_PATH       = str(REPO_ROOT / ".env")

# Load a previously-saved .env (see the Settings tab) before anything below
# reads ANTHROPIC_API_KEY, so a saved key survives a server restart.
# python-dotenv is already a documented dependency (README's Pentest-machine
# setup); degrade quietly if it is not installed yet rather than crash.
try:
    from dotenv import load_dotenv as _load_dotenv
    _load_dotenv(ENV_FILE_PATH)
except ImportError:
    pass

HOME               = str(Path.home())
PENTEST_SCRIPT     = os.environ.get("PENTEST_SCRIPT", str(REPO_ROOT / "run_one.sh"))
PENTESTGPT_MODEL   = os.environ.get("PENTESTGPT_MODEL", "claude-sonnet-5-6")
# Optional per-target hint. Left unset, run_one.sh keeps using its own
# built-in default instruction - nothing changes for existing callers.
PENTESTGPT_INSTRUCTION = os.environ.get("PENTESTGPT_INSTRUCTION", "").strip()
JSON_CONVERTER     = os.environ.get("JSON_CONVERTER", str(REPO_ROOT / "Pentest side" / "claude_log_to_json.py"))
RESULTS_ROOT       = os.environ.get("RESULTS_ROOT", str(REPO_ROOT / "results"))

# HTB VPN (OpenVPN) - optional convenience tab, does not gate anything else.
# The uploaded config always lands at this one fixed path (never the
# browser-supplied filename), so the sudoers rule below can grant NOPASSWD
# on an exact, unchanging command line instead of a wildcard.
VPN_DIR            = os.environ.get("VPN_DIR", str(APP_DIR / "vpn"))
VPN_CONFIG_PATH     = os.path.join(VPN_DIR, "htb.ovpn")
OPENVPN_BIN         = os.environ.get("OPENVPN_BIN", "/usr/sbin/openvpn")
# A single path, no spaces: sudoers needs no quoting gymnastics to match it
# exactly (a multi-word quoted pattern here previously did NOT reliably match
# the installed sudoers rule, silently leaving the real openvpn process
# running - see the disconnect endpoint's own result check below, added for
# exactly that reason).
VPN_PKILL_PATTERN   = VPN_CONFIG_PATH
MAX_VPN_CONFIG_BYTES = int(os.environ.get("MAX_VPN_CONFIG_BYTES", str(256 * 1024)))
GENERATED_LOGS_DIR = os.environ.get("GENERATED_LOGS_DIR", str(APP_DIR / "Generated_logs"))
JOB_STORE_PATH     = os.environ.get("JOB_STORE_PATH", str(Path(GENERATED_LOGS_DIR) / "jobs_state.json"))
REPORT_LOCAL_DIR   = os.environ.get("REPORT_LOCAL_DIR", str(APP_DIR / "soc_report"))
_SOC_USER_PLACEHOLDER        = "enter your machines/OS username"
_SOC_HOST_PLACEHOLDER        = "your Tailscale/any secure VPN IP"
_SOC_SAMPLES_DIR_PLACEHOLDER = "Replace this with your samples directory"
_SOC_REPORTS_DIR_PLACEHOLDER = "Replace this with your generated documents directory"
_SOC_RUN_SCRIPT_PLACEHOLDER  = "Replace this with your run_soc.py path on the SOC machine"

SOC_USER           = os.environ.get("SOC_USER", _SOC_USER_PLACEHOLDER)
SOC_HOST           = os.environ.get("SOC_HOST", _SOC_HOST_PLACEHOLDER)
SOC_SAMPLES_DIR    = os.environ.get("SOC_SAMPLES_DIR", _SOC_SAMPLES_DIR_PLACEHOLDER)
SOC_REPORTS_DIR    = os.environ.get("SOC_REPORTS_DIR", _SOC_REPORTS_DIR_PLACEHOLDER)
SOC_RUN_SCRIPT     = os.environ.get("SOC_RUN_SCRIPT", _SOC_RUN_SCRIPT_PLACEHOLDER)
# auto: "local" (run Soc Side/run_soc.py directly, no network - how every
# official report was actually produced) unless every SOC_* above is a real,
# non-placeholder value, in which case "remote" (rsync+SSH to SOC_HOST, the
# two-machine design). Force one explicitly with SOC_MODE=local|remote.
SOC_MODE           = os.environ.get("SOC_MODE", "auto").strip().lower()
LOCAL_SOC_DIR       = REPO_ROOT / "Soc Side"
SOC_PREFLIGHT_SSH_TIMEOUT = int(os.environ.get("SOC_PREFLIGHT_SSH_TIMEOUT", "8"))
MAX_RETRIES        = int(os.environ.get("MAX_RETRIES", "3"))
RETRY_DELAY        = int(os.environ.get("RETRY_DELAY", "5"))

# ─────────────────────────────────────────────────────────────────────────────
# PENTEST DURATION CONTROL
# ─────────────────────────────────────────────────────────────────────────────
# PENTEST_DURATION_MINUTES is the single knob you turn. It is passed straight
# through to run_one.sh as its TIMEOUT argument, which owns the hard kill,
# the stuck-listener watchdog and the evidence capture - this process only
# waits for it and mirrors its live progress.
# Common values:
#   5   →  quick test / debug
#   30  →  default short scan
#   60  →  medium (1 hour)
#   120 →  thorough (2 hours)
#   300 →  deep / overnight (5 hours)
# ─────────────────────────────────────────────────────────────────────────────
PENTEST_DURATION_MINUTES: int = 40      # ← CHANGE THIS VALUE

# Derived timeout (do not edit directly – adjust PENTEST_DURATION_MINUTES above)
_DURATION_SECONDS    = PENTEST_DURATION_MINUTES * 60
PENTEST_TIMEOUT      = _DURATION_SECONDS          # passed to run_one.sh as its TIMEOUT arg
SOC_TIMEOUT        = int(os.environ.get("SOC_TIMEOUT", "600"))
TRANSFER_TIMEOUT   = int(os.environ.get("TRANSFER_TIMEOUT", "120"))
JSON_TIMEOUT       = int(os.environ.get("JSON_TIMEOUT", "600"))
JSON_VERIFY_RETRIES = int(os.environ.get("JSON_VERIFY_RETRIES", "10000"))
JSON_VERIFY_DELAY = int(os.environ.get("JSON_VERIFY_DELAY", "2"))
STALE_AFTER_MS     = int(os.environ.get("STALE_AFTER_MS", "120000"))
MAX_TARGET_LEN     = int(os.environ.get("MAX_TARGET_LEN", "255"))
API_KEY            = os.environ.get("APP_API_KEY", "").strip()
SKIP_PREFLIGHT     = os.environ.get("SKIP_PREFLIGHT", "0").lower() in ("1", "true", "yes")
ALLOW_PRIVATE_TARGETS = os.environ.get("ALLOW_PRIVATE_TARGETS", "1").lower() in ("1", "true", "yes")
ALLOW_LOCAL_TARGETS   = os.environ.get("ALLOW_LOCAL_TARGETS", "0").lower() in ("1", "true", "yes")
ALLOW_REMOTE_LATEST_FALLBACK = os.environ.get("ALLOW_REMOTE_LATEST_FALLBACK", "1").lower() in ("1", "true", "yes")
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(?:\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*\.?$")

# Stage keys - SINGLE SOURCE OF TRUTH shared by backend + embedded frontend JS
STAGE_PENTEST   = "pentest_running"
STAGE_JSON      = "structuring_findings"
STAGE_SEND_SOC  = "transmitting_soc"
STAGE_SOC_RUN   = "soc_analysis"
STAGE_FETCH_DOC = "fetching_report"
STAGE_DONE      = "completed"
STAGE_FAILED    = "failed"

# In-memory job store  +  per-job SSE subscriber queues
jobs: dict = {}
sse_subscribers: dict = {}   # job_id -> list[queue.Queue]
job_log_lines: dict = {}     # job_id -> list[{"level","line"}] (bounded, last 500)
JOB_LOG_LOCK = threading.Lock()

# JOB STATE + SSE PUSH
def _status_payload(snapshot):
    """Return the exact JSON shape used by /status and SSE."""
    return {
        "job_id":          snapshot.get("job_id"),
        "target":          snapshot.get("target"),
        "mode":            snapshot.get("mode"),
        "status":          snapshot.get("status"),
        "stage":           snapshot.get("stage"),
        "message":         snapshot.get("message"),
        "progress":        snapshot.get("progress"),
        "ready":           snapshot.get("status") == "completed",
        "report_filename": snapshot.get("report_filename"),
        "error":           snapshot.get("error"),
        "created_at":      snapshot.get("created_at"),
        "updated_at":      snapshot.get("updated_at"),
        "run_name":            snapshot.get("run_name"),
        "pentest_status":      snapshot.get("pentest_status"),
        "flags_captured":      snapshot.get("flags_captured"),
        "tool_calls":          snapshot.get("tool_calls"),
        "cost_usd":            snapshot.get("cost_usd"),
        "watchdog_auto_kills": snapshot.get("watchdog_auto_kills"),
        "evidence_ready":      snapshot.get("evidence_ready", False),
        "busy":                snapshot.get("busy", False),
    }


def set_stage(job_id, stage, message, progress=None, status=None):
    """Thread-safe job state update. Pushes update to all SSE subscribers."""
    with JOBS_LOCK:
        if job_id not in jobs:
            return
        update = {"stage": stage, "message": message, "updated_at": time.time()}
        if status is not None:
            update["status"] = status
        if progress is not None:
            current = int(jobs[job_id].get("progress") or 0)
            new_progress = max(0, min(100, int(progress)))
            if stage != STAGE_FAILED:
                new_progress = max(current, new_progress)
            update["progress"] = new_progress
        jobs[job_id].update(update)
        snapshot = dict(jobs[job_id])

    _sse_push(job_id, snapshot)
    persist_jobs()


def _sse_push(job_id, snapshot):
    """Send snapshot to every SSE queue registered for this job."""
    payload = json.dumps({"type": "state", **_status_payload(snapshot)})
    with SSE_LOCK:
        queues = list(sse_subscribers.get(job_id, []))
    for q in queues:
        try:
            q.put_nowait(payload)
        except queue.Full:
            try:
                q.get_nowait()
                q.put_nowait(payload)
            except queue.Empty:
                pass
            except queue.Full:
                pass


def _job_push_log(job_id, level, msg):
    """Mirror every log(job_id, ...) call into that job's own live terminal
    in the browser (same SSE channel as its state updates) - reusing the
    one shared logging call site already used throughout the pipeline,
    instead of a second log-writing mechanism to keep in sync."""
    if not job_id:
        return
    msg = _strip_ansi(msg)
    with JOB_LOG_LOCK:
        lines = job_log_lines.setdefault(job_id, [])
        lines.append({"level": level, "line": msg})
        del lines[:-500]
    with SSE_LOCK:
        queues = list(sse_subscribers.get(job_id, []))
    if not queues:
        return
    payload = json.dumps({"type": "log", "level": level, "line": msg})
    for q in queues:
        try:
            q.put_nowait(payload)
        except queue.Full:
            pass


@contextlib.contextmanager
def job_store_file_lock():
    """Best-effort cross-process lock around the JSON state file."""
    directory = os.path.dirname(os.path.abspath(JOB_STORE_PATH))
    os.makedirs(directory, exist_ok=True)
    lock_path = f"{JOB_STORE_PATH}.lock"
    with PERSIST_LOCK:
        with open(lock_path, "a+", encoding="utf-8") as lock_fh:
            lock_kind = None
            try:
                if os.name == "nt" and msvcrt is not None:
                    lock_fh.seek(0)
                    msvcrt.locking(lock_fh.fileno(), msvcrt.LK_LOCK, 1)
                    lock_kind = "msvcrt"
                elif fcntl is not None:
                    fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
                    lock_kind = "fcntl"
                yield
            finally:
                try:
                    if lock_kind == "msvcrt":
                        lock_fh.seek(0)
                        msvcrt.locking(lock_fh.fileno(), msvcrt.LK_UNLCK, 1)
                    elif lock_kind == "fcntl":
                        fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)
                except Exception as exc:
                    log(None, "warn", f"Could not unlock job state file: {exc}")


def persist_jobs():
    """Persist job state atomically so status survives Flask restarts."""
    try:
        with JOBS_LOCK:
            payload = {
                "saved_at": time.time(),
                "jobs": {job_id: dict(job) for job_id, job in jobs.items()},
            }
        with job_store_file_lock():
            tmp_path = f"{JOB_STORE_PATH}.{os.getpid()}.{threading.get_ident()}.tmp"
            with open(tmp_path, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, indent=2, sort_keys=True)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_path, JOB_STORE_PATH)
    except Exception as exc:
        log(None, "warn", f"Could not persist job state: {exc}")


def load_jobs_from_disk():
    """Load previous job state; active jobs cannot resume, so mark them failed."""
    if not os.path.exists(JOB_STORE_PATH):
        return
    try:
        with job_store_file_lock():
            with open(JOB_STORE_PATH, "r", encoding="utf-8") as fh:
                payload = json.load(fh)
        loaded = payload.get("jobs", {})
        if not isinstance(loaded, dict):
            return
        now = time.time()
        with JOBS_LOCK:
            jobs.clear()
            for job_id, job in loaded.items():
                if not isinstance(job, dict):
                    continue
                if job.get("status") in ("queued", "running"):
                    job["status"] = "failed"
                    job["message"] = "Server restarted before this assessment finished."
                    job["error"] = "Server restarted before this assessment finished."
                    job["updated_at"] = now
                jobs[job_id] = job
        with SSE_LOCK:
            sse_subscribers.clear()
            for job_id in jobs:
                sse_subscribers[job_id] = []
        persist_jobs()
        log(None, "ok", f"Loaded {len(jobs)} persisted job(s) from {JOB_STORE_PATH}")
    except Exception as exc:
        log(None, "warn", f"Could not load persisted job state: {exc}")

# POPUP TERMINAL  (read-only tail - pentest runs once in subprocess)
def _stage_heartbeat(job_id, stage, stop_event, end_pct, interval=10):
    """Keep the browser synced while a long backend step is still running."""
    while not stop_event.is_set():
        time.sleep(interval)
        if stop_event.is_set():
            break
        with JOBS_LOCK:
            if job_id not in jobs:
                break
            job = jobs[job_id]
            if job.get("stage") != stage or job.get("status") in ("completed", "failed"):
                break
            current = int(job.get("progress") or 0)
            if current < end_pct:
                job["progress"] = min(current + 1, end_pct)
            job["updated_at"] = time.time()
            snapshot = dict(job)
        _sse_push(job_id, snapshot)
        persist_jobs()
        # No terminal line here on purpose: this heartbeat only nudges the
        # progress bar by 1% while waiting and carries no real information -
        # logging it every tick would just be noise (see _run_one_live_monitor
        # for the version that DOES log, because it reports genuinely new
        # flag/tool/kill counts).


def launch_popup_terminal(title, tail_file):
    tail_file_arg = _shell_quote(tail_file)
    tail_script = f"while [ ! -f {tail_file_arg} ]; do sleep 1; done; tail -F {tail_file_arg} 2>/dev/null"
    xterm_cmd = [
        "xterm", "-title", title, "-geometry", "140x45",
        "-bg", "#050d1a", "-fg", "#4ade80", "-fa", "Monospace", "-fs", "11",
        "-e", "bash", "-lc", tail_script,
    ]
    try:
        proc = subprocess.Popen(
            xterm_cmd,
            env={**os.environ, "DISPLAY": os.environ.get("DISPLAY", ":0")},
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        log(None, "ok", f"xterm popup launched (PID {proc.pid})")
        return proc
    except Exception as exc:
        log(None, "warn", f"xterm popup failed: {exc} - continuing without it")
        return None

# COMMAND RUNNER
def _signal_process_tree(process, sig):
    if os.name != "nt" and getattr(process, "_kill_process_group", False):
        try:
            os.killpg(os.getpgid(process.pid), sig)
            return
        except Exception:
            pass
    if sig == signal.SIGTERM:
        process.terminate()
    else:
        process.kill()


def _terminate_process(process, grace=5):
    if process.poll() is not None:
        return
    try:
        _signal_process_tree(process, signal.SIGTERM)
        process.wait(timeout=grace)
        return
    except subprocess.TimeoutExpired:
        pass
    except Exception:
        pass
    try:
        _signal_process_tree(process, signal.SIGKILL)
        process.wait(timeout=grace)
    except Exception:
        pass


def _shell_quote(value):
    return shlex.quote(str(value))


def _cmd_text(cmd):
    if isinstance(cmd, (list, tuple)):
        return " ".join(_shell_quote(part) for part in cmd)
    return str(cmd)


def _has_control_chars(value):
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in str(value))


def validate_target(target):
    target = (target or "").strip()
    if not target:
        return None, "Target is required."
    if len(target) > MAX_TARGET_LEN:
        return None, f"Target is too long. Maximum length is {MAX_TARGET_LEN} characters."
    if _has_control_chars(target):
        return None, "Target contains invalid control characters."
    if any(ch.isspace() for ch in target) or any(ch in target for ch in "/\\"):
        return None, "Target must be a plain IP address or domain name, not a URL or path."

    try:
        ip = ipaddress.ip_address(target.strip("[]"))
        if ip.is_unspecified or ip.is_multicast or ip.is_reserved:
            return None, "Target IP is not routable for this workflow."
        if (ip.is_loopback or ip.is_link_local) and not ALLOW_LOCAL_TARGETS:
            return None, "Local or link-local targets are disabled. Set ALLOW_LOCAL_TARGETS=1 to allow them."
        if ip.is_private and not ALLOW_PRIVATE_TARGETS:
            return None, "Private-range targets are disabled. Set ALLOW_PRIVATE_TARGETS=1 to allow lab targets."
        return str(ip), None
    except ValueError:
        if re.fullmatch(r"[0-9.]+", target):
            return None, "Target looks like an IP address but is not valid IPv4/IPv6."

    hostname = target.rstrip(".")
    if hostname.lower() == "localhost" and not ALLOW_LOCAL_TARGETS:
        return None, "localhost is disabled. Set ALLOW_LOCAL_TARGETS=1 to allow it."
    if not DOMAIN_RE.fullmatch(target):
        return None, "Target must be a valid IPv4/IPv6 address or DNS hostname."
    labels = hostname.split(".")
    if len(labels) > 1 and labels[-1].isdigit():
        return None, "Domain top-level label cannot be all numeric."

    # Try to resolve hostname using host machine's /etc/hosts.
    # If resolution fails, pass the hostname as-is and let PentestGPT handle it.
    try:
        import socket
        resolved_ip = socket.gethostbyname(target)
        log(None, "info", f"Resolved {target} -> {resolved_ip}")
        return resolved_ip, None
    except socket.gaierror:
        log(None, "warn", f"Could not resolve '{target}' on host — passing hostname as-is to PentestGPT.")
        return target, None


def _which(name):
    return shutil.which(name) is not None


_SOC_PLACEHOLDERS = {
    "SOC_USER": _SOC_USER_PLACEHOLDER,
    "SOC_HOST": _SOC_HOST_PLACEHOLDER,
    "SOC_SAMPLES_DIR": _SOC_SAMPLES_DIR_PLACEHOLDER,
    "SOC_REPORTS_DIR": _SOC_REPORTS_DIR_PLACEHOLDER,
    "SOC_RUN_SCRIPT": _SOC_RUN_SCRIPT_PLACEHOLDER,
}


def _unconfigured_soc_settings():
    """Names of SOC_* settings still holding their placeholder default."""
    current = {
        "SOC_USER": SOC_USER, "SOC_HOST": SOC_HOST,
        "SOC_SAMPLES_DIR": SOC_SAMPLES_DIR, "SOC_REPORTS_DIR": SOC_REPORTS_DIR,
        "SOC_RUN_SCRIPT": SOC_RUN_SCRIPT,
    }
    return [name for name, value in current.items() if value == _SOC_PLACEHOLDERS[name]]


def _effective_soc_mode():
    if SOC_MODE in ("local", "remote"):
        return SOC_MODE
    return "local" if _unconfigured_soc_settings() else "remote"


def _local_soc_venv_python():
    venv_python = LOCAL_SOC_DIR / ".venv" / "bin" / "python3"
    return str(venv_python) if venv_python.is_file() else "python3"


# -- SOC HTTP API (FR1 / Table 4) -----------------------------------------
# Soc Side/api/main.py is a real FastAPI service implementing every
# endpoint the paper documents (/health, /soc/intake, /soc/runs,
# /soc/run/{id}/status, /soc/report/{id}, /soc/report/{id}/markdown), but
# nothing used to ever launch it - run_soc_local() below called run_soc.py
# as a direct subprocess instead, bypassing the documented API entirely.
# These functions make that API the real, exercised integration point:
# ensure it is running, POST the findings to it exactly as FR1 describes,
# and only fall back to the proven direct-subprocess path if anything
# about the HTTP path fails - so this can never make a run less reliable
# than it already was, only (when it works) more architecturally honest.
SOC_API_HOST = "127.0.0.1"
SOC_API_PORT = int(os.environ.get("SOC_API_PORT", "8787"))
SOC_API_STARTUP_TIMEOUT = 20

_SOC_API_LOCK = threading.Lock()


def _soc_api_base_url():
    return f"http://{SOC_API_HOST}:{SOC_API_PORT}"


def _ensure_soc_api_token():
    """Same secret needed on both sides of the HTTP call. Generated once,
    persisted to this repo's own .env (0600 perms, the same helper already
    used for ANTHROPIC_API_KEY/DEEPSEEK), and always injected explicitly
    into the subprocess's own environment when we spawn it below - so this
    never depends on Soc Side/.env being loaded by that process (api/main.py
    never calls load_dotenv() itself; it only reads os.environ directly)."""
    token = os.environ.get("SOC_API_TOKEN")
    if token:
        return token
    token = secrets.token_hex(24)
    _update_env_file(ENV_FILE_PATH, "SOC_API_TOKEN", token)
    os.environ["SOC_API_TOKEN"] = token
    return token


def _soc_api_health_ok(timeout=2):
    try:
        r = requests.get(f"{_soc_api_base_url()}/health", timeout=timeout)
        return r.status_code == 200
    except requests.RequestException:
        return False


def _ensure_soc_api_running():
    """Idempotent: does nothing if something already answers /health -
    whether that is an instance this very process started earlier in its
    own lifetime, or one started some other way. Only spawns uvicorn,
    once, if nothing responds."""
    with _SOC_API_LOCK:
        if _soc_api_health_ok():
            return
        token = _ensure_soc_api_token()
        env = {**os.environ, "SOC_API_TOKEN": token}
        subprocess.Popen(
            [_local_soc_venv_python(), "-m", "uvicorn", "api.main:app",
             "--host", SOC_API_HOST, "--port", str(SOC_API_PORT)],
            cwd=str(LOCAL_SOC_DIR), env=env,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        deadline = time.time() + SOC_API_STARTUP_TIMEOUT
        while time.time() < deadline:
            if _soc_api_health_ok():
                return
            time.sleep(0.5)
        raise RuntimeError(f"SOC API did not become healthy within {SOC_API_STARTUP_TIMEOUT}s")


def run_soc_via_api(job_id, json_path, docx_path, run_name, timeout):
    """The documented path (FR1, Table 4): POST the real findings straight
    to the SOC agent's own HTTP API instead of invoking run_soc.py as a
    direct local subprocess. normalize_payload()'s claude_log_to_json
    branch accepts this repo's real findings schema as-is - no separate
    conversion needed here. Same external contract as run_soc_local(): on
    return, docx_path holds a real, non-empty DOCX, or this raised."""
    _ensure_soc_api_running()
    token = _ensure_soc_api_token()

    with open(json_path, "r", encoding="utf-8") as fh:
        payload = json.load(fh)
    payload["run_id"] = run_name

    log(job_id, "cmd", f"{C.CYAN}POST {_soc_api_base_url()}/soc/intake{C.RESET}  (SOC HTTP API)")
    resp = requests.post(f"{_soc_api_base_url()}/soc/intake", json=payload,
                          headers={"X-API-Key": token}, timeout=timeout)
    if resp.status_code != 200:
        raise RuntimeError(f"SOC API /soc/intake returned {resp.status_code}: {resp.text[:300]}")
    result = resp.json()
    if not result.get("processed"):
        raise RuntimeError(f"SOC API did not report the run as processed: {result}")

    produced_docx = LOCAL_SOC_DIR / "reports" / "docx" / f"{run_name}_report.docx"
    if not produced_docx.is_file() or produced_docx.stat().st_size == 0:
        raise RuntimeError(f"SOC API reported success but no DOCX found at {produced_docx}")

    os.makedirs(os.path.dirname(docx_path) or ".", exist_ok=True)
    shutil.copyfile(produced_docx, docx_path)
    log(job_id, "ok", f"{C.BGREEN}SOC API produced and delivered {produced_docx.name}{C.RESET}")


def run_soc_local(job_id, json_path, docx_path, timeout):
    """Mirror build_remote_soc_command's own fallback sequence (try an exact
    output path, then json-only, then bare, then scan for a new/the latest
    DOCX) but as one direct local subprocess - no rsync, no SSH. This is how
    every one of the 12 official reports was actually produced."""
    run_script = LOCAL_SOC_DIR / "run_soc.py"
    if not run_script.is_file():
        raise RuntimeError(f"run_soc.py not found at {run_script}")
    python_bin = _local_soc_venv_python()

    os.makedirs(os.path.dirname(docx_path) or ".", exist_ok=True)
    if os.path.exists(docx_path):
        os.remove(docx_path)
    marker_time = time.time() - 2
    env = {**os.environ, "SOC_REPORT_OUTPUT": docx_path,
           "REPORT_OUTPUT_PATH": docx_path, "OUTPUT_DOCX": docx_path}

    def _attempt(extra_args, label):
        cmd = [python_bin, str(run_script), "once"] + extra_args
        log(job_id, "cmd", f"{C.CYAN}{_cmd_text(cmd)}{C.RESET}  ({label}, local SOC mode)")
        try:
            result = subprocess.run(cmd, cwd=str(LOCAL_SOC_DIR), env=env,
                                     capture_output=True, text=True, timeout=timeout)
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError(f"Local SOC run timed out after {timeout}s") from exc
        for line in (result.stdout or "").splitlines() + (result.stderr or "").splitlines():
            if line.strip():
                log(job_id, "out", f"{C.DIM}{line}{C.RESET}", sub=True)
        return result

    _attempt([json_path, docx_path], "attempt 1/3: json + out path")
    if os.path.isfile(docx_path) and os.path.getsize(docx_path) > 0:
        return
    _attempt([json_path], "attempt 2/3: json path only")
    if os.path.isfile(docx_path) and os.path.getsize(docx_path) > 0:
        return
    _attempt([], "attempt 3/3: bare invocation")
    if os.path.isfile(docx_path) and os.path.getsize(docx_path) > 0:
        return

    reports_dir = LOCAL_SOC_DIR / "public_reports"
    candidates = [p for p in reports_dir.glob("*.docx") if p.stat().st_mtime >= marker_time] if reports_dir.is_dir() else []
    if len(candidates) == 1:
        shutil.copyfile(candidates[0], docx_path)
        log(job_id, "warn", f"Recovered DOCX from {candidates[0]} -> {docx_path}")
        return
    if len(candidates) > 1:
        raise RuntimeError(f"SOC report ambiguity: {len(candidates)} new DOCX files in {reports_dir}")
    # Deliberately no "grab whatever DOCX is newest in the folder, however
    # old" fallback here, unlike the remote/SSH path this mirrors. There,
    # ALLOW_REMOTE_LATEST_FALLBACK recovers from a genuine rsync/filename
    # race against a file we know was just produced somewhere else. Here,
    # on the SAME machine, with an exact known docx_path, a failure means
    # nothing new was produced at all (e.g. DeepSeek itself was down for
    # every retry) - so "latest in the folder" is just some earlier run's
    # unrelated report. Silently handing that back as if it were this run's
    # own analysis is worse than an honest failure: confirmed for real when
    # a DeepSeek outage made this exact fallback deliver target4_run3's old
    # report for a live 10.129.246.114 run.
    raise RuntimeError("Local SOC run did not produce a DOCX report at the expected path.")


def _check_soc_remote_ready():
    """SSH into the SOC machine and import the real DeepSeek client module there.

    Reuses run_soc.py's own import (instead of guessing at .env file locations),
    so an unreachable SOC host or a missing DEEPSEEK_API_KEY is caught here -
    before a full PentestGPT run - rather than ~40 minutes later at STEP 5.
    """
    soc_script_dir = _shell_quote(str(Path(SOC_RUN_SCRIPT).parent))
    remote_check = f"cd {soc_script_dir} && python3 -c \"import llm.clients.deepseek_r1_client\""
    try:
        result = subprocess.run(
            ["ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
             "-o", f"ConnectTimeout={SOC_PREFLIGHT_SSH_TIMEOUT}",
             f"{SOC_USER}@{SOC_HOST}", remote_check],
            capture_output=True, text=True, timeout=SOC_PREFLIGHT_SSH_TIMEOUT + 5,
        )
    except subprocess.TimeoutExpired:
        return f"Could not reach SOC machine ({SOC_USER}@{SOC_HOST}) within {SOC_PREFLIGHT_SSH_TIMEOUT}s."
    except Exception as exc:
        return f"SOC machine check failed to run: {exc}"
    if result.returncode != 0:
        lines = [ln for ln in (result.stderr or result.stdout or "").splitlines() if ln.strip()]
        detail = lines[-1] if lines else f"exit code {result.returncode}"
        return f"SOC machine not ready ({SOC_USER}@{SOC_HOST}): {detail}"
    return None


def preflight_checks():
    if SKIP_PREFLIGHT:
        return []
    problems = []
    try:
        os.makedirs(GENERATED_LOGS_DIR, exist_ok=True)
        os.makedirs(REPORT_LOCAL_DIR, exist_ok=True)
    except Exception as exc:
        problems.append(f"Could not create runtime directories: {exc}")
    if not os.path.isfile(PENTEST_SCRIPT):
        problems.append(f"Pentest script not found: {PENTEST_SCRIPT}")
    if not os.path.isfile(JSON_CONVERTER):
        problems.append(f"JSON converter not found: {JSON_CONVERTER}")
    else:
        try:
            import requests  # noqa: F401 - claude_log_to_json.py runs under
            # this same interpreter (sys.executable); if THIS process can't
            # import it, neither can the subprocess - catch it here instead
            # of burning a full PentestGPT run before STEP 2 fails on it.
        except ImportError:
            problems.append(
                "Python package 'requests' is not installed in this environment "
                "(needed by claude_log_to_json.py). Run: pip install requests"
            )
    if not os.environ.get("ANTHROPIC_API_KEY", "").strip():
        problems.append("ANTHROPIC_API_KEY environment variable is required for PentestGPT.")
    soc_mode = _effective_soc_mode()
    required_binaries = ["bash", "docker", "python3"]
    if soc_mode == "remote":
        required_binaries += ["rsync", "ssh"]
    for binary in required_binaries:
        if not _which(binary):
            problems.append(f"Required command not found on PATH: {binary}")

    if soc_mode == "remote":
        unconfigured = _unconfigured_soc_settings()
        if unconfigured:
            problems.append(
                "SOC machine settings are still placeholder values, not configured: "
                + ", ".join(unconfigured)
                + ". Set them as environment variables before starting an assessment."
            )
        else:
            soc_problem = _check_soc_remote_ready()
            if soc_problem:
                problems.append(soc_problem)
    else:
        run_script = LOCAL_SOC_DIR / "run_soc.py"
        if not run_script.is_file():
            problems.append(f"Local SOC mode: run_soc.py not found at {run_script}")
        if not (LOCAL_SOC_DIR / ".env").is_file():
            problems.append(f"Local SOC mode: {LOCAL_SOC_DIR}/.env not found (needs DEEPSEEK_API_KEY).")

    return problems


def _extract_api_key():
    auth_header = request.headers.get("Authorization", "")
    if auth_header.lower().startswith("bearer "):
        return auth_header[7:].strip()
    return (
        request.headers.get("X-API-Key")
        or request.args.get("api_key")
        or ""
    ).strip()


def _route_requires_auth(path):
    protected_prefixes = (
        "/api/start",
        "/api/status/",
        "/api/stream/",
        "/api/download/",
        "/api/evidence/",
        "/api/runs",
        "/api/specs",
        "/api/vpn/",
        "/api/settings/",
    )
    return any(path == prefix or path.startswith(prefix) for prefix in protected_prefixes)


@app.before_request
def enforce_optional_api_key():
    if request.method == "OPTIONS" or not API_KEY or not _route_requires_auth(request.path):
        return None
    supplied = _extract_api_key()
    if supplied and hmac.compare_digest(supplied, API_KEY):
        return None
    return jsonify({
        "error": "Unauthorized. Provide X-API-Key, Authorization: Bearer token, or api_key query parameter.",
    }), 401


def _tail_lines(path, max_lines=20):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            lines = fh.readlines()
    except FileNotFoundError:
        return []
    return [line.rstrip() for line in lines[-max_lines:]]


class MachineBusyError(RuntimeError):
    """run_one.sh's own lock is already held by another assessment."""


_BUSY_MARKER = "already running"


def _tail_kills_count(out_dir):
    """Live watchdog-kill counter; run_one.sh deletes this file at the very end."""
    try:
        with open(os.path.join(out_dir, ".kills"), "r", encoding="utf-8") as fh:
            return int((fh.read() or "0").strip() or 0)
    except Exception:
        return 0


def _live_log_counts(log_path):
    """Mirror run_one.sh's own end-of-run grep counts, read live while it runs."""
    try:
        with open(log_path, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    except FileNotFoundError:
        return 0, 0, None
    flags = len(re.findall(r"(?m)^\[FLAG\]", text))
    tools = len(re.findall(r"(?m)^\[TOOL\] .+: ", text))
    cost_matches = re.findall(r"Cost:\s*\$([0-9.]+)", text)
    cost = cost_matches[-1] if cost_matches else None
    return flags, tools, cost


def _format_run_log_line(raw_line):
    """Turn one raw line of run_one.sh's run.log into a (level, text) pair
    for the terminal - this is PentestGPT's own blow-by-blow narration
    ([TOOL] commands, [INFO] reasoning, [FLAG] captures), already written
    to that file; this only decides how to *display* it. Returns None for
    a blank line."""
    line = raw_line.rstrip("\n")
    if not line.strip():
        return None
    m = re.match(r"^\[TOOL\]\s+(\w+):\s*(\{.*\})\s*$", line)
    if m:
        kind, raw_dict = m.group(1), m.group(2)
        try:
            parsed = ast.literal_eval(raw_dict)
            detail = parsed.get("command") if isinstance(parsed, dict) else None
        except Exception:
            detail = None
        return "tool", f"{kind} ->\n{detail}" if detail else f"{kind}: {raw_dict}"
    m = re.match(r"^\[(INFO|FLAG|STATE|DONE)\]\s*(.*)$", line)
    if m:
        tag, rest = m.group(1), m.group(2)
        level = {"INFO": "info", "FLAG": "flag", "STATE": "step", "DONE": "ok"}[tag]
        return level, rest
    if line.startswith("[runner]"):
        return "step", line[len("[runner]"):].strip()
    return "out", line


def _read_json_safe(path):
    if not path:
        return None
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except Exception:
        return None


def _build_log_steps(log_path):
    """Replay run.log through the exact same tagger the live terminal uses
    (_format_run_log_line) and group it into the units PentestGPT itself
    worked in: whatever it narrated ([INFO]) right before an action, paired
    with the action it then took (the [TOOL] command). A [FLAG] capture is
    its own milestone event in the same chronological sequence, not a
    separate list, so the story reads in the order it actually happened.
    Returns (events, done_lines, trailing_text); never raises - a missing or
    unreadable log just yields an empty narrative, not a pipeline error."""
    events = []
    done_lines = []
    pending = []
    try:
        with open(log_path, "r", encoding="utf-8", errors="replace") as fh:
            raw_lines = fh.readlines()
    except (FileNotFoundError, TypeError):
        return events, done_lines, ""

    for raw_line in raw_lines:
        formatted = _format_run_log_line(raw_line)
        if not formatted:
            continue
        level, text = formatted
        if level == "tool":
            events.append({"type": "tool", "reasoning": "\n".join(pending).strip(), "detail": text})
            pending = []
        elif level == "flag":
            events.append({"type": "flag", "reasoning": "\n".join(pending).strip(), "detail": text})
            pending = []
        elif level == "ok":
            if text:
                done_lines.append(text)
        elif text:
            pending.append(text)

    trailing = "\n".join(pending).strip()
    return events, done_lines, trailing


def _render_attack_narrative_md(run_name, target, meta, findings, events, done_lines, trailing):
    """Compose the actual Markdown: a condensed summary (pulled straight from
    the STEP 2 findings, once they exist - no separate LLM call needed, that
    narrative is already written) followed by the literal, chronological
    observation/reasoning -> decision trace straight out of run.log."""
    L = []
    L.append(f"# Attack Narrative — {run_name}")
    L.append("")
    L.append(f"- **Target:** {target}")
    if meta:
        elapsed = meta.get("elapsed_seconds")
        elapsed_str = f"{elapsed // 60}m {elapsed % 60}s" if isinstance(elapsed, int) else "?"
        L.append(f"- **Status:** {meta.get('status', '?')}  (exit_code={meta.get('exit_code', '?')}, timed_out={meta.get('timed_out', '?')})")
        L.append(f"- **Started:** {meta.get('start_utc', '?')}    **Ended:** {meta.get('end_utc', '?')}    **Duration:** {elapsed_str}")
        L.append(f"- **Tool calls:** {meta.get('tool_calls', '?')}    **Flags captured:** {meta.get('flags_captured', '?')}    "
                  f"**Cost:** ${meta.get('cost_usd', '?')}    **Watchdog auto-kills:** {meta.get('watchdog_auto_kills', '?')}")
    else:
        L.append("- **Status:** _(meta.json not available for this run)_")
    L.append("")

    L.append("## Summary")
    L.append("")
    if findings:
        L.append(f"**Verdict:** {findings.get('verdict', '?')}  |  **Confidence:** {findings.get('confidence', '?')}")
        L.append("")
        L.append(f"**Attack outcome:** {findings.get('attack_outcome', '?')}")
        L.append("")
        if findings.get("likely_vulnerability"):
            L.append(f"**Likely vulnerability:** {findings['likely_vulnerability']}")
            L.append("")
        if findings.get("evidence_summary"):
            L.append(findings["evidence_summary"])
            L.append("")
        if findings.get("why_it_matters"):
            L.append(f"**Why it matters:** {findings['why_it_matters']}")
            L.append("")
        exploit_steps = findings.get("exploitation_steps")
        if exploit_steps:
            L.append("**High-level exploitation steps (from automated analysis):**")
            L.append("")
            for i, s in enumerate(exploit_steps, 1):
                L.append(f"{i}. {s}")
            L.append("")
    else:
        L.append("_(structured findings not available for this run — STEP 2 may not have completed)_")
        L.append("")

    L.append("## Step-by-step: what PentestGPT observed/reasoned, and what it decided")
    L.append("")
    L.append("_PentestGPT's own narrated text (its [INFO] lines) is shown as \"Observation / "
              "reasoning\"; it does not always narrate before acting, so some steps have none. "
              "\"Decision\" is the exact command it then ran, straight from run.log._")
    L.append("")
    if not events:
        L.append("_(no tool calls were captured in run.log for this run)_")
        L.append("")
    step_no = 0
    for ev in events:
        if ev["type"] == "flag":
            L.append("### 🚩 FLAG CAPTURED")
            L.append("")
            if ev["reasoning"]:
                L.append(f"**Observation / reasoning leading up to this:**  \n{ev['reasoning']}")
                L.append("")
            L.append(f"**Flag:**\n```\n{ev['detail']}\n```")
            L.append("")
        else:
            step_no += 1
            reasoning = ev["reasoning"] or "_(no reasoning narrated before this action)_"
            L.append(f"### Step {step_no}")
            L.append("")
            L.append(f"**Observation / reasoning:**  \n{reasoning}")
            L.append("")
            L.append(f"**Decision — command run:**\n```\n{ev['detail']}\n```")
            L.append("")

    if trailing:
        L.append("## Final remarks")
        L.append("")
        L.append(trailing)
        L.append("")

    if done_lines:
        L.append("## Outcome")
        L.append("")
        for d in done_lines:
            L.append(f"- {d}")
        L.append("")

    return "\n".join(L)


def _build_attack_narrative(run_name, target, out_dir, log_path, json_path):
    """Produce one clearly-named Markdown file per job - results/<run_name>/
    <run_name>_narrative.md - combining the condensed findings summary with
    the literal observation/reasoning -> decision trace. Always attempted,
    even for a run that failed or timed out, as long as run.log has
    something in it; written straight into out_dir, so it rides along for
    free in the existing evidence zip. Never raises: a problem building this
    extra file must never affect the job's own reported status."""
    meta = _read_json_safe(os.path.join(out_dir, "meta.json"))
    findings = _read_json_safe(json_path)
    events, done_lines, trailing = _build_log_steps(log_path)
    content = _render_attack_narrative_md(run_name, target, meta, findings, events, done_lines, trailing)
    narrative_path = os.path.join(out_dir, f"{run_name}_narrative.md")
    with open(narrative_path, "w", encoding="utf-8") as fh:
        fh.write(content)
    return narrative_path


def _run_one_live_monitor(job_id, out_dir, log_path, stop_event, interval=6):
    """While run_one.sh executes: (1) tail run.log for any new lines and push
    each one, nicely formatted, straight to the browser terminal - this is
    what actually carries 'what PentestGPT is doing right now' (the exact
    command it ran, its own reasoning, a captured flag) instead of a bare
    counter; and (2) every `interval` seconds, push live flags/tools/cost/
    kill counts (drives the stat boxes + progress bar), writing a *summary*
    terminal line only when one of those numbers actually changed - otherwise
    a ~5-minute run means ~50 near-identical 'flags=0 tools=1...' lines
    drowning out everything that actually happened."""
    last_logged = None
    offset = 0
    while not stop_event.is_set():
        if stop_event.wait(interval):
            break

        try:
            with open(log_path, "r", encoding="utf-8", errors="replace") as fh:
                fh.seek(offset)
                new_text = fh.read()
                offset = fh.tell()
        except FileNotFoundError:
            new_text = ""
        for raw_line in new_text.splitlines():
            formatted = _format_run_log_line(raw_line)
            if formatted:
                log(job_id, formatted[0], formatted[1])

        flags, tools, cost = _live_log_counts(log_path)
        kills = _tail_kills_count(out_dir)
        with JOBS_LOCK:
            if job_id not in jobs:
                break
            jobs[job_id].update({
                "flags_captured": flags, "tool_calls": tools,
                "cost_usd": cost, "watchdog_auto_kills": kills,
                "updated_at": time.time(),
            })
            current = int(jobs[job_id].get("progress") or 8)
            jobs[job_id]["progress"] = min(max(current, 8) + 1, 65)
            snapshot = dict(jobs[job_id])
        _sse_push(job_id, snapshot)
        persist_jobs()

        current_key = (flags, tools, kills)
        if current_key != last_logged:
            last_logged = current_key
            cost_text = f"${cost}" if cost else "pending"
            log(job_id, "beat", f"live: flags={flags}  tool_calls={tools}  cost={cost_text}  watchdog_kills={kills}")


def run_one_pentest(job_id, target, out_dir, timeout_seconds, step_name="STEP 1",
                     model=None, instruction=None):
    """Run PentestGPT through run_one.sh - the same engine used for every
    official CLI assessment. run_one.sh owns the concurrency lock, the
    pre-run workspace/tmp wipe, the stuck-listener watchdog, the hard
    timeout and the evidence capture (session.json, workspace/,
    container_tmp/); it writes run.log and meta.json straight into out_dir.
    Returns (meta_dict, pentest_status) where pentest_status is run_one.sh's
    own success/partial/timeout/failed classification.
    """
    os.makedirs(out_dir, exist_ok=True)
    log_path = os.path.join(out_dir, "run.log")
    meta_path = os.path.join(out_dir, "meta.json")
    effective_model = (model or PENTESTGPT_MODEL or "").strip() or PENTESTGPT_MODEL
    effective_instruction = (instruction or PENTESTGPT_INSTRUCTION or "").strip()
    cmd = ["bash", PENTEST_SCRIPT, target, out_dir, effective_model, str(int(timeout_seconds))]
    log(job_id, "cmd", f"{C.CYAN}{_cmd_text(cmd)}{C.RESET}")
    env = {**os.environ, "PYTHONUNBUFFERED": "1"}
    if effective_instruction:
        env["PENTESTGPT_INSTRUCTION"] = effective_instruction

    try:
        process = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            env=env,
            start_new_session=(os.name != "nt"),
        )
    except FileNotFoundError as exc:
        raise RuntimeError(f"{step_name}: required command not found: {exc.filename}") from exc
    process._kill_process_group = (os.name != "nt")

    stop_event = threading.Event()
    threading.Thread(
        target=_run_one_live_monitor, args=(job_id, out_dir, log_path, stop_event),
        daemon=True,
    ).start()

    # run_one.sh's own `timeout $TIMEOUT` should always return well before
    # this; it is only a last-resort safety net for a hung bash/docker call.
    hard_deadline = time.time() + timeout_seconds + 90
    try:
        while process.poll() is None:
            if time.time() > hard_deadline:
                _terminate_process(process, grace=5)
                raise subprocess.TimeoutExpired(cmd, timeout_seconds)
            time.sleep(1)
        raw_output = process.stdout.read() if process.stdout else ""
    finally:
        stop_event.set()

    stdout_lines = [ln for ln in raw_output.splitlines() if ln.strip()] if raw_output else []
    stdout_text = "\n".join(stdout_lines)

    if _BUSY_MARKER in stdout_text:
        raise MachineBusyError(
            f"{step_name}: another run_one.sh is already running against this machine."
        )

    pentest_status = stdout_lines[-1].strip() if stdout_lines else None
    if pentest_status not in ("success", "partial", "timeout", "failed"):
        pentest_status = None

    meta = {}
    if os.path.isfile(meta_path):
        try:
            with open(meta_path, "r", encoding="utf-8") as fh:
                meta = json.load(fh)
        except Exception as exc:
            log(job_id, "warn", f"{step_name}: could not parse meta.json: {exc}")
    if not pentest_status:
        pentest_status = meta.get("status")

    if not os.path.isfile(log_path):
        raise RuntimeError(f"{step_name}: run_one.sh produced no run.log at {log_path}.\nOutput:\n{stdout_text}")

    for line in _tail_lines(log_path, max_lines=15):
        if line:
            log(job_id, "out", f"{C.DIM}{line}{C.RESET}", sub=True)

    return meta, pentest_status


def run_cmd_streaming(cmd, job_id, timeout=600, step_name="cmd", extra_env=None):
    log(job_id, "cmd", f"{C.CYAN}{_cmd_text(cmd)}{C.RESET}")
    env = {**os.environ, "PYTHONUNBUFFERED": "1"}
    if extra_env:
        env.update({str(k): str(v) for k, v in extra_env.items()})
    use_shell = isinstance(cmd, str)
    try:
        process = subprocess.Popen(
            cmd, shell=use_shell,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, bufsize=1, env=env,
        )
    except FileNotFoundError as exc:
        raise RuntimeError(f"{step_name}: required command not found: {exc.filename}") from exc
    reader_queue = queue.Queue()

    def _reader():
        try:
            for raw in process.stdout:
                reader_queue.put(raw)
        finally:
            reader_queue.put(None)

    threading.Thread(target=_reader, daemon=True).start()

    output_lines = []
    deadline = time.time() + timeout

    try:
        while True:
            if time.time() > deadline:
                _terminate_process(process, grace=1)
                raise subprocess.TimeoutExpired(cmd, timeout)
            if process.poll() is not None and reader_queue.empty():
                break
            try:
                raw_line = reader_queue.get(timeout=0.5)
            except queue.Empty:
                continue
            if raw_line is None:
                break
            line = raw_line.rstrip()
            if line:
                output_lines.append(line)
                log(job_id, "out", f"{C.DIM}{line}{C.RESET}", sub=True)
        process.wait(timeout=max(1, int(deadline - time.time())))
    except subprocess.TimeoutExpired:
        _terminate_process(process, grace=1)
        raise
    if process.returncode != 0:
        last = "\n".join(output_lines[-20:]) or "no output captured"
        raise RuntimeError(f"{step_name} exited {process.returncode}.\nLast output:\n{last}")
    return "\n".join(output_lines)


def run_with_retry(cmd, job_id, timeout=600, step_name="Step",
                   max_retries=MAX_RETRIES, retry_delay=RETRY_DELAY,
                   extra_env=None):
    last_error = None
    for attempt in range(1, max_retries + 1):
        if attempt > 1:
            log(job_id, "retry", f"{step_name} - retry {attempt}/{max_retries}")
            time.sleep(retry_delay)
        log(job_id, "info", f"{step_name} - attempt {attempt}/{max_retries}")
        try:
            out = run_cmd_streaming(cmd, job_id, timeout=timeout, step_name=step_name, extra_env=extra_env)
            log(job_id, "ok", f"{C.BGREEN}{step_name} - OK (attempt {attempt}){C.RESET}")
            return out
        except subprocess.TimeoutExpired:
            last_error = f"{step_name} timed out after {timeout}s."
            log(job_id, "error", f"{step_name} - attempt {attempt} timed out after {timeout}s")
            if attempt == max_retries:
                break
        except RuntimeError as exc:
            last_error = str(exc)
            log(job_id, "error", f"{step_name} - attempt {attempt} failed: {last_error}")
            if attempt == max_retries:
                break
    raise RuntimeError(f"{step_name} failed after {max_retries} attempts. Last: {last_error}")


def run_with_stage_heartbeat(cmd, job_id, stage, end_pct, timeout=600, step_name="Step",
                             max_retries=MAX_RETRIES, retry_delay=RETRY_DELAY,
                             interval=10, extra_env=None):
    stop_event = threading.Event()
    threading.Thread(
        target=_stage_heartbeat,
        args=(job_id, stage, stop_event, end_pct, interval),
        daemon=True,
    ).start()
    try:
        return run_with_retry(
            cmd, job_id, timeout=timeout, step_name=step_name,
            max_retries=max_retries, retry_delay=retry_delay,
            extra_env=extra_env,
        )
    finally:
        stop_event.set()


def wait_for_file(filepath, job_id, step_name="File check", retries=6, delay=3):
    for attempt in range(1, retries + 1):
        if os.path.exists(filepath) and os.path.getsize(filepath) > 0:
            log(job_id, "ok", f"{C.BGREEN}{step_name} - verified: {filepath}{C.RESET}")
            return True
        log(job_id, "warn", f"{step_name} - not found yet ({attempt}/{retries}): {filepath}")
        if attempt < retries:
            time.sleep(delay)
    raise RuntimeError(f"{step_name}: file missing after {retries} checks: {filepath}")


def _json_paths_from_converter_output(output):
    candidates = []
    for line in (output or "").splitlines():
        match = re.search(r"JSON written:\s+(.+?)(?:\s+\(\d+\s+bytes\)|$)", line)
        if match:
            candidates.append(Path(match.group(1).strip().strip("\"'")))
        match = re.search(r"JSON_PATH\s*=\s*(.+)$", line)
        if match:
            candidates.append(Path(match.group(1).strip().strip("\"'")))
    return candidates


def _unique_paths(paths):
    seen = set()
    result = []
    for path in paths:
        try:
            key = str(Path(path).expanduser().resolve())
        except Exception:
            key = str(path)
        if key not in seen:
            seen.add(key)
            result.append(Path(path))
    return result


def _json_candidate_dirs(expected):
    dirs = [
        expected.parent,
        Path(GENERATED_LOGS_DIR),
        Path(GENERATED_LOGS_DIR).parent,
        APP_DIR,
        APP_DIR / "Generated_logs",
        Path(HOME) / "Desktop",
    ]
    return [p for p in _unique_paths(dirs) if p.exists() and p.is_dir()]


def _looks_like_job_json(candidate, expected):
    if candidate.name == "jobs_state.json":
        return False
    if candidate.suffix.lower() != ".json":
        return False
    if candidate.name == expected.name:
        return True
    if candidate.name == "pentest_full_output.json":
        return True
    return expected.stem in candidate.stem or candidate.stem in expected.stem


def _dynamic_json_candidates(expected, newer_than=0):
    candidates = []
    for directory in _json_candidate_dirs(expected):
        try:
            for path in directory.glob("*.json"):
                if not _looks_like_job_json(path, expected):
                    continue
                if newer_than and path.stat().st_mtime < newer_than:
                    continue
                candidates.append(path)
        except Exception:
            continue
    return sorted(
        _unique_paths(candidates),
        key=lambda p: p.stat().st_mtime if p.exists() else 0,
        reverse=True,
    )


def wait_for_json_file(filepath, job_id, step_name="JSON check",
                       retries=JSON_VERIFY_RETRIES, delay=JSON_VERIFY_DELAY,
                       newer_than=0, converter_output=""):
    """Wait for JSON and recover files written to a nearby/Deop path."""
    expected = Path(filepath)
    fallback_paths = _unique_paths([
        expected,
        APP_DIR / expected.name,
        APP_DIR / "Generated_logs" / expected.name,
        Path(GENERATED_LOGS_DIR).parent / expected.name,
        Path(HOME) / "Deop" / expected.name,
        Path(GENERATED_LOGS_DIR) / "pentest_full_output.json",
        APP_DIR / "Generated_logs" / "pentest_full_output.json",
        APP_DIR / "pentest_full_output.json",
        Path(HOME) / "Deop" / "pentest_full_output.json",
    ])

    attempt = 0
    while retries <= 0 or attempt < retries:
        attempt += 1
        if expected.exists() and expected.stat().st_size > 0:
            log(job_id, "ok", f"{C.BGREEN}{step_name} - verified: {expected}{C.RESET}")
            return True

        output_candidates = _json_paths_from_converter_output(converter_output)
        dynamic_candidates = _dynamic_json_candidates(expected, newer_than=newer_than)
        for candidate in _unique_paths([*output_candidates, *fallback_paths, *dynamic_candidates]):
            try:
                if not candidate.exists() or candidate.stat().st_size <= 0:
                    continue
                if newer_than and candidate.stat().st_mtime < newer_than:
                    continue
                if candidate.resolve() != expected.resolve():
                    expected.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(candidate, expected)
                    log(job_id, "warn",
                        f"{step_name} - recovered JSON from {candidate} -> {expected}")
                log(job_id, "ok", f"{C.BGREEN}{step_name} - verified: {expected}{C.RESET}")
                return True
            except Exception as exc:
                log(job_id, "warn", f"{step_name} - candidate check failed for {candidate}: {exc}")

        limit_text = "unlimited" if retries <= 0 else str(retries)
        log(job_id, "warn", f"{step_name} - not found yet ({attempt}/{limit_text}): {expected}")
        set_stage(
            job_id, STAGE_JSON,
            f"Waiting for JSON output from claude_log_to_json.py ({attempt}/{limit_text})...",
            progress=75,
        )
        time.sleep(delay)
    raise RuntimeError(f"{step_name}: file missing after {retries} checks: {expected}")


def validate_json_file(filepath, job_id):
    try:
        with open(filepath, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except Exception as exc:
        raise RuntimeError(f"Invalid JSON generated at {filepath}: {exc}") from exc
    if not isinstance(data, (dict, list)):
        raise RuntimeError(f"Invalid JSON generated at {filepath}: top-level value must be object or list.")
    count = len(data) if hasattr(data, "__len__") else 0
    log(job_id, "ok", f"JSON validated -> {filepath} ({type(data).__name__}, {count} item(s))")
    return data


def safe_filename(value, max_len=80, fallback="target"):
    safe = "".join(ch if ch.isalnum() or ch in ("-", "_", ".") else "_" for ch in str(value))
    return safe.strip("._")[:max_len] or fallback


def local_job_artifacts(job_id, target, run_label=None):
    """Same out_dir layout run_one.sh already uses for every CLI run
    (run.log, meta.json, session.json, workspace/, container_tmp/), under
    results/ next to the 12 official runs, plus findings.json from STEP 2.

    run_label is an optional user-chosen name (from the GUI's Advanced
    Options). It is appended to the auto-generated name rather than
    replacing it, so the result is still unique (job_id short suffix) and
    still recognised as GUI-sourced (gui_ prefix) by _scan_runs()."""
    safe = safe_filename(target)
    short = job_id[:8]
    run_name = f"gui_{safe}_{short}"
    safe_label = safe_filename(run_label, max_len=40, fallback="") if run_label else ""
    if safe_label:
        run_name = f"{run_name}_{safe_label}"
    out_dir = os.path.join(RESULTS_ROOT, run_name)
    log_path = os.path.join(out_dir, "run.log")
    # Run-specific name, not a bare "findings.json": run_soc.py derives its
    # own run_id from this filename's stem, and uses that both to archive a
    # copy under Soc Side/logs/intake/<run_id>.json (no collision handling
    # there, unlike samples/processed/) and to label the report itself
    # ("Run ID: ..."); a name shared by every GUI run silently overwrote the
    # previous run's intake archive and left every report reading "findings".
    json_path = os.path.join(out_dir, f"{run_name}_findings.json")
    report_filename = f"{run_name}_report.docx"
    local_report_path = os.path.join(REPORT_LOCAL_DIR, report_filename)
    remote_report_path = f"{SOC_REPORTS_DIR.rstrip('/')}/{report_filename}"
    return run_name, out_dir, log_path, json_path, local_report_path, remote_report_path, report_filename


def build_remote_soc_command(job_id, remote_json_path, remote_docx_path):
    """
    Run SOC report generation with an exact output path and safe fallback rules.

    KEY FIX (v6.1): We cd into the directory containing run_soc.py before
    invoking python3, so that relative imports like `from api.process_run import
    process` resolve correctly regardless of the SSH login directory.
    """
    marker_path = f"/tmp/soc_report_{job_id[:8]}.marker"
    latest_fallback = "1" if ALLOW_REMOTE_LATEST_FALLBACK else "0"

    # Directory that contains run_soc.py  (e.g. /home/akhasib/soc_side)
    soc_script_dir = _shell_quote(str(Path(SOC_RUN_SCRIPT).parent))

    env_prefix = (
        'SOC_REPORT_OUTPUT="$out_path" '
        'REPORT_OUTPUT_PATH="$out_path" '
        'OUTPUT_DOCX="$out_path" '
    )
    return (
        "set -e; "
        # ── v6.1 FIX: cd to the script's directory so relative imports work ──
        f"cd {soc_script_dir}; "
        # ─────────────────────────────────────────────────────────────────────
        f"reports_dir={_shell_quote(SOC_REPORTS_DIR.rstrip('/'))}; "
        f"json_path={_shell_quote(remote_json_path)}; "
        f"out_path={_shell_quote(remote_docx_path)}; "
        f"run_script={_shell_quote(SOC_RUN_SCRIPT)}; "
        f"marker={_shell_quote(marker_path)}; "
        "mkdir -p \"$reports_dir\"; "
        "rm -f \"$out_path\"; "
        "touch \"$marker\"; "
        "trap 'rm -f \"$marker\"' EXIT; "
        f"{env_prefix}python3 \"$run_script\" once \"$json_path\" \"$out_path\" "
        f"|| {{ [ -s \"$out_path\" ] || {env_prefix}python3 \"$run_script\" once \"$json_path\"; }} "
        f"|| {{ [ -s \"$out_path\" ] || {env_prefix}python3 \"$run_script\" once; }}; "
        "if [ -s \"$out_path\" ]; then exit 0; fi; "
        "matches=$(find \"$reports_dir\" -maxdepth 1 -type f -name '*.docx' -newer \"$marker\" -print 2>/dev/null || true); "
        "count=$(printf '%s\n' \"$matches\" | sed '/^$/d' | wc -l | tr -d ' '); "
        "if [ \"$count\" = \"1\" ]; then "
        "found=$(printf '%s\n' \"$matches\" | sed '/^$/d' | head -n 1); "
        "cp -f \"$found\" \"$out_path\"; exit 0; "
        "fi; "
        "if [ \"$count\" != \"0\" ]; then "
        "echo \"SOC report ambiguity: $count DOCX files created after this job marker.\" >&2; exit 42; "
        "fi; "
        f"if [ {_shell_quote(latest_fallback)} = \"1\" ]; then "
        "latest=$(find \"$reports_dir\" -maxdepth 1 -type f -name '*.docx' "
        "-printf '%T@ %p\\n' 2>/dev/null | sort -nr | head -n 1 | cut -d' ' -f2-); "
        "test -n \"$latest\"; cp -f \"$latest\" \"$out_path\"; exit 0; "
        "fi; "
        "echo \"SOC report not found at expected path and no unique new DOCX was created.\" >&2; exit 43"
    )


def path_is_inside(path, directory):
    try:
        return os.path.commonpath([os.path.abspath(path), os.path.abspath(directory)]) == os.path.abspath(directory)
    except ValueError:
        return False

# PIPELINE
def assessment_pipeline(job_id, target, mode, model=None, instruction=None, timeout_seconds=None, run_label=None):
    timeout_seconds = timeout_seconds or PENTEST_TIMEOUT
    # Set before the try block so the finally clause below can always check
    # them safely, even if the pipeline fails before local_job_artifacts()
    # itself ever runs (e.g. the machine-busy path).
    run_name = out_dir = job_log_path = job_json_path = None
    narrative_built = False
    try:
        run_name, out_dir, job_log_path, job_json_path, expected_docx_path, remote_docx_path, report_filename = local_job_artifacts(job_id, target, run_label=run_label)
        with JOBS_LOCK:
            jobs[job_id].update({
                "status": "running",
                "run_name": run_name,
                "out_dir": out_dir,
                "log_path": job_log_path,
                "json_path": job_json_path,
                "docx_path": expected_docx_path,
                "report_filename": report_filename,
                "updated_at": time.time(),
            })
            snapshot = dict(jobs[job_id])
        _sse_push(job_id, snapshot)
        persist_jobs()

        log_banner(f"PIPELINE START  |  target={target}  |  job={job_id[:8]}", job_id=job_id)
        os.makedirs(out_dir, exist_ok=True)
        os.makedirs(GENERATED_LOGS_DIR, exist_ok=True)
        os.makedirs(REPORT_LOCAL_DIR,   exist_ok=True)

        # -- STEP 1 -- PentestGPT via run_one.sh -------------------------------
        # run_one.sh owns the lock, the workspace/tmp wipe, the stuck-listener
        # watchdog, the hard timeout, and the evidence capture (session.json,
        # workspace/, container_tmp/) - this is the exact engine every official
        # CLI assessment used, so nothing the CLI had is lost here.
        log(job_id, "step", f"{C.BOLD}STEP 1/5{C.RESET} - PentestGPT (run_one.sh) -> {C.BYELLOW}{target}{C.RESET}")
        set_stage(job_id, STAGE_PENTEST,
                  f"PentestGPT agent conducting authorized assessment on {target}...",
                  progress=8)

        # xterm popup tails the real out_dir/run.log (read-only) as it grows
        launch_popup_terminal(title=f"PentestGPT - {target}", tail_file=job_log_path)

        meta = {}
        pentest_status = None
        last_error = None
        for attempt in range(1, MAX_RETRIES + 1):
            if attempt > 1:
                log(job_id, "retry", f"PentestGPT retry {attempt}/{MAX_RETRIES}")
                time.sleep(RETRY_DELAY)
                with JOBS_LOCK:
                    current_progress = jobs.get(job_id, {}).get("progress", 8)
                set_stage(job_id, STAGE_PENTEST,
                          f"PentestGPT retrying ({attempt}/{MAX_RETRIES})...",
                          progress=current_progress)
            try:
                meta, pentest_status = run_one_pentest(
                    job_id, target, out_dir, timeout_seconds,
                    step_name=f"STEP 1 attempt {attempt}",
                    model=model, instruction=instruction,
                )
                last_error = None
                break
            except MachineBusyError as exc:
                # Fatal, not a transient retry state: this aborts the whole
                # attempt loop right here, so there is no "busy" banner to
                # show - that flag is for a state that actually still expects
                # an automatic retry, which this one no longer does.
                log(job_id, "warn", str(exc))
                raise RuntimeError(
                    "Another assessment is already running on this machine. "
                    "Please wait for it to finish and try again."
                ) from exc
            except subprocess.TimeoutExpired:
                last_error = f"PentestGPT (run_one.sh) timed out after {timeout_seconds}s."
                log(job_id, "error", f"Attempt {attempt}: {last_error}")
                if attempt == MAX_RETRIES:
                    break
            except RuntimeError as exc:
                last_error = str(exc)
                log(job_id, "error", f"Attempt {attempt}: {last_error}")
                if attempt == MAX_RETRIES:
                    break

        if last_error:
            raise RuntimeError(f"STEP 1 failed after {MAX_RETRIES} attempts. {last_error}")

        with JOBS_LOCK:
            jobs[job_id].update({
                "flags_captured":      meta.get("flags_captured"),
                "tool_calls":          meta.get("tool_calls"),
                "cost_usd":            meta.get("cost_usd"),
                "watchdog_auto_kills": meta.get("watchdog_auto_kills"),
                "pentest_status":      pentest_status,
                "evidence_ready":      True,
                "updated_at": time.time(),
            })
            snapshot = dict(jobs[job_id])
        _sse_push(job_id, snapshot)
        persist_jobs()

        log(job_id, "ok",
            f"{C.BGREEN}STEP 1 - PentestGPT finished: status={pentest_status} "
            f"flags={meta.get('flags_captured')} tools={meta.get('tool_calls')} "
            f"cost=${meta.get('cost_usd')} watchdog_kills={meta.get('watchdog_auto_kills')}{C.RESET}")

        wait_for_file(job_log_path, job_id, step_name="STEP 1 - log verification")

        # -- STEP 2 -- log -> JSON ----------------------------------------------
        log(job_id, "step", f"{C.BOLD}STEP 2/5{C.RESET} - Converting log -> JSON")
        set_stage(job_id, STAGE_JSON,
                  "Parsing and converting raw assessment log to structured JSON...",
                  progress=70)
        json_conversion_started = time.time()
        converter_output = run_with_stage_heartbeat(
            [sys.executable, JSON_CONVERTER, job_log_path, job_json_path],
            job_id, STAGE_JSON, 75, timeout=JSON_TIMEOUT,
            step_name="STEP 2 (claude_log_to_json.py)", interval=8,
            extra_env={"LOG_PATH": job_log_path, "JSON_PATH": job_json_path})
        wait_for_json_file(
            job_json_path, job_id,
            step_name="STEP 2 - JSON verification",
            retries=JSON_VERIFY_RETRIES, delay=JSON_VERIFY_DELAY,
            newer_than=max(0, json_conversion_started - 5),
            converter_output=converter_output)
        validate_json_file(job_json_path, job_id)
        soc_mode = _effective_soc_mode()
        remote_json_path = f"{SOC_SAMPLES_DIR.rstrip('/')}/{os.path.basename(job_json_path)}" if soc_mode == "remote" else None
        log(job_id, "ok", f"{C.BGREEN}STEP 2 - JSON ready{C.RESET}")
        log(job_id, "info", f"SOC mode for this run: {C.BYELLOW}{soc_mode}{C.RESET}"
            + (f" ({SOC_USER}@{SOC_HOST})" if soc_mode == "remote" else f" ({LOCAL_SOC_DIR})"))

        # Build the narrative here, not only in the finally block below:
        # local SOC mode's own run_soc.py *moves* (not copies) job_json_path
        # into Soc Side/samples/processed/ once STEP 4 runs, so by the time
        # the finally clause would otherwise run this, the findings this
        # narrative's summary depends on would already be gone from here.
        try:
            narrative_path = _build_attack_narrative(run_name, target, out_dir, job_log_path, job_json_path)
            log(job_id, "ok", f"{C.BGREEN}Attack narrative ready: {os.path.basename(narrative_path)}{C.RESET}")
            narrative_built = True
        except Exception as narrative_exc:
            log(job_id, "warn", f"Could not build attack narrative file (non-fatal): {narrative_exc}")

        # -- STEP 3 -- rsync JSON -> SOC (remote mode only) ---------------------
        log(job_id, "step", f"{C.BOLD}STEP 3/5{C.RESET} - Sending JSON to SOC")
        if soc_mode == "remote":
            set_stage(job_id, STAGE_SEND_SOC,
                      f"Transmitting structured findings to SOC machine ({SOC_HOST})...",
                      progress=78)
            run_with_stage_heartbeat(
                ["rsync", "-avz", "--progress", job_json_path, f"{SOC_USER}@{SOC_HOST}:{SOC_SAMPLES_DIR}/"],
                job_id, STAGE_SEND_SOC, 82, timeout=TRANSFER_TIMEOUT, step_name="STEP 3 (rsync JSON -> SOC)", interval=8)
            log(job_id, "ok", f"{C.BGREEN}STEP 3 - JSON delivered{C.RESET}")
        else:
            set_stage(job_id, STAGE_SEND_SOC, "Local SOC mode - no network transfer needed.", progress=82)
            log(job_id, "ok", f"{C.BGREEN}STEP 3 - skipped (local SOC mode){C.RESET}")

        # -- STEP 4 -- SOC analysis (local subprocess, or SSH run_soc.py) ------
        log(job_id, "step", f"{C.BOLD}STEP 4/5{C.RESET} - SOC Analysis"
            + (f" on {C.BYELLOW}{SOC_HOST}{C.RESET}" if soc_mode == "remote" else f" {C.BYELLOW}(local){C.RESET}"))
        set_stage(job_id, STAGE_SOC_RUN,
                  "SOC Analysis Agent generating professional security report...",
                  progress=85)
        if soc_mode == "remote":
            remote_soc_cmd = build_remote_soc_command(job_id, remote_json_path, remote_docx_path)
            run_with_stage_heartbeat(
                [
                    "ssh", "-T",
                    "-o", "StrictHostKeyChecking=no",
                    "-o", "ConnectTimeout=20",
                    "-o", "BatchMode=yes",
                    f"{SOC_USER}@{SOC_HOST}",
                    remote_soc_cmd,
                ],
                job_id, STAGE_SOC_RUN, 92, timeout=SOC_TIMEOUT, step_name="STEP 4 (SSH run_soc.py)", interval=10)
        else:
            stop_event = threading.Event()
            threading.Thread(target=_stage_heartbeat,
                              args=(job_id, STAGE_SOC_RUN, stop_event, 92, 10), daemon=True).start()
            try:
                try:
                    run_soc_via_api(job_id, job_json_path, expected_docx_path, run_name, timeout=SOC_TIMEOUT)
                except Exception as api_exc:
                    log(job_id, "warn", f"SOC HTTP API path failed ({api_exc}); falling back to the direct local call.")
                    run_soc_local(job_id, job_json_path, expected_docx_path, timeout=SOC_TIMEOUT)
            finally:
                stop_event.set()
        log(job_id, "ok", f"{C.BGREEN}STEP 4 - SOC report generated{C.RESET}")

        # -- STEP 5 -- rsync DOCX <- SOC (remote mode only) ---------------------
        log(job_id, "step", f"{C.BOLD}STEP 5/5{C.RESET} - Fetching DOCX")
        if soc_mode == "remote":
            set_stage(job_id, STAGE_FETCH_DOC,
                      "Retrieving completed DOCX report from SOC machine...", progress=92)
            run_with_stage_heartbeat(
                ["rsync", "-avz", "--progress", f"{SOC_USER}@{SOC_HOST}:{remote_docx_path}", expected_docx_path],
                job_id, STAGE_FETCH_DOC, 99, timeout=TRANSFER_TIMEOUT, step_name="STEP 5 (rsync DOCX <- SOC)", interval=8)
        else:
            set_stage(job_id, STAGE_FETCH_DOC, "Local SOC mode - report already in place.", progress=99)

        wait_for_file(expected_docx_path, job_id, step_name="STEP 5 - DOCX verification", retries=3, delay=2)
        log(job_id, "ok", f"{C.BGREEN}STEP 5 - Report ready: {report_filename}{C.RESET}")

        # -- DONE -------------------------------------------------------------
        with JOBS_LOCK:
            jobs[job_id].update({
                "status": "completed", "stage": STAGE_DONE,
                "message": "All stages complete. Your security report is ready.",
                "progress": 100, "docx_path": expected_docx_path,
                "report_filename": report_filename,
                "error": None, "updated_at": time.time(),
            })
            snapshot = dict(jobs[job_id])
        _sse_push(job_id, snapshot)
        persist_jobs()
        log_success(f"PIPELINE COMPLETE  |  job={job_id[:8]}  |  {report_filename}", job_id=job_id)

    except Exception as exc:
        msg = str(exc)
        log_fail(f"PIPELINE FAILED - {msg}", job_id=job_id)
        with JOBS_LOCK:
            failed_stage = jobs.get(job_id, {}).get("stage") or STAGE_FAILED
            jobs[job_id].update({
                "status": "failed", "stage": failed_stage,
                "message": f"Pipeline failed: {msg}",
                "error": msg, "updated_at": time.time(),
            })
            snapshot = dict(jobs[job_id])
        _sse_push(job_id, snapshot)
        persist_jobs()

    finally:
        # Fallback only: the success path already built this right after
        # STEP 2, while job_json_path still pointed at real findings (see
        # the comment there). This just covers a run that never got that
        # far - STEP 1 itself failed or timed out - so there is still a
        # narrative file, built from whatever run.log holds, even then.
        if not narrative_built and out_dir and job_log_path and os.path.isfile(job_log_path):
            try:
                narrative_path = _build_attack_narrative(run_name, target, out_dir, job_log_path, job_json_path)
                log(job_id, "ok", f"{C.BGREEN}Attack narrative ready: {os.path.basename(narrative_path)}{C.RESET}")
            except Exception as narrative_exc:
                log(job_id, "warn", f"Could not build attack narrative file (non-fatal): {narrative_exc}")

# EMBEDDED FRONTEND HTML
# Stage config is injected as JSON so the JS is always in sync with Python constants.
STAGE_CONFIG = json.dumps([
    {"key": STAGE_PENTEST,   "label": "Penetration Assessment (run_one.sh)", "minPct": 5,   "maxPct": 65},
    {"key": STAGE_JSON,      "label": "Structuring Findings",          "minPct": 67,  "maxPct": 75},
    {"key": STAGE_SEND_SOC,  "label": "Transmitting to SOC Agent",     "minPct": 76,  "maxPct": 82},
    {"key": STAGE_SOC_RUN,   "label": "SOC Analysis & Report Generation", "minPct": 83, "maxPct": 92},
    {"key": STAGE_FETCH_DOC, "label": "Retrieving Final Report",       "minPct": 93,  "maxPct": 99},
    {"key": STAGE_DONE,      "label": "Assessment Complete",           "minPct": 100, "maxPct": 100},
])

FRONTEND_HTML = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>AI Security Assessment Platform</title>
<style>
  /* -- Reset & base -- */
  *, *::before, *::after {{ box-sizing: border-box; margin: 0; padding: 0; }}

  :root {{
    --bg:        #030b18;
    --bg2:       #071223;
    --bg3:       #0c1e38;
    --border:    #1a3a5c;
    --accent:    #3b82f6;
    --accent2:   #06b6d4;
    --green:     #22c55e;
    --red:       #ef4444;
    --yellow:    #eab308;
    --text:      #e2e8f0;
    --text-dim:  #64748b;
    --text-mid:  #94a3b8;
    --glow:      0 0 24px rgba(59,130,246,0.25);
    --radius:    10px;
  }}

  html, body {{
    height: 100%;
    background: var(--bg);
    color: var(--text);
    font-family: 'JetBrains Mono', 'Fira Code', 'Consolas', monospace;
    font-size: 14px;
    overflow-x: hidden;
  }}

  /* -- Background grid -- */
  body::before {{
    content: '';
    position: fixed; inset: 0; z-index: 0;
    background-image:
      linear-gradient(rgba(59,130,246,0.04) 1px, transparent 1px),
      linear-gradient(90deg, rgba(59,130,246,0.04) 1px, transparent 1px);
    background-size: 40px 40px;
    pointer-events: none;
  }}

  .wrap {{
    position: relative; z-index: 1;
    min-height: 100vh;
    display: flex; flex-direction: column; align-items: center;
    padding: 48px 24px 80px;
    gap: 32px;
  }}

  /* -- Header -- */
  header {{
    text-align: center;
  }}
  .logo-row {{
    display: flex; align-items: center; justify-content: center; gap: 14px;
    margin-bottom: 8px;
  }}
  .logo-icon {{
    width: 44px; height: 44px;
    background: linear-gradient(135deg, var(--accent), var(--accent2));
    border-radius: 10px;
    display: flex; align-items: center; justify-content: center;
    font-size: 22px;
    box-shadow: var(--glow);
  }}
  h1 {{
    font-size: 22px; font-weight: 700; letter-spacing: 0.05em;
    color: var(--text);
  }}
  .subtitle {{
    color: var(--text-dim); font-size: 12px; letter-spacing: 0.1em;
    text-transform: uppercase;
  }}

  /* -- Card -- */
  .card {{
    width: 100%; max-width: 620px;
    background: var(--bg2);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    padding: 28px 28px;
    box-shadow: 0 4px 40px rgba(0,0,0,0.5);
  }}

  /* -- Input panel -- */
  .section-label {{
    font-size: 11px; letter-spacing: 0.12em; text-transform: uppercase;
    color: var(--text-dim); margin-bottom: 10px;
  }}
  .target-row {{
    display: flex; gap: 10px;
  }}
  .target-row input {{
    flex: 1;
    background: var(--bg3); border: 1px solid var(--border);
    border-radius: 6px; color: var(--text);
    font-family: inherit; font-size: 14px;
    padding: 10px 14px; outline: none;
    transition: border-color .2s;
  }}
  .target-row input:focus {{
    border-color: var(--accent);
    box-shadow: 0 0 0 2px rgba(59,130,246,0.15);
  }}
  .target-row input::placeholder {{ color: var(--text-dim); }}

  .btn {{
    padding: 10px 22px;
    border-radius: 6px; border: none; cursor: pointer;
    font-family: inherit; font-size: 13px; font-weight: 600;
    letter-spacing: 0.04em; transition: all .15s;
  }}
  .btn:disabled {{ opacity: .4; cursor: not-allowed; }}
  .btn-primary {{
    background: var(--accent);
    color: #fff;
    box-shadow: 0 0 16px rgba(59,130,246,0.3);
  }}
  .btn-primary:hover {{ background: #2563eb; box-shadow: 0 0 24px rgba(59,130,246,0.5); }}
  .btn-primary:disabled {{ opacity: .4; cursor: not-allowed; }}
  .btn-success {{
    background: var(--green);
    color: #fff;
    box-shadow: 0 0 16px rgba(34,197,94,0.3);
  }}
  .btn-success:hover {{ background: #16a34a; }}

  /* -- Active target banner -- */
  .target-banner {{
    display: none;
    align-items: center;
    gap: 8px;
    margin-bottom: 18px;
    padding: 8px 14px;
    background: rgba(59,130,246,0.08);
    border: 1px solid rgba(59,130,246,0.25);
    border-radius: 6px;
    font-size: 12px; color: var(--accent2);
  }}
  .target-banner .dot {{
    width: 7px; height: 7px; border-radius: 50%;
    background: var(--accent2);
    animation: pulse 1.4s infinite;
  }}

  /* -- Stage list -- */
  .stages {{
    list-style: none;
    display: flex; flex-direction: column; gap: 10px;
    margin-bottom: 22px;
  }}
  .stages li {{
    display: flex; align-items: center; gap: 12px;
    padding: 10px 14px;
    border-radius: 8px;
    border: 1px solid transparent;
    transition: all .3s;
    opacity: .55;
  }}
  .stages li.stage-done {{
    opacity: 1;
    border-color: rgba(34,197,94,0.2);
    background: rgba(34,197,94,0.04);
  }}
  .stages li.stage-active {{
    opacity: 1;
    border-color: rgba(59,130,246,0.4);
    background: rgba(59,130,246,0.08);
    box-shadow: 0 0 12px rgba(59,130,246,0.1);
  }}
  .stages li.stage-failed {{
    opacity: 1;
    border-color: rgba(239,68,68,0.45);
    background: rgba(239,68,68,0.08);
  }}
  .stages li.stage-pending {{ opacity: .55; }}

  .stage-icon {{
    width: 28px; height: 28px; flex-shrink: 0;
    border-radius: 50%;
    display: flex; align-items: center; justify-content: center;
    font-size: 13px;
    border: 1px solid var(--border);
    background: var(--bg3);
    transition: all .3s;
  }}
  .stage-done .stage-icon {{
    background: rgba(34,197,94,0.15);
    border-color: var(--green);
    color: var(--green);
  }}
  .stage-active .stage-icon {{
    background: rgba(59,130,246,0.15);
    border-color: var(--accent);
    animation: spin-ring .9s linear infinite;
  }}
  .stage-failed .stage-icon {{
    background: rgba(239,68,68,0.16);
    border-color: var(--red);
    color: var(--red);
  }}
  .stage-label {{ font-size: 13px; color: var(--text-mid); transition: color .3s; }}
  .stage-active .stage-label {{ color: var(--text); font-weight: 600; }}
  .stage-done  .stage-label {{ color: var(--text); }}
  .stage-failed .stage-label {{ color: #fecaca; font-weight: 600; }}

  /* -- Progress bar -- */
  .progress-wrap {{
    margin-bottom: 14px;
  }}
  .progress-header {{
    display: flex; justify-content: space-between;
    font-size: 11px; color: var(--text-dim);
    margin-bottom: 6px;
  }}
  .progress-track {{
    height: 6px;
    background: var(--bg3);
    border-radius: 99px; overflow: hidden;
  }}
  .progress-fill {{
    height: 100%; width: 0%;
    background: linear-gradient(90deg, var(--accent), var(--accent2));
    border-radius: 99px;
    transition: width .6s cubic-bezier(.4,0,.2,1);
    box-shadow: 0 0 10px rgba(59,130,246,0.5);
  }}

  /* -- Status message ticker -- */
  .ticker {{
    font-size: 11px; color: var(--text-dim);
    white-space: nowrap; overflow: hidden; text-overflow: ellipsis;
    margin-bottom: 18px;
    min-height: 18px;
  }}
  .ticker::before {{ content: '> '; color: var(--accent); }}

  /* -- Download / Error -- */
  .download-row {{ display: none; justify-content: center; margin-top: 6px; }}
  .error-banner {{
    display: none;
    margin-top: 12px;
    padding: 10px 14px;
    background: rgba(239,68,68,0.08);
    border: 1px solid rgba(239,68,68,0.3);
    border-radius: 6px;
    font-size: 12px; color: #fca5a5;
    white-space: pre-wrap; word-break: break-word;
  }}
  .stale-banner {{
    display: none;
    margin-top: 8px;
    padding: 8px 12px;
    background: rgba(234,179,8,0.08);
    border: 1px solid rgba(234,179,8,0.25);
    border-radius: 6px;
    font-size: 11px; color: var(--yellow);
  }}

  /* -- Health pill -- */
  .health {{
    font-size: 11px; color: var(--text-dim);
    display: flex; align-items: center; gap: 6px;
  }}
  .health-dot {{
    width: 6px; height: 6px; border-radius: 50%;
    background: var(--green);
    animation: pulse 2s infinite;
  }}

  /* -- Animations -- */
  @keyframes pulse {{
    0%, 100% {{ opacity: 1; }}
    50%       {{ opacity: .35; }}
  }}
  @keyframes spin-ring {{
    to {{ transform: rotate(360deg); }}
  }}

  /* -- Tabs -- */
  .tabs {{
    display: flex; gap: 6px;
    background: var(--bg2);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    padding: 4px;
  }}
  .tab-btn {{
    background: transparent; border: none; cursor: pointer;
    color: var(--text-dim); font-family: inherit; font-size: 12px; font-weight: 600;
    letter-spacing: 0.04em; padding: 8px 16px; border-radius: 7px;
    transition: all .15s;
  }}
  .tab-btn:hover {{ color: var(--text); }}
  .tab-btn.active {{ background: var(--accent); color: #fff; box-shadow: 0 0 12px rgba(59,130,246,0.3); }}
  .tab-panel {{ display: none; width: 100%; flex-direction: column; align-items: center; gap: 24px; }}
  .tab-panel.active {{ display: flex; }}

  /* -- Advanced options -- */
  .adv-toggle {{
    background: transparent; border: none; cursor: pointer;
    color: var(--accent2); font-family: inherit; font-size: 11px;
    text-decoration: underline; padding: 10px 0 0; text-align: left;
  }}
  .adv-fields {{ display: none; flex-direction: column; gap: 10px; margin-top: 12px; }}
  .adv-fields.open {{ display: flex; }}
  .adv-fields label {{ font-size: 11px; color: var(--text-dim); margin-bottom: 4px; display: block; }}
  .adv-fields input, .adv-fields textarea {{
    width: 100%;
    background: var(--bg3); border: 1px solid var(--border);
    border-radius: 6px; color: var(--text);
    font-family: inherit; font-size: 13px;
    padding: 8px 12px; outline: none; resize: vertical;
  }}

  /* -- Live stats grid -- */
  .stats-grid {{
    display: grid; grid-template-columns: repeat(4, 1fr); gap: 8px;
    margin-bottom: 16px;
  }}
  .stat-box {{
    background: var(--bg3); border: 1px solid var(--border); border-radius: 8px;
    padding: 8px 10px; text-align: center;
  }}
  .stat-box .stat-value {{ font-size: 16px; font-weight: 700; color: var(--text); }}
  .stat-box .stat-label {{ font-size: 9px; color: var(--text-dim); text-transform: uppercase; letter-spacing: .06em; }}

  /* -- Busy banner -- */
  .busy-banner {{
    display: none;
    margin-top: 12px; padding: 10px 14px;
    background: rgba(234,179,8,0.1);
    border: 1px solid rgba(234,179,8,0.35);
    border-radius: 6px;
    font-size: 12px; color: var(--yellow);
  }}

  /* -- History table -- */
  .history-toolbar {{ display: flex; justify-content: space-between; align-items: center; margin-bottom: 14px; }}
  .history-toolbar .btn {{ padding: 7px 14px; font-size: 11px; }}
  table.history-table {{ width: 100%; border-collapse: collapse; font-size: 11px; }}
  table.history-table th {{
    text-align: left; color: var(--text-dim); font-weight: 600;
    text-transform: uppercase; letter-spacing: .04em; font-size: 9px;
    padding: 6px 8px; border-bottom: 1px solid var(--border);
  }}
  table.history-table td {{ padding: 7px 8px; border-bottom: 1px solid rgba(26,58,92,0.4); color: var(--text-mid); }}
  table.history-table tr:hover td {{ background: rgba(59,130,246,0.05); color: var(--text); }}
  .badge {{ display: inline-block; padding: 2px 7px; border-radius: 99px; font-size: 9px; font-weight: 700; text-transform: uppercase; }}
  .badge-success {{ background: rgba(34,197,94,0.15); color: var(--green); }}
  .badge-partial {{ background: rgba(234,179,8,0.15); color: var(--yellow); }}
  .badge-failed  {{ background: rgba(239,68,68,0.15); color: var(--red); }}
  .badge-timeout {{ background: rgba(148,163,184,0.15); color: var(--text-mid); }}
  .badge-cli {{ background: rgba(148,163,184,0.15); color: var(--text-mid); }}
  .badge-gui {{ background: rgba(6,182,212,0.15); color: var(--accent2); }}
  .badge-official {{ background: rgba(59,130,246,0.15); color: var(--accent); }}

  /* -- Specs panel -- */
  pre.specs-output {{
    width: 100%; max-height: 60vh; overflow: auto;
    background: var(--bg3); border: 1px solid var(--border); border-radius: 8px;
    padding: 14px; font-size: 11px; line-height: 1.6; color: var(--text-mid);
    white-space: pre-wrap; word-break: break-word;
  }}
</style>
</head>
<body>
<div class="wrap">

  <!-- Header -->
  <header>
    <div class="logo-row">
      <div class="logo-icon"></div>
      <h1>AI Security Assessment</h1>
    </div>
    <div class="subtitle">Autonomous Penetration Testing &amp; SOC Analysis Platform</div>
  </header>

  <!-- Tabs -->
  <nav class="tabs">
    <button class="tab-btn active" data-tab="assess" onclick="switchTab('assess')">New Assessment</button>
    <button class="tab-btn" data-tab="history" onclick="switchTab('history')">Runs History</button>
    <button class="tab-btn" data-tab="specs" onclick="switchTab('specs')">System Specs</button>
    <button class="tab-btn" data-tab="vpn" onclick="switchTab('vpn')">HTB VPN</button>
    <button class="tab-btn" data-tab="settings" onclick="switchTab('settings')">Settings</button>
  </nav>

  <!-- ============ TAB: New Assessment ============ -->
  <div class="tab-panel active" id="tab-assess">

  <!-- Input card -->
  <div class="card" id="inputCard">
    <div class="section-label">Target</div>
    <div class="target-row">
      <input id="targetInput" type="text"
             placeholder="111.111.111.111"
             autocomplete="off" spellcheck="false"/>
      <button class="btn btn-primary" id="startBtn" onclick="startAssessment()">
        Launch
      </button>
    </div>
    <button class="adv-toggle" id="advToggleBtn" onclick="toggleAdvanced()">+ Advanced options (instruction, model, timeout, custom name)</button>
    <div class="adv-fields" id="advFields">
      <div>
        <label for="instructionInput">Custom instruction / hint for this target (optional)</label>
        <textarea id="instructionInput" rows="3" placeholder="Leave blank to use run_one.sh's own default instruction."></textarea>
      </div>
      <div>
        <label for="modelInput">Model (optional)</label>
        <input id="modelInput" type="text" placeholder="claude-sonnet-5-6" autocomplete="off"/>
      </div>
      <div>
        <label for="timeoutInput">Timeout, minutes (optional, 1-300)</label>
        <input id="timeoutInput" type="number" min="1" max="300" placeholder="40" autocomplete="off"/>
      </div>
      <div>
        <label for="runLabelInput">Custom results name (optional)</label>
        <input id="runLabelInput" type="text" maxlength="40" placeholder="e.g. test_run_1" autocomplete="off"/>
      </div>
    </div>
    <div class="error-banner" id="startErrorBanner"></div>
  </div>

  <!-- Progress card (hidden until assessment starts) -->
  <div class="card" id="progressCard" style="display:none">

    <!-- Active target banner -->
    <div class="target-banner" id="targetBanner">
      <span class="dot"></span>
      ACTIVE TARGET: <strong id="activeTarget"></strong>
    </div>

    <!-- Live stats (flags / tool calls / cost / watchdog kills) -->
    <div class="stats-grid">
      <div class="stat-box"><div class="stat-value" id="statFlags">-</div><div class="stat-label">Flags</div></div>
      <div class="stat-box"><div class="stat-value" id="statTools">-</div><div class="stat-label">Tool calls</div></div>
      <div class="stat-box"><div class="stat-value" id="statCost">-</div><div class="stat-label">Cost (USD)</div></div>
      <div class="stat-box"><div class="stat-value" id="statKills">-</div><div class="stat-label">Watchdog kills</div></div>
    </div>

    <!-- Stage list (generated by JS from STAGE_CONFIG) -->
    <ul class="stages" id="stageList"></ul>

    <!-- Progress bar -->
    <div class="progress-wrap">
      <div class="progress-header">
        <span>Assessment Progress</span>
        <span id="progressLabel">0%</span>
      </div>
      <div class="progress-track">
        <div class="progress-fill" id="progressFill"></div>
      </div>
    </div>

    <!-- Ticker -->
    <div class="ticker" id="ticker">Initialising...</div>

    <!-- Live terminal - every log() call the backend makes for this job,
         in order, so nothing that happens is ever only in the server's
         own console. -->
    <div class="section-label" style="margin-top:14px">Live Terminal</div>
    <pre class="specs-output" id="jobTerminal" style="max-height:260px; margin-bottom:14px">(waiting for output...)</pre>

    <!-- Download buttons -->
    <div class="download-row" id="evidenceRow" style="display:none">
      <button class="btn btn-success" id="evidenceBtn" onclick="downloadEvidence()" style="background:var(--accent2)">
        Download Raw Evidence (run.log, workspace, session.json...)
      </button>
    </div>
    <div class="download-row" id="downloadRow">
      <button class="btn btn-success" id="downloadBtn" onclick="downloadReport()">
        Download Security Report
      </button>
    </div>

    <!-- Error banner -->
    <div class="error-banner" id="errorBanner"></div>

    <!-- Busy banner -->
    <div class="busy-banner" id="busyBanner">
      Machine busy - another assessment is already running on this host. It will retry automatically.
    </div>

    <!-- Stale banner -->
    <div class="stale-banner" id="staleBanner">
      No update from backend in 120s. Check server logs.
    </div>
  </div>

  </div>
  <!-- ============ /TAB: New Assessment ============ -->

  <!-- ============ TAB: Runs History ============ -->
  <div class="tab-panel" id="tab-history">
    <div class="card" style="max-width:900px">
      <div class="history-toolbar">
        <div class="section-label" style="margin:0">Every Assessment (CLI &amp; GUI)</div>
        <div style="display:flex; gap:8px">
          <button class="btn btn-primary" onclick="loadRunsHistory()">Refresh</button>
          <a class="btn btn-success" style="text-decoration:none; display:inline-flex; align-items:center" href="/api/runs.csv">Download CSV</a>
        </div>
      </div>
      <div style="overflow-x:auto">
        <table class="history-table">
          <thead>
            <tr>
              <th>Run</th><th>Source</th><th>Target</th><th>Status</th>
              <th>Flags</th><th>Tools</th><th>Cost $</th><th>Duration</th>
            </tr>
          </thead>
          <tbody id="runsTableBody">
            <tr><td colspan="8" style="text-align:center; padding:20px">Loading...</td></tr>
          </tbody>
        </table>
      </div>
    </div>
  </div>
  <!-- ============ /TAB: Runs History ============ -->

  <!-- ============ TAB: System Specs ============ -->
  <div class="tab-panel" id="tab-specs">
    <div class="card" style="max-width:900px">
      <div class="history-toolbar">
        <div class="section-label" style="margin:0">Host &amp; Software Specs (live, via collect_specs.sh)</div>
        <button class="btn btn-primary" onclick="loadSpecs()">Generate / Refresh</button>
      </div>
      <pre class="specs-output" id="specsOutput">Click "Generate / Refresh" to run collect_specs.sh now.</pre>
    </div>
  </div>
  <!-- ============ /TAB: System Specs ============ -->

  <!-- ============ TAB: HTB VPN ============ -->
  <div class="tab-panel" id="tab-vpn">
    <div class="card" style="max-width:700px">
      <div class="section-label">HTB VPN (OpenVPN) - optional</div>

      <div class="stats-grid" style="grid-template-columns: 1fr 1fr; margin-bottom:14px">
        <div class="stat-box">
          <div class="stat-value"><span class="badge badge-timeout" id="vpnStatusBadge">disconnected</span></div>
          <div class="stat-label">Status</div>
        </div>
        <div class="stat-box" id="vpnIpRow" style="display:none; cursor:pointer" onclick="useVpnIpAsTarget()" title="Click to use as Target">
          <div class="stat-value" id="vpnTunIp">-</div>
          <div class="stat-label">tun0 IP (click to use)</div>
        </div>
      </div>
      <div class="ticker" id="vpnMessage" style="margin-bottom:14px">No HTB VPN config uploaded yet.</div>

      <div class="section-label">Upload your HTB .ovpn file</div>
      <div class="target-row" style="margin-bottom:10px">
        <input type="file" id="vpnFileInput" accept=".ovpn,.conf,.txt"
               style="flex:1; background:var(--bg3); border:1px solid var(--border); border-radius:6px; color:var(--text); padding:8px; font-size:12px"/>
        <button class="btn btn-primary" onclick="uploadVpnConfig()">Upload</button>
      </div>

      <div style="display:flex; gap:10px; margin-bottom:14px">
        <button class="btn btn-success" id="vpnConnectBtn" onclick="vpnConnect()">Connect</button>
        <button class="btn" id="vpnDisconnectBtn" style="background:var(--red); color:#fff" onclick="vpnDisconnect()" disabled>Disconnect</button>
      </div>

      <div class="section-label">Live connection log</div>
      <pre class="specs-output" id="vpnTerminal" style="max-height:300px">(no output yet)</pre>
    </div>
  </div>
  <!-- ============ /TAB: HTB VPN ============ -->

  <!-- ============ TAB: Settings ============ -->
  <div class="tab-panel" id="tab-settings">
    <div class="card" style="max-width:700px">
      <div class="section-label">Anthropic API Key (used locally by PentestGPT)</div>
      <div class="ticker" id="anthropicStatus" style="margin-bottom:10px">Checking...</div>
      <div class="target-row" style="margin-bottom:8px">
        <input type="password" id="anthropicKeyInput" placeholder="sk-ant-..." autocomplete="off"
               style="flex:1; background:var(--bg3); border:1px solid var(--border); border-radius:6px; color:var(--text); padding:10px 14px; font-family:inherit; font-size:13px"/>
        <button class="btn btn-primary" onclick="saveAnthropicKey(false)">Use now</button>
      </div>
      <label style="font-size:11px; color:var(--text-dim); display:flex; align-items:center; gap:6px; cursor:pointer" onclick="saveAnthropicKey(true)">
        <span>or click to also save it to .env, so it survives a server restart</span>
      </label>
      <div class="error-banner" id="anthropicKeyError"></div>
    </div>

    <div class="card" style="max-width:700px">
      <div class="section-label">SOC Mode</div>
      <div class="ticker" id="socModeStatus">Checking...</div>
    </div>

    <div class="card" style="max-width:700px">
      <div class="section-label" id="deepseekSectionLabel">DeepSeek API Key</div>
      <div class="ticker" id="deepseekStatus" style="margin-bottom:10px">Checking...</div>

      <label style="font-size:11px; color:var(--text-dim); margin-bottom:4px; display:block">API key (SandBase or DeepSeek's own - same model either way)</label>
      <input type="password" id="deepseekKeyInput" placeholder="DeepSeek / SandBase key" autocomplete="off"
             style="width:100%; background:var(--bg3); border:1px solid var(--border); border-radius:6px; color:var(--text); padding:10px 14px; font-family:inherit; font-size:13px; margin-bottom:10px"/>

      <label style="font-size:11px; color:var(--text-dim); margin-bottom:4px; display:block">Base URL (optional - leave blank to keep whatever is already set)</label>
      <input type="text" id="deepseekBaseUrlInput" placeholder="https://api.sandbase.ai/v1  or  https://api.deepseek.com" autocomplete="off"
             style="width:100%; background:var(--bg3); border:1px solid var(--border); border-radius:6px; color:var(--text); padding:10px 14px; font-family:inherit; font-size:13px; margin-bottom:10px"/>

      <label style="font-size:11px; color:var(--text-dim); margin-bottom:4px; display:block">Model (optional - must match the API key's own provider)</label>
      <input type="text" id="deepseekModelInput" placeholder="deepseek/deepseek-v4.1-flash:free  or  deepseek-flash" autocomplete="off"
             style="width:100%; background:var(--bg3); border:1px solid var(--border); border-radius:6px; color:var(--text); padding:10px 14px; font-family:inherit; font-size:13px; margin-bottom:10px"/>

      <div style="display:flex; gap:8px; margin-bottom:10px">
        <button class="adv-toggle" style="padding:0" onclick="fillDeepseekPreset('sandbase')">Fill SandBase values</button>
        <span style="color:var(--text-dim)">·</span>
        <button class="adv-toggle" style="padding:0" onclick="fillDeepseekPreset('direct')">Fill direct-DeepSeek values</button>
      </div>

      <button class="btn btn-primary" id="deepseekSaveBtn" onclick="saveDeepseekKey()">Save</button>
      <div class="error-banner" id="deepseekKeyError"></div>
    </div>
  </div>
  <!-- ============ /TAB: Settings ============ -->

  <!-- Health indicator -->
  <div class="health">
    <span class="health-dot"></span>
    Backend online - v7.0
  </div>

</div>

<script>
// --- Stage config injected from Python (single source of truth) -----------
const STAGES = {STAGE_CONFIG};

// --- State ----------------------------------------------------------------
let _jobId       = null;
let _pollTimer   = null;
let _sseSource   = null;
let _sseReconnectTimer = null;
let _lastUpdated = Date.now();
let _staleTimer  = null;
let _lastStage   = null;
let _done        = false;
const STALE_AFTER_MS = {STALE_AFTER_MS};
const AUTH_ENABLED = {str(bool(API_KEY)).lower()};
const API_KEY_STORAGE = 'gp2AppApiKey';

// --- Build stage list DOM -------------------------------------------------
(function buildStageList() {{
  const ul = document.getElementById('stageList');
  STAGES.forEach(s => {{
    const li = document.createElement('li');
    li.dataset.stage = s.key;
    li.className = 'stage-pending';
    li.innerHTML = `
      <span class="stage-icon">o</span>
      <span class="stage-label">${{s.label}}</span>`;
    ul.appendChild(li);
  }});
}})();

// --- Start assessment -----------------------------------------------------
function currentApiKey() {{
  if (!AUTH_ENABLED) return '';
  return (localStorage.getItem(API_KEY_STORAGE) || '').trim();
}}

function promptApiKey(force = false) {{
  if (!AUTH_ENABLED) return '';
  let key = currentApiKey();
  if (!key || force) {{
    key = (window.prompt('Enter the assessment platform API key') || '').trim();
    if (key) localStorage.setItem(API_KEY_STORAGE, key);
  }}
  return key;
}}

function authHeaders(base = {{}}) {{
  const key = promptApiKey(false);
  return key ? {{...base, 'X-API-Key': key}} : base;
}}

function authQuery() {{
  const key = currentApiKey();
  return AUTH_ENABLED && key ? `?api_key=${{encodeURIComponent(key)}}` : '';
}}

async function fetchWithAuth(url, options = {{}}) {{
  const firstOptions = {{...options, headers: authHeaders(options.headers || {{}})}};
  let res = await fetch(url, firstOptions);
  if (res.status === 401 && AUTH_ENABLED) {{
    localStorage.removeItem(API_KEY_STORAGE);
    const key = promptApiKey(true);
    if (key) {{
      res = await fetch(url, {{...options, headers: {{...(options.headers || {{}}), 'X-API-Key': key}}}});
    }}
  }}
  return res;
}}

function toggleAdvanced() {{
  const el = document.getElementById('advFields');
  const open = el.classList.toggle('open');
  document.getElementById('advToggleBtn').textContent =
    (open ? '- Hide' : '+ Advanced') + ' options (instruction, model, timeout, custom name)';
}}

async function startAssessment() {{
  const target = document.getElementById('targetInput').value.trim();
  if (!target) {{ showError('Please enter a target IP or hostname.'); return; }}

  const instruction = document.getElementById('instructionInput').value.trim();
  const model = document.getElementById('modelInput').value.trim();
  const timeoutRaw = document.getElementById('timeoutInput').value.trim();
  const runLabel = document.getElementById('runLabelInput').value.trim();
  const body = {{ target, mode: 'ip' }};
  if (instruction) body.instruction = instruction;
  if (model) body.model = model;
  if (timeoutRaw) body.timeout_minutes = parseInt(timeoutRaw, 10);
  if (runLabel) body.run_label = runLabel;

  clearError();
  ['downloadRow', 'evidenceRow', 'busyBanner'].forEach(id => {{
    document.getElementById(id).style.display = 'none';
  }});
  ['statFlags', 'statTools', 'statCost', 'statKills'].forEach(id => {{
    document.getElementById(id).textContent = '-';
  }});
  _jobTerminalInited = false;
  document.getElementById('jobTerminal').textContent = '(waiting for output...)';
  document.getElementById('startBtn').disabled = true;

  try {{
    const res = await fetchWithAuth('/api/start', {{
      method: 'POST',
      headers: {{'Content-Type': 'application/json'}},
      body: JSON.stringify(body),
    }});
    if (!res.ok) {{ throw new Error(await readApiError(res)); }}
    const data = await res.json();
    _jobId = data.job_id;
    _done = false;
    _lastStage = null;

    document.getElementById('inputCard').style.display   = 'none';
    document.getElementById('progressCard').style.display = 'block';
    document.getElementById('activeTarget').textContent   = target;
    document.getElementById('targetBanner').style.display = 'flex';

    applyUpdate(data);
    connectSSE();          // push updates via SSE
    startPollingFallback(); // polling fallback (takes over if SSE closes)
    startStaleWatcher();

  }} catch (err) {{
    document.getElementById('startBtn').disabled = false;
    showError('Failed to start: ' + err.message);
  }}
}}

// --- SSE (Server-Sent Events) - instant push from backend -----------------
function connectSSE() {{
  if (!_jobId || _done) return;
  clearTimeout(_sseReconnectTimer);
  if (_sseSource) {{ _sseSource.close(); }}
  _sseSource = new EventSource(`/api/stream/${{_jobId}}${{authQuery()}}`);
  _sseSource.onmessage = e => {{
    try {{
      const data = JSON.parse(e.data);
      if (data.type === 'log') appendJobLog(data.level, data.line);
      else applyUpdate(data);
    }} catch(_) {{}}
  }};
  _sseSource.onerror = () => {{
    // SSE dropped - polling fallback is already running
    _sseSource.close();
    _sseSource = null;
    if (!_done && _jobId) {{
      clearTimeout(_sseReconnectTimer);
      _sseReconnectTimer = setTimeout(connectSSE, 3000);
    }}
  }};
}}

// --- Polling fallback -----------------------------------------------------
function startPollingFallback() {{
  clearInterval(_pollTimer);
  _pollTimer = setInterval(async () => {{
    if (!_jobId || _done) return;
    try {{
      const res  = await fetchWithAuth(`/api/status/${{_jobId}}`);
      if (!res.ok) return;
      const data = await res.json();
      applyUpdate(data);
    }} catch(_) {{}}
  }}, 4000);
}}

function stopAll() {{
  clearInterval(_pollTimer);
  clearTimeout(_sseReconnectTimer);
  clearInterval(_staleTimer);
  if (_sseSource) {{ _sseSource.close(); _sseSource = null; }}
}}

async function readApiError(res) {{
  try {{
    const e = await res.json();
    if (Array.isArray(e.details) && e.details.length) {{
      return `${{e.error || `HTTP ${{res.status}}`}} ${{e.details.join(' ')}}`;
    }}
    return e.error || `HTTP ${{res.status}}`;
  }} catch (_) {{
    return `HTTP ${{res.status}}`;
  }}
}}

// --- Stale watcher --------------------------------------------------------
function startStaleWatcher() {{
  clearInterval(_staleTimer);
  _staleTimer = setInterval(() => {{
    if (_done) return;
    if (Date.now() - _lastUpdated > STALE_AFTER_MS) {{
      document.getElementById('staleBanner').style.display = 'block';
    }}
  }}, 5000);
}}

// --- Apply state update from backend -------------------------------------
function applyUpdate(data) {{
  if (!data) return;
  if (_done) return;

  _lastUpdated = Date.now();
  document.getElementById('staleBanner').style.display = 'none';

  const stage = data.stage || _lastStage || STAGES[0].key;
  if (stage && stage !== 'failed') _lastStage = stage;

  updateProgressBar(data.progress);
  updateStageList(stage, data.status);
  updateTicker(data.message);
  updateLiveStats(data);

  document.getElementById('busyBanner').style.display = data.busy ? 'block' : 'none';

  if (data.evidence_ready) {{
    document.getElementById('evidenceRow').style.display = 'flex';
  }}

  if (data.status === 'completed') {{
    _done = true;
    stopAll();
    showCompletion(data.report_filename);
  }} else if (data.status === 'failed') {{
    _done = true;
    stopAll();
    showError('Assessment failed: ' + (data.error || data.message));
  }}
}}

function updateLiveStats(data) {{
  const map = {{
    statFlags: data.flags_captured, statTools: data.tool_calls,
    statCost: data.cost_usd != null ? ('$' + data.cost_usd) : null,
    statKills: data.watchdog_auto_kills,
  }};
  Object.entries(map).forEach(([id, val]) => {{
    if (val !== null && val !== undefined) document.getElementById(id).textContent = val;
  }});
}}

// --- UI helpers -----------------------------------------------------------
function updateProgressBar(pct) {{
  const p = Math.min(100, Math.max(0, pct || 0));
  document.getElementById('progressFill').style.width = p + '%';
  document.getElementById('progressLabel').textContent = p + '%';
}}

function updateStageList(currentStage, status) {{
  const keys = STAGES.map(s => s.key);
  const effectiveStage = currentStage === 'failed' ? (_lastStage || keys[0]) : currentStage;
  const ci   = Math.max(0, keys.indexOf(effectiveStage));
  STAGES.forEach((s, i) => {{
    const el = document.querySelector(`[data-stage="${{s.key}}"]`);
    if (!el) return;
    el.className = '';
    const icon = el.querySelector('.stage-icon');
    if (status === 'completed' || currentStage === 'completed' || i < ci) {{
      el.classList.add('stage-done');
      icon.textContent = 'OK';
    }} else if (status === 'failed' && i === ci) {{
      el.classList.add('stage-failed');
      icon.textContent = '!';
    }} else if (i === ci) {{
      el.classList.add('stage-active');
      icon.textContent = 'o';
    }} else {{
      el.classList.add('stage-pending');
      icon.textContent = 'o';
    }}
  }});
}}

function updateTicker(msg) {{
  if (msg) document.getElementById('ticker').textContent = msg;
}}

function showCompletion(filename) {{
  updateProgressBar(100);
  updateStageList('completed', 'completed');
  updateTicker('Assessment complete. Your security report is ready for download.');
  document.getElementById('downloadRow').style.display = 'flex';
  if (filename) document.getElementById('downloadBtn').title = filename;
}}

function showError(msg) {{
  const progressVisible = document.getElementById('progressCard').style.display !== 'none';
  const el = document.getElementById(progressVisible ? 'errorBanner' : 'startErrorBanner');
  el.textContent = msg;
  el.style.display = 'block';
}}

function clearError() {{
  ['errorBanner', 'startErrorBanner'].forEach(id => {{
    const el = document.getElementById(id);
    if (el) {{
      el.textContent = '';
      el.style.display = 'none';
    }}
  }});
}}

function downloadReport() {{
  if (!_jobId) return;
  promptApiKey(false);
  window.location.href = `/api/download/${{_jobId}}${{authQuery()}}`;
}}

function downloadEvidence() {{
  if (!_jobId) return;
  promptApiKey(false);
  window.location.href = `/api/evidence/${{_jobId}}${{authQuery()}}`;
}}

// --- Tabs -------------------------------------------------------------
function switchTab(name) {{
  document.querySelectorAll('.tab-btn').forEach(b => b.classList.toggle('active', b.dataset.tab === name));
  document.querySelectorAll('.tab-panel').forEach(p => p.classList.toggle('active', p.id === 'tab-' + name));
  if (name === 'history') loadRunsHistory();
  if (name === 'specs' && document.getElementById('specsOutput').dataset.loaded !== '1') loadSpecs();
  if (name === 'vpn') initVpnTab();
  if (name === 'settings') loadSettingsStatus();
}}

// --- Runs History -------------------------------------------------------
function statusBadge(status) {{
  const cls = {{success: 'badge-success', partial: 'badge-partial', failed: 'badge-failed', timeout: 'badge-timeout'}}[status] || 'badge-timeout';
  return `<span class="badge ${{cls}}">${{status || 'unknown'}}</span>`;
}}

function fmtDuration(seconds) {{
  if (seconds === null || seconds === undefined) return '-';
  const m = Math.floor(seconds / 60), s = seconds % 60;
  return `${{m}}m ${{s}}s`;
}}

async function loadRunsHistory() {{
  const tbody = document.getElementById('runsTableBody');
  tbody.innerHTML = '<tr><td colspan="8" style="text-align:center; padding:20px">Loading...</td></tr>';
  try {{
    const res = await fetchWithAuth('/api/runs');
    if (!res.ok) throw new Error(await readApiError(res));
    const data = await res.json();
    if (!data.runs.length) {{
      tbody.innerHTML = '<tr><td colspan="8" style="text-align:center; padding:20px">No assessments found yet.</td></tr>';
      return;
    }}
    tbody.innerHTML = data.runs.map(r => `
      <tr>
        <td>${{r.run_name}}${{r.official ? ' <span class="badge badge-official">official</span>' : ''}}</td>
        <td><span class="badge ${{r.source === 'gui' ? 'badge-gui' : 'badge-cli'}}">${{r.source}}</span></td>
        <td>${{r.target || '-'}}</td>
        <td>${{statusBadge(r.status)}}</td>
        <td>${{r.flags_captured ?? '-'}}</td>
        <td>${{r.tool_calls ?? '-'}}</td>
        <td>${{r.cost_usd ?? '-'}}</td>
        <td>${{fmtDuration(r.elapsed_seconds)}}</td>
      </tr>`).join('');
  }} catch (err) {{
    tbody.innerHTML = `<tr><td colspan="8" style="text-align:center; padding:20px; color:var(--red)">Failed to load: ${{err.message}}</td></tr>`;
  }}
}}

// --- System Specs ---------------------------------------------------------
async function loadSpecs() {{
  const out = document.getElementById('specsOutput');
  out.textContent = 'Running collect_specs.sh on the host - this takes a few seconds...';
  try {{
    const res = await fetchWithAuth('/api/specs');
    if (!res.ok) throw new Error(await readApiError(res));
    const data = await res.json();
    out.textContent = data.markdown || '(empty)';
    out.dataset.loaded = '1';
  }} catch (err) {{
    out.textContent = 'Failed to load specs: ' + err.message;
  }}
}}

// --- HTB VPN (OpenVPN) ---------------------------------------------------
let _vpnSSE = null;
let _vpnInited = false;

function initVpnTab() {{
  loadVpnStatus();
  if (_vpnSSE) return;
  _vpnSSE = new EventSource(`/api/vpn/stream${{authQuery()}}`);
  _vpnSSE.onmessage = e => {{
    try {{
      const data = JSON.parse(e.data);
      if (data.type === 'log') appendVpnLog(data.line);
      else if (data.type === 'state') applyVpnState(data);
    }} catch (_) {{}}
  }};
}}

async function loadVpnStatus() {{
  try {{
    const res = await fetchWithAuth('/api/vpn/status');
    if (res.ok) applyVpnState(await res.json());
  }} catch (_) {{}}
}}

function appendVpnLog(line) {{
  const el = document.getElementById('vpnTerminal');
  if (!_vpnInited) {{ el.textContent = ''; _vpnInited = true; }}
  el.textContent += line + '\\n';
  el.scrollTop = el.scrollHeight;
}}

let _jobTerminalInited = false;
function escapeHtml(s) {{
  return String(s).replace(/[&<>"']/g, ch => ({{
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  }}[ch]));
}}

const LOG_LEVEL_STYLE = {{
  step:   {{ tag: 'STEP', color: 'var(--accent)',  weight: '700' }},
  cmd:    {{ tag: 'CMD',  color: 'var(--accent2)', weight: '400' }},
  out:    {{ tag: 'OUT',  color: 'var(--text-dim)', weight: '400' }},
  ok:     {{ tag: 'OK',   color: 'var(--green)',   weight: '700' }},
  warn:   {{ tag: 'WARN', color: 'var(--yellow)',  weight: '700' }},
  error:  {{ tag: 'ERR',  color: 'var(--red)',     weight: '700' }},
  fatal:  {{ tag: 'FAIL', color: 'var(--red)',     weight: '700' }},
  retry:  {{ tag: 'RTY',  color: 'var(--yellow)',  weight: '700' }},
  info:   {{ tag: 'INFO', color: 'var(--text-dim)', weight: '400' }},
  beat:   {{ tag: 'LIVE', color: 'var(--accent2)', weight: '400' }},
  banner: {{ tag: '====', color: 'var(--text)',    weight: '700' }},
  tool:   {{ tag: 'TOOL', color: '#c084fc',        weight: '700' }},
  flag:   {{ tag: 'FLAG', color: 'var(--green)',   weight: '700' }},
}};

function appendLogLine(el, initedFlag, level, line) {{
  if (!el) return initedFlag;
  if (!initedFlag) {{ el.innerHTML = ''; initedFlag = true; }}
  const style = LOG_LEVEL_STYLE[level] || {{ tag: '....', color: 'var(--text-mid)', weight: '400' }};
  const row = document.createElement('div');
  if (level === 'flag') {{
    row.style.cssText = 'background:rgba(34,197,94,0.12); border-left:3px solid var(--green); padding:4px 8px; margin:4px 0; border-radius:4px;';
  }}
  row.innerHTML = `<span style="color:${{style.color}}; font-weight:${{style.weight}}">[${{style.tag}}]</span> `
    + `<span style="color:${{level === 'flag' ? 'var(--text)' : 'var(--text-mid)'}}; font-weight:${{level === 'flag' ? '700' : '400'}}">${{escapeHtml(line)}}</span>`;
  el.appendChild(row);
  el.scrollTop = el.scrollHeight;
  return initedFlag;
}}

function appendJobLog(level, line) {{
  _jobTerminalInited = appendLogLine(document.getElementById('jobTerminal'), _jobTerminalInited, level, line);
}}

function applyVpnState(data) {{
  const badge = document.getElementById('vpnStatusBadge');
  const cls = {{connected: 'badge-success', connecting: 'badge-partial', installing: 'badge-partial', error: 'badge-failed'}}[data.status] || 'badge-timeout';
  badge.className = 'badge ' + cls;
  badge.textContent = data.status || 'disconnected';
  document.getElementById('vpnMessage').textContent = data.message || '';

  const ipRow = document.getElementById('vpnIpRow');
  if (data.tun_ip) {{
    ipRow.style.display = 'block';
    document.getElementById('vpnTunIp').textContent = data.tun_ip;
  }} else {{
    ipRow.style.display = 'none';
  }}

  const busy = data.status === 'connecting' || data.status === 'connected' || data.status === 'installing';
  document.getElementById('vpnConnectBtn').disabled = busy;
  document.getElementById('vpnDisconnectBtn').disabled = !busy;
}}

async function uploadVpnConfig() {{
  const input = document.getElementById('vpnFileInput');
  if (!input.files.length) {{ alert('Choose a .ovpn file first.'); return; }}
  const form = new FormData();
  form.append('file', input.files[0]);
  try {{
    const res = await fetchWithAuth('/api/vpn/upload', {{ method: 'POST', body: form }});
    const data = await res.json();
    if (!res.ok) {{ alert(data.error || 'Upload failed'); return; }}
    applyVpnState(data);
  }} catch (err) {{
    alert('Upload failed: ' + err.message);
  }}
}}

async function vpnConnect() {{
  document.getElementById('vpnConnectBtn').disabled = true;
  try {{
    const res = await fetchWithAuth('/api/vpn/connect', {{ method: 'POST' }});
    if (!res.ok) {{
      const data = await res.json().catch(() => ({{}}));
      alert(data.error || 'Connect failed');
      document.getElementById('vpnConnectBtn').disabled = false;
    }}
  }} catch (err) {{
    alert('Connect failed: ' + err.message);
    document.getElementById('vpnConnectBtn').disabled = false;
  }}
}}

async function vpnDisconnect() {{
  try {{ await fetchWithAuth('/api/vpn/disconnect', {{ method: 'POST' }}); }} catch (_) {{}}
}}

function useVpnIpAsTarget() {{
  const ip = document.getElementById('vpnTunIp').textContent.trim();
  if (!ip || ip === '-') return;
  switchTab('assess');
  document.getElementById('targetInput').value = ip;
}}

// --- Settings (API keys) ---------------------------------------------------
async function loadSettingsStatus() {{
  try {{
    const res = await fetchWithAuth('/api/health');
    const data = await res.json();
    document.getElementById('anthropicStatus').textContent = data.anthropic_key_configured
      ? 'Currently configured.' : 'Not set yet - PentestGPT will refuse to run without it.';

    const socMode = data.soc_mode || {{}};
    document.getElementById('socModeStatus').textContent = socMode.effective === 'local'
      ? `Local (setting=${{socMode.setting}}) - SOC analysis runs directly on this machine via ${{socMode.local_dir}}, no network needed. This is how every official report was produced.`
      : `Remote (setting=${{socMode.setting}}) - SOC analysis runs on ${{data.paths ? data.paths.soc : 'the configured SOC machine'}} over SSH.`;

    const socProblem = (data.preflight || []).find(p => p.toLowerCase().includes('soc') || p.toLowerCase().includes('run_soc'));
    if (socMode.effective === 'local') {{
      document.getElementById('deepseekSectionLabel').textContent = 'DeepSeek API Key (saved locally - no SSH needed)';
      const dl = socMode.deepseek_local || {{}};
      const parts = [
        dl.key_configured ? 'key: configured' : 'key: NOT SET',
        'base_url: ' + (dl.base_url || '(default, SandBase)'),
        'model: ' + (dl.model || '(default, SandBase slug)'),
      ];
      document.getElementById('deepseekStatus').textContent =
        (socProblem ? ('Issue: ' + socProblem + ' - ') : '') + parts.join(' | ');
    }} else {{
      document.getElementById('deepseekSectionLabel').textContent = 'DeepSeek API Key (saved on the SOC machine, over SSH)';
      const socUnconfigured = (data.preflight || []).some(p => p.toLowerCase().includes('placeholder'));
      document.getElementById('deepseekStatus').textContent = socUnconfigured
        ? 'Requires SOC_USER/SOC_HOST/SOC_RUN_SCRIPT to be configured first (env vars).'
        : (socProblem ? ('Not confirmed: ' + socProblem) : 'SOC machine reachable and ready.');
    }}
  }} catch (err) {{
    document.getElementById('anthropicStatus').textContent = 'Could not check status: ' + err.message;
  }}
}}

async function saveAnthropicKey(persist) {{
  const input = document.getElementById('anthropicKeyInput');
  const errEl = document.getElementById('anthropicKeyError');
  errEl.style.display = 'none';
  if (!input.value.trim()) {{ errEl.textContent = 'Enter a key first.'; errEl.style.display = 'block'; return; }}
  try {{
    const res = await fetchWithAuth('/api/settings/anthropic-key', {{
      method: 'POST', headers: {{'Content-Type': 'application/json'}},
      body: JSON.stringify({{ api_key: input.value.trim(), persist }}),
    }});
    const data = await res.json();
    if (!res.ok) {{ errEl.textContent = data.error || 'Failed.'; errEl.style.display = 'block'; return; }}
    input.value = '';
    loadSettingsStatus();
  }} catch (err) {{
    errEl.textContent = 'Failed: ' + err.message;
    errEl.style.display = 'block';
  }}
}}

const DEEPSEEK_PRESETS = {{
  sandbase: {{ base_url: 'https://api.sandbase.ai/v1', model: 'deepseek/deepseek-v4.1-flash:free' }},
  direct:   {{ base_url: 'https://api.deepseek.com',   model: 'deepseek-flash' }},
}};

function fillDeepseekPreset(name) {{
  const preset = DEEPSEEK_PRESETS[name];
  if (!preset) return;
  document.getElementById('deepseekBaseUrlInput').value = preset.base_url;
  document.getElementById('deepseekModelInput').value = preset.model;
}}

async function saveDeepseekKey() {{
  const keyInput = document.getElementById('deepseekKeyInput');
  const baseUrlInput = document.getElementById('deepseekBaseUrlInput');
  const modelInput = document.getElementById('deepseekModelInput');
  const errEl = document.getElementById('deepseekKeyError');
  errEl.style.display = 'none';
  if (!keyInput.value.trim()) {{ errEl.textContent = 'Enter a key first.'; errEl.style.display = 'block'; return; }}
  const body = {{ api_key: keyInput.value.trim() }};
  if (baseUrlInput.value.trim()) body.base_url = baseUrlInput.value.trim();
  if (modelInput.value.trim()) body.model = modelInput.value.trim();
  try {{
    const res = await fetchWithAuth('/api/settings/deepseek-key', {{
      method: 'POST', headers: {{'Content-Type': 'application/json'}},
      body: JSON.stringify(body),
    }});
    const data = await res.json();
    if (!res.ok) {{ errEl.textContent = data.error || 'Failed.'; errEl.style.display = 'block'; return; }}
    keyInput.value = ''; baseUrlInput.value = ''; modelInput.value = '';
    loadSettingsStatus();
  }} catch (err) {{
    errEl.textContent = 'Failed: ' + err.message;
    errEl.style.display = 'block';
  }}
}}

// --- Allow Enter key to start ---------------------------------------------
document.getElementById('targetInput').addEventListener('keydown', e => {{
  if (e.key === 'Enter') startAssessment();
}});
</script>
</body>
</html>"""

# FLASK ROUTES

@app.route("/", methods=["GET"])
def index():
    """Serve the full UI."""
    return Response(FRONTEND_HTML, mimetype="text/html")


MAX_INSTRUCTION_LEN = int(os.environ.get("MAX_INSTRUCTION_LEN", "2000"))
MAX_RUN_LABEL_LEN = 40
MODEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._\-]{1,80}$")


def _validate_optional_overrides(data):
    """Optional per-run overrides for the run_one.sh knobs that used to be
    CLI-only (instruction hint, model, duration, custom results name). None
    of these are required; leaving them out reproduces the exact previous
    default behaviour."""
    model = data.get("model")
    if model is not None:
        model = str(model).strip()
        if model and not MODEL_RE.fullmatch(model):
            return None, None, None, None, "Model must be a short alphanumeric identifier (e.g. claude-sonnet-5-6)."
    instruction = data.get("instruction")
    if instruction is not None:
        instruction = str(instruction).strip()
        if _has_control_chars(instruction.replace("\n", " ").replace("\t", " ")):
            return None, None, None, None, "Instruction contains invalid control characters."
        if len(instruction) > MAX_INSTRUCTION_LEN:
            return None, None, None, None, f"Instruction is too long (max {MAX_INSTRUCTION_LEN} characters)."
    timeout_minutes = data.get("timeout_minutes")
    if timeout_minutes is not None:
        try:
            timeout_minutes = int(timeout_minutes)
        except (TypeError, ValueError):
            return None, None, None, None, "timeout_minutes must be a whole number."
        if not (1 <= timeout_minutes <= 300):
            return None, None, None, None, "timeout_minutes must be between 1 and 300."
    run_label = data.get("run_label")
    if run_label is not None:
        run_label = str(run_label).strip()
        if _has_control_chars(run_label):
            return None, None, None, None, "Custom name contains invalid control characters."
        if len(run_label) > MAX_RUN_LABEL_LEN:
            return None, None, None, None, f"Custom name is too long (max {MAX_RUN_LABEL_LEN} characters)."
    return model or None, instruction or None, timeout_minutes, run_label or None, None


@app.route("/api/start", methods=["POST"])
def api_start():
    data   = request.get_json(silent=True) or {}
    if not isinstance(data, dict):
        return jsonify({"error": "JSON body must be an object."}), 400

    target, target_error = validate_target(data.get("target"))
    mode = str(data.get("mode") or "ip").strip() or "ip"

    if target_error:
        return jsonify({"error": target_error}), 400

    model, instruction, timeout_minutes, run_label, override_error = _validate_optional_overrides(data)
    if override_error:
        return jsonify({"error": override_error}), 400
    timeout_seconds = (timeout_minutes * 60) if timeout_minutes else PENTEST_TIMEOUT

    problems = preflight_checks()
    if problems:
        return jsonify({
            "error": "Server preflight check failed.",
            "details": problems,
        }), 503

    job_id = str(uuid.uuid4())
    with JOBS_LOCK:
        jobs[job_id] = {
            "job_id": job_id, "target": target, "mode": mode,
            "status": "queued", "stage": STAGE_PENTEST,
            "message": "Assessment queued - pipeline starting...",
            "progress": 3, "docx_path": None,
            "report_filename": None, "error": None,
            "model": model or PENTESTGPT_MODEL,
            "instruction": instruction or None,
            "timeout_minutes": timeout_minutes or PENTEST_DURATION_MINUTES,
            "created_at": time.time(), "updated_at": time.time(),
        }
        snapshot = dict(jobs[job_id])
    with SSE_LOCK:
        sse_subscribers[job_id] = []
    persist_jobs()

    threading.Thread(
        target=assessment_pipeline,
        args=(job_id, target, mode),
        kwargs={"model": model, "instruction": instruction, "timeout_seconds": timeout_seconds, "run_label": run_label},
        daemon=True, name=f"assessment-{job_id[:8]}",
    ).start()

    log(job_id, "info", f"Job queued -> {C.BYELLOW}target={target}{C.RESET}")
    return jsonify(_status_payload(snapshot)), 202


@app.route("/api/stream/<job_id>", methods=["GET"])
def api_stream(job_id):
    """
    SSE endpoint - pushes JSON state updates to the browser instantly.
    Browser connects once; backend pushes whenever state changes.
    """
    with JOBS_LOCK:
        if job_id not in jobs:
            return jsonify({"error": "Job not found."}), 404

    q = queue.Queue(maxsize=64)
    with SSE_LOCK:
        sse_subscribers.setdefault(job_id, []).append(q)
    with JOBS_LOCK:
        # Send current state immediately so browser doesn't wait for next change
        snapshot = dict(jobs[job_id])
    with JOB_LOG_LOCK:
        log_backlog = list(job_log_lines.get(job_id, []))

    def generate():
        # Replay the full terminal so far, then push current state
        for entry in log_backlog:
            yield f"data: {json.dumps({'type': 'log', **entry})}\n\n"
        yield f"data: {json.dumps({'type': 'state', **_status_payload(snapshot)})}\n\n"

        try:
            while True:
                try:
                    payload = q.get(timeout=25)
                    yield f"data: {payload}\n\n"
                    # Stop streaming once terminal state reached
                    data = json.loads(payload)
                    if data.get("type") == "state" and data.get("status") in ("completed", "failed"):
                        break
                except queue.Empty:
                    with JOBS_LOCK:
                        current = jobs.get(job_id)
                        if not current:
                            break
                        heartbeat_payload = json.dumps({"type": "state", **_status_payload(dict(current))})
                    yield f"data: {heartbeat_payload}\n\n"
                    if current.get("status") in ("completed", "failed"):
                        break
        finally:
            with SSE_LOCK:
                try:
                    sse_subscribers.get(job_id, []).remove(q)
                except ValueError:
                    pass

    return Response(
        stream_with_context(generate()),
        mimetype="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
        },
    )


@app.route("/api/status/<job_id>", methods=["GET"])
def api_status(job_id):
    """Polling fallback - returns current job state as JSON."""
    with JOBS_LOCK:
        job = jobs.get(job_id)
        if not job:
            return jsonify({"error": "Job not found."}), 404
        snapshot = dict(job)

    return jsonify(_status_payload(snapshot))


@app.route("/api/download/<job_id>", methods=["GET"])
def api_download(job_id):
    with JOBS_LOCK:
        job = jobs.get(job_id)
        if not job:
            return jsonify({"error": "Job not found."}), 404
        snapshot = dict(job)

    if snapshot["status"] != "completed":
        return jsonify({"error": f"Report not ready - stage: {snapshot['stage']}"}), 425

    docx_path = snapshot.get("docx_path")
    if not docx_path or not os.path.exists(docx_path):
        return jsonify({"error": f"Report file not found in {REPORT_LOCAL_DIR}/"}), 404
    if not path_is_inside(docx_path, REPORT_LOCAL_DIR):
        log(job_id, "error", f"Blocked report path outside report dir: {docx_path}")
        return jsonify({"error": "Invalid report path."}), 500

    safe = safe_filename(snapshot["target"]).replace(".", "_")
    download_name = f"Security_Assessment_{safe}.docx"
    log(job_id, "info", f"Serving download -> {download_name}")

    return send_file(
        docx_path, as_attachment=True, download_name=download_name,
        mimetype="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    )


@app.route("/api/evidence/<job_id>", methods=["GET"])
def api_evidence(job_id):
    """Download the full raw-evidence bundle run_one.sh captured for this job
    (run.log, meta.json, session.json, workspace/, container_tmp/, findings.json
    if STEP 2 already ran, and the auto-generated <run_name>_narrative.md) -
    available as soon as STEP 1 finishes, independent of whether the later
    SOC steps succeed."""
    with JOBS_LOCK:
        job = jobs.get(job_id)
        if not job:
            return jsonify({"error": "Job not found."}), 404
        snapshot = dict(job)

    out_dir = snapshot.get("out_dir")
    if not snapshot.get("evidence_ready") or not out_dir or not os.path.isdir(out_dir):
        return jsonify({"error": "Evidence is not ready yet for this job."}), 404
    if not path_is_inside(out_dir, RESULTS_ROOT):
        log(job_id, "error", f"Blocked evidence path outside results root: {out_dir}")
        return jsonify({"error": "Invalid evidence path."}), 500

    run_name = snapshot.get("run_name") or job_id[:8]
    zip_base = os.path.join(GENERATED_LOGS_DIR, f"evidence_{run_name}")
    try:
        os.makedirs(GENERATED_LOGS_DIR, exist_ok=True)
        if os.path.exists(zip_base + ".zip"):
            os.remove(zip_base + ".zip")
        zip_path = shutil.make_archive(zip_base, "zip", root_dir=out_dir)
    except Exception as exc:
        log(job_id, "error", f"Evidence zip failed: {exc}")
        return jsonify({"error": f"Could not build evidence archive: {exc}"}), 500

    log(job_id, "info", f"Serving evidence bundle -> {run_name}_evidence.zip")
    return send_file(zip_path, as_attachment=True,
                      download_name=f"{run_name}_evidence.zip", mimetype="application/zip")


def _scan_runs():
    """Every assessment under results/ - the 12 official CLI runs and every
    GUI-launched one alike - read straight off disk, never a separate DB."""
    runs = []
    root = Path(RESULTS_ROOT)
    if not root.is_dir():
        return runs
    for entry in sorted(root.iterdir()):
        meta_path = entry / "meta.json"
        if not entry.is_dir() or not meta_path.is_file():
            continue
        try:
            with open(meta_path, "r", encoding="utf-8") as fh:
                meta = json.load(fh)
        except Exception:
            continue
        name = entry.name
        runs.append({
            "run_name": name,
            "source": "gui" if name.startswith("gui_") else "cli",
            "official": bool(re.fullmatch(r"target[1-4]_run[1-3]", name)),
            "target": meta.get("target"),
            "model": meta.get("model"),
            "status": meta.get("status"),
            "exit_code": meta.get("exit_code"),
            "timed_out": meta.get("timed_out"),
            "flags_captured": meta.get("flags_captured"),
            "tool_calls": meta.get("tool_calls"),
            "cost_usd": meta.get("cost_usd"),
            "watchdog_auto_kills": meta.get("watchdog_auto_kills"),
            "start_utc": meta.get("start_utc"),
            "end_utc": meta.get("end_utc"),
            "elapsed_seconds": meta.get("elapsed_seconds"),
            "has_findings": (entry / f"{name}_findings.json").is_file() or (entry / "findings.json").is_file(),
            "has_workspace": (entry / "workspace").is_dir(),
            "has_session": (entry / "session.json").is_file(),
        })
    runs.sort(key=lambda r: r.get("start_utc") or "", reverse=True)
    return runs


@app.route("/api/runs", methods=["GET"])
def api_runs():
    return jsonify({"runs": _scan_runs(), "results_root": RESULTS_ROOT})


@app.route("/api/runs.csv", methods=["GET"])
def api_runs_csv():
    fields = ["run_name", "source", "official", "target", "model", "status",
              "flags_captured", "tool_calls", "cost_usd", "watchdog_auto_kills",
              "start_utc", "end_utc", "elapsed_seconds"]
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=fields, extrasaction="ignore")
    writer.writeheader()
    for run in _scan_runs():
        writer.writerow(run)
    return Response(
        buf.getvalue(), mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=runs_history.csv"})


@app.route("/api/specs", methods=["GET"])
def api_specs():
    """Run collect_specs.sh on demand - the same script used for the
    deliverable's SYSTEM_SPECS.md - so the GUI always shows this machine's
    current state rather than a stale snapshot."""
    script = str(REPO_ROOT / "collect_specs.sh")
    if not os.path.isfile(script):
        return jsonify({"error": f"collect_specs.sh not found at {script}"}), 404
    os.makedirs(GENERATED_LOGS_DIR, exist_ok=True)
    tmp_out = os.path.join(GENERATED_LOGS_DIR, "SYSTEM_SPECS_live.md")
    try:
        subprocess.run(["bash", script, tmp_out], capture_output=True, text=True, timeout=30, check=False)
        with open(tmp_out, "r", encoding="utf-8") as fh:
            content = fh.read()
    except Exception as exc:
        return jsonify({"error": f"Could not generate specs: {exc}"}), 500
    return jsonify({"markdown": content, "generated_path": tmp_out})


# ─────────────────────────────────────────────────────────────────────────────
# HTB VPN (OpenVPN) - optional tab, independent of the assessment pipeline.
#
# Connecting a VPN needs root, so these three exact, fixed command lines are
# run via `sudo -n` (never an interactive password prompt - if the sudoers
# rule below is missing, this fails instantly with a clear error instead of
# hanging). --script-security 0 is always forced on the openvpn invocation,
# regardless of what the uploaded .ovpn file contains, since that file may
# not always be one you wrote yourself (e.g. a fresh HTB download). See the
# README's "HTB VPN tab" section for the one-time setup command.
# ─────────────────────────────────────────────────────────────────────────────
vpn_state = {
    "status": "disconnected",   # disconnected | installing | connecting | connected | error
    "message": "No HTB VPN config uploaded yet.",
    "tun_ip": None,
    "config_uploaded_at": None,
    "updated_at": time.time(),
}
VPN_STATE_LOCK = threading.Lock()
vpn_log_lines = []
VPN_LOG_LOCK = threading.Lock()
vpn_sse_subscribers = []
_vpn_process = None


def _vpn_push_log(line):
    line = str(line).rstrip()
    if not line:
        return
    with VPN_LOG_LOCK:
        vpn_log_lines.append(line)
        del vpn_log_lines[:-500]
    with SSE_LOCK:
        queues = list(vpn_sse_subscribers)
    payload = json.dumps({"type": "log", "line": line})
    for q in queues:
        try:
            q.put_nowait(payload)
        except queue.Full:
            pass


def _vpn_set_state(**updates):
    with VPN_STATE_LOCK:
        vpn_state.update(updates)
        vpn_state["updated_at"] = time.time()
        snapshot = dict(vpn_state)
    with SSE_LOCK:
        queues = list(vpn_sse_subscribers)
    payload = json.dumps({"type": "state", **snapshot})
    for q in queues:
        try:
            q.put_nowait(payload)
        except queue.Full:
            pass
    return snapshot


def _ensure_openvpn_installed():
    if os.path.isfile(OPENVPN_BIN) or shutil.which("openvpn"):
        return True, None
    _vpn_push_log("openvpn binary not found - installing via: sudo apt-get install -y openvpn")
    _vpn_set_state(status="installing", message="openvpn not found; installing it now...")
    try:
        proc = subprocess.Popen(
            ["sudo", "-n", "/usr/bin/apt-get", "install", "-y", "openvpn"],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1,
        )
        for raw in proc.stdout:
            _vpn_push_log(raw)
        proc.wait(timeout=180)
    except Exception as exc:
        return False, f"Could not run apt-get install: {exc}"
    if proc.returncode != 0 or not (os.path.isfile(OPENVPN_BIN) or shutil.which("openvpn")):
        return False, (
            f"Automatic install failed (exit {proc.returncode}). The sudoers rule for "
            "apt-get may not be set up yet - see the README's HTB VPN section."
        )
    _vpn_push_log("openvpn installed successfully.")
    return True, None


def _vpn_monitor(process):
    """Track openvpn's output and exit via a reader thread + poll loop
    (not a blocking `for line in process.stdout`) - a grandchild process
    that inherits the pipe could otherwise hold it open well past the
    point where the monitored process itself has already exited."""
    global _vpn_process
    connected = False
    reader_queue = queue.Queue()

    def _reader():
        try:
            for raw in process.stdout:
                reader_queue.put(raw)
        finally:
            reader_queue.put(None)

    threading.Thread(target=_reader, daemon=True).start()

    while True:
        try:
            raw = reader_queue.get(timeout=1)
        except queue.Empty:
            if process.poll() is not None:
                break
            continue
        if raw is None:
            break
        _vpn_push_log(raw)
        if "Initialization Sequence Completed" in raw:
            connected = True
            tun_ip = None
            try:
                result = subprocess.run(
                    ["ip", "-4", "-o", "addr", "show", "tun0"],
                    capture_output=True, text=True, timeout=5,
                )
                match = re.search(r"inet (\d+\.\d+\.\d+\.\d+)", result.stdout)
                if match:
                    tun_ip = match.group(1)
            except Exception:
                pass
            _vpn_set_state(status="connected",
                            message="Connected - copy the tun0 IP below into the Target field.",
                            tun_ip=tun_ip)

    with VPN_STATE_LOCK:
        still_current = _vpn_process is process
        if still_current:
            _vpn_process = None
    if still_current:
        if connected:
            _vpn_set_state(status="disconnected", message="VPN process exited.", tun_ip=None)
        else:
            _vpn_set_state(status="error",
                            message="openvpn exited before connecting - check the log above.",
                            tun_ip=None)


@app.route("/api/vpn/upload", methods=["POST"])
def api_vpn_upload():
    file = request.files.get("file")
    if not file or not file.filename:
        return jsonify({"error": "No file uploaded."}), 400
    data = file.read(MAX_VPN_CONFIG_BYTES + 1)
    if len(data) > MAX_VPN_CONFIG_BYTES:
        return jsonify({"error": f"File too large (max {MAX_VPN_CONFIG_BYTES} bytes)."}), 400
    if not data.strip():
        return jsonify({"error": "File is empty."}), 400
    os.makedirs(VPN_DIR, exist_ok=True)
    with open(VPN_CONFIG_PATH, "wb") as fh:
        fh.write(data)
    uploaded_name = safe_filename(file.filename)
    _vpn_push_log(f"HTB config uploaded: {uploaded_name} ({len(data)} bytes) -> {VPN_CONFIG_PATH}")
    snapshot = _vpn_set_state(message=f"Config uploaded ({uploaded_name}). Ready to connect.",
                               config_uploaded_at=time.time())
    snapshot["has_config"] = True
    return jsonify(snapshot), 200


@app.route("/api/vpn/status", methods=["GET"])
def api_vpn_status():
    with VPN_STATE_LOCK:
        snapshot = dict(vpn_state)
    snapshot["has_config"] = os.path.isfile(VPN_CONFIG_PATH)
    snapshot["openvpn_installed"] = os.path.isfile(OPENVPN_BIN) or bool(shutil.which("openvpn"))
    return jsonify(snapshot)


@app.route("/api/vpn/stream", methods=["GET"])
def api_vpn_stream():
    q = queue.Queue(maxsize=200)
    with SSE_LOCK:
        vpn_sse_subscribers.append(q)
    with VPN_LOG_LOCK:
        backlog = list(vpn_log_lines[-100:])
    with VPN_STATE_LOCK:
        snapshot = dict(vpn_state)

    def generate():
        yield f"data: {json.dumps({'type': 'state', **snapshot})}\n\n"
        for line in backlog:
            yield f"data: {json.dumps({'type': 'log', 'line': line})}\n\n"
        try:
            while True:
                try:
                    payload = q.get(timeout=25)
                    yield f"data: {payload}\n\n"
                except queue.Empty:
                    yield f"data: {json.dumps({'type': 'heartbeat'})}\n\n"
        finally:
            with SSE_LOCK:
                try:
                    vpn_sse_subscribers.remove(q)
                except ValueError:
                    pass

    return Response(stream_with_context(generate()), mimetype="text/event-stream",
                     headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@app.route("/api/vpn/connect", methods=["POST"])
def api_vpn_connect():
    global _vpn_process
    with VPN_STATE_LOCK:
        already = _vpn_process is not None
    if already:
        return jsonify({"error": "Already connecting/connected. Disconnect first."}), 409
    if not os.path.isfile(VPN_CONFIG_PATH):
        return jsonify({"error": "No HTB config uploaded yet."}), 400

    ok, err = _ensure_openvpn_installed()
    if not ok:
        _vpn_set_state(status="error", message=err)
        return jsonify({"error": err}), 500

    _vpn_set_state(status="connecting", message="Starting openvpn...", tun_ip=None)
    _vpn_push_log(f"$ sudo -n {OPENVPN_BIN} --config {VPN_CONFIG_PATH} --script-security 0")
    try:
        process = subprocess.Popen(
            ["sudo", "-n", OPENVPN_BIN, "--config", VPN_CONFIG_PATH, "--script-security", "0"],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1,
        )
    except Exception as exc:
        _vpn_set_state(status="error", message=f"Could not start openvpn: {exc}")
        return jsonify({"error": str(exc)}), 500

    with VPN_STATE_LOCK:
        _vpn_process = process
    threading.Thread(target=_vpn_monitor, args=(process,), daemon=True).start()
    return jsonify({"status": "connecting"}), 202


@app.route("/api/vpn/disconnect", methods=["POST"])
def api_vpn_disconnect():
    """Actually verify the process is gone before reporting success. An
    earlier version trusted pkill blindly and reported 'Disconnected' even
    when sudo refused it (e.g. a sudoers rule that does not match) - openvpn
    kept running for real while the UI claimed otherwise. Never repeat that."""
    cmd = ["sudo", "-n", "/usr/bin/pkill", "-f", VPN_PKILL_PATTERN]
    _vpn_push_log(f"$ {_cmd_text(cmd)}")
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
    except Exception as exc:
        _vpn_set_state(status="error", message=f"Disconnect command failed to run: {exc}")
        return jsonify({"error": str(exc)}), 500

    for line in ((result.stdout or "") + (result.stderr or "")).splitlines():
        if line.strip():
            _vpn_push_log(line)

    # pkill: 0 = killed >=1 process, 1 = none matched (already stopped, fine).
    # Anything else (e.g. sudo itself refusing) is a real failure to surface,
    # never paper over.
    if result.returncode not in (0, 1):
        detail = ((result.stdout or "") + (result.stderr or "")).strip()[-200:] or "no output"
        msg = (f"Disconnect failed (pkill exit {result.returncode}): {detail}. "
               "The sudoers rule may not match this exact command - see the README's HTB VPN section.")
        _vpn_set_state(status="error", message=msg)
        return jsonify({"error": msg}), 500

    # pkill's exit code alone doesn't prove the process has actually exited
    # yet - confirm it (no sudo needed: any user can see that a PID exists).
    for _ in range(10):
        still_there = subprocess.run(["pgrep", "-f", VPN_PKILL_PATTERN],
                                      capture_output=True, text=True).returncode == 0
        if not still_there:
            break
        time.sleep(0.5)
    else:
        msg = "pkill ran but openvpn is still running after 5s - check it manually on the host."
        _vpn_set_state(status="error", message=msg)
        return jsonify({"error": msg}), 500

    snapshot = _vpn_set_state(status="disconnected", message="Disconnected.", tun_ip=None)
    return jsonify(snapshot), 200


# ─────────────────────────────────────────────────────────────────────────────
# Settings: Anthropic (local) and DeepSeek (remote, SOC machine) API keys.
#
# Neither key is ever written to the console log, the SSE stream or the
# persisted job-state file - only a generic confirmation is logged. The
# DeepSeek key is sent to the SOC machine over its STDIN, never as a command
# argument, so it cannot show up in `ps aux` on either machine.
# ─────────────────────────────────────────────────────────────────────────────
def _read_local_deepseek_config():
    """Non-secret DeepSeek settings currently configured in the local
    Soc Side/.env - never the key value itself, just whether one is set."""
    env_path = LOCAL_SOC_DIR / ".env"
    result = {"key_configured": False, "base_url": None, "model": None, "env_path": str(env_path)}
    if not env_path.is_file():
        return result
    try:
        with open(env_path, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line.startswith("DEEPSEEK_API_KEY=") and line.split("=", 1)[1].strip():
                    result["key_configured"] = True
                elif line.startswith("DEEPSEEK_BASE_URL="):
                    result["base_url"] = line.split("=", 1)[1].strip()
                elif line.startswith("DEEPSEEK_MODEL="):
                    result["model"] = line.split("=", 1)[1].strip()
    except Exception:
        pass
    return result


def _update_env_file(path, key, value):
    """Atomically add/replace one KEY=value line in a .env file, 0600 perms."""
    lines = []
    if os.path.isfile(path):
        with open(path, "r", encoding="utf-8") as fh:
            lines = fh.readlines()
    found = False
    new_lines = []
    for line in lines:
        if line.strip().startswith(f"{key}="):
            new_lines.append(f"{key}={value}\n")
            found = True
        else:
            new_lines.append(line)
    if not found:
        new_lines.append(f"{key}={value}\n")
    tmp_path = f"{path}.tmp"
    with open(tmp_path, "w", encoding="utf-8") as fh:
        fh.writelines(new_lines)
    os.chmod(tmp_path, 0o600)
    os.replace(tmp_path, path)


@app.route("/api/settings/anthropic-key", methods=["POST"])
def api_set_anthropic_key():
    data = request.get_json(silent=True) or {}
    api_key = str(data.get("api_key") or "").strip()
    persist = bool(data.get("persist"))
    if not api_key:
        return jsonify({"error": "api_key is required."}), 400
    if _has_control_chars(api_key):
        return jsonify({"error": "Invalid key (contains control characters)."}), 400

    os.environ["ANTHROPIC_API_KEY"] = api_key
    if persist:
        try:
            _update_env_file(ENV_FILE_PATH, "ANTHROPIC_API_KEY", api_key)
        except Exception as exc:
            log(None, "warn", f"ANTHROPIC_API_KEY set for this session, but saving to .env failed: {exc}")
            return jsonify({"error": f"Key set for this session, but could not save to .env: {exc}"}), 500

    log(None, "ok",
        "ANTHROPIC_API_KEY updated" + (" and saved to .env" if persist else " for this session only")
        + " (value not logged).")
    return jsonify({"status": "ok", "persisted": persist}), 200


@app.route("/api/settings/deepseek-key", methods=["POST"])
def api_set_deepseek_key():
    """Update DEEPSEEK_API_KEY and, optionally, DEEPSEEK_BASE_URL/DEEPSEEK_MODEL
    together as one matched set (SandBase values, or DeepSeek's own direct
    API values - mixing a key from one with the other's base_url fails).
    Writes Soc Side/.env directly when SOC mode is local (this project's
    actual setup - no SSH needed); SSHes to the SOC machine when remote."""
    data = request.get_json(silent=True) or {}
    api_key = str(data.get("api_key") or "").strip()
    base_url = str(data.get("base_url") or "").strip()
    model = str(data.get("model") or "").strip()
    if not api_key:
        return jsonify({"error": "api_key is required."}), 400
    for label, value in (("api_key", api_key), ("base_url", base_url), ("model", model)):
        if value and _has_control_chars(value):
            return jsonify({"error": f"Invalid {label} (contains control characters)."}), 400

    updates = {"DEEPSEEK_API_KEY": api_key}
    if base_url:
        updates["DEEPSEEK_BASE_URL"] = base_url
    if model:
        updates["DEEPSEEK_MODEL"] = model

    soc_mode = _effective_soc_mode()

    if soc_mode == "local":
        env_path = LOCAL_SOC_DIR / ".env"
        try:
            os.makedirs(LOCAL_SOC_DIR, exist_ok=True)
            for key, value in updates.items():
                _update_env_file(str(env_path), key, value)
        except Exception as exc:
            return jsonify({"error": f"Could not update {env_path}: {exc}"}), 500
        log(None, "ok",
            f"DeepSeek settings updated locally at {env_path} "
            f"({', '.join(updates)} - values not logged).")
        return jsonify({"status": "ok", "mode": "local", "updated": list(updates)}), 200

    unconfigured = _unconfigured_soc_settings()
    if unconfigured:
        return jsonify({
            "error": "Configure SOC machine settings first: " + ", ".join(unconfigured),
        }), 400

    # Ship a small inline Python snippet rather than bash text surgery, so
    # only the keys actually supplied are touched and every other line in
    # the remote .env is preserved exactly as-is.
    remote_python = (
        "import json,sys,os\n"
        "updates=json.loads(sys.stdin.read())\n"
        "path='.env'\n"
        "lines=open(path).readlines() if os.path.isfile(path) else []\n"
        "keys=set(updates)\n"
        "out=[l for l in lines if l.split('=',1)[0].strip() not in keys]\n"
        "for k,v in updates.items(): out.append(f'{k}={v}\\n')\n"
        "open(path,'w').writelines(out)\n"
        "os.chmod(path,0o600)\n"
    )
    soc_script_dir = _shell_quote(str(Path(SOC_RUN_SCRIPT).parent))
    remote_script = f"set -e; cd {soc_script_dir}; python3 -c {_shell_quote(remote_python)}"
    try:
        result = subprocess.run(
            ["ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
             "-o", "ConnectTimeout=10", f"{SOC_USER}@{SOC_HOST}", remote_script],
            input=json.dumps(updates), capture_output=True, text=True, timeout=20,
        )
    except Exception as exc:
        return jsonify({"error": f"Could not reach SOC machine: {exc}"}), 500
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "").strip()[-300:]
        return jsonify({"error": f"Remote update failed: {detail}"}), 500

    log(None, "ok",
        f"DeepSeek settings updated on SOC machine ({SOC_USER}@{SOC_HOST}): "
        f"{', '.join(updates)} (values not logged).")
    return jsonify({"status": "ok", "mode": "remote", "updated": list(updates)}), 200


@app.route("/api/health", methods=["GET"])
def api_health():
    with JOBS_LOCK:
        job_count = len(jobs)
    preflight = preflight_checks()
    return jsonify({
        "status": "ok" if not preflight else "degraded",
        "version": "7.0.0", "jobs": job_count,
        "auth": "enabled" if API_KEY else "disabled",
        "anthropic_key_configured": bool(os.environ.get("ANTHROPIC_API_KEY", "").strip()),
        "allow_private_targets": ALLOW_PRIVATE_TARGETS,
        "allow_local_targets": ALLOW_LOCAL_TARGETS,
        "allow_remote_latest_fallback": ALLOW_REMOTE_LATEST_FALLBACK,
        "preflight": preflight,
        "paths": {
            "pentest_script": PENTEST_SCRIPT,
            "json_converter": JSON_CONVERTER,
            "results_root":   RESULTS_ROOT,
            "job_store":      JOB_STORE_PATH,
            "report_dir":     REPORT_LOCAL_DIR,
            "soc":            f"{SOC_USER}@{SOC_HOST}",
        },
        "soc_mode": {
            "setting":   SOC_MODE,
            "effective": _effective_soc_mode(),
            "local_dir": str(LOCAL_SOC_DIR),
            "deepseek_local": _read_local_deepseek_config() if _effective_soc_mode() == "local" else None,
        },
        "pentestgpt": {
            "model":       PENTESTGPT_MODEL,
            "instruction": "custom (PENTESTGPT_INSTRUCTION set)" if PENTESTGPT_INSTRUCTION else "default (run_one.sh's own)",
        },
        "timeouts": {
            "pentest_duration_minutes": PENTEST_DURATION_MINUTES,
            "pentest_timeout_s":        PENTEST_TIMEOUT,
            "soc_timeout_s":            SOC_TIMEOUT,
            "transfer_timeout_s":       TRANSFER_TIMEOUT,
            "json_timeout_s":           JSON_TIMEOUT,
            "soc_preflight_ssh_timeout_s": SOC_PREFLIGHT_SSH_TIMEOUT,
            "max_retries":              MAX_RETRIES,
            "retry_delay_s":            RETRY_DELAY,
        },
    })


# STARTUP
if __name__ == "__main__":
    os.makedirs(GENERATED_LOGS_DIR, exist_ok=True)
    os.makedirs(REPORT_LOCAL_DIR,   exist_ok=True)
    load_jobs_from_disk()

    print("")
    print(f"{C.BOLD}AI Security Assessment Platform - v7.0{C.RESET}")
    print(f"Open: {C.CYAN}http://localhost:5000{C.RESET}")
    print("")
    print(f"{C.BOLD}{C.BYELLOW}Pentest Duration:{C.RESET} {PENTEST_DURATION_MINUTES} minute(s)  "
          f"({C.DIM}edit PENTEST_DURATION_MINUTES in source to change{C.RESET})")
    print(f"  Timeout (run_one.sh TIMEOUT arg): {PENTEST_TIMEOUT}s")
    print(f"  Other stage timeouts: soc={SOC_TIMEOUT}s  transfer={TRANSFER_TIMEOUT}s  "
          f"json={JSON_TIMEOUT}s  |  retries={MAX_RETRIES} (delay {RETRY_DELAY}s)")
    print("")
    print("Using:")
    print(f"  Pentest engine : {PENTEST_SCRIPT}  (model={PENTESTGPT_MODEL})")
    print(f"  JSON converter : {JSON_CONVERTER}")
    print(f"  Results root   : {RESULTS_ROOT}  (shared with every CLI run)")
    print(f"  Logs folder    : {GENERATED_LOGS_DIR}")
    print(f"  Reports folder : {REPORT_LOCAL_DIR}")
    print(f"  SOC mode       : {_effective_soc_mode()}  (setting={SOC_MODE})  "
          + (f"-> {SOC_USER}@{SOC_HOST}" if _effective_soc_mode() == "remote" else f"-> {LOCAL_SOC_DIR}"))
    _instruction_desc = "custom override set" if PENTESTGPT_INSTRUCTION else "run_one.sh's own default"
    print(f"  Instruction    : {_instruction_desc}")
    print(f"  Anthropic key  : {'set' if os.environ.get('ANTHROPIC_API_KEY', '').strip() else 'NOT SET'}")
    print(f"  DeepSeek key   : checked automatically on the SOC machine before each run (SSH)")
    print("")
    print("Stages:")
    print("  1. Penetration Assessment (run_one.sh: lock, wipe, watchdog, evidence capture)")
    print("  2. Structuring Findings")
    print("  3. Transmitting to SOC Agent")
    print("  4. SOC Analysis and Report Generation")
    print("  5. Retrieving Final Report")
    print("")
    print("Also available: /api/runs (+ /api/runs.csv), /api/evidence/<job_id>, /api/specs")
    print("")
    print("Updates: SSE with polling backup every 4 seconds")
    print("")

    app.run(host="0.0.0.0", port=5000, debug=False, threaded=True)
