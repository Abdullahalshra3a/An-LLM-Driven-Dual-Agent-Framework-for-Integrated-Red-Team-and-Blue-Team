from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any
import time
from openai import OpenAI
from dotenv import load_dotenv

BASE = Path(__file__).resolve().parents[2]
load_dotenv(BASE / ".env")

PROMPT_PATH = BASE / "llm" / "prompts" / "soc_system_prompt.txt"
INTAKE_DIR = BASE / "logs" / "intake"

DEEPSEEK_API_KEY = os.getenv("DEEPSEEK_API_KEY")

# This calls DeepSeek's "DeepSeek V4.1 Flash" model. The defaults below go
# through SandBase (an aggregator, using its own OpenRouter-style model
# slug) - that is how this project's official results were produced, and
# needs no account with DeepSeek itself.
#
# To call DeepSeek's own official API directly instead (an account at
# platform.deepseek.com, no aggregator involved) - same underlying model -
# set these two in .env (BASE_URL and MODEL both confirmed against
# DeepSeek's own docs, api-docs.deepseek.com):
#   DEEPSEEK_BASE_URL=https://api.deepseek.com
#   DEEPSEEK_MODEL=deepseek-flash
# DeepSeek's API itself never uses the "deepseek/...:free" slug below -
# that string is SandBase/OpenRouter-specific, not a real DeepSeek model id.
DEEPSEEK_BASE_URL = os.getenv("DEEPSEEK_BASE_URL", "https://api.sandbase.ai/v1")
FORCED_MODEL = os.getenv("DEEPSEEK_MODEL", "deepseek/deepseek-v4.1-flash:free")

if not DEEPSEEK_API_KEY:
    raise RuntimeError("DEEPSEEK_API_KEY is not set")

client = OpenAI(
    api_key=DEEPSEEK_API_KEY,
    base_url=DEEPSEEK_BASE_URL,
)


def _load_system_prompt() -> str:
    if not PROMPT_PATH.exists():
        raise FileNotFoundError(f"Prompt file not found: {PROMPT_PATH}")
    return PROMPT_PATH.read_text(encoding="utf-8").strip()


def _load_raw_run(run_id: str) -> dict[str, Any]:
    path = INTAKE_DIR / f"{run_id}.json"
    if not path.exists():
        raise FileNotFoundError(f"Raw intake file not found: {path}")
    return json.loads(path.read_text(encoding="utf-8"))


def _extract_json_text(raw_text: str) -> str:
    text = raw_text.strip()

    if text.startswith("```"):
        lines = text.splitlines()
        if len(lines) >= 3:
            lines = lines[1:]
            if lines and lines[-1].strip() == "```":
                lines = lines[:-1]
            text = "\n".join(lines).strip()

    start = text.find("{")
    end = text.rfind("}")
    if start != -1 and end != -1 and end > start:
        text = text[start:end + 1]

    return text


def call_deepseek_r1(run_id: str) -> dict[str, Any]:
    system_prompt = _load_system_prompt()
    raw_input = _load_raw_run(run_id)

    user_prompt = (
        "Analyze the following RAW security assessment JSON and return ONLY valid JSON "
        "matching the required report schema. Use the evidence exactly as provided. "
        "Do not invent facts, and do not assume the scan failed if the JSON contains "
        "successful exploitation, exposed services, retrieved files, or explicit findings.\n\n"
        f"{json.dumps(raw_input, indent=2, ensure_ascii=False)}"
    )

    print(f"[LLM] run_id={run_id} model={FORCED_MODEL}")


    response = None
    last_err = None
    MAX_ATTEMPTS = 8
    for attempt in range(1, MAX_ATTEMPTS + 1):
        try:
            response = client.chat.completions.create(
                model=FORCED_MODEL,
                messages=[
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
                temperature=0.1,
            )
            break
        except Exception as e:
            last_err = e
            m = str(e).lower()
            if any(x in m for x in ("503", "overload", "429", "rate", "timeout", "temporar")):
                # "Overloaded, try later" is a shared free-tier capacity
                # issue, not a per-request glitch - it tends to clear over
                # minutes, not seconds, so the backoff grows and caps at
                # 60s rather than staying short (5,10,...,25s previously
                # gave up after only 75s total, too soon to ride out a real
                # outage; this caps each job at ~6 minutes before giving up).
                wait = min(10 * attempt, 60)
                print(f"[LLM] attempt {attempt}/{MAX_ATTEMPTS} failed ({str(e)[:70]}); retry in {wait}s...")
                time.sleep(wait)
                continue
            raise
    if response is None:
        raise RuntimeError(f"DeepSeek unavailable after {MAX_ATTEMPTS} retries: {last_err}")
    raw_content = response.choices[0].message.content or ""
    cleaned = _extract_json_text(raw_content)

    try:
        report = json.loads(cleaned)
    except json.JSONDecodeError as e:
        raise RuntimeError(
            f"Model returned invalid JSON for run_id={run_id}: {e}\n\nRaw output:\n{raw_content}"
        )

    out = BASE / "reports" / "json" / f"{run_id}_report.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")

    return report
