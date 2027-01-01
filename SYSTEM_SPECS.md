# System & Software Specifications

Generated: 2027-01-01T08:16:45Z

## Host Operating System
```
Linux ABD-ALQ 6.18.33.2-microsoft-standard-WSL2 #1 SMP PREEMPT_DYNAMIC Thu Jun 18 21:54:43 UTC 2026 x86_64 GNU/Linux
---
NAME="Kali GNU/Linux"
VERSION="2026.4"
```

## Hardware
```
CPU cores: 12
Architecture:                            x86_64
CPU(s):                                  12
Model name:                              AMD Ryzen 7 7445HS w/ Radeon 740M Graphics
NUMA node0 CPU(s):                       0-11
---
               total        used        free      shared  buff/cache   available
Mem:           5.8Gi       2.3Gi       221Mi       100Mi       3.5Gi       3.5Gi
Swap:          2.0Gi       156Mi       1.8Gi
---
Filesystem      Size  Used Avail Use% Mounted on
/dev/sdd       1007G   12G  945G   2% /
```

## Docker
```
Docker version 28.5.2+dfsg4, build 9cc6dea35e9a963f281434761c656fba4ac43aed
 Server Version: 28.5.2+dfsg4
 Storage Driver: overlay2
 Cgroup Driver: systemd
 Cgroup Version: 2
```

## PentestGPT (Red Team agent container)
```
pentestgpt 1.0.0
Container image:
pentestgpt:latest
Container base OS:
NAME="Ubuntu"
VERSION="24.04.5 LTS (Noble Numbat)"
Python inside container:
Python 3.12.3
```

## Host Python (SOC side virtual environment)
```
Python 3.14.10
---installed packages (pip freeze)---
annotated-doc==0.0.7
annotated-types==0.9.0
anyio==4.17.0
blinker==1.9.0
certifi==2026.11.20
charset-normalizer==3.5.3
click==8.5.1
distro==1.9.0
fastapi==0.170.8
Flask==3.0.3
Flask-Cors==4.0.1
h11==0.16.0
httpcore==1.0.9
httpx==0.27.2
idna==3.22
itsdangerous==2.2.0
Jinja2==3.1.6
lxml==6.2.1
MarkupSafe==3.0.4
numpy==2.6.0
openai==1.35.0
opentelemetry-api==1.46.2
pandas==3.1.2
pydantic==2.14.4
pydantic_core==2.50.5
python-dateutil==4.0.0
python-docx==1.1.2
python-dotenv==1.0.1
requests==2.31.0
sniffio==1.3.1
starlette==1.11.2
tqdm==4.70.2
typing-inspection==0.4.5
typing_extensions==4.16.0
tzdata==2026.6
urllib3==2.8.1
uvicorn==0.58.0
Werkzeug==3.1.9
```

## VPN (HackTheBox lab connectivity)
```
OpenVPN 2.7.10 x86_64-pc-linux-gnu [SSL (OpenSSL)] [LZO] [LZ4] [EPOLL] [PKCS11] [MH/PKTINFO] [AEAD] [DCO]
```

## Exact LLM Model Identifiers Used
```
Red Team agent (PentestGPT exploitation):  claude-sonnet-5-6   (Anthropic API)
Log-to-JSON converter:                     claude-haiku-4-5-20251001   (Anthropic API)
SOC / Blue Team analyzer:                  deepseek/deepseek-v4.1-flash:free   (via SandBase API)
```

## Experiment Tooling Versions
```
68630db Fix truncated PentestGPT instruction in run_pentest.sh; untrack stale .pyc files
PentestGPT pinned version: v1.0.0 (pre-refactor CLI, via git archive)
```
