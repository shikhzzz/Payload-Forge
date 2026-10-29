# Payload Forge

**An AI-driven exploit-generation framework.** Give it a CVE — a locally-hosted language model reads the vulnerability's own description, writes the exploit, cross-verifies it against a known-good reference, executes it against an isolated lab target, and proves the result with captured evidence. One pipeline, end to end, fully offline.

> A vulnerability is only a *description* until someone writes the exploit. Payload Forge closes that gap — and earns trust the only way that counts: by running the attack on an authorized lab and showing what happened.

Built as a cybersecurity research project at **IIT Ropar** (under Dr. Basant Subba) to study how reliably a local LLM can turn published CVE text into working exploits — and where it fails. The gap between *generated* and *landed* is the research finding.

---

## What it does

Type a CVE (or let the agent choose one), and the framework runs a five-stage pipeline:

| Stage | What happens |
|-------|--------------|
| **1 · Select** | Pick a vulnerability from the library, or point the autonomous agent at a target. |
| **2 · Forge** | A local LLM receives the CVE description through a prompt tuned for that flaw class and writes the exact attack procedure. |
| **3 · Verify** | The generated output is cross-checked against a known-good reference. A hallucinated or wrong payload is flagged, not fired. |
| **4 · Execute** | The attack is delivered via the Metasploit RPC or a native Python runner — whichever the vulnerability calls for. |
| **5 · Prove** | The console captures the evidence: an open session, command output from an RCE, or measured impact from a denial-of-service. |

Everything runs **locally and offline** — the model is self-hosted, with no reliance on paid or cloud APIs.

## Features

- **AI exploit generation** — give it a CVE; the model writes the Metasploit/Python exploit itself from the description alone (no pre-wired module).
- **Curated, verified exploits** — a vetted, live-proven path for when you want reliability over experimentation.
- **Autonomous pentest agent** — hand it a single IP: it runs nmap recon, picks the vulnerability itself, generates the exploit, executes it, and writes a full penetration-test report.
- **Searchable vulnerability library** — 100+ well-known CVEs with instant autocomplete, class/port/service metadata, and live NVD lookup for anything not in the local catalogue.
- **Interactive live session** — after an exploit lands, open a shell on the victim: run commands or use one-click actions (getuid, sysinfo, process list, hash dump, screenshot).
- **Denial-of-service attacks** — a non-destructive connection-exhaustion flood, and the real MS12-020 RDP crash (CVE-2012-0152) that BSODs unpatched Windows targets.
- **Cross-verification** — every generated exploit is scored against ground truth before execution.
- **Benchmark & results report** — every run is logged; a downloadable report scores success rate, verification pass rate, auto-corrections and timing, broken down by CVE, model and engine.
- **Architecture-aware execution** — automatic x86/x64 module selection, credentialed-exploit handling, a self-correction/retry loop, and session-aware verification.

## Architecture

```
Browser UI (site.html, 3D console)
        │  HTTP / JSON
        ▼
Flask backend (backend.py)  ──►  Engine (engine.py)
        │                               │
        │                               ├─► Metasploit RPC (pymetasploit3 / msfrpcd)
        │                               ├─► Native Python runners (DoS, SQLi, FTP, SSH, NFS, …)
        │                               └─► Local LLM via OpenAI-compatible API (Ollama)
        ▼
Results log (results.jsonl)  ──►  Benchmark report
```

- **Frontend** — a single self-contained HTML page (3D WebGL console, inlined so it runs with no internet).
- **Backend** — Flask, exposing the forge / scan / execute / autonomous / session / benchmark endpoints.
- **Engine** — framework-agnostic orchestration: prompt construction, command extraction, verification, Metasploit and Python execution, session interaction.
- **Model** — WhiteRabbitNeo (a security-tuned Qwen2.5-Coder) served locally via Ollama's OpenAI-compatible endpoint.

## Tech stack

`Python` · `Flask` · `Metasploit` · `pymetasploit3` · `nmap` · `Ollama / local LLM` · `paramiko` · `requests` · `HTML/CSS/JS` · `three.js`

## Lab environment

Developed and validated against an **isolated, host-only lab network (`192.168.56.0/24`)**:

| Target | Role |
|--------|------|
| Kali Linux | Attacker — runs the framework, Metasploit RPC |
| Metasploitable 2 | Vulnerable Linux target (Samba, vsftpd, UnrealIRCd, distcc, …) |
| Metasploitable 3 | Vulnerable Windows Server 2008 R2 target |
| Windows 7 (x86 & x64) | Windows targets — EternalBlue, EternalRomance, RDP |

The LLM runs on a separate GPU workstation and is reached over the lab network.

## Getting started

### 1. Model host (GPU workstation)
Install [Ollama](https://ollama.com), pull the model, and expose it on the network:
```bash
# one-time: serve on all interfaces, keep the model resident
#   OLLAMA_HOST=0.0.0.0:11434   OLLAMA_KEEP_ALIVE=-1
ollama run <your-model> ""      # load it into the GPU
```

### 2. Attacker (Kali)
```bash
pip install -r requirements.txt

# start the Metasploit RPC daemon
pkill -9 -f msfrpcd ; sleep 3 ; msfrpcd -P <rpc-pass> -S -a 127.0.0.1 -p 55553

# start the backend
python backend.py
```
Open `http://localhost:5000`, set your target (RHOST) and the LLM API URL in the config panel, enable **Live** mode, and forge.

> Without the backend, the UI runs in a built-in **simulation mode** so you can explore the whole flow safely.

## Responsible use

Payload Forge is a research and training tool for **authorized penetration testing only**. It is intended to run exclusively against systems you own or have explicit, written permission to test — here, a private, isolated lab. Using it against any system without authorization is illegal. The author takes no responsibility for misuse.

## Author

**Shikha S** — Cybersecurity & Digital Forensics · AI Security research
Research intern, IIT Ropar (supervised by Dr. Basant Subba).

---

*Screenshots and a short demo walkthrough can be added here.*
