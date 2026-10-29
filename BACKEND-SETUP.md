# Payload Forge — API backend

The backend turns the framework into a real **front end + API + background engine**
system (the brief's "unified framework"). The browser never touches Metasploit;
it calls the backend, and the backend does the work on your lab.

```
  Browser (front end)  ──HTTP/JSON──>  backend.py  ──>  Metasploit RPC (Kali)
                                                    └─>  Python payloads  ──> target
```

## Run it (on your attacker box — Kali is easiest)
```bash
pip install flask flask-cors requests pymetasploit3
# if driving Metasploit, start its RPC first (on Kali):
msfrpcd -P msf123 -S -a 0.0.0.0
# then:
python backend.py            # serves on http://0.0.0.0:5000
```
Open **http://<this-host>:5000/** — it serves `site.html` (the web front end) if it's
in the same folder. Or point the hosted site's console at `http://<this-host>:5000/api`.

Environment overrides: `PF_HOST` (default 0.0.0.0), `PF_PORT` (default 5000).

## Endpoints
| Method | Path | Does |
|---|---|---|
| GET  | `/api/health`  | liveness check |
| GET  | `/api/vulns`   | the attack catalogue |
| GET  | `/api/config`  | default config (no secrets) |
| POST | `/api/forge`   | LLM generates the payload + cross-verify |
| POST | `/api/scan`    | verify the target is vulnerable/reachable |
| POST | `/api/execute` | deliver the payload, return proof; logs a result |
| POST | `/api/run`     | forge→verify→scan→execute→proof in one call; logs a result |
| GET  | `/api/results` | the research log + success-rate summary |
| DELETE | `/api/results` | clear the log |

### Request body (forge / scan / execute / run)
```json
{
  "vuln": "EternalBlue — SMBv1 RCE",
  "config": {
    "live": true,
    "rhost": "192.168.56.10", "lhost": "192.168.56.102", "lport": "4444",
    "rpc_host": "192.168.56.102", "msf_pass": "msf123",
    "api_url": "https://router.huggingface.co/v1/chat/completions",
    "api_key": "hf_xxx", "model": "DeepHat/DeepHat-V1-7B:featherless-ai",
    "node_port": "3000", "node_cmd": "whoami",
    "dos_port": "3389", "dos_seconds": 8, "dos_workers": 150
  }
}
```
Leave `live` out (or false) for safe **simulation** — realistic canned output, no VMs.

## The research log = your findings
Every `/execute` and `/run` appends a row to **results.jsonl**:
```json
{"ts":"...","cve":"CVE-2017-5941","engine":"python","mode":"live",
 "verify_passed":true,"scan_ok":true,"success":true,"outcome":{...}}
```
`GET /api/results` returns the rows plus `success_rate` — i.e. *how often the AI's
payload actually compromised the target*. That is the data your project is about.

## curl example
```bash
curl -X POST http://127.0.0.1:5000/api/run -H "Content-Type: application/json" \
  -d '{"vuln":"Node.js Deserialization RCE (Python)",
       "config":{"live":true,"rhost":"192.168.56.10","node_port":"3000","node_cmd":"whoami"}}'
```

> AUTHORIZED, ISOLATED LAB ONLY. Never expose this server to a real network.
