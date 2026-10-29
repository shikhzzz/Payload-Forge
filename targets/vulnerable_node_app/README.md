# Vulnerable Node.js app — CVE-2017-5941 target (lab only)

A tiny Express app that calls `node-serialize.unserialize()` on an
attacker-controlled cookie → remote code execution. It exists **only** as a
target for the Payload Forge framework in an isolated lab.

> ⚠️ Metasploitable 3 does **not** ship with Node.js, so this provides the
> Node.js attack surface your brief asks for. Run it on whichever lab host you
> want to be the victim (Kali is easiest: `sudo apt install -y nodejs npm`).

## Run it
```bash
cd vulnerable_node_app
npm install          # pulls express, cookie-parser, node-serialize
node server.js       # listens on 0.0.0.0:3000
```

## Attack it (from Payload Forge)
1. In the sidebar, set **Target host (RHOSTS)** to the IP running this app and
   **Node app port** to `3000`.
2. Select vector **"Node.js Deserialization RCE (Python)"**.
3. Forge → Scan → Execute. The framework sends a crafted `profile` cookie and
   reads back `/rce_proof.txt` to prove command execution.

## Or attack it standalone
```bash
python3 ../../payloads/node_serialize_exploit.py --target <APP_IP> --port 3000 --cmd whoami
```

After a run, delete `rce_proof.txt` from this folder to reset.
