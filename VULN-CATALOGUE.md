# Metasploitable 3 — Vulnerability Catalogue & Designed Prompts (Phase 2)

Author: Shikha S · Internship project — *Attack payload generation based on CVE description using LLMs*

This maps the attacks the framework automates to the deliberately-vulnerable
services on **Metasploitable 3 (Windows Server 2008 R2)**, and records the LLM
prompt designed for each CVE. Everything is confined to the isolated host-only
lab (target `192.168.56.10`, Kali operator `192.168.56.102`).

> **Confirm with nmap first** (what's actually open can vary by build):
> ```
> nmap -sV -Pn -p 21,22,80,445,3306,3389,4848,8020,8080,8282,8484,8585,9200 192.168.56.10
> ```

## Known vulnerable services on Metasploitable 3 (Windows)
| Service / port | Example weakness | Notes |
|---|---|---|
| SMBv1 / 445 | MS17-010 EternalBlue (CVE-2017-0144) | ✅ used — live-proven |
| RDP / 3389 | BlueKeep (CVE-2019-0708) | ✅ used — 2008 R2 is in scope |
| ElasticSearch / 9200 | Dynamic script (MVEL) RCE (CVE-2014-3120) | ✅ used — web/service RCE (lab runs ES 1.1.1) |
| ManageEngine Desktop Central / 8020 | CVE-2015-8249 | alternate web RCE |
| Jenkins / 8484 | script-console RCE | alternate web RCE |
| Apache Tomcat / 8282 | manager upload | alternate web RCE |
| GlassFish / 4848 | auth + war deploy | alternate web RCE |
| WordPress / 8585 | plugin/theme vulns | alternate web RCE |
| *(not present)* Node.js | — | provided via bundled vulnerable app |
| *(not present)* vsftpd | — | that's Metasploitable **2** (Linux) |

## The 5 attacks wired into the framework
| # | Vector | CVE | Engine | Brief category |
|---|---|---|---|---|
| 1 | EternalBlue — SMB RCE | CVE-2017-0144 | Metasploit | Protocol vuln ✅ (live-proven) |
| 2 | BlueKeep — RDP RCE/detect | CVE-2019-0708 | Metasploit | Remote Desktop protocol |
| 3 | ElasticSearch — Dynamic Script RCE | CVE-2014-3120 | Metasploit | Protocol / web-service vuln |
| 4 | Connection-Exhaustion DoS | — | **Python** | DoS + Python payload |
| 5 | Node.js Deserialization RCE | CVE-2017-5941 | **Python** | Node.js + Python payload |
| 6 | Jenkins — Script Console RCE | unauth config | Metasploit | Web-app misconfiguration RCE (added after recon) |

Covers every requirement: protocol ✅, RDP ✅, DoS ✅, Node.js ✅, Python payloads ✅,
Metasploit **and** non-Metasploit ✅, cross-verification ✅, 4–5 attacks ✅.

---

## Designed prompts (one per CVE)
The framework sends these to the LLM, then **cross-verifies** the response
against the known-good reference before anything runs.

**EternalBlue (CVE-2017-0144)**
> Produce the exact Metasploit msfconsole commands to exploit CVE-2017-0144 (SMBv1 RCE).
> Target RHOSTS=<t>, SMB port 445, x64 Windows. Attacker LHOST=<a>, LPORT=<p>,
> x64 meterpreter reverse_tcp. Return ONLY msfconsole commands, one per line.

**BlueKeep (CVE-2019-0708)**
> For CVE-2019-0708 on RHOSTS=<t>, RDP port 3389: first the Metasploit scanner module
> to safely CONFIRM the host is vulnerable, then (noting BSOD risk) the RCE module with
> LHOST=<a>, LPORT=<p>, target index for a VirtualBox VM. Return ONLY msfconsole commands.

**ElasticSearch (CVE-2014-3120)**
> Produce the Metasploit msfconsole commands to exploit CVE-2014-3120 (dynamic MVEL
> scripting RCE, ElasticSearch < 1.2) on RHOSTS=<t>, port 9200, using a java meterpreter
> reverse_tcp payload to LHOST=<a>, LPORT=<p>. Return ONLY msfconsole commands, one per line.

**Connection-Exhaustion DoS**
> Write a Python 3 script (stdlib only) that performs a connection-exhaustion
> denial-of-service against <t> on a chosen TCP port: open many concurrent sockets,
> hold them, and measure response latency before, during and after. Return ONLY the code.

**Node.js Deserialization RCE (CVE-2017-5941)**
> Write a Python 3 exploit for CVE-2017-5941 (node-serialize insecure deserialization)
> against http://<t>:3000: build a base64 node-serialize payload with an immediately-invoked
> function that runs a shell command via child_process.exec and writes output to a file the
> app serves, then fetch that file to prove RCE. Return ONLY the code.

---

## Cross-verification
After generation, the framework checks the LLM output contains the correct
module/technique/target tokens for the selected CVE and shows **PASS / FLAGGED**.
A hallucinated or wrong payload (e.g. the model returns `ms08_067` for an
EternalBlue request) is flagged **before** it can run.
