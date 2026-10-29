# AI-Powered Exploit Automation Framework (Phase 2)

A web interface that turns the manual "CVE → LLM → exploit" process into a
one-click automated workflow. Built with Streamlit (Python).

**Flow:** Select vulnerability → AI generates the attack → verify target →
launch exploit → proof of control — all from the browser.

---

## Quick start (Demo mode — works anywhere, no VMs needed)

```bash
pip install streamlit requests
streamlit run app.py
```

It opens in your browser (usually http://localhost:8501). Leave **LIVE mode OFF**
in the sidebar and click through Steps 1–5 — it shows the full EternalBlue
workflow with realistic output. This is what you demo next week even if the
live wiring isn't finished.

---

## Going LIVE (real attack against your isolated lab)

Only on your **isolated host-only lab**, with Kali + the target VM running.

1. **Install the extra library on Kali:**
   ```bash
   pip install pymetasploit3
   ```
2. **Start Metasploit's RPC server** (so the web app can drive Metasploit):
   ```bash
   msfrpcd -P yourpassword -S -a 127.0.0.1
   ```
3. In the app sidebar: turn on **LIVE mode**, set the **Attacker/Target IPs**,
   the **Metasploit RPC password**, and (for AI generation) your **LLM API
   endpoint + key**.
4. Click through the steps — it now runs the real scanner and exploit via
   Metasploit and reads back the live session.

> The LLM call in `llm_generate()` uses an OpenAI-compatible endpoint by
> default (e.g. Featherless, which hosts WhiteRabbitNeo). Adjust the URL/model
> in the sidebar or in that function to match whatever endpoint you use.

---

## Adding more attacks (DoS, RDP/BlueKeep, vsftpd, Node.js …)

Everything is driven by the `VULNS` dictionary at the top of `app.py`. Add an
entry with the CVE, service, Metasploit module (or mark it `python-based`),
payload, and description, and it appears in the dropdown automatically. For
Python-based payloads (e.g. a DoS flood or a Node.js exploit script), add a
branch in `run_exploit()` that runs your Python script instead of Metasploit.

## Attacks wired in (5)
| # | Vector | CVE | Engine | Status |
|---|---|---|---|---|
| 1 | EternalBlue — SMB RCE | CVE-2017-0144 | Metasploit | ✅ live-proven |
| 2 | BlueKeep — RDP | CVE-2019-0708 | Metasploit | wired, test pending |
| 3 | ElasticSearch — Dynamic Script RCE | CVE-2014-3120 | Metasploit | wired, test pending |
| 4 | Connection-Exhaustion DoS | — | Python | ✅ runs + measures |
| 5 | Node.js Deserialization RCE | CVE-2017-5941 | Python | ✅ RCE proven locally |
| 6 | Jenkins — Script Console RCE | unauth config | Metasploit | ✅ open on lab (8484) |

## Project layout
```
app.py                               the GUI framework (Streamlit)
payloads/dos_flood.py                Python DoS payload (standalone + used by app)
payloads/node_serialize_exploit.py   Python Node.js RCE exploit (standalone + used by app)
targets/vulnerable_node_app/         deliberately vulnerable Node app (Node.js attack surface)
VULN-CATALOGUE.md                    Metasploitable 3 vulns + the designed prompt per CVE
```

## Roadmap to the full brief
- [x] Front-end GUI interface (this app)
- [x] EternalBlue automated end-to-end (live-proven)
- [x] Live LLM (DeepHat/WhiteRabbitNeo) + Metasploit RPC wiring
- [x] 5 attacks: EternalBlue, BlueKeep (RDP), ElasticSearch, Python DoS, Node.js RCE
- [x] Python-based payload runner alongside Metasploit
- [x] Cross-verification of each generated payload (PASS / FLAGGED)
- [x] Catalogue Metasploitable 3 vulnerabilities + tuned prompt per vuln
- [ ] Live-test BlueKeep + ElasticSearch against the lab (needs nmap confirm)
- [ ] Add a valid HF token for live LLM generation

Author: Shikha S
