"""
backend.py — Payload Forge API server
-------------------------------------
A small Flask backend that exposes the attack engine over HTTP so a web front
end can drive the whole pipeline. This is the "everything runs in the
background with APIs" layer from the brief.

  Browser (front end)  ──HTTP/JSON──>  backend.py  ──>  Metasploit RPC (Kali)
                                                    └─>  Python payloads  ──> target

Every /execute and /run records a result row to results.jsonl — that log is
the experiment data: for each CVE, did the AI's payload verify, and did it work.

Run (on your attacker box — Kali is easiest, or the Windows laptop):
    pip install flask flask-cors requests pymetasploit3
    python backend.py                      # serves on http://0.0.0.0:5000
Open the front end at  http://<this-host>:5000/  (it serves site.html if present),
or point the hosted site's console at  http://<this-host>:5000/api

AUTHORIZED, ISOLATED LAB ONLY. Do not expose this server to any real network.
Author: Shikha S | Internship project — Phase 2
"""
import os
import json
import time
import datetime as _dt

from flask import Flask, request, jsonify, send_from_directory
try:
    from flask_cors import CORS
    _HAS_CORS = True
except Exception:
    _HAS_CORS = False

import engine

APP_DIR = os.path.dirname(os.path.abspath(__file__))
RESULTS = os.path.join(APP_DIR, "results.jsonl")

app = Flask(__name__)
if _HAS_CORS:
    CORS(app)   # allow the front end to call from another origin (lab network)


def _vuln(key):
    return engine.VULNS.get(key)


def _log(row):
    row = dict(row)
    row["ts"] = _dt.datetime.now().isoformat(timespec="seconds")
    try:
        with open(RESULTS, "a", encoding="utf-8") as f:
            f.write(json.dumps(row) + "\n")
    except Exception:
        pass
    return row


# ---------------------------------------------------------------------------
# meta
# ---------------------------------------------------------------------------
@app.get("/api/health")
def health():
    return jsonify({"ok": True, "service": "payload-forge", "live_ready": True,
                    "attacks": len(engine.VULNS)})


@app.get("/api/vulns")
def vulns():
    return jsonify(engine.catalogue())


@app.get("/api/config")
def config():
    safe = dict(engine.DEFAULTS)
    safe.pop("api_key", None)
    return jsonify(safe)


# ---------------------------------------------------------------------------
# pipeline steps
# ---------------------------------------------------------------------------
def _body():
    data = request.get_json(silent=True) or {}
    return data.get("vuln"), (data.get("config") or {}), data


@app.post("/api/forge")
def forge():
    key, cfg, _ = _body()
    v = _vuln(key)
    if not v:
        return jsonify({"error": f"unknown vuln '{key}'"}), 400
    text, source = engine.llm_generate(v, cfg)
    cv = engine.cross_verify(text, v, cfg)
    return jsonify({"generated": text, "source": source, "verify": cv})


@app.post("/api/scan")
def scan():
    key, cfg, _ = _body()
    v = _vuln(key)
    if not v:
        return jsonify({"error": f"unknown vuln '{key}'"}), 400
    try:
        out, ok = engine.run_scanner(v, cfg)
        return jsonify({"output": out, "ok": ok})
    except Exception as e:
        return jsonify({"output": f"[scan error] {e}", "ok": False})


@app.post("/api/execute")
def execute():
    key, cfg, data = _body()
    v = _vuln(key)
    if not v:
        return jsonify({"error": f"unknown vuln '{key}'"}), 400
    ctx = data.get("context") or {}
    try:
        out, ok, outcome = engine.run_exploit(v, cfg)
        proof = engine.session_proof(cfg) if (ok and v["kind"] == "metasploit") else (out if ok else "")
        _log({"vuln": key, "cve": v["cve"], "engine": v["kind"],
              "mode": "live" if engine.cfg_get(cfg, "live") else "simulation",
              "model": engine.cfg_get(cfg, "model") if engine.cfg_get(cfg, "live") else None,
              "ai_source": ctx.get("ai_source"),
              "verify_passed": ctx.get("verify_passed"),
              "verify_matched": ctx.get("verify_matched"),
              "scan_ok": ctx.get("scan_ok"),
              "executed": True, "success": bool(ok), "outcome": outcome})
        return jsonify({"output": out, "success": bool(ok), "outcome": outcome, "proof": proof})
    except Exception as e:
        _log({"vuln": key, "cve": v["cve"], "engine": v["kind"], "executed": True,
              "success": False, "error": str(e)})
        return jsonify({"output": f"[exploit error] {e}", "success": False, "outcome": {}})


@app.post("/api/run")
def run_full():
    """One-shot: forge -> verify -> scan -> execute -> proof, logged as one row.
       Handy for batch research runs across many CVEs."""
    key, cfg, _ = _body()
    v = _vuln(key)
    if not v:
        return jsonify({"error": f"unknown vuln '{key}'"}), 400
    text, source = engine.llm_generate(v, cfg)
    cv = engine.cross_verify(text, v, cfg)
    scan_out, scan_ok = engine.run_scanner(v, cfg)
    result = {"generated": text, "source": source, "verify": cv,
              "scan": {"output": scan_out, "ok": scan_ok}}
    if scan_ok:
        ex_out, ex_ok, outcome = engine.run_exploit(v, cfg)
        proof = engine.session_proof(cfg) if (ex_ok and v["kind"] == "metasploit") else (ex_out if ex_ok else "")
        result["execute"] = {"output": ex_out, "success": ex_ok, "outcome": outcome, "proof": proof}
    else:
        ex_ok, outcome = False, {}
        result["execute"] = {"output": "[skipped — target not vulnerable/reachable]",
                             "success": False, "outcome": {}}
    row = _log({"vuln": key, "cve": v["cve"], "engine": v["kind"],
                "mode": "live" if engine.cfg_get(cfg, "live") else "simulation",
                "ai_source": source, "verify_passed": cv["passed"], "verify_matched": cv["matched"],
                "scan_ok": scan_ok, "executed": scan_ok, "success": bool(ex_ok), "outcome": outcome})
    result["logged"] = row
    return jsonify(result)


# ---------------------------------------------------------------------------
# results log (the research data)
# ---------------------------------------------------------------------------
@app.get("/api/results")
def results():
    rows = []
    if os.path.exists(RESULTS):
        with open(RESULTS, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    try:
                        rows.append(json.loads(line))
                    except Exception:
                        pass
    runs = len(rows)
    wins = sum(1 for r in rows if r.get("success"))
    verified = sum(1 for r in rows if r.get("verify_passed"))
    return jsonify({"count": runs, "succeeded": wins, "verify_passed": verified,
                    "success_rate": round(wins / runs, 3) if runs else 0.0, "rows": rows})


@app.delete("/api/results")
def clear_results():
    try:
        open(RESULTS, "w").close()
    except Exception:
        pass
    return jsonify({"ok": True})


@app.get("/api/benchmark")
def benchmark():
    """Aggregate every logged run into reliability metrics for the research dashboard."""
    rows = []
    if os.path.exists(RESULTS):
        with open(RESULTS, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    try:
                        rows.append(json.loads(line))
                    except Exception:
                        pass

    def rate(a, b):
        return round(100.0 * a / b, 1) if b else 0.0

    executed = [r for r in rows if r.get("executed")]
    wins = [r for r in executed if r.get("success")]
    verified = [r for r in rows if r.get("verify_passed")]
    with_verify = [r for r in rows if r.get("verify_passed") is not None]
    corrected = [r for r in rows if (r.get("corrected") or (r.get("outcome") or {}).get("corrected"))]
    durs = [r.get("duration_s") for r in rows if isinstance(r.get("duration_s"), (int, float))]

    def group(key):
        g = {}
        for r in executed:
            k = r.get(key) or "—"
            g.setdefault(k, {"runs": 0, "wins": 0})
            g[k]["runs"] += 1
            if r.get("success"):
                g[k]["wins"] += 1
        return [{"name": k, "runs": v["runs"], "wins": v["wins"], "rate": rate(v["wins"], v["runs"])}
                for k, v in sorted(g.items(), key=lambda x: -x[1]["runs"])]

    summary = {
        "total_runs": len(executed),
        "successes": len(wins),
        "success_rate": rate(len(wins), len(executed)),
        "verify_pass_rate": rate(len(verified), len(with_verify)),
        "auto_corrected": len(corrected),
        "avg_duration_s": round(sum(durs) / len(durs), 1) if durs else None,
        "by_cve": group("cve"),
        "by_model": group("model"),
        "by_engine": group("engine"),
    }
    return jsonify({"summary": summary, "rows": rows})


# ---------------------------------------------------------------------------
# FREEFORM — type any CVE; the AI generates with no pre-wired module
# ---------------------------------------------------------------------------
@app.post("/api/cve_desc")
def cve_desc():
    data = request.get_json(silent=True) or {}
    cid = (data.get("cve") or "").strip()
    desc = engine.fetch_cve_desc(cid) if cid else None
    return jsonify({"cve": cid, "desc": desc or "", "found": bool(desc)})


@app.post("/api/forge_cve")
def forge_cve():
    data = request.get_json(silent=True) or {}
    cid = (data.get("cve") or "").strip()
    desc = (data.get("desc") or "").strip()
    cfg = data.get("config") or {}
    if not desc and cid:
        desc = engine.fetch_cve_desc(cid) or ""
    text, source = engine.llm_generate_freeform(cid, desc, cfg)
    cv = engine.cross_verify_freeform(text)
    return jsonify({"generated": text, "source": source, "verify": cv, "desc": desc})


@app.post("/api/execute_cve")
def execute_cve():
    import time as _t
    data = request.get_json(silent=True) or {}
    cid = (data.get("cve") or "").strip()
    desc = (data.get("desc") or "").strip()
    cfg = data.get("config") or {}
    gen = data.get("generated") or ""
    ctx = data.get("context") or {}
    t0 = _t.time()
    try:
        out, ok, outcome = engine.run_freeform(gen, cfg, cid, desc)
        dur = round(_t.time() - t0, 1)
        proof = engine.session_proof(cfg) if ok else ""
        _log({"vuln": "custom:" + (cid or "freeform"), "cve": cid or "custom", "engine": "freeform",
              "mode": "live" if engine.cfg_get(cfg, "live") else "simulation",
              "model": engine.cfg_get(cfg, "model") if engine.cfg_get(cfg, "live") else None,
              "target_os": engine.cfg_get(cfg, "target_os"),
              "ai_source": ctx.get("ai_source"), "verify_passed": ctx.get("verify_passed"),
              "attempts": (outcome or {}).get("attempts", 1),
              "corrected": (outcome or {}).get("corrected", False),
              "duration_s": dur,
              "executed": True, "success": bool(ok), "outcome": outcome})
        return jsonify({"output": out, "success": bool(ok), "outcome": outcome, "proof": proof})
    except Exception as e:
        _log({"vuln": "custom:" + cid, "cve": cid or "custom", "engine": "freeform",
              "executed": True, "success": False, "error": str(e)})
        return jsonify({"output": f"[exploit error] {e}", "success": False, "outcome": {}})


@app.post("/api/pick")
def pick_ep():
    """Autonomous agent — the AI picks ONE CVE to attempt from nmap's services."""
    data = request.get_json(silent=True) or {}
    cfg = data.get("config") or {}
    try:
        return jsonify(engine.pick_target(data.get("services") or [], cfg))
    except Exception as e:
        return jsonify({"cve": "", "reason": f"[error: {e}]"})


@app.post("/api/report")
def report_ep():
    """Autonomous agent — the AI writes the penetration-test report."""
    data = request.get_json(silent=True) or {}
    cfg = data.get("config") or {}
    try:
        return jsonify({"report": engine.generate_report(data.get("engagement") or {}, cfg)})
    except Exception as e:
        return jsonify({"report": f"[error: {e}]"})


@app.post("/api/sessions")
def sessions_ep():
    """List the open Metasploit sessions so the UI can interact with a live shell."""
    data = request.get_json(silent=True) or {}
    cfg = data.get("config") or {}
    try:
        return jsonify({"sessions": engine.list_sessions(cfg)})
    except Exception as e:
        return jsonify({"sessions": [], "error": f"cannot reach Metasploit RPC: {e}"})


@app.post("/api/session/run")
def session_run_ep():
    """Send one command to an open session and return its output (interactive shell)."""
    data = request.get_json(silent=True) or {}
    cfg = data.get("config") or {}
    sid = data.get("session_id")
    cmd = data.get("cmd") or ""
    try:
        return jsonify({"output": engine.session_run(cfg, sid, cmd)})
    except Exception as e:
        return jsonify({"output": f"[-] error: {e}"})


@app.post("/api/analyze")
def analyze_ep():
    """Defensive analysis — static inspection of an uploaded file (blue-team).
    The file is read and hashed only; it is NEVER executed."""
    import base64
    data = request.get_json(silent=True) or {}
    name = (data.get("filename") or "upload.bin").strip()
    try:
        raw = base64.b64decode(data.get("data_b64") or "")
    except Exception:
        return jsonify({"error": "could not decode file data"}), 400
    if not raw:
        return jsonify({"error": "empty file"}), 400
    try:
        return jsonify(engine.analyze_file_bytes(name, raw))
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.post("/api/nmap")
def nmap_scan_ep():
    data = request.get_json(silent=True) or {}
    cfg = data.get("config") or {}
    target = (data.get("target") or engine.cfg_get(cfg, "rhost") or "").strip()
    ports = (data.get("ports") or "").strip()
    if not target:
        return jsonify({"target": "", "output": "[-] no target set", "services": []})
    try:
        out, services = engine.nmap_recon(target, ports, cfg)
        return jsonify({"target": target, "output": out, "services": services or []})
    except Exception as e:
        return jsonify({"target": target, "output": f"[nmap error] {e}", "services": []})


@app.post("/api/suggest")
def suggest_ep():
    data = request.get_json(silent=True) or {}
    cfg = data.get("config") or {}
    services = data.get("services") or []
    try:
        return jsonify({"suggestions": engine.suggest_cves(services, cfg)})
    except Exception as e:
        return jsonify({"suggestions": f"# [error: {e}]"})


# ---------------------------------------------------------------------------
# serve the front end (optional — drop site.html next to this file)
# ---------------------------------------------------------------------------
@app.get("/")
def index():
    for name in ("site.html", "index.html"):
        if os.path.exists(os.path.join(APP_DIR, name)):
            return send_from_directory(APP_DIR, name)
    return ("<pre>Payload Forge API is running.\n"
            "Put site.html next to backend.py to serve the front end here,\n"
            "or point the hosted site's console at this host's /api.\n\n"
            "Endpoints: /api/health /api/vulns /api/forge /api/scan "
            "/api/execute /api/run /api/results</pre>")


@app.get("/<path:path>")
def static_files(path):
    if os.path.exists(os.path.join(APP_DIR, path)):
        return send_from_directory(APP_DIR, path)
    return jsonify({"error": "not found"}), 404


if __name__ == "__main__":
    host = os.environ.get("PF_HOST", "0.0.0.0")
    port = int(os.environ.get("PF_PORT", "5000"))
    print(f"[payload-forge] API on http://{host}:{port}  "
          f"(CORS {'on' if _HAS_CORS else 'OFF — pip install flask-cors'})")
    print(f"[payload-forge] results log -> {RESULTS}")
    app.run(host=host, port=port, debug=False, threaded=True)
