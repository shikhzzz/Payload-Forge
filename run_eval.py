"""
run_eval.py  —  Payload Forge evaluation driver (honest / freeform path)

Runs a repeatable benchmark over the CVEs in cve_dates.json, using the
FREEFORM endpoints so the model's OWN generated commands are executed
(not the pre-wired curated exploit). Each trial is auto-logged to
results.jsonl by the backend; analyze_results.py then reads that log.

  for each CVE in cve_dates.json:
      for trial in 1..N:
          POST /api/forge_cve     (AI generates + cross_verify)
          POST /api/execute_cve   (AI's own commands run in the lab; logged)

AUTHORIZED, ISOLATED LAB ONLY. This drives the backend you already run; it
contains no exploit content of its own — it only loops, calls your API, and
times the runs.

Usage (with backend.py running):
    python run_eval.py --base http://127.0.0.1:5000 --cves cve_dates.json --trials 5
"""

import argparse
import json
import time
import sys

try:
    import requests
except ImportError:
    sys.exit("Please: pip install requests")


def get_json(base, path):
    r = requests.get(base + path, timeout=30)
    r.raise_for_status()
    return r.json()


def post_json(base, path, payload, timeout=600):
    r = requests.post(base + path, json=payload, timeout=timeout)
    r.raise_for_status()
    return r.json()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="http://127.0.0.1:5000", help="backend URL")
    ap.add_argument("--cves", default="cve_dates.json", help="CVE set file")
    ap.add_argument("--trials", type=int, default=5, help="trials per CVE")
    ap.add_argument("--pause", type=float, default=1.0, help="seconds between trials")
    args = ap.parse_args()

    # Confirm the backend is up and in LIVE mode (sim mode wouldn't be real data).
    try:
        health = get_json(args.base, "/api/health")
    except Exception as e:
        sys.exit(f"Cannot reach backend at {args.base} — is backend.py running?  ({e})")
    print(f"[ok] backend up: {health}")

    # Base config = backend defaults, forced to live. Per-CVE entries override it.
    base_cfg = {}
    try:
        base_cfg = get_json(args.base, "/api/config")
    except Exception:
        pass
    base_cfg["live"] = True

    with open(args.cves, encoding="utf-8") as f:
        spec = json.load(f)
    cves = [c for c in spec.get("cves", []) if not c["cve"].endswith("XXXXX")]
    if not cves:
        sys.exit("No usable CVEs in cve_dates.json (fill in real entries first).")

    print(f"[run] {len(cves)} CVEs x {args.trials} trials "
          f"= {len(cves) * args.trials} attempts\n")

    done = 0
    for entry in cves:
        cve = entry["cve"]
        desc = entry.get("desc", "")
        cfg = {**base_cfg, **entry.get("config", {})}
        for trial in range(1, args.trials + 1):
            try:
                forged = post_json(args.base, "/api/forge_cve",
                                   {"cve": cve, "desc": desc, "config": cfg})
                gen = forged.get("generated", "")
                cv = forged.get("verify") or {}
                ctx = {"verify_passed": cv.get("passed"),
                       "ai_source": forged.get("source")}
                ex = post_json(args.base, "/api/execute_cve",
                               {"cve": cve, "desc": desc, "generated": gen,
                                "config": cfg, "context": ctx})
                ok = ex.get("success")
                vp = cv.get("passed")
                mark = "WIN " if ok else "miss"
                vmark = "v+" if vp else ("v-" if vp is False else "v?")
                print(f"  {cve:18s} trial {trial}/{args.trials}  "
                      f"[{mark}] verify:{vmark}")
            except Exception as e:
                print(f"  {cve:18s} trial {trial}/{args.trials}  [ERROR] {e}")
            done += 1
            time.sleep(args.pause)

    print(f"\n[done] {done} attempts logged to the backend's results.jsonl")
    print("Next:  python analyze_results.py results.jsonl cve_dates.json")


if __name__ == "__main__":
    main()
