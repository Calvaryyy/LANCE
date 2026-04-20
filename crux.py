#!/usr/bin/env python3
"""
LANCE - CRUX (Exploitation Engine)
Phase 4: AI-orchestrated exploitation of vulnerabilities identified and
ranked by AVA (AI Synthesis). Routes each finding to the appropriate
tool based on vulnerability class. Confirms exploitability with PoC only —
no persistence, no lateral movement.
"""

import json
import os
import sys
import shutil
import subprocess
from pathlib import Path
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed

# ─────────────────────────────────────────────
# CONFIG
# ─────────────────────────────────────────────

TOOL_TIMEOUT = 300
CONFIG_PATH = Path(__file__).parent / "lance.conf"

SUPPORTED_PROVIDERS = ["ollama", "openai", "gemini", "anthropic", "deepseek"]

# Vulnerability class → tool mapping
EXPLOIT_ROUTERS = {
    "sqli":          "sqlmap",
    "sql_injection": "sqlmap",
    "xss":           "nuclei_fuzz",
    "ssrf":          "nuclei_fuzz",
    "rce":           "nuclei_fuzz",
    "lfi":           "nuclei_fuzz",
    "wordpress":     "wpscan_exploit",
    "cve":           "metasploit",
    "misconfig":     "nuclei_fuzz",
    "exposure":      "nuclei_fuzz",
    "default-login": "nuclei_fuzz",
    "takeover":      "nuclei_fuzz",
    "api":           "nuclei_fuzz",
    "jwt":           "nuclei_fuzz",
    "auth-bypass":   "nuclei_fuzz",
}

# ─────────────────────────────────────────────
# UTILITIES
# ─────────────────────────────────────────────

def log(msg, level="INFO"):
    colors = {
        "INFO":    "\033[94m",
        "OK":      "\033[92m",
        "WARN":    "\033[93m",
        "ERROR":   "\033[91m",
        "PHASE":   "\033[96m",
        "EXPLOIT": "\033[95m",
        "CONFIRM": "\033[92m",
    }
    reset = "\033[0m"
    prefix = colors.get(level, "") + f"[{level}]" + reset
    print(f"{prefix} {msg}")

def run_cmd(cmd, timeout=None):
    t = timeout or TOOL_TIMEOUT
    try:
        result = subprocess.run(
            cmd, shell=True, capture_output=True, text=True, timeout=t
        )
        return result.stdout.strip(), result.stderr.strip(), result.returncode
    except subprocess.TimeoutExpired:
        return "", f"Timed out after {t}s", 1
    except Exception as e:
        return "", str(e), 1

def tool_exists(tool):
    return shutil.which(tool) is not None

def load_config():
    if not CONFIG_PATH.exists():
        return {}
    config = {}
    with open(CONFIG_PATH) as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if "=" in line:
                key, _, val = line.partition("=")
                config[key.strip()] = val.strip()
    return config

def load_ava_report(report_path):
    path = Path(report_path)
    if not path.exists():
        log(f"AVA synthesis report not found: {report_path}", "ERROR")
        sys.exit(1)
    with open(path) as f:
        return json.load(f)

def ensure_output_dir(report_path):
    base = Path(report_path).parent / "crux"
    base.mkdir(parents=True, exist_ok=True)
    return base

def safe_name(s):
    return s.replace("://", "_").replace("/", "_").replace(".", "_").replace(":", "_")[:60]

# ─────────────────────────────────────────────
# AI ORCHESTRATOR
# ─────────────────────────────────────────────

ORCHESTRATOR_SYSTEM = """You are an expert penetration tester operating an autonomous exploitation engine.
You will receive a prioritized list of vulnerabilities from a security assessment.
Your job is to decide, for each finding, the exact exploitation approach.

For each finding return a JSON array where each object has:
- "id": the finding index
- "name": vulnerability name
- "url": target URL
- "tool": one of [sqlmap, nuclei_fuzz, wpscan_exploit, metasploit, skip]
- "reason": one sentence explaining why you chose this tool
- "priority": integer 1-10 (10 = exploit immediately)
- "flags": any specific tool flags or payloads to use (string, can be empty)
- "cve": CVE ID if applicable, else null
- "skip_reason": if tool is "skip", explain why (e.g. too destructive, false positive likely)

Rules:
- Use "skip" for anything that could cause service disruption or data loss
- Use "skip" for info-level findings with no clear exploit path
- Use "metasploit" only when a specific CVE with a known MSF module exists
- Use "sqlmap" for any SQLi indicators
- Use "nuclei_fuzz" for web vulns, misconfigs, exposures, API issues
- Use "wpscan_exploit" for WordPress-specific findings
- Be conservative — confirm exploitability with minimal footprint
- Output ONLY the JSON array. No preamble, no markdown fences."""

def call_ai_orchestrator(findings_payload, provider, model, api_key=None):
    """Call the AI to produce an exploitation plan from AVA's output."""
    prompt = f"""Here are the prioritized vulnerabilities to evaluate for exploitation:

{json.dumps(findings_payload, indent=2)}

Produce the exploitation plan as a JSON array per your instructions."""

    try:
        import requests
    except ImportError:
        log("requests not installed.", "ERROR")
        sys.exit(1)

    if provider == "ollama":
        host = load_config().get("ollama_host", "http://localhost:11434")
        response = requests.post(
            f"{host}/api/generate",
            json={"model": model, "prompt": ORCHESTRATOR_SYSTEM + "\n\n" + prompt, "stream": False},
            timeout=120
        )
        response.raise_for_status()
        raw = response.json().get("response", "")

    elif provider == "openai":
        response = requests.post(
            "https://api.openai.com/v1/chat/completions",
            headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
            json={
                "model": model,
                "messages": [
                    {"role": "system", "content": ORCHESTRATOR_SYSTEM},
                    {"role": "user", "content": prompt}
                ],
                "max_tokens": 2048,
            },
            timeout=120
        )
        response.raise_for_status()
        raw = response.json()["choices"][0]["message"]["content"]

    elif provider == "gemini":
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={api_key}"
        response = requests.post(url, json={
            "contents": [{"parts": [{"text": ORCHESTRATOR_SYSTEM + "\n\n" + prompt}]}],
            "generationConfig": {"maxOutputTokens": 2048}
        }, timeout=120)
        response.raise_for_status()
        raw = response.json()["candidates"][0]["content"]["parts"][0]["text"]

    elif provider == "anthropic":
        response = requests.post(
            "https://api.anthropic.com/v1/messages",
            headers={
                "x-api-key": api_key,
                "anthropic-version": "2023-06-01",
                "Content-Type": "application/json"
            },
            json={
                "model": model,
                "max_tokens": 2048,
                "system": ORCHESTRATOR_SYSTEM,
                "messages": [{"role": "user", "content": prompt}]
            },
            timeout=120
        )
        response.raise_for_status()
        raw = response.json()["content"][0]["text"]

    elif provider == "deepseek":
        response = requests.post(
            "https://api.deepseek.com/v1/chat/completions",
            headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
            json={
                "model": model,
                "messages": [
                    {"role": "system", "content": ORCHESTRATOR_SYSTEM},
                    {"role": "user", "content": prompt}
                ],
                "max_tokens": 2048,
            },
            timeout=120
        )
        response.raise_for_status()
        raw = response.json()["choices"][0]["message"]["content"]

    else:
        log(f"Unknown provider: {provider}", "ERROR")
        sys.exit(1)

    # Parse JSON from response
    raw = raw.strip().lstrip("```json").lstrip("```").rstrip("```").strip()
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        # Try to extract JSON array from mixed response
        import re
        match = re.search(r'\[.*\]', raw, re.DOTALL)
        if match:
            return json.loads(match.group())
        log("AI returned unparseable response. Dumping raw output for inspection.", "WARN")
        log(raw[:500], "WARN")
        return []


# ─────────────────────────────────────────────
# EXPLOIT TOOLS
# ─────────────────────────────────────────────

def exploit_sqlmap(task, output_dir):
    url = task["url"]
    flags = task.get("flags", "")
    out_dir = output_dir / f"sqlmap_{safe_name(url)}"
    out_dir.mkdir(exist_ok=True)

    log(f"sqlmap → {url}", "EXPLOIT")

    cmd = (
        f"sqlmap -u \"{url}\" "
        f"--batch --level=2 --risk=1 "
        f"--output-dir={out_dir} "
        f"--forms --crawl=2 "
        f"--no-cast --technique=BEUSTQ "
        f"{flags}"
    )
    stdout, stderr, rc = run_cmd(cmd)

    confirmed = "sqlmap identified the following injection" in stdout.lower() or \
                "parameter" in stdout.lower() and "injectable" in stdout.lower()

    return {
        "tool": "sqlmap",
        "url": url,
        "confirmed": confirmed,
        "output_dir": str(out_dir),
        "summary": _extract_sqlmap_summary(stdout),
    }

def exploit_nuclei_fuzz(task, output_dir):
    url = task["url"]
    flags = task.get("flags", "")
    name = task.get("name", "")
    out_file = output_dir / f"nuclei_fuzz_{safe_name(url)}.json"

    log(f"nuclei [fuzz] → {url} ({name})", "EXPLOIT")

    # Build tag set from finding name
    tags = _infer_nuclei_tags(name, task)

    cmd = (
        f"nuclei -u \"{url}\" "
        f"-tags {tags} "
        f"-severity critical,high,medium "
        f"-json-export {out_file} "
        f"-silent -no-color "
        f"{flags}"
    )
    stdout, stderr, rc = run_cmd(cmd)

    findings = []
    if out_file.exists():
        with open(out_file) as f:
            for line in f:
                line = line.strip()
                if line:
                    try:
                        findings.append(json.loads(line))
                    except json.JSONDecodeError:
                        continue

    confirmed = len(findings) > 0
    return {
        "tool": "nuclei_fuzz",
        "url": url,
        "confirmed": confirmed,
        "findings_count": len(findings),
        "findings": findings,
        "output_file": str(out_file),
    }

def exploit_wpscan(task, output_dir):
    url = task["url"]
    out_file = output_dir / f"wpscan_exploit_{safe_name(url)}.json"

    log(f"wpscan [exploit mode] → {url}", "EXPLOIT")

    cmd = (
        f"wpscan --url \"{url}\" "
        f"--format json --output {out_file} "
        f"--enumerate vp,vt,u,tt,cb,dbe "
        f"--plugins-detection aggressive "
        f"--no-banner --random-user-agent"
    )
    stdout, stderr, rc = run_cmd(cmd)

    vulns = []
    if out_file.exists():
        try:
            with open(out_file) as f:
                data = json.load(f)
            for plugin_name, plugin_data in data.get("plugins", {}).items():
                for v in plugin_data.get("vulnerabilities", []):
                    vulns.append({"plugin": plugin_name, "title": v.get("title"), "fixed_in": v.get("fixed_in")})
            for v in data.get("vulnerabilities", []):
                vulns.append({"plugin": "core", "title": v.get("title"), "fixed_in": v.get("fixed_in")})
        except (json.JSONDecodeError, KeyError):
            pass

    confirmed = len(vulns) > 0
    return {
        "tool": "wpscan_exploit",
        "url": url,
        "confirmed": confirmed,
        "vulnerabilities": vulns,
        "output_file": str(out_file),
    }

def exploit_metasploit(task, output_dir):
    url = task["url"]
    cve = task.get("cve")
    out_file = output_dir / f"msf_{safe_name(url)}.txt"

    if not tool_exists("msfconsole"):
        log("Metasploit not installed — skipping MSF exploit.", "WARN")
        return {"tool": "metasploit", "url": url, "confirmed": False, "reason": "msfconsole not found"}

    if not cve:
        log(f"No CVE provided for metasploit task on {url} — skipping.", "WARN")
        return {"tool": "metasploit", "url": url, "confirmed": False, "reason": "No CVE ID"}

    log(f"metasploit [{cve}] → {url}", "EXPLOIT")

    # Search for module, check if one exists, run only if found
    search_out, _, _ = run_cmd(f"msfconsole -q -x 'search {cve}; exit' 2>/dev/null")

    module_found = "exploit/" in search_out or "auxiliary/" in search_out

    if not module_found:
        return {
            "tool": "metasploit",
            "url": url,
            "confirmed": False,
            "reason": f"No MSF module found for {cve}",
        }

    # Extract host from URL
    from urllib.parse import urlparse
    parsed = urlparse(url)
    host = parsed.hostname
    port = parsed.port or (443 if parsed.scheme == "https" else 80)

    # Run auxiliary scanner only (no active exploitation without explicit flag)
    rc_script = f"""
search {cve}
use 0
set RHOSTS {host}
set RPORT {port}
check
exit
"""
    rc_file = output_dir / "msf_check.rc"
    with open(rc_file, "w") as f:
        f.write(rc_script)

    stdout, stderr, rc = run_cmd(f"msfconsole -q -r {rc_file} 2>/dev/null | tee {out_file}")

    confirmed = "is vulnerable" in stdout.lower()

    return {
        "tool": "metasploit",
        "url": url,
        "cve": cve,
        "confirmed": confirmed,
        "module_found": module_found,
        "output_file": str(out_file),
        "summary": stdout[:500] if stdout else "",
    }


# ─────────────────────────────────────────────
# HELPERS
# ─────────────────────────────────────────────

def _infer_nuclei_tags(name, task):
    name_lower = name.lower()
    category = task.get("category", "").lower()
    tag_map = {
        "xss":          "xss",
        "sqli":         "sqli",
        "ssrf":         "ssrf",
        "rce":          "rce",
        "lfi":          "lfi",
        "jwt":          "jwt",
        "oauth":        "oauth",
        "api":          "api",
        "misconfig":    "misconfig",
        "exposure":     "exposure",
        "takeover":     "takeover",
        "default-login":"default-login",
        "auth":         "auth-bypass",
    }
    for keyword, tag in tag_map.items():
        if keyword in name_lower or keyword in category:
            return tag
    return "misconfig,exposure,cve"

def _extract_sqlmap_summary(stdout):
    lines = stdout.splitlines()
    summary_lines = [l for l in lines if any(
        kw in l.lower() for kw in ["injectable", "injection point", "parameter", "database", "payload"]
    )]
    return "\n".join(summary_lines[:10]) if summary_lines else "No confirmed injection found"


# ─────────────────────────────────────────────
# REPORT BUILDER
# ─────────────────────────────────────────────

def build_crux_report(exploitation_results, ava_report_path, output_dir):
    log("[Report] Assembling CRUX exploitation report...", "PHASE")

    confirmed = [r for r in exploitation_results if r.get("confirmed")]
    unconfirmed = [r for r in exploitation_results if not r.get("confirmed")]

    report = {
        "meta": {
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "engine": "LANCE CRUX Exploitation Engine v0.1",
            "operator": "aeternus",
            "ava_report": str(ava_report_path),
        },
        "summary": {
            "total_attempted": len(exploitation_results),
            "confirmed_exploitable": len(confirmed),
            "unconfirmed": len(unconfirmed),
        },
        "confirmed": confirmed,
        "unconfirmed": unconfirmed,
    }

    report_path = output_dir.parent / "crux_report.json"
    with open(report_path, "w") as f:
        json.dump(report, f, indent=2)

    log(f"CRUX report saved → {report_path}", "OK")
    return report, report_path


def print_crux_summary(report):
    s = report["summary"]
    m = report["meta"]
    confirmed = report["confirmed"]

    print("\n" + "─" * 50)
    print(f"  CRUX COMPLETE  |  {m['timestamp']}")
    print("─" * 50)
    print(f"  Attempted      : {s['total_attempted']}")
    print(f"  \033[91mConfirmed\033[0m      : {s['confirmed_exploitable']}")
    print(f"  Unconfirmed    : {s['unconfirmed']}")

    if confirmed:
        print("\n  Confirmed exploitable:")
        for r in confirmed:
            print(f"    \033[91m►\033[0m [{r['tool']}] {r['url']}")

    print("─" * 50 + "\n")


# ─────────────────────────────────────────────
# ENTRY POINT
# ─────────────────────────────────────────────

def run_crux(ava_report_path, provider=None, model_override=None, timeout=300):
    global TOOL_TIMEOUT
    TOOL_TIMEOUT = timeout

    log(f"Loading AVA synthesis report: {ava_report_path}", "INFO")
    ava_report = load_ava_report(ava_report_path)
    config = load_config()
    output_dir = ensure_output_dir(ava_report_path)

    # Resolve AI provider (same pattern as AVA)
    if not provider:
        provider = config.get("default_provider")
    if not provider:
        from ava import prompt_ai_provider
        provider = prompt_ai_provider()

    provider = provider.lower()
    api_key = None

    if provider != "ollama":
        key_field = f"{provider}_api_key"
        api_key = config.get(key_field)
        if not api_key:
            log(f"No API key for {provider}. Run: python3 lance_config.py --set {key_field} <key>", "ERROR")
            sys.exit(1)

    default_models = {
        "ollama":    config.get("ollama_model", "llama3"),
        "openai":    "gpt-4o",
        "gemini":    "gemini-1.5-pro",
        "anthropic": "claude-sonnet-4-20250514",
        "deepseek":  "deepseek-chat",
    }
    model = model_override or config.get(f"{provider}_model") or default_models[provider]

    log(f"AI Orchestrator: {provider} [{model}]", "INFO")

    # Extract ranked findings from AVA report
    findings = ava_report.get("findings", [])
    if not findings:
        log("No findings in AVA report. Nothing to exploit.", "WARN")
        sys.exit(0)

    # Feed top findings to AI orchestrator (cap at 30 to stay within context)
    top_findings = sorted(findings, key=lambda x: x.get("severity_rank", 5))[:30]
    payload = [
        {
            "id": i,
            "name": f.get("name"),
            "severity": f.get("severity"),
            "url": f.get("url"),
            "category": f.get("category"),
            "description": f.get("description", "")[:200],
            "tool_detected_by": f.get("tool"),
            "extra": f.get("extra", {}),
        }
        for i, f in enumerate(top_findings)
    ]

    log(f"Sending {len(payload)} findings to AI orchestrator...", "INFO")
    exploitation_plan = call_ai_orchestrator(payload, provider, model, api_key)

    if not exploitation_plan:
        log("AI orchestrator returned empty plan.", "ERROR")
        sys.exit(1)

    log(f"Exploitation plan received — {len(exploitation_plan)} tasks", "OK")

    # Filter out skipped tasks
    active_tasks = [t for t in exploitation_plan if t.get("tool") != "skip"]
    skipped = [t for t in exploitation_plan if t.get("tool") == "skip"]

    log(f"Tasks to execute: {len(active_tasks)} | Skipped: {len(skipped)}", "INFO")
    for s in skipped:
        log(f"Skipped: {s.get('name')} — {s.get('skip_reason', 'no reason given')}", "WARN")

    # Sort by priority descending
    active_tasks.sort(key=lambda x: x.get("priority", 0), reverse=True)

    # Dispatch exploits
    tool_dispatch = {
        "sqlmap":         exploit_sqlmap,
        "nuclei_fuzz":    exploit_nuclei_fuzz,
        "wpscan_exploit": exploit_wpscan,
        "metasploit":     exploit_metasploit,
    }

    exploitation_results = []

    # Run in parallel — max 2 concurrent (conservative on target)
    with ThreadPoolExecutor(max_workers=2) as executor:
        futures = {}
        for task in active_tasks:
            tool = task.get("tool")
            fn = tool_dispatch.get(tool)
            if fn:
                futures[executor.submit(fn, task, output_dir)] = task
            else:
                log(f"Unknown tool in plan: {tool} — skipping", "WARN")

        for future in as_completed(futures):
            task = futures[future]
            try:
                result = future.result()
                exploitation_results.append(result)
                status = "CONFIRM" if result.get("confirmed") else "INFO"
                label = "CONFIRMED" if result.get("confirmed") else "not confirmed"
                log(f"[{result['tool']}] {result['url']} — {label}", status)
            except Exception as e:
                log(f"Exploit error on {task.get('url')}: {e}", "WARN")

    report, report_path = build_crux_report(exploitation_results, ava_report_path, output_dir)
    print_crux_summary(report)

    return report_path


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(
        description="LANCE CRUX — AI-orchestrated exploitation engine",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 crux.py -r results/example.com/synthesis_report.json --ai ollama
  python3 crux.py -r results/example.com/synthesis_report.json --ai openai
  python3 crux.py -r results/example.com/synthesis_report.json --ai anthropic --timeout 120
        """
    )
    parser.add_argument("-r", "--report", required=True,
                        help="Path to AVA synthesis report (synthesis_*.json)")
    parser.add_argument("--ai", dest="provider", choices=SUPPORTED_PROVIDERS,
                        help="AI provider for orchestration")
    parser.add_argument("--model", dest="model_override", default=None,
                        help="Override default model for selected provider")
    parser.add_argument("--timeout", type=int, default=300, metavar="SECONDS",
                        help="Timeout per tool in seconds (default: 300)")

    args = parser.parse_args()

    if args.timeout < 10:
        log("Timeout must be at least 10 seconds.", "ERROR")
        sys.exit(1)

    run_crux(args.report, provider=args.provider,
             model_override=args.model_override, timeout=args.timeout)
