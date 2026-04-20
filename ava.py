#!/usr/bin/env python3
"""
LANCE - AI Synthesis Engine
Phase 3: Parse vuln_report.json, synthesize findings into a structured
intelligence report with severity categorization and exploit correlation.
"""

import json
import os
import sys
import re
from pathlib import Path
from datetime import datetime

# ─────────────────────────────────────────────
# CONFIG
# ─────────────────────────────────────────────

CONFIG_PATH = Path(__file__).parent / "lance.conf"

SUPPORTED_PROVIDERS = ["ollama", "openai", "gemini", "anthropic", "deepseek"]

SYSTEM_PROMPT = """You are an expert penetration tester and vulnerability analyst.
You will be given a structured JSON report of vulnerabilities found during an
external attack surface assessment. Your job is to synthesize this data into a
clear, actionable intelligence report.

Your report must:
1. Summarize the overall security posture of the target
2. List all findings grouped by severity (Critical → High → Medium → Low → Info)
3. For each finding: explain what it is, why it matters, and the realistic exploit path
4. Identify vulnerability chains — where multiple findings combine into a higher-impact attack
5. Prioritize findings by a combined score of severity + ease of exploitability
6. Provide concrete remediation steps per finding
7. End with an executive summary of the top 3 most critical risks

Be technical, precise, and direct. Do not pad the report. Do not repeat yourself.
Output in clean Markdown."""

# ─────────────────────────────────────────────
# UTILITIES
# ─────────────────────────────────────────────

def log(msg, level="INFO"):
    colors = {
        "INFO":  "\033[94m",
        "OK":    "\033[92m",
        "WARN":  "\033[93m",
        "ERROR": "\033[91m",
        "PHASE": "\033[96m",
    }
    reset = "\033[0m"
    prefix = colors.get(level, "") + f"[{level}]" + reset
    print(f"{prefix} {msg}")

def load_config():
    """Load lance.conf into a dict. Returns empty dict if not found."""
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

def save_config(config):
    """Write config dict to lance.conf."""
    lines = ["# LANCE Configuration File\n# Auto-generated — edit with care\n"]
    for key, val in config.items():
        lines.append(f"{key}={val}")
    with open(CONFIG_PATH, "w") as f:
        f.write("\n".join(lines) + "\n")
    log(f"Config saved → {CONFIG_PATH}", "OK")

def load_vuln_report(report_path):
    path = Path(report_path)
    if not path.exists():
        log(f"Vuln report not found: {report_path}", "ERROR")
        sys.exit(1)
    with open(path) as f:
        return json.load(f)

def prompt_ai_provider():
    """Interactive prompt if user hasn't specified --ai flag."""
    print("\n\033[96m[LANCE] No AI provider specified.\033[0m")
    print("Select a provider:\n")
    print("  1) Ollama     (local inference — no API key needed)")
    print("  2) OpenAI     (GPT-4o, GPT-4-turbo, etc.)")
    print("  3) Gemini     (Google Gemini Pro)")
    print("  4) Anthropic  (Claude)")
    print("  5) DeepSeek   (DeepSeek-V3, R1)")
    print()
    while True:
        choice = input("Enter choice [1-5]: ").strip()
        mapping = {"1": "ollama", "2": "openai", "3": "gemini", "4": "anthropic", "5": "deepseek"}
        if choice in mapping:
            return mapping[choice]
        print("Invalid choice. Enter a number between 1 and 5.")

def prompt_ollama_model():
    """Let user pick an installed Ollama model."""
    try:
        import subprocess
        result = subprocess.run("ollama list", shell=True, capture_output=True, text=True)
        lines = result.stdout.strip().splitlines()
        models = []
        for line in lines[1:]:  # skip header
            parts = line.split()
            if parts:
                models.append(parts[0])
    except Exception:
        models = []

    if not models:
        log("No Ollama models found. Run: ollama pull <model>", "WARN")
        model = input("Enter model name manually (e.g. llama3, mistral): ").strip()
        return model or "llama3"

    print("\nInstalled Ollama models:")
    for i, m in enumerate(models, 1):
        print(f"  {i}) {m}")
    print()
    while True:
        choice = input(f"Select model [1-{len(models)}]: ").strip()
        try:
            idx = int(choice) - 1
            if 0 <= idx < len(models):
                return models[idx]
        except ValueError:
            pass
        print("Invalid choice.")


# ─────────────────────────────────────────────
# PROVIDER CLIENTS
# ─────────────────────────────────────────────

def call_ollama(prompt, model):
    try:
        import requests
    except ImportError:
        log("requests not installed. Run: pip install requests --break-system-packages", "ERROR")
        sys.exit(1)

    log(f"Calling Ollama [{model}]...", "INFO")
    try:
        response = requests.post(
            "http://localhost:11434/api/generate",
            json={"model": model, "prompt": prompt, "stream": False},
            timeout=300
        )
        response.raise_for_status()
        return response.json().get("response", "")
    except Exception as e:
        log(f"Ollama error: {e}", "ERROR")
        sys.exit(1)


def call_openai(prompt, api_key, model="gpt-4o"):
    try:
        import requests
    except ImportError:
        log("requests not installed. Run: pip install requests --break-system-packages", "ERROR")
        sys.exit(1)

    log(f"Calling OpenAI [{model}]...", "INFO")
    headers = {"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"}
    payload = {
        "model": model,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": prompt}
        ],
        "max_tokens": 4096,
    }
    try:
        response = requests.post(
            "https://api.openai.com/v1/chat/completions",
            headers=headers, json=payload, timeout=120
        )
        response.raise_for_status()
        return response.json()["choices"][0]["message"]["content"]
    except Exception as e:
        log(f"OpenAI error: {e}", "ERROR")
        sys.exit(1)


def call_gemini(prompt, api_key, model="gemini-1.5-pro"):
    try:
        import requests
    except ImportError:
        log("requests not installed.", "ERROR")
        sys.exit(1)

    log(f"Calling Gemini [{model}]...", "INFO")
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={api_key}"
    payload = {
        "contents": [{"parts": [{"text": SYSTEM_PROMPT + "\n\n" + prompt}]}],
        "generationConfig": {"maxOutputTokens": 4096}
    }
    try:
        response = requests.post(url, json=payload, timeout=120)
        response.raise_for_status()
        return response.json()["candidates"][0]["content"]["parts"][0]["text"]
    except Exception as e:
        log(f"Gemini error: {e}", "ERROR")
        sys.exit(1)


def call_anthropic(prompt, api_key, model="claude-sonnet-4-20250514"):
    try:
        import requests
    except ImportError:
        log("requests not installed.", "ERROR")
        sys.exit(1)

    log(f"Calling Anthropic [{model}]...", "INFO")
    headers = {
        "x-api-key": api_key,
        "anthropic-version": "2023-06-01",
        "Content-Type": "application/json"
    }
    payload = {
        "model": model,
        "max_tokens": 4096,
        "system": SYSTEM_PROMPT,
        "messages": [{"role": "user", "content": prompt}]
    }
    try:
        response = requests.post(
            "https://api.anthropic.com/v1/messages",
            headers=headers, json=payload, timeout=120
        )
        response.raise_for_status()
        return response.json()["content"][0]["text"]
    except Exception as e:
        log(f"Anthropic error: {e}", "ERROR")
        sys.exit(1)


def call_deepseek(prompt, api_key, model="deepseek-chat"):
    try:
        import requests
    except ImportError:
        log("requests not installed.", "ERROR")
        sys.exit(1)

    log(f"Calling DeepSeek [{model}]...", "INFO")
    headers = {"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"}
    payload = {
        "model": model,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": prompt}
        ],
        "max_tokens": 4096,
    }
    try:
        response = requests.post(
            "https://api.deepseek.com/v1/chat/completions",
            headers=headers, json=payload, timeout=120
        )
        response.raise_for_status()
        return response.json()["choices"][0]["message"]["content"]
    except Exception as e:
        log(f"DeepSeek error: {e}", "ERROR")
        sys.exit(1)


# ─────────────────────────────────────────────
# PROMPT BUILDER
# ─────────────────────────────────────────────

def build_synthesis_prompt(vuln_report):
    """Build the prompt fed to the AI from the vuln report."""
    meta = vuln_report.get("meta", {})
    summary = vuln_report.get("summary", {})
    findings = vuln_report.get("findings", [])

    # Slim down findings to essential fields to stay within context limits
    slim_findings = []
    for f in findings:
        slim_findings.append({
            "name": f.get("name"),
            "severity": f.get("severity"),
            "url": f.get("url"),
            "category": f.get("category"),
            "description": f.get("description", "")[:300],
            "tool": f.get("tool"),
            "references": f.get("references", [])[:3],
            "extra": {k: v for k, v in f.get("extra", {}).items()
                      if k in ("template_id", "plugin", "fixed_in", "matcher_name")},
        })

    prompt = f"""You are analyzing the following vulnerability assessment report.

TARGET: {meta.get('target', 'Unknown')}
SCAN DATE: {meta.get('timestamp', 'Unknown')}
ASSETS SCANNED: {summary.get('assets_scanned', 0)}
TOTAL FINDINGS: {summary.get('total_findings', 0)}

SEVERITY BREAKDOWN:
{json.dumps(summary.get('severity_breakdown', {}), indent=2)}

FINDINGS:
{json.dumps(slim_findings, indent=2)}

---
Generate a full penetration test intelligence report following your instructions.
Focus especially on vulnerability chains and prioritized remediation.
"""
    return prompt


# ─────────────────────────────────────────────
# REPORT WRITER
# ─────────────────────────────────────────────

def save_synthesis_report(content, output_dir, target):
    safe_target = target.replace("/", "_").replace(":", "_").replace(".", "_")
    timestamp = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    md_path = output_dir / f"synthesis_{safe_target}_{timestamp}.md"
    with open(md_path, "w") as f:
        f.write(f"# LANCE Intelligence Report\n")
        f.write(f"**Target:** {target}  \n")
        f.write(f"**Generated:** {datetime.utcnow().isoformat()}Z  \n")
        f.write(f"**Engine:** LANCE AI Synthesis v0.1\n\n")
        f.write("---\n\n")
        f.write(content)
    log(f"Synthesis report saved → {md_path}", "OK")
    return md_path


# ─────────────────────────────────────────────
# ENTRY POINT
# ─────────────────────────────────────────────

def run_synthesis(vuln_report_path, provider=None, model_override=None):
    log(f"Loading vuln report: {vuln_report_path}", "INFO")
    vuln_report = load_vuln_report(vuln_report_path)
    config = load_config()
    output_dir = Path(vuln_report_path).parent

    # Resolve provider
    if not provider:
        provider = config.get("default_provider")
    if not provider:
        provider = prompt_ai_provider()

    provider = provider.lower()
    if provider not in SUPPORTED_PROVIDERS:
        log(f"Unknown provider: {provider}. Choose from: {', '.join(SUPPORTED_PROVIDERS)}", "ERROR")
        sys.exit(1)

    log(f"Provider: {provider}", "INFO")

    # Build prompt
    prompt = build_synthesis_prompt(vuln_report)

    # Dispatch to provider
    if provider == "ollama":
        model = model_override or config.get("ollama_model")
        if not model:
            model = prompt_ollama_model()
            config["ollama_model"] = model
            save_config(config)
        result = call_ollama(prompt, model)

    else:
        # API key providers
        key_field = f"{provider}_api_key"
        api_key = config.get(key_field)

        if not api_key:
            log(f"No API key found for {provider}.", "WARN")
            log(f"Run: python3 lance_config.py --set {key_field} <your_key>", "INFO")
            api_key = input(f"Enter {provider.upper()} API key (will be saved to config): ").strip()
            if not api_key:
                log("No API key provided. Exiting.", "ERROR")
                sys.exit(1)
            config[key_field] = api_key
            save_config(config)

        default_models = {
            "openai":    "gpt-4o",
            "gemini":    "gemini-1.5-pro",
            "anthropic": "claude-sonnet-4-20250514",
            "deepseek":  "deepseek-chat",
        }
        model = model_override or config.get(f"{provider}_model") or default_models[provider]

        dispatch = {
            "openai":    lambda: call_openai(prompt, api_key, model),
            "gemini":    lambda: call_gemini(prompt, api_key, model),
            "anthropic": lambda: call_anthropic(prompt, api_key, model),
            "deepseek":  lambda: call_deepseek(prompt, api_key, model),
        }
        result = dispatch[provider]()

    if not result:
        log("AI returned empty response.", "ERROR")
        sys.exit(1)

    log("Synthesis complete.", "OK")
    report_path = save_synthesis_report(result, output_dir, vuln_report["meta"].get("target", "unknown"))

    print("\n" + "─" * 50)
    print(f"  SYNTHESIS COMPLETE")
    print("─" * 50)
    print(f"  Provider : {provider} [{model}]")
    print(f"  Report   : {report_path}")
    print("─" * 50 + "\n")

    return report_path


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(
        description="LANCE AI Synthesis — Intelligent vulnerability report generation",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 ai_synthesis.py -r results/example.com/vuln_report.json --ai ollama
  python3 ai_synthesis.py -r results/example.com/vuln_report.json --ai gemini
  python3 ai_synthesis.py -r results/example.com/vuln_report.json --ai anthropic --model claude-opus-4-20250514
        """
    )
    parser.add_argument("-r", "--report", required=True, help="Path to vuln_report.json from Phase 2")
    parser.add_argument("--ai", dest="provider", choices=SUPPORTED_PROVIDERS,
                        help="AI provider to use for synthesis")
    parser.add_argument("--model", dest="model_override", default=None,
                        help="Override the default model for the selected provider")

    args = parser.parse_args()
    run_synthesis(args.report, provider=args.provider, model_override=args.model_override)
