#!/usr/bin/env python3
"""
LANCE — Autonomous Penetration Testing Framework
Unified entry point. Orchestrates all four engines:

  HILT      — Recon Engine
  EXCALIBUR — Vulnerability Scanner
  AVA       — AI Synthesis
  CRUX      — Exploitation Engine

Usage:
  python3 lance.py -d target.com --ai ollama
  python3 lance.py -d target.com --ai gemini --skip-crux
  python3 lance.py -d target.com --phase hilt
  python3 lance.py -d target.com --phase excalibur -r results/target.com/recon_report.json
"""

import argparse
import sys
import os
from pathlib import Path

# ─────────────────────────────────────────────
# BANNER
# ─────────────────────────────────────────────

RESET  = "\033[0m"
CYAN   = "\033[96m"
YELLOW = "\033[93m"
GREEN  = "\033[92m"
RED    = "\033[91m"
DIM    = "\033[90m"
BOLD   = "\033[1m"

BANNER = f"""{CYAN}
██╗      █████╗ ███╗   ██╗ ██████╗███████╗
██║     ██╔══██╗████╗  ██║██╔════╝██╔════╝
██║     ███████║██╔██╗ ██║██║     █████╗  
██║     ██╔══██║██║╚██╗██║██║     ██╔══╝  
███████╗██║  ██║██║ ╚████║╚██████╗███████╗
╚══════╝╚═╝  ╚═╝╚═╝  ╚═══╝ ╚═════╝╚══════╝{RESET}
{DIM}  HILT · EXCALIBUR · AVA · CRUX  |  Calvary  |  v0.1{RESET}
"""

PHASE_LABELS = {
    "hilt":      f"{CYAN}[HILT]{RESET}      Recon Engine",
    "excalibur": f"{YELLOW}[EXCALIBUR]{RESET} Vulnerability Scanner",
    "ava":       f"{GREEN}[AVA]{RESET}       AI Synthesis",
    "crux":      f"{RED}[CRUX]{RESET}      Exploitation Engine",
}

SUPPORTED_PROVIDERS = ["ollama", "openai", "gemini", "anthropic", "deepseek"]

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

def section(label):
    print(f"\n{'─'*50}")
    print(f"  {label}")
    print(f"{'─'*50}\n")

def resolve_recon_report(target, args):
    """Find recon_report.json for a target, or use -r if provided."""
    if args.report:
        return Path(args.report)
    safe = target.replace("/", "_").replace(":", "_")
    path = Path("results") / safe / "recon_report.json"
    if path.exists():
        return path
    return None

def resolve_vuln_report(target, args):
    """Find vuln_report.json for a target, or use -r if provided."""
    if args.report:
        p = Path(args.report)
        if p.name == "vuln_report.json":
            return p
    safe = target.replace("/", "_").replace(":", "_")
    path = Path("results") / safe / "vuln_report.json"
    if path.exists():
        return path
    return None

def resolve_ava_report(target, args):
    """Find the most recent synthesis report for a target."""
    if args.report:
        p = Path(args.report)
        if "synthesis_" in p.name:
            return p
    safe = target.replace("/", "_").replace(":", "_")
    result_dir = Path("results") / safe
    if result_dir.exists():
        reports = sorted(result_dir.glob("synthesis_*.md"), reverse=True)
        if reports:
            return reports[0]

        # Also check for JSON synthesis reports
        reports_json = sorted(result_dir.glob("synthesis_*.json"), reverse=True)
        if reports_json:
            return reports_json[0]
    return None

# ─────────────────────────────────────────────
# PHASE RUNNERS
# ─────────────────────────────────────────────

def run_hilt(args, target):
    section(PHASE_LABELS["hilt"])
    from hilt import run_recon
    is_ip = False
    if args.ip:
        target = args.ip
        is_ip = True
    report_path = run_recon(target, is_ip=is_ip, timeout=args.timeout)
    return report_path

def run_excalibur(args, target, recon_report_path):
    section(PHASE_LABELS["excalibur"])
    from excalibur import run_scan
    report_path = run_scan(str(recon_report_path), timeout=args.timeout)
    return report_path

def run_ava(args, target, vuln_report_path):
    section(PHASE_LABELS["ava"])
    from ava import run_synthesis
    report_path = run_synthesis(
        str(vuln_report_path),
        provider=args.ai,
        model_override=args.model
    )
    return report_path

def run_crux(args, target, ava_report_path):
    section(PHASE_LABELS["crux"])
    from crux import run_crux as _run_crux
    report_path = _run_crux(
        str(ava_report_path),
        provider=args.ai,
        model_override=args.model,
        timeout=args.timeout
    )
    return report_path


# ─────────────────────────────────────────────
# PIPELINE MODES
# ─────────────────────────────────────────────

def full_pipeline(args, target):
    """Run all four phases end to end."""
    log(f"Full pipeline → {target}", "PHASE")
    log(f"Phases: HILT → EXCALIBUR → AVA {'→ CRUX' if not args.skip_crux else '(CRUX skipped)'}", "INFO")

    # HILT
    recon_path = run_hilt(args, target)

    # EXCALIBUR
    vuln_path = run_excalibur(args, target, recon_path)

    # AVA
    ava_path = run_ava(args, target, vuln_path)

    # CRUX (optional)
    if not args.skip_crux:
        run_crux(args, target, ava_path)
    else:
        log("CRUX skipped (--skip-crux flag set)", "WARN")

    print(f"\n{GREEN}{BOLD}  LANCE complete.{RESET}")
    print(f"  Results in: results/{target.replace('/', '_').replace(':', '_')}/\n")


def single_phase(args, target):
    """Run a single named phase."""
    phase = args.phase.lower()

    if phase == "hilt":
        run_hilt(args, target)

    elif phase == "excalibur":
        recon_path = resolve_recon_report(target, args)
        if not recon_path:
            log("recon_report.json not found. Run HILT first or pass -r <path>", "ERROR")
            sys.exit(1)
        run_excalibur(args, target, recon_path)

    elif phase == "ava":
        vuln_path = resolve_vuln_report(target, args)
        if not vuln_path:
            log("vuln_report.json not found. Run EXCALIBUR first or pass -r <path>", "ERROR")
            sys.exit(1)
        run_ava(args, target, vuln_path)

    elif phase == "crux":
        ava_path = resolve_ava_report(target, args)
        if not ava_path:
            log("AVA synthesis report not found. Run AVA first or pass -r <path>", "ERROR")
            sys.exit(1)
        run_crux(args, target, ava_path)

    else:
        log(f"Unknown phase: {phase}. Choose from: hilt, excalibur, ava, crux", "ERROR")
        sys.exit(1)


# ─────────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────────

def main():
    print(BANNER)

    parser = argparse.ArgumentParser(
        description="LANCE — Autonomous Penetration Testing Framework",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=f"""
Engines:
  HILT        Recon — subdomain enum, port scan, tech fingerprinting, dir bruteforce
  EXCALIBUR   Vuln Scanner — asset-aware nuclei, wpscan, CMS/API detection
  AVA         AI Synthesis — ranked vulnerability report with exploit chains
  CRUX        Exploit Engine — AI-orchestrated exploitation of AVA findings

Examples:
  # Full pipeline
  python3 lance.py -d example.com --ai ollama
  python3 lance.py -d example.com --ai gemini --skip-crux
  python3 lance.py -l targets.txt --ai anthropic --timeout 120

  # Single phase
  python3 lance.py -d example.com --phase hilt
  python3 lance.py -d example.com --phase excalibur
  python3 lance.py -d example.com --phase ava --ai openai
  python3 lance.py -d example.com --phase crux --ai ollama

  # Resume from a specific report
  python3 lance.py -d example.com --phase ava -r results/example.com/vuln_report.json --ai gemini

  # IP / CIDR
  python3 lance.py -i 192.168.1.0/24 --ai ollama

Config:
  python3 lance_config.py --set openai_api_key sk-...
  python3 lance_config.py --set default_provider gemini
  python3 lance_config.py --show
        """
    )

    # Target input (mutually exclusive)
    target_group = parser.add_mutually_exclusive_group(required=True)
    target_group.add_argument("-d", "--domain", help="Single target domain")
    target_group.add_argument("-l", "--list",   help="File with list of domains")
    target_group.add_argument("-i", "--ip",     help="IP address or CIDR range")

    # Options
    parser.add_argument(
        "--phase", choices=["hilt", "excalibur", "ava", "crux"],
        default=None,
        help="Run a single phase only (default: run all)"
    )
    parser.add_argument(
        "--ai", dest="ai", choices=SUPPORTED_PROVIDERS, default=None,
        help="AI provider for AVA and CRUX (ollama/openai/gemini/anthropic/deepseek)"
    )
    parser.add_argument(
        "--model", default=None,
        help="Override default model for selected AI provider"
    )
    parser.add_argument(
        "--timeout", type=int, default=300, metavar="SECONDS",
        help="Timeout per tool in seconds (default: 300)"
    )
    parser.add_argument(
        "--skip-crux", action="store_true",
        help="Run full pipeline but skip CRUX exploitation phase"
    )
    parser.add_argument(
        "-r", "--report", default=None,
        help="Path to a specific report file (use when resuming a phase)"
    )

    args = parser.parse_args()

    # Validate timeout
    if args.timeout < 10:
        log("Timeout must be at least 10 seconds.", "ERROR")
        sys.exit(1)

    # Resolve target(s)
    targets = []
    if args.domain:
        targets = [args.domain]
    elif args.ip:
        targets = [args.ip]
    elif args.list:
        if not os.path.exists(args.list):
            log(f"File not found: {args.list}", "ERROR")
            sys.exit(1)
        with open(args.list) as f:
            targets = [l.strip() for l in f if l.strip() and not l.startswith("#")]
        log(f"Loaded {len(targets)} targets from {args.list}", "INFO")

    # Run
    for target in targets:
        if len(targets) > 1:
            print(f"\n{'='*50}\n  Target: {target}\n{'='*50}")

        if args.phase:
            single_phase(args, target)
        else:
            full_pipeline(args, target)


if __name__ == "__main__":
    main()
