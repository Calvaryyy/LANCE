#!/usr/bin/env python3
"""
██╗      █████╗ ███╗   ██╗ ██████╗███████╗
██║     ██╔══██╗████╗  ██║██╔════╝██╔════╝
██║     ███████║██╔██╗ ██║██║     █████╗
██║     ██╔══██║██║╚██╗██║██║     ██╔══╝
███████╗██║  ██║██║ ╚████║╚██████╗███████╗
╚══════╝╚═╝  ╚═╝╚═╝  ╚═══╝ ╚═════╝╚══════╝
LANCE v0.2 — AI-Powered Autonomous Penetration Testing Agent
Engines: HILT | EXCALIBUR | CRUX | AVA
"""

import argparse
import json
import sys
import os
from pathlib import Path
from datetime import datetime

from scope       import init_scope
from rate_limiter import init_rate_limiter
from auth_manager import get_auth, capture_playwright_session
from hilt        import HiltEngine
from excalibur   import ExcaliburEngine
from crux        import CruxEngine
from ava         import AvaEngine

BOLD  = "\033[1m"
GREEN = "\033[92m"
CYAN  = "\033[96m"
RED   = "\033[91m"
YELLOW= "\033[93m"
RESET = "\033[0m"

BANNER = f"""
{CYAN}{BOLD}
██╗      █████╗ ███╗   ██╗ ██████╗███████╗
██║     ██╔══██╗████╗  ██║██╔════╝██╔════╝
██║     ███████║██╔██╗ ██║██║     █████╗
██║     ██╔══██║██║╚██╗██║██║     ██╔══╝
███████╗██║  ██║██║ ╚████║╚██████╗███████╗
╚══════╝╚═╝  ╚═╝╚═╝  ╚═══╝ ╚═════╝╚══════╝
{RESET}{BOLD}     v0.2 | Ollama Edition | by aeternus{RESET}
{CYAN}  HILT | EXCALIBUR | CRUX | AVA{RESET}
"""


def parse_args():
    p = argparse.ArgumentParser(
        description="LANCE v0.2 — Autonomous Penetration Testing Agent",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Full scan, medium rate, default scope
  python3 lance.py -t https://example.com

  # Authenticated scan with cookie
  python3 lance.py -t https://example.com --cookie "session=abc123"

  # Authenticated scan with Bearer token
  python3 lance.py -t https://example.com --bearer eyJhbGci...

  # Slow/stealth scan with scope enforcement
  python3 lance.py -t https://example.com --rate slow --scope scope.conf

  # Recon only (HILT)
  python3 lance.py -t https://example.com --phase hilt

  # Scan only (EXCALIBUR + AVA, use existing HILT data)
  python3 lance.py -t https://example.com --phase scan

  # Report only (AVA)
  python3 lance.py -t https://example.com --phase report --model mistral

  # Playwright browser login
  python3 lance.py -t https://example.com --login-url https://example.com/login \\
      --login-user admin@example.com --login-pass Password123
        """
    )

    # Target
    p.add_argument("-t", "--target", required=True, help="Target URL (e.g. https://example.com)")

    # Phase control
    p.add_argument("--phase", choices=["all", "hilt", "scan", "report"], default="all",
                   help="Which phase(s) to run (default: all)")

    # Rate / Scope
    p.add_argument("--rate", choices=["slow", "medium", "fast", "stealth"], default="medium",
                   help="Rate limiting profile (default: medium)")
    p.add_argument("--scope", default="scope.conf", help="Scope config file (default: scope.conf)")

    # Auth
    p.add_argument("--session", default="default", help="Auth session name")
    p.add_argument("--cookie", help="Session cookie string (name=value; name2=value2)")
    p.add_argument("--bearer", help="Bearer JWT token")
    p.add_argument("--api-key", help="API key value")
    p.add_argument("--api-key-header", default="X-API-Key", help="API key header name")
    p.add_argument("--basic-user", help="Basic auth username")
    p.add_argument("--basic-pass", help="Basic auth password")

    # Playwright login
    p.add_argument("--login-url", help="Login page URL for Playwright session capture")
    p.add_argument("--login-user", help="Login username")
    p.add_argument("--login-pass", help="Login password")

    # Output
    p.add_argument("-o", "--output", default="results", help="Output base directory (default: results)")

    # AI model
    p.add_argument("--model", default="llama3", help="Ollama model for AVA synthesis (default: llama3)")

    return p.parse_args()


def setup_output_dir(target: str, base: str = "results") -> Path:
    safe = target.replace("://", "_").replace("/", "_").replace(":", "").replace(".", "_")[:60]
    ts   = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    out  = Path(base) / f"{safe}_{ts}"
    out.mkdir(parents=True, exist_ok=True)
    return out


def setup_auth(args) -> None:
    auth = get_auth(args.session)

    if args.cookie:
        auth.set_cookies_from_string(args.cookie)
    if args.bearer:
        auth.set_bearer(args.bearer)
    if args.api_key:
        auth.set_api_key(args.api_key, args.api_key_header)
    if args.basic_user and args.basic_pass:
        auth.set_basic_auth(args.basic_user, args.basic_pass)


async def playwright_login(args, output_dir: Path):
    if args.login_url and args.login_user and args.login_pass:
        print(f"\n{CYAN}[*]{RESET} Capturing Playwright session: {args.login_url}")
        storage = str(output_dir / "playwright_state.json")
        await capture_playwright_session(
            args.login_url, args.login_user, args.login_pass,
            session_name=args.session, storage_path=storage,
        )
        print(f"{GREEN}[+]{RESET} Session captured")


def main():
    print(BANNER)
    args = parse_args()

    # Init modules
    scope = init_scope(args.scope)
    rl    = init_rate_limiter(args.rate)

    print(f"{BOLD}Target:{RESET}  {args.target}")
    print(f"{BOLD}Phase:{RESET}   {args.phase}")
    print(f"{BOLD}Rate:{RESET}    {rl.summary_line()}")
    print(f"{BOLD}Scope:{RESET}   {scope.summary()['mode']}")

    output_dir = setup_output_dir(args.target, args.output)
    print(f"{BOLD}Output:{RESET}  {output_dir}\n")

    setup_auth(args)

    # Playwright login if requested
    if args.login_url:
        import asyncio
        asyncio.run(playwright_login(args, output_dir))

    auth = get_auth(args.session)
    print(f"{BOLD}Auth:{RESET}    {'YES — ' + str(auth.summary()) if auth.is_authenticated() else 'None'}\n")

    # ── HILT ──────────────────────────────────────────────────────────────────
    hilt_results = {}
    if args.phase in ("all", "hilt"):
        hilt = HiltEngine(args.target, output_dir, args.rate, args.session)
        hilt_results = hilt.run_all()

    # ── EXCALIBUR ─────────────────────────────────────────────────────────────
    excalibur_results = {}
    if args.phase in ("all", "scan"):
        # Load HILT results if they exist
        hilt_file = output_dir / "hilt_results.json"
        if hilt_file.exists() and not hilt_results:
            hilt_results = json.loads(hilt_file.read_text())

        excalibur = ExcaliburEngine(args.target, output_dir, hilt_results, args.session)
        excalibur_results = excalibur.run_all()

    # ── CRUX ──────────────────────────────────────────────────────────────────
    crux_results = {}
    if args.phase in ("all", "scan"):
        findings = excalibur_results.get("findings", [])
        if not findings:
            exc_file = output_dir / "excalibur_results.json"
            if exc_file.exists():
                findings = json.loads(exc_file.read_text()).get("findings", [])

        crux = CruxEngine(args.target, output_dir, findings, args.session)
        crux_results = crux.run_all()

    # ── AVA ───────────────────────────────────────────────────────────────────
    if args.phase in ("all", "scan", "report"):
        ava = AvaEngine(args.target, output_dir, args.model)
        ava.run_all()

    # ── DONE ──────────────────────────────────────────────────────────────────
    print(f"\n{BOLD}{GREEN}{'='*60}{RESET}")
    print(f"{BOLD}{GREEN}  LANCE v0.2 COMPLETE — {args.target}{RESET}")
    print(f"{BOLD}{GREEN}{'='*60}{RESET}")
    print(f"  Output directory: {output_dir}")
    print(f"  Reports: {output_dir}/*.md  |  {output_dir}/*.pdf")
    print(f"{BOLD}{GREEN}{'='*60}{RESET}\n")


if __name__ == "__main__":
    main()
