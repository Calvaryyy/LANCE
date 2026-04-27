#!/usr/bin/env python3
"""
LANCE v0.2 — CRUX Exploitation Engine
Validates findings, attempts PoC exploitation, auto-screenshots findings.
"""

import subprocess
import json
import shutil
import asyncio
from pathlib import Path
from datetime import datetime
from urllib.parse import urlparse

from scope import in_scope
from rate_limiter import get_rate_limiter
from auth_manager import get_auth

BOLD   = "\033[1m"
GREEN  = "\033[92m"
YELLOW = "\033[93m"
CYAN   = "\033[96m"
RED    = "\033[91m"
RESET  = "\033[0m"

def banner(msg): print(f"\n{BOLD}{CYAN}[CRUX]{RESET} {msg}")
def ok(msg):     print(f"  {GREEN}[+]{RESET} {msg}")
def warn(msg):   print(f"  {YELLOW}[!]{RESET} {msg}")
def confirmed(msg): print(f"  {RED}[CONFIRMED]{RESET} {BOLD}{msg}{RESET}")
def err(msg):    print(f"  {RED}[-]{RESET} {msg}")

def tool_exists(name): return shutil.which(name) is not None


class CruxEngine:
    def __init__(self, target: str, output_dir: Path, findings: list[dict], session: str = "default"):
        self.target      = target.rstrip("/")
        self.output_dir  = output_dir
        self.screenshots_dir = output_dir / "screenshots"
        self.screenshots_dir.mkdir(parents=True, exist_ok=True)
        self.findings    = findings
        self.auth        = get_auth(session)
        self.rl          = get_rate_limiter()
        self.validated: list[dict] = []
        self.results: dict = {
            "target": self.target,
            "timestamp": datetime.utcnow().isoformat(),
            "validated_findings": [],
            "screenshots": [],
        }

    # ─── AUTO-SCREENSHOT ──────────────────────────────────────────────────────

    async def _screenshot_url(self, url: str, filename: str, note: str = "") -> str | None:
        """Capture a screenshot of a URL using Playwright."""
        try:
            from playwright.async_api import async_playwright
        except ImportError:
            warn("playwright not installed — pip install playwright && playwright install chromium")
            return None

        if not in_scope(url):
            return None

        screenshot_path = self.screenshots_dir / filename

        async with async_playwright() as p:
            browser = await p.chromium.launch(headless=True, args=["--no-sandbox"])
            context = await browser.new_context(
                ignore_https_errors=True,
                extra_http_headers=self.auth.get_headers(),
            )
            # Inject cookies
            cookies = self.auth.get_cookie_dict()
            if cookies:
                domain = urlparse(url).hostname or ""
                await context.add_cookies([
                    {"name": k, "value": v, "domain": domain, "path": "/"}
                    for k, v in cookies.items()
                ])

            page = await context.new_page()
            try:
                await page.goto(url, timeout=20000, wait_until="networkidle")
                await page.screenshot(path=str(screenshot_path), full_page=True)
                ok(f"Screenshot saved: {screenshot_path.name}")
            except Exception as e:
                warn(f"Screenshot failed for {url}: {e}")
                screenshot_path = None
            finally:
                await browser.close()

        return str(screenshot_path) if screenshot_path and screenshot_path.exists() else None

    async def screenshot_finding(self, finding: dict) -> str | None:
        """Screenshot a finding's URL with annotation context."""
        url = finding.get("url", "")
        if not url or not url.startswith("http"):
            return None

        safe_name = url.replace("://", "_").replace("/", "_").replace("?", "_").replace("&", "_")
        safe_name = safe_name[:80]
        filename  = f"{finding.get('severity','INFO')}_{safe_name}.png"

        return await self._screenshot_url(url, filename, note=finding.get("title", ""))

    async def screenshot_all_findings(self):
        """Screenshot all CRITICAL and HIGH findings."""
        banner("Auto-screenshotting findings")
        priority = [f for f in self.validated if f.get("severity") in ("CRITICAL", "HIGH", "MEDIUM")]

        for finding in priority:
            path = await self.screenshot_finding(finding)
            if path:
                finding["screenshot"] = path
                self.results["screenshots"].append({
                    "finding": finding.get("title"),
                    "url": finding.get("url"),
                    "path": path,
                })

        ok(f"Screenshots complete: {len(self.results['screenshots'])} captured")

    # ─── FINDING VALIDATION ───────────────────────────────────────────────────

    def validate_finding(self, finding: dict) -> dict:
        """Attempt to validate/reproduce a finding."""
        try:
            import requests
            requests.packages.urllib3.disable_warnings()
        except ImportError:
            return {**finding, "validated": False, "validation_note": "requests not installed"}

        category = finding.get("category", "")
        url      = finding.get("url", "")
        status   = "UNVALIDATED"
        note     = ""

        session = requests.Session()
        session.verify = False
        session.headers.update(self.rl.get_headers())
        session.headers.update(self.auth.get_headers())
        cookies = self.auth.get_cookie_dict()
        if cookies:
            session.cookies.update(cookies)

        def req(method, u, **kwargs):
            try:
                return session.request(method, u, timeout=15, **kwargs)
            except Exception:
                return None

        if not url or not url.startswith("http") or not in_scope(url):
            return {**finding, "validated": False, "validation_note": "Out of scope or no URL"}

        try:
            if category in ("XSS",):
                poc = finding.get("evidence", "")
                r = req("GET", url)
                if r and ("<script>" in r.text.lower() or "alert(" in r.text.lower()):
                    status = "CONFIRMED"
                    note   = f"XSS payload reflected in response ({r.status_code})"

            elif category in ("BOLA/IDOR",):
                r = req("GET", url)
                if r and r.status_code == 200 and len(r.text) > 50:
                    status = "CONFIRMED"
                    note   = f"IDOR: resource returned 200 with {len(r.text)} bytes"

            elif category in ("CORS",):
                r = req("GET", url, headers={"Origin": "https://evil.com"})
                if r:
                    acao = r.headers.get("Access-Control-Allow-Origin", "")
                    if "evil.com" in acao or acao == "*":
                        status = "CONFIRMED"
                        note   = f"CORS ACAO: {acao}"

            elif "Header" in category or "Headers" in category:
                r = req("GET", url)
                if r:
                    missing_header = finding.get("title", "").replace("Missing Security Header: ", "")
                    if missing_header and not r.headers.get(missing_header):
                        status = "CONFIRMED"
                        note   = f"Header '{missing_header}' absent from response"

            elif category in ("Exposure",):
                r = req("GET", url)
                if r and r.status_code == 200:
                    status = "CONFIRMED"
                    note   = f"Endpoint accessible — {r.status_code}"

            elif "Admin" in finding.get("title", ""):
                r = req("GET", url)
                if r and r.status_code not in (401, 403, 404):
                    status = "CONFIRMED"
                    note   = f"Admin endpoint returned {r.status_code}"

            else:
                r = req("GET", url)
                if r and r.status_code not in (404, 500):
                    status = "PLAUSIBLE"
                    note   = f"Endpoint reachable: {r.status_code}"

        except Exception as e:
            note = f"Validation error: {e}"

        if status == "CONFIRMED":
            confirmed(f"{finding.get('title')} @ {url}")

        return {**finding, "validated": status == "CONFIRMED", "validation_status": status, "validation_note": note}

    def validate_all(self):
        banner(f"Validating {len(self.findings)} findings")
        for f in self.findings:
            validated = self.validate_finding(f)
            self.validated.append(validated)
        confirmed_count = sum(1 for f in self.validated if f.get("validated"))
        ok(f"Validation complete: {confirmed_count}/{len(self.findings)} confirmed")

    # ─── METASPLOIT INTEGRATION ───────────────────────────────────────────────

    def run_metasploit_cve_check(self):
        """Check confirmed CVE findings against Metasploit module list."""
        banner("Checking CVE findings against Metasploit")
        if not tool_exists("msfconsole"):
            warn("Metasploit not found — skipping msf CVE check")
            return

        cve_findings = [f for f in self.validated if "CVE" in f.get("title", "") and f.get("validated")]
        if not cve_findings:
            info = lambda m: print(f"  {CYAN}[*]{RESET} {m}")
            info("No confirmed CVE findings to check")
            return

        for f in cve_findings[:5]:
            cve_match = __import__("re").search(r"CVE-\d{4}-\d+", f.get("title", ""))
            if cve_match:
                cve = cve_match.group(0)
                result = subprocess.run(
                    f"msfconsole -q -x 'search {cve}; exit'",
                    shell=True, capture_output=True, text=True, timeout=30
                ).stdout
                if "exploit/" in result or "auxiliary/" in result:
                    ok(f"Metasploit module found for {cve}")
                    f["metasploit_module"] = True

    # ─── FULL RUN ─────────────────────────────────────────────────────────────

    def run_all(self) -> dict:
        print(f"\n{BOLD}{CYAN}{'='*60}{RESET}")
        print(f"{BOLD}{CYAN}  CRUX EXPLOITATION ENGINE — {self.target}{RESET}")
        print(f"{BOLD}{CYAN}{'='*60}{RESET}")

        self.validate_all()
        self.run_metasploit_cve_check()

        # Screenshots (async)
        asyncio.run(self.screenshot_all_findings())

        self.results["validated_findings"] = self.validated
        results_file = self.output_dir / "crux_results.json"
        with open(results_file, "w") as f:
            json.dump(self.results, f, indent=2)

        print(f"\n{BOLD}{GREEN}[CRUX COMPLETE]{RESET} Results → {results_file}")
        return self.results
