#!/usr/bin/env python3
"""
LANCE v0.2 — EXCALIBUR Vulnerability Scanner
REST/GraphQL testing, Dalfox XSS, param fuzzing, authenticated scanning,
SQLi, SSRF, nuclei, full API testing integration.
"""

import subprocess
import json
import shutil
from pathlib import Path
from datetime import datetime
from urllib.parse import urlparse

from scope import in_scope, get_scope
from rate_limiter import get_rate_limiter
from auth_manager import get_auth
from api_tester import APITester

BOLD   = "\033[1m"
GREEN  = "\033[92m"
YELLOW = "\033[93m"
CYAN   = "\033[96m"
RED    = "\033[91m"
RESET  = "\033[0m"

def banner(msg): print(f"\n{BOLD}{CYAN}[EXCALIBUR]{RESET} {msg}")
def ok(msg):     print(f"  {GREEN}[+]{RESET} {msg}")
def warn(msg):   print(f"  {YELLOW}[!]{RESET} {msg}")
def vuln(msg):   print(f"  {RED}[VULN]{RESET} {BOLD}{msg}{RESET}")
def err(msg):    print(f"  {RED}[-]{RESET} {msg}")

def tool_exists(name): return shutil.which(name) is not None

def run(cmd, capture=True, timeout=600):
    try:
        r = subprocess.run(cmd, shell=True, capture_output=capture, text=True, timeout=timeout)
        return r.stdout.strip() if capture else ""
    except subprocess.TimeoutExpired:
        err(f"Timeout: {cmd[:60]}")
        return ""
    except Exception as e:
        err(f"Run error: {e}")
        return ""


class ExcaliburEngine:
    def __init__(self, target: str, output_dir: Path, hilt_results: dict = None, session: str = "default"):
        self.target      = target.rstrip("/")
        self.output_dir  = output_dir
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.hilt        = hilt_results or {}
        self.auth        = get_auth(session)
        self.rl          = get_rate_limiter()
        self.scope       = get_scope()
        self.endpoints   = self._load_endpoints()
        self.findings: list[dict] = []
        self.results: dict = {
            "target": self.target,
            "timestamp": datetime.utcnow().isoformat(),
            "findings": [],
        }

    def _load_endpoints(self) -> list[str]:
        ep_file = self.output_dir / "all_endpoints.txt"
        if ep_file.exists():
            return [l.strip() for l in ep_file.read_text().splitlines() if l.strip()]
        return self.hilt.get("all_endpoints", [self.target])

    def _add_finding(self, category, title, url, severity, detail, cvss_vector="", evidence=""):
        f = {
            "category": category, "title": title, "url": url,
            "severity": severity, "detail": detail,
            "cvss_vector": cvss_vector, "evidence": evidence[:500],
        }
        self.findings.append(f)
        vuln(f"[{severity}] {title} — {url}")

    # ─── XSS — DALFOX ─────────────────────────────────────────────────────────

    def run_dalfox(self):
        banner("XSS Scanning — Dalfox")
        if not tool_exists("dalfox"):
            warn("dalfox not found — install: go install github.com/hahwul/dalfox/v2@latest")
            return

        ep_file = self.output_dir / "all_endpoints.txt"
        if not ep_file.exists():
            warn("No endpoint list — run HILT first")
            return

        out_json = self.output_dir / "dalfox_results.json"
        auth_flags = self.auth.get_dalfox_flags()
        rl_flags   = self.rl.get_dalfox_flags()

        run(
            f"dalfox file {ep_file} "
            f"--output {out_json} --format json "
            f"--follow-redirects --silence "
            f"{rl_flags} {auth_flags} "
            f"--skip-bav --mining-dict"
        )

        if out_json.exists():
            try:
                data = json.loads(out_json.read_text())
                for item in (data if isinstance(data, list) else [data]):
                    if item.get("poc") or item.get("type"):
                        self._add_finding(
                            "XSS", f"Cross-Site Scripting — {item.get('type','Reflected')}",
                            item.get("param",""), "HIGH",
                            f"Dalfox confirmed XSS. PoC: {item.get('poc','')}",
                            "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:L/A:N",
                            str(item)[:500]
                        )
            except Exception:
                pass
        ok("Dalfox scan complete")

    # ─── PARAMETER FUZZING — ARJUN ────────────────────────────────────────────

    def run_arjun(self) -> list[str]:
        banner("Parameter discovery — Arjun")
        if not tool_exists("arjun"):
            warn("arjun not found — pip install arjun")
            return []

        found_params = []
        targets = self.endpoints[:30]

        for url in targets:
            if not url.startswith("http") or not in_scope(url):
                continue
            out_json = self.output_dir / f"arjun_{url.replace('/', '_').replace(':', '')[:50]}.json"
            auth_h = self.auth.get_httpx_flags()
            run(f"arjun -u {url} -oJ {out_json} -q {auth_h} --stable")
            if out_json.exists():
                try:
                    data = json.loads(out_json.read_text())
                    params = data.get("params", [])
                    for p in params:
                        param_url = f"{url}?{p}=FUZZ"
                        found_params.append(param_url)
                        ok(f"Hidden param: {p} @ {url}")
                except Exception:
                    pass

        params_file = self.output_dir / "discovered_params.txt"
        params_file.write_text("\n".join(found_params))
        ok(f"Arjun: {len(found_params)} hidden parameters discovered")
        return found_params

    # ─── PARAMETER FUZZING — FFUF ─────────────────────────────────────────────

    def run_ffuf_params(self, param_urls: list[str] = None):
        banner("Parameter fuzzing — ffuf")
        if not tool_exists("ffuf"):
            warn("ffuf not found — skipping")
            return

        wordlist = "/usr/share/seclists/Discovery/Web-Content/burp-parameter-names.txt"
        if not Path(wordlist).exists():
            warn(f"Wordlist not found: {wordlist}")
            return

        targets = param_urls or self.endpoints[:20]
        for url in targets:
            if not url.startswith("http") or not in_scope(url):
                continue
            base_url = url.rstrip("&?")
            sep = "&" if "?" in base_url else "?"
            fuzz_url = f"{base_url}{sep}FUZZ=test123"
            out_json = self.output_dir / f"ffuf_params_{hash(url)}.json"

            auth_flags = self.auth.get_ffuf_flags()
            rl_flags   = self.rl.get_ffuf_flags()

            run(
                f"ffuf -u '{fuzz_url}' "
                f"-w {wordlist} "
                f"-o {out_json} -of json "
                f"-mc 200,201,400 -fc 404 "
                f"-fr 'Not Found' "
                f"{rl_flags} {auth_flags} -s"
            )

        ok("ffuf parameter fuzzing complete")

    # ─── NUCLEI ───────────────────────────────────────────────────────────────

    def run_nuclei(self):
        banner("Vulnerability scanning — Nuclei")
        if not tool_exists("nuclei"):
            warn("nuclei not found — install: go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest")
            return

        live_file  = self.output_dir / "live_hosts.txt"
        out_json   = self.output_dir / "nuclei_results.jsonl"
        rl_flags   = self.rl.get_nuclei_flags()
        auth_flags = ""

        if self.auth.get_cookie_string():
            auth_flags = f"-H 'Cookie: {self.auth.get_cookie_string()}'"
        if self.auth.data.get("bearer_token"):
            auth_flags += f" -H 'Authorization: Bearer {self.auth.data['bearer_token']}'"

        target_flag = f"-l {live_file}" if live_file.exists() else f"-u {self.target}"

        run(
            f"nuclei {target_flag} "
            f"-t cves,misconfigurations,exposures,vulnerabilities,default-logins "
            f"-o {out_json} -jsonl "
            f"-severity critical,high,medium "
            f"{rl_flags} {auth_flags} "
            f"-silent -no-interactsh"
        )

        if out_json.exists():
            for line in out_json.read_text().splitlines():
                try:
                    item = json.loads(line)
                    sev = item.get("info", {}).get("severity", "medium").upper()
                    self._add_finding(
                        "Nuclei", item.get("info", {}).get("name", "Unknown"),
                        item.get("matched-at", self.target), sev,
                        item.get("info", {}).get("description", ""),
                        "",
                        json.dumps(item.get("extracted-results", []))[:300]
                    )
                except Exception:
                    pass
        ok("Nuclei scan complete")

    # ─── SQLI — SQLMAP ────────────────────────────────────────────────────────

    def run_sqlmap(self):
        banner("SQL injection — sqlmap")
        if not tool_exists("sqlmap"):
            warn("sqlmap not found — skipping")
            return

        ep_file = self.output_dir / "all_endpoints.txt"
        if not ep_file.exists():
            return

        out_dir = self.output_dir / "sqlmap"
        out_dir.mkdir(exist_ok=True)

        auth_flags = ""
        if self.auth.get_cookie_string():
            auth_flags = f"--cookie='{self.auth.get_cookie_string()}'"
        if self.auth.data.get("bearer_token"):
            auth_flags += f" --headers='Authorization: Bearer {self.auth.data['bearer_token']}'"

        # Pick endpoints with query params
        param_urls = [ep for ep in self.endpoints if "?" in ep][:10]
        for url in param_urls:
            if not in_scope(url):
                continue
            run(
                f"sqlmap -u '{url}' "
                f"--batch --level=2 --risk=2 "
                f"--output-dir={out_dir} "
                f"--tamper=space2comment,charunicodeencode "
                f"--random-agent "
                f"{auth_flags} -q"
            )

        ok("sqlmap scan complete")

    # ─── REST/GRAPHQL TESTING ─────────────────────────────────────────────────

    def run_api_tests(self):
        banner("Full API Testing Suite")
        api = APITester(self.target, self.output_dir, self.endpoints)
        api_findings = api.run_all()
        self.findings.extend(api_findings)
        ok(f"API tester: {len(api_findings)} findings added")

    # ─── SSL/TLS CHECK ────────────────────────────────────────────────────────

    def run_ssl_check(self):
        banner("SSL/TLS analysis — testssl / sslyze")
        if tool_exists("testssl"):
            out = self.output_dir / "testssl.txt"
            run(f"testssl --quiet --color 0 --logfile {out} {self.target} 2>/dev/null")
            ok(f"testssl complete → {out}")
        elif tool_exists("sslyze"):
            out_json = self.output_dir / "sslyze.json"
            domain = urlparse(self.target).hostname or self.target
            run(f"sslyze {domain} --json_out {out_json} 2>/dev/null")
            ok(f"sslyze complete → {out_json}")
        else:
            warn("Neither testssl nor sslyze found — skipping SSL check")

    # ─── FULL RUN ─────────────────────────────────────────────────────────────

    def run_all(self) -> dict:
        print(f"\n{BOLD}{CYAN}{'='*60}{RESET}")
        print(f"{BOLD}{CYAN}  EXCALIBUR VULNERABILITY SCANNER — {self.target}{RESET}")
        print(f"{BOLD}{CYAN}{'='*60}{RESET}")
        print(f"  Endpoints loaded: {len(self.endpoints)}")
        print(f"  Auth: {'YES' if self.auth.is_authenticated() else 'NO'}")
        print(f"  Rate: {self.rl.summary_line()}\n")

        self.run_dalfox()
        param_urls = self.run_arjun()
        self.run_ffuf_params(param_urls)
        self.run_nuclei()
        self.run_sqlmap()
        self.run_api_tests()
        self.run_ssl_check()

        self.results["findings"] = self.findings
        results_file = self.output_dir / "excalibur_results.json"
        with open(results_file, "w") as f:
            json.dump(self.results, f, indent=2)

        sev_counts = {}
        for f in self.findings:
            s = f["severity"]
            sev_counts[s] = sev_counts.get(s, 0) + 1

        print(f"\n{BOLD}{GREEN}[EXCALIBUR COMPLETE]{RESET}")
        print(f"  Findings: {len(self.findings)} total")
        for s, c in sorted(sev_counts.items()):
            print(f"  {s}: {c}")
        print(f"  Results → {results_file}")

        return self.results
