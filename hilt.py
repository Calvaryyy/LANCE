#!/usr/bin/env python3
"""
LANCE v0.2 — HILT Recon Engine
Subdomain enum, port scan, historical endpoint discovery,
JS crawling (Katana), scope enforcement, rate-limit evasion.
"""

import subprocess
import json
import os
import sys
import shutil
from pathlib import Path
from datetime import datetime
from urllib.parse import urlparse

from scope import get_scope, in_scope
from rate_limiter import get_rate_limiter
from auth_manager import get_auth

BOLD   = "\033[1m"
GREEN  = "\033[92m"
YELLOW = "\033[93m"
CYAN   = "\033[96m"
RED    = "\033[91m"
RESET  = "\033[0m"

def banner(msg): print(f"\n{BOLD}{CYAN}[HILT]{RESET} {msg}")
def ok(msg):     print(f"  {GREEN}[+]{RESET} {msg}")
def warn(msg):   print(f"  {YELLOW}[!]{RESET} {msg}")
def err(msg):    print(f"  {RED}[-]{RESET} {msg}")

def tool_exists(name: str) -> bool:
    return shutil.which(name) is not None

def run(cmd: str, capture: bool = True) -> str:
    try:
        r = subprocess.run(cmd, shell=True, capture_output=capture, text=True, timeout=300)
        return r.stdout.strip() if capture else ""
    except subprocess.TimeoutExpired:
        err(f"Timeout: {cmd[:60]}")
        return ""
    except Exception as e:
        err(f"Run error: {e}")
        return ""


class HiltEngine:
    def __init__(self, target: str, output_dir: Path, rate_profile: str = "medium", session: str = "default"):
        self.target = target.rstrip("/")
        self.domain = urlparse(self.target).hostname or self.target
        self.output_dir = output_dir
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.rl = get_rate_limiter()
        self.auth = get_auth(session)
        self.scope = get_scope()
        self.results: dict = {
            "target": self.target,
            "domain": self.domain,
            "timestamp": datetime.utcnow().isoformat(),
            "subdomains": [],
            "live_hosts": [],
            "ports": {},
            "endpoints": [],
            "historical_endpoints": [],
            "js_endpoints": [],
            "technologies": [],
            "out_of_scope": [],
        }

    # ─── SUBDOMAIN ENUMERATION ────────────────────────────────────────────────

    def run_subfinder(self) -> list[str]:
        banner("Subdomain enumeration — subfinder")
        out = self.output_dir / "subdomains_subfinder.txt"
        if tool_exists("subfinder"):
            run(f"subfinder -d {self.domain} -silent -o {out}")
            subs = out.read_text().splitlines() if out.exists() else []
        else:
            warn("subfinder not found — skipping")
            subs = []
        ok(f"subfinder: {len(subs)} subdomains")
        return subs

    def run_amass(self) -> list[str]:
        banner("Subdomain enumeration — amass")
        out = self.output_dir / "subdomains_amass.txt"
        if tool_exists("amass"):
            run(f"amass enum -passive -d {self.domain} -o {out} -timeout 5")
            subs = out.read_text().splitlines() if out.exists() else []
        else:
            warn("amass not found — skipping")
            subs = []
        ok(f"amass: {len(subs)} subdomains")
        return subs

    def run_assetfinder(self) -> list[str]:
        banner("Subdomain enumeration — assetfinder")
        out = self.output_dir / "subdomains_assetfinder.txt"
        if tool_exists("assetfinder"):
            result = run(f"assetfinder --subs-only {self.domain}")
            out.write_text(result)
            subs = [s for s in result.splitlines() if s]
        else:
            warn("assetfinder not found — skipping")
            subs = []
        ok(f"assetfinder: {len(subs)} subdomains")
        return subs

    def enumerate_subdomains(self) -> list[str]:
        all_subs = set()
        all_subs.update(self.run_subfinder())
        all_subs.update(self.run_amass())
        all_subs.update(self.run_assetfinder())

        # Scope filter
        in_s, out_s = self.scope.filter_targets(list(all_subs))
        if out_s:
            warn(f"{len(out_s)} subdomains out of scope — skipped")
            self.results["out_of_scope"].extend(out_s)

        unique = sorted(set(in_s))
        all_subs_file = self.output_dir / "subdomains_all.txt"
        all_subs_file.write_text("\n".join(unique))
        self.results["subdomains"] = unique
        ok(f"Total unique in-scope subdomains: {len(unique)}")
        return unique

    # ─── LIVE HOST PROBING ────────────────────────────────────────────────────

    def probe_live_hosts(self, subdomains: list[str]) -> list[str]:
        banner("Probing live hosts — httpx")
        subs_file = self.output_dir / "subdomains_all.txt"
        live_file = self.output_dir / "live_hosts.txt"

        if not tool_exists("httpx"):
            warn("httpx not found — skipping live probe")
            return subdomains

        auth_flags = self.auth.get_httpx_flags()
        rl_flags   = self.rl.get_httpx_flags()
        run(f"httpx -l {subs_file} -silent -o {live_file} {rl_flags} {auth_flags} -tech-detect -title -status-code")

        live = live_file.read_text().splitlines() if live_file.exists() else []
        self.results["live_hosts"] = live
        ok(f"Live hosts: {len(live)}")
        return live

    # ─── PORT SCANNING ────────────────────────────────────────────────────────

    def port_scan(self, hosts: list[str]) -> dict:
        banner("Port scanning — nmap")
        if not tool_exists("nmap"):
            warn("nmap not found — skipping port scan")
            return {}

        ports: dict = {}
        hosts_file = self.output_dir / "live_hosts_clean.txt"
        clean_hosts = []
        for h in hosts:
            host = h.split()[0].replace("https://", "").replace("http://", "").split("/")[0]
            clean_hosts.append(host)
        hosts_file.write_text("\n".join(set(clean_hosts)))

        out_xml = self.output_dir / "nmap_scan.xml"
        run(f"nmap -iL {hosts_file} -sV -sC -T3 -p 21,22,23,25,53,80,443,445,1433,3306,3389,5432,5900,6379,8080,8443,8888,9200,27017 -oX {out_xml} --open")

        if out_xml.exists():
            try:
                import xml.etree.ElementTree as ET
                tree = ET.parse(out_xml)
                root = tree.getroot()
                for host in root.findall("host"):
                    addr_el = host.find("address[@addrtype='ipv4']")
                    if addr_el is None:
                        continue
                    ip = addr_el.get("addr", "")
                    ports[ip] = []
                    for port in host.findall(".//port"):
                        state = port.find("state")
                        if state is not None and state.get("state") == "open":
                            svc = port.find("service")
                            ports[ip].append({
                                "port": port.get("portid"),
                                "proto": port.get("protocol"),
                                "service": svc.get("name", "") if svc is not None else "",
                                "version": svc.get("version", "") if svc is not None else "",
                            })
            except Exception as e:
                err(f"nmap XML parse error: {e}")

        self.results["ports"] = ports
        ok(f"Port scan complete: {len(ports)} hosts mapped")
        return ports

    # ─── HISTORICAL ENDPOINT DISCOVERY ───────────────────────────────────────

    def historical_endpoints(self) -> list[str]:
        banner("Historical endpoint discovery — gau + waybackurls")
        endpoints: set[str] = set()

        gau_out = self.output_dir / "historical_gau.txt"
        wb_out  = self.output_dir / "historical_wayback.txt"

        if tool_exists("gau"):
            run(f"gau {self.domain} --o {gau_out} --blacklist png,jpg,gif,svg,woff,ttf,css,ico")
            if gau_out.exists():
                endpoints.update(l for l in gau_out.read_text().splitlines() if l.strip())
            ok(f"gau: {len(endpoints)} historical URLs")
        else:
            warn("gau not found — install: go install github.com/lc/gau/v2/cmd/gau@latest")

        if tool_exists("waybackurls"):
            result = run(f"echo {self.domain} | waybackurls")
            wb_out.write_text(result)
            for line in result.splitlines():
                if line.strip():
                    endpoints.add(line.strip())
            ok(f"waybackurls: cumulative {len(endpoints)} historical URLs")
        else:
            warn("waybackurls not found — install: go install github.com/tomnomnom/waybackurls@latest")

        # Scope filter
        in_s, out_s = self.scope.filter_targets(list(endpoints))
        self.results["out_of_scope"].extend(out_s)

        # Deduplicate and sort
        final = sorted(set(in_s))
        hist_out = self.output_dir / "historical_endpoints.txt"
        hist_out.write_text("\n".join(final))
        self.results["historical_endpoints"] = final
        ok(f"Historical endpoints (in-scope): {len(final)}")
        return final

    # ─── JS CRAWLING (KATANA) ─────────────────────────────────────────────────

    def js_crawl(self) -> list[str]:
        banner("JS crawling — katana")
        js_out = self.output_dir / "js_endpoints.txt"

        if not tool_exists("katana"):
            warn("katana not found — install: go install github.com/projectdiscovery/katana/cmd/katana@latest")
            return []

        auth_flags = ""
        if self.auth.get_cookie_string():
            auth_flags = f"-H 'Cookie: {self.auth.get_cookie_string()}'"
        if self.auth.data.get("bearer_token"):
            auth_flags += f" -H 'Authorization: Bearer {self.auth.data['bearer_token']}'"

        rl_threads = self.rl.config["tool_threads"]
        delay = int(self.rl.config["min_delay"] * 1000)

        run(
            f"katana -u {self.target} "
            f"-jc -kf all -d 5 -c {rl_threads} -p {rl_threads} "
            f"-delay {delay}ms "
            f"-o {js_out} "
            f"-silent "
            f"{auth_flags}"
        )

        endpoints = []
        if js_out.exists():
            raw = js_out.read_text().splitlines()
            in_s, out_s = self.scope.filter_targets(raw)
            self.results["out_of_scope"].extend(out_s)
            endpoints = sorted(set(in_s))
            js_out.write_text("\n".join(endpoints))

        self.results["js_endpoints"] = endpoints
        ok(f"JS endpoints discovered: {len(endpoints)}")
        return endpoints

    # ─── DIRECTORY BRUTEFORCE ─────────────────────────────────────────────────

    def directory_bruteforce(self) -> list[str]:
        banner("Directory/path bruteforce — ffuf")
        if not tool_exists("ffuf"):
            warn("ffuf not found — skipping")
            return []

        wordlist = "/usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt"
        if not Path(wordlist).exists():
            wordlist = "/usr/share/wordlists/dirb/common.txt"
        if not Path(wordlist).exists():
            warn("No wordlist found — skipping directory bruteforce")
            return []

        out_json = self.output_dir / "dirbust.json"
        auth_flags = self.auth.get_ffuf_flags()
        rl_flags   = self.rl.get_ffuf_flags()

        run(
            f"ffuf -u {self.target}/FUZZ "
            f"-w {wordlist} "
            f"-o {out_json} -of json "
            f"-mc 200,201,301,302,401,403 "
            f"-fc 404 "
            f"{rl_flags} {auth_flags} -s"
        )

        found = []
        if out_json.exists():
            try:
                data = json.loads(out_json.read_text())
                for r in data.get("results", []):
                    url = r.get("url", "")
                    if url and in_scope(url):
                        found.append(url)
            except Exception:
                pass

        self.results["endpoints"].extend(found)
        ok(f"Directories found: {len(found)}")
        return found

    # ─── TECHNOLOGY FINGERPRINTING ────────────────────────────────────────────

    def fingerprint_tech(self) -> list[str]:
        banner("Technology fingerprinting — whatweb")
        if not tool_exists("whatweb"):
            warn("whatweb not found — skipping")
            return []

        out = self.output_dir / "whatweb.txt"
        run(f"whatweb {self.target} --log-brief={out} -a 3 2>/dev/null")

        tech = []
        if out.exists():
            tech = [l.strip() for l in out.read_text().splitlines() if l.strip()]

        self.results["technologies"] = tech
        ok(f"Tech stack identified: {len(tech)} entries")
        return tech

    # ─── CONSOLIDATE ALL ENDPOINTS ────────────────────────────────────────────

    def consolidate_endpoints(self) -> list[str]:
        all_ep = set()
        all_ep.update(self.results.get("endpoints", []))
        all_ep.update(self.results.get("historical_endpoints", []))
        all_ep.update(self.results.get("js_endpoints", []))

        in_s, out_s = self.scope.filter_targets(list(all_ep))
        self.results["out_of_scope"].extend(out_s)

        final = sorted(set(in_s))
        master = self.output_dir / "all_endpoints.txt"
        master.write_text("\n".join(final))
        self.results["all_endpoints"] = final
        ok(f"Master endpoint list: {len(final)} URLs")
        return final

    # ─── FULL RUN ─────────────────────────────────────────────────────────────

    def run_all(self) -> dict:
        print(f"\n{BOLD}{CYAN}{'='*60}{RESET}")
        print(f"{BOLD}{CYAN}  HILT RECON ENGINE — {self.target}{RESET}")
        print(f"{BOLD}{CYAN}{'='*60}{RESET}")
        print(f"  Scope: {self.scope.summary()['mode']}")
        print(f"  Rate:  {self.rl.summary_line()}")
        print(f"  Auth:  {'YES' if self.auth.is_authenticated() else 'NO'}\n")

        subs  = self.enumerate_subdomains()
        live  = self.probe_live_hosts(subs)
        self.port_scan(live)
        self.historical_endpoints()
        self.js_crawl()
        self.directory_bruteforce()
        self.fingerprint_tech()
        self.consolidate_endpoints()

        results_file = self.output_dir / "hilt_results.json"
        with open(results_file, "w") as f:
            json.dump(self.results, f, indent=2)

        print(f"\n{BOLD}{GREEN}[HILT COMPLETE]{RESET} Results → {results_file}")
        return self.results
