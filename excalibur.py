#!/usr/bin/env python3
"""
LANCE - Vulnerability Scanner
Phase 2: Asset-aware vulnerability detection using recon_report.json as input.
"""

import json
import os
import sys
import shutil
from pathlib import Path
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed

# ─────────────────────────────────────────────
# CONFIG
# ─────────────────────────────────────────────

TOOL_TIMEOUT = 300  # overridden by --timeout flag via run_scan()

NUCLEI_SEVERITIES = "critical,high,medium,low,info"

# Technology fingerprint → tool routing map
CMS_SIGNATURES = {
    "wordpress": "wpscan",
    "wp":        "wpscan",
    "joomla":    "joomla_nuclei",
    "drupal":    "drupal_nuclei",
}

API_INDICATORS = [
    "api", "rest", "graphql", "swagger", "openapi",
    "json", "v1", "v2", "v3", "endpoint"
]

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
        "FIND":  "\033[95m",
    }
    reset = "\033[0m"
    prefix = colors.get(level, "") + f"[{level}]" + reset
    print(f"{prefix} {msg}")

def run_cmd(cmd, timeout=None):
    import subprocess
    t = timeout or TOOL_TIMEOUT
    try:
        result = subprocess.run(
            cmd, shell=True, capture_output=True, text=True, timeout=t
        )
        return result.stdout.strip(), result.stderr.strip(), result.returncode
    except subprocess.TimeoutExpired:
        return "", f"Command timed out after {t}s", 1
    except Exception as e:
        return "", str(e), 1

def tool_exists(tool):
    return shutil.which(tool) is not None

def check_tools():
    required = ["nuclei"]
    optional = ["wpscan", "nikto"]
    missing_required = []

    for t in required:
        if not tool_exists(t):
            missing_required.append(t)

    if missing_required:
        log(f"Missing required tools: {', '.join(missing_required)}", "ERROR")
        log("Install: go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest", "ERROR")
        sys.exit(1)

    available = {t: tool_exists(t) for t in required + optional}
    for t, present in available.items():
        status = "OK" if present else "WARN"
        log(f"Tool {t}: {'found' if present else 'not found'}", status)

    return available

def load_recon_report(report_path):
    path = Path(report_path)
    if not path.exists():
        log(f"Recon report not found: {report_path}", "ERROR")
        sys.exit(1)
    with open(path) as f:
        return json.load(f)

def ensure_output_dir(report_path):
    """Store vuln results alongside the recon report."""
    base = Path(report_path).parent / "vuln"
    base.mkdir(parents=True, exist_ok=True)
    return base

# ─────────────────────────────────────────────
# ASSET CLASSIFIER
# ─────────────────────────────────────────────

def classify_asset(asset):
    """
    Inspect a recon attack_surface entry and return a set of
    scanner tags that should run against it.
    """
    tags = {"nuclei_web"}  # always run nuclei web templates

    technologies = [t.lower() for t in asset.get("technologies", [])]
    title = (asset.get("title") or "").lower()
    url = (asset.get("url") or "").lower()
    webserver = (asset.get("webserver") or "").lower()
    paths = [p.lower() for p in asset.get("open_paths", [])]

    # CMS detection
    for sig, scanner in CMS_SIGNATURES.items():
        if any(sig in t for t in technologies + [title, url, webserver]):
            tags.add(scanner)
            break
        if any(sig in p for p in paths):
            tags.add(scanner)
            break

    # Joomla / Drupal via nuclei templates (no dedicated CLI tool needed)
    if "joomla" in tags or "drupal" in tags:
        tags.discard("joomla")
        tags.discard("drupal")
        tags.add("nuclei_cms")

    # API surface detection
    api_hit = any(ind in url for ind in API_INDICATORS)
    api_hit = api_hit or any(ind in p for p in paths for ind in API_INDICATORS)
    api_hit = api_hit or any("api" in t for t in technologies)
    if api_hit:
        tags.add("nuclei_api")

    # Port-based hints
    ports = asset.get("ports", [])
    port_nums = []
    for p in ports:
        try:
            port_nums.append(int(p.split("/")[0]))
        except (ValueError, IndexError):
            pass

    if any(p in port_nums for p in [8080, 8443, 8888, 3000, 5000, 4000]):
        tags.add("nuclei_api")  # non-standard web ports often host APIs

    if 443 in port_nums or asset.get("url", "").startswith("https"):
        tags.add("nuclei_ssl")

    return tags


# ─────────────────────────────────────────────
# SCANNERS
# ─────────────────────────────────────────────

def scan_nuclei_web(url, output_dir):
    """Run nuclei with web detection, CVE, misconfiguration, exposure templates."""
    log(f"nuclei [web] → {url}", "INFO")
    out_file = output_dir / f"nuclei_web_{_safe(url)}.json"

    stdout, stderr, rc = run_cmd(
        f"nuclei -u {url} "
        f"-severity {NUCLEI_SEVERITIES} "
        f"-tags cve,misconfig,exposure,default-login,takeover,xss,sqli,ssrf,rce "
        f"-json-export {out_file} "
        f"-silent -no-color",
    )
    return _parse_nuclei_output(out_file, url, "web")


def scan_nuclei_api(url, output_dir):
    """Run nuclei with API-specific templates."""
    log(f"nuclei [api] → {url}", "INFO")
    out_file = output_dir / f"nuclei_api_{_safe(url)}.json"

    stdout, stderr, rc = run_cmd(
        f"nuclei -u {url} "
        f"-severity {NUCLEI_SEVERITIES} "
        f"-tags api,graphql,jwt,oauth,idor,bola,auth-bypass,token "
        f"-json-export {out_file} "
        f"-silent -no-color",
    )
    return _parse_nuclei_output(out_file, url, "api")


def scan_nuclei_cms(url, output_dir):
    """Run nuclei with CMS-specific templates (Joomla, Drupal, generic CMS)."""
    log(f"nuclei [cms] → {url}", "INFO")
    out_file = output_dir / f"nuclei_cms_{_safe(url)}.json"

    stdout, stderr, rc = run_cmd(
        f"nuclei -u {url} "
        f"-severity {NUCLEI_SEVERITIES} "
        f"-tags joomla,drupal,cms,panel "
        f"-json-export {out_file} "
        f"-silent -no-color",
    )
    return _parse_nuclei_output(out_file, url, "cms")


def scan_nuclei_ssl(url, output_dir):
    """Run nuclei SSL/TLS misconfiguration templates."""
    log(f"nuclei [ssl] → {url}", "INFO")
    out_file = output_dir / f"nuclei_ssl_{_safe(url)}.json"

    stdout, stderr, rc = run_cmd(
        f"nuclei -u {url} "
        f"-severity {NUCLEI_SEVERITIES} "
        f"-tags ssl,tls "
        f"-json-export {out_file} "
        f"-silent -no-color",
    )
    return _parse_nuclei_output(out_file, url, "ssl")


def scan_wpscan(url, output_dir):
    """Run wpscan against a confirmed WordPress target."""
    log(f"wpscan → {url}", "INFO")
    out_file = output_dir / f"wpscan_{_safe(url)}.json"

    stdout, stderr, rc = run_cmd(
        f"wpscan --url {url} "
        f"--format json --output {out_file} "
        f"--enumerate vp,vt,u,tt "
        f"--plugins-detection passive "
        f"--no-banner --random-user-agent",
    )

    findings = []
    if out_file.exists():
        try:
            with open(out_file) as f:
                data = json.load(f)
            # Extract vulnerabilities from wpscan JSON
            for plugin_name, plugin_data in data.get("plugins", {}).items():
                for vuln in plugin_data.get("vulnerabilities", []):
                    findings.append(_normalize_finding(
                        name=vuln.get("title", "Unknown"),
                        severity=_wpscan_severity(vuln),
                        url=url,
                        tool="wpscan",
                        category="wordpress",
                        description=vuln.get("title", ""),
                        references=vuln.get("references", {}).get("url", []),
                        extra={"plugin": plugin_name, "fixed_in": vuln.get("fixed_in")}
                    ))
            # Core vulnerabilities
            for vuln in data.get("vulnerabilities", []):
                findings.append(_normalize_finding(
                    name=vuln.get("title", "Unknown"),
                    severity=_wpscan_severity(vuln),
                    url=url,
                    tool="wpscan",
                    category="wordpress",
                    description=vuln.get("title", ""),
                    references=vuln.get("references", {}).get("url", []),
                    extra={"component": "core"}
                ))
        except (json.JSONDecodeError, KeyError):
            pass

    log(f"wpscan → {len(findings)} findings on {url}", "FIND" if findings else "INFO")
    return findings


# ─────────────────────────────────────────────
# HELPERS
# ─────────────────────────────────────────────

def _safe(url):
    return url.replace("://", "_").replace("/", "_").replace(".", "_").replace(":", "_")[:60]

def _parse_nuclei_output(out_file, url, scan_type):
    findings = []
    if not Path(out_file).exists():
        return findings
    with open(out_file) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                entry = json.loads(line)
                findings.append(_normalize_finding(
                    name=entry.get("info", {}).get("name", "Unknown"),
                    severity=entry.get("info", {}).get("severity", "info"),
                    url=entry.get("matched-at") or url,
                    tool="nuclei",
                    category=scan_type,
                    description=entry.get("info", {}).get("description", ""),
                    references=entry.get("info", {}).get("reference", []),
                    extra={
                        "template_id": entry.get("template-id"),
                        "tags": entry.get("info", {}).get("tags", []),
                        "matcher_name": entry.get("matcher-name"),
                        "extracted_results": entry.get("extracted-results", []),
                    }
                ))
            except json.JSONDecodeError:
                continue

    log(f"nuclei [{scan_type}] → {len(findings)} findings on {url}", "FIND" if findings else "INFO")
    return findings

def _normalize_finding(name, severity, url, tool, category, description="", references=None, extra=None):
    """Unified finding schema — consumed by Phase 3 AI synthesis."""
    SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "unknown": 5}
    sev = severity.lower() if severity else "unknown"
    return {
        "name": name,
        "severity": sev,
        "severity_rank": SEVERITY_ORDER.get(sev, 5),
        "url": url,
        "tool": tool,
        "category": category,
        "description": description,
        "references": references or [],
        "extra": extra or {},
        "timestamp": datetime.utcnow().isoformat() + "Z",
    }

def _wpscan_severity(vuln):
    """Map wpscan CVSS or type to severity string."""
    cvss = vuln.get("cvss", {})
    score = cvss.get("score", 0) if cvss else 0
    if score >= 9.0:   return "critical"
    if score >= 7.0:   return "high"
    if score >= 4.0:   return "medium"
    if score > 0:      return "low"
    return "medium"  # default for wpscan findings without CVSS


# ─────────────────────────────────────────────
# ORCHESTRATOR
# ─────────────────────────────────────────────

def scan_asset(asset, output_dir, tools):
    """Classify an asset and dispatch the right scanners."""
    url = asset.get("url")
    if not url:
        return []

    tags = classify_asset(asset)
    log(f"Asset: {url} → scanners: {', '.join(sorted(tags))}", "INFO")

    all_findings = []

    scanner_map = {
        "nuclei_web":  lambda: scan_nuclei_web(url, output_dir),
        "nuclei_api":  lambda: scan_nuclei_api(url, output_dir),
        "nuclei_cms":  lambda: scan_nuclei_cms(url, output_dir),
        "nuclei_ssl":  lambda: scan_nuclei_ssl(url, output_dir),
        "wpscan":      lambda: scan_wpscan(url, output_dir) if tools.get("wpscan") else [],
    }

    # Run applicable scanners in parallel per asset
    applicable = {tag: fn for tag, fn in scanner_map.items() if tag in tags}

    with ThreadPoolExecutor(max_workers=4) as executor:
        futures = {executor.submit(fn): tag for tag, fn in applicable.items()}
        for future in as_completed(futures):
            tag = futures[future]
            try:
                findings = future.result()
                all_findings.extend(findings)
            except Exception as e:
                log(f"Scanner [{tag}] error on {url}: {e}", "WARN")

    return all_findings


def build_vuln_report(recon_report, all_findings, output_dir):
    """Assemble unified vulnerability report for Phase 3 AI synthesis."""
    log("[Report] Assembling vulnerability report...", "PHASE")

    # Deduplicate by (name + url)
    seen = set()
    unique_findings = []
    for f in all_findings:
        key = (f["name"], f["url"])
        if key not in seen:
            seen.add(key)
            unique_findings.append(f)

    # Sort by severity rank
    unique_findings.sort(key=lambda x: x["severity_rank"])

    # Stats
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in unique_findings:
        sev = f.get("severity", "info")
        if sev in severity_counts:
            severity_counts[sev] += 1

    report = {
        "meta": {
            "target": recon_report["meta"]["target"],
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "engine": "LANCE Vulnerability Scanner v0.1",
            "operator": "aeternus",
            "recon_report": recon_report["meta"].get("timestamp"),
        },
        "summary": {
            "total_findings": len(unique_findings),
            "assets_scanned": len(recon_report.get("attack_surface", [])),
            "severity_breakdown": severity_counts,
        },
        "findings": unique_findings,
    }

    report_path = output_dir.parent / "vuln_report.json"
    with open(report_path, "w") as f:
        json.dump(report, f, indent=2)

    log(f"Vuln report saved → {report_path}", "OK")
    return report, report_path


def print_vuln_summary(report):
    s = report["summary"]
    m = report["meta"]
    sb = s["severity_breakdown"]

    print("\n" + "─" * 50)
    print(f"  SCAN COMPLETE  |  {m['timestamp']}")
    print("─" * 50)
    print(f"  Target         : {m['target']}")
    print(f"  Assets Scanned : {s['assets_scanned']}")
    print(f"  Total Findings : {s['total_findings']}")
    print("─" * 50)
    print(f"  \033[91mCritical\033[0m       : {sb.get('critical', 0)}")
    print(f"  \033[93mHigh\033[0m           : {sb.get('high', 0)}")
    print(f"  \033[94mMedium\033[0m         : {sb.get('medium', 0)}")
    print(f"  \033[92mLow\033[0m            : {sb.get('low', 0)}")
    print(f"  Info           : {sb.get('info', 0)}")
    print("─" * 50)
    print(f"  Full report    : {report_path_hint(m['target'])}")
    print("─" * 50 + "\n")

def report_path_hint(target):
    safe = target.replace("/", "_").replace(":", "_")
    return f"results/{safe}/vuln_report.json"


# ─────────────────────────────────────────────
# ENTRY POINT
# ─────────────────────────────────────────────

def run_scan(recon_report_path, timeout=300):
    global TOOL_TIMEOUT
    TOOL_TIMEOUT = timeout

    log(f"Loading recon report: {recon_report_path}", "INFO")
    log(f"Timeout per tool: {TOOL_TIMEOUT}s", "INFO")

    recon_report = load_recon_report(recon_report_path)
    output_dir = ensure_output_dir(recon_report_path)
    tools = check_tools()

    attack_surface = recon_report.get("attack_surface", [])
    if not attack_surface:
        log("No attack surface entries found in recon report. Run recon first.", "ERROR")
        sys.exit(1)

    log(f"Attack surface: {len(attack_surface)} assets", "INFO")

    all_findings = []

    # Scan assets in parallel (max 3 concurrent — lean on the target)
    with ThreadPoolExecutor(max_workers=3) as executor:
        futures = {
            executor.submit(scan_asset, asset, output_dir, tools): asset.get("url")
            for asset in attack_surface
        }
        for future in as_completed(futures):
            url = futures[future]
            try:
                findings = future.result()
                all_findings.extend(findings)
                log(f"Completed: {url} ({len(findings)} findings)", "OK")
            except Exception as e:
                log(f"Error scanning {url}: {e}", "WARN")

    report, report_path = build_vuln_report(recon_report, all_findings, output_dir)
    print_vuln_summary(report)

    return report_path


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(
        description="LANCE Vulnerability Scanner — Asset-aware vuln detection",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 vuln_scanner.py -r results/example.com/recon_report.json
  python3 vuln_scanner.py -r results/example.com/recon_report.json --timeout 120
        """
    )
    parser.add_argument(
        "-r", "--report", required=True,
        help="Path to recon_report.json from Phase 1"
    )
    parser.add_argument(
        "--timeout", type=int, default=300, metavar="SECONDS",
        help="Timeout in seconds per tool (default: 300)"
    )

    args = parser.parse_args()

    if args.timeout < 10:
        log("Timeout must be at least 10 seconds.", "ERROR")
        sys.exit(1)

    run_scan(args.report, timeout=args.timeout)
