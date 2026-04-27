#!/usr/bin/env python3
"""
LANCE v0.2 — AVA AI Synthesis Engine
Vulnerability chaining, CVSS v3.1 scoring, Markdown + PDF reporting.
"""

import json
import os
import re
from pathlib import Path
from datetime import datetime
from collections import defaultdict

try:
    import ollama
    OLLAMA_AVAILABLE = True
except ImportError:
    OLLAMA_AVAILABLE = False

BOLD   = "\033[1m"
GREEN  = "\033[92m"
YELLOW = "\033[93m"
CYAN   = "\033[96m"
RED    = "\033[91m"
RESET  = "\033[0m"

def banner(msg): print(f"\n{BOLD}{CYAN}[AVA]{RESET} {msg}")
def ok(msg):     print(f"  {GREEN}[+]{RESET} {msg}")
def warn(msg):   print(f"  {YELLOW}[!]{RESET} {msg}")

# ─── CVSS v3.1 SCORING ───────────────────────────────────────────────────────

CVSS_SEVERITY_MAP = {
    "CRITICAL": ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 9.8),
    "HIGH":     ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N", 8.1),
    "MEDIUM":   ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N", 5.4),
    "LOW":      ("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N", 2.6),
    "INFO":     ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
}

CATEGORY_CVSS_OVERRIDES = {
    "JWT":           ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 9.8),
    "BOLA/IDOR":     ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N", 7.6),
    "GraphQL":       ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", 5.3),
    "XSS":           ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:L/A:N", 7.6),
    "Injection":     ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
    "CORS":          ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:N", 8.7),
    "OAuth":         ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:L/A:N", 7.6),
    "Mass Assignment":("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N", 8.1),
    "BFLA":          ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 8.8),
    "Exposure":      ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5),
}

def assign_cvss(finding: dict) -> dict:
    """Assign CVSS v3.1 vector and score to a finding."""
    if finding.get("cvss_vector") and finding.get("cvss_score"):
        return finding

    category = finding.get("category", "")
    severity  = finding.get("severity", "LOW").upper()

    if category in CATEGORY_CVSS_OVERRIDES:
        vector, score = CATEGORY_CVSS_OVERRIDES[category]
    elif severity in CVSS_SEVERITY_MAP:
        vector, score = CVSS_SEVERITY_MAP[severity]
    else:
        vector, score = CVSS_SEVERITY_MAP["LOW"]

    # Use explicit vector from finding if present
    if finding.get("cvss_vector"):
        vector = finding["cvss_vector"]

    return {**finding, "cvss_vector": vector, "cvss_score": score}


# ─── VULNERABILITY CHAIN ANALYSIS ────────────────────────────────────────────

CHAIN_RULES = [
    {
        "name": "JWT None + BFLA → Full Account Takeover",
        "requires": ["JWT", "BFLA"],
        "severity": "CRITICAL",
        "description": "Forged JWT (alg=none) combined with broken function-level auth grants admin access. Full account takeover possible without credentials.",
        "cvss_score": 10.0,
    },
    {
        "name": "IDOR + Mass Assignment → Privilege Escalation",
        "requires": ["BOLA/IDOR", "Mass Assignment"],
        "severity": "CRITICAL",
        "description": "IDOR exposes object IDs of other users; mass assignment allows privilege field injection. Combined: attacker escalates target account to admin.",
        "cvss_score": 9.8,
    },
    {
        "name": "GraphQL Introspection + SSRF → Internal Network Access",
        "requires": ["GraphQL", "Injection"],
        "severity": "CRITICAL",
        "description": "Schema introspection reveals internal mutation endpoints; SSRF via URL parameter pivots to internal services. Combined: internal network reachable.",
        "cvss_score": 9.6,
    },
    {
        "name": "CORS + XSS → Cross-Origin Data Theft",
        "requires": ["CORS", "XSS"],
        "severity": "CRITICAL",
        "description": "XSS executes in victim context; CORS misconfiguration allows attacker origin to read cross-domain API responses. Credentials/tokens exfiltrated.",
        "cvss_score": 9.5,
    },
    {
        "name": "OAuth Open Redirect + CORS → Token Theft",
        "requires": ["OAuth", "CORS"],
        "severity": "HIGH",
        "description": "OAuth redirects auth code to attacker domain; CORS allows reading redirect response. Combined: auth code/token stolen passively.",
        "cvss_score": 8.7,
    },
    {
        "name": "API Key Exposure + BFLA → Unauthenticated Admin Control",
        "requires": ["Exposure", "BFLA"],
        "severity": "CRITICAL",
        "description": "Exposed API key in JS bundle combined with unprotected admin endpoints — attacker authenticates as service account with admin privileges.",
        "cvss_score": 9.9,
    },
    {
        "name": "NoSQL Injection → Authentication Bypass",
        "requires": ["Injection"],
        "severity": "CRITICAL",
        "description": "NoSQL operator injection in login endpoint bypasses authentication entirely without valid credentials.",
        "cvss_score": 9.8,
    },
    {
        "name": "Parameter Pollution + Rate Limit Bypass → Credential Stuffing",
        "requires": ["Rate Limiting", "Injection"],
        "severity": "HIGH",
        "description": "HPP bypasses input filters; rate limit evasion via header rotation allows unlimited brute-force. Credential stuffing at scale possible.",
        "cvss_score": 8.2,
    },
    {
        "name": "SSRF → Cloud Metadata → Full Infrastructure Compromise",
        "requires": ["Injection"],
        "severity": "CRITICAL",
        "description": "SSRF to AWS IMDS (169.254.169.254) leaks IAM credentials. Attacker gains cloud provider access — full infrastructure compromise.",
        "cvss_score": 10.0,
    },
]

def analyze_chains(findings: list[dict]) -> list[dict]:
    """Identify exploit chains based on finding categories present."""
    present_categories = set(f.get("category", "") for f in findings)
    chains = []
    for rule in CHAIN_RULES:
        required = set(rule["requires"])
        if required.issubset(present_categories):
            # Find matching findings for evidence
            evidence_findings = [
                f for f in findings if f.get("category") in required
            ]
            chains.append({
                **rule,
                "evidence_findings": [
                    {"title": f.get("title"), "url": f.get("url"), "severity": f.get("severity")}
                    for f in evidence_findings[:3]
                ],
            })
    return chains


# ─── AI SYNTHESIS ─────────────────────────────────────────────────────────────

def ai_summarize(findings: list[dict], chains: list[dict], model: str = "llama3") -> str:
    """Use Ollama for AI-powered narrative synthesis."""
    if not OLLAMA_AVAILABLE:
        return ""

    prompt = f"""You are an elite penetration testing report writer.

Summarize the following vulnerability findings into an executive narrative (3-4 paragraphs).
Highlight the most critical risks, the attack chains identified, and the business impact.
Be specific, professional, and actionable. Do not use bullet points.

FINDINGS ({len(findings)} total):
{json.dumps([{k: v for k, v in f.items() if k in ('title','severity','category','url')} for f in findings[:20]], indent=2)}

CHAINS IDENTIFIED ({len(chains)}):
{json.dumps([{'name': c['name'], 'severity': c['severity'], 'description': c['description']} for c in chains], indent=2)}

Write the executive summary now:"""

    try:
        response = ollama.chat(model=model, messages=[{"role": "user", "content": prompt}])
        return response["message"]["content"]
    except Exception as e:
        warn(f"AI synthesis failed: {e}")
        return ""


# ─── REPORT GENERATION ────────────────────────────────────────────────────────

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

def generate_markdown_report(
    target: str,
    hilt: dict,
    excalibur: dict,
    crux: dict,
    chains: list[dict],
    ai_summary: str,
    output_path: Path,
):
    findings = crux.get("validated_findings") or excalibur.get("findings", [])
    findings = sorted(findings, key=lambda f: SEVERITY_ORDER.get(f.get("severity", "INFO"), 5))

    sev_counts: dict = defaultdict(int)
    for f in findings:
        sev_counts[f.get("severity", "INFO")] += 1

    now = datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC")

    lines = [
        f"# LANCE v0.2 — Penetration Test Report",
        f"",
        f"**Target:** `{target}`  ",
        f"**Generated:** {now}  ",
        f"**Engine:** LANCE v0.2 (HILT + EXCALIBUR + CRUX + AVA)  ",
        f"",
        f"---",
        f"",
        f"## Executive Summary",
        f"",
    ]

    if ai_summary:
        lines.append(ai_summary)
    else:
        lines.append(
            f"Assessment of `{target}` identified **{len(findings)} vulnerabilities** "
            f"({sev_counts.get('CRITICAL',0)} Critical, {sev_counts.get('HIGH',0)} High, "
            f"{sev_counts.get('MEDIUM',0)} Medium, {sev_counts.get('LOW',0)} Low). "
            f"{len(chains)} exploit chain(s) were identified that could lead to full compromise."
        )

    lines += [
        f"",
        f"---",
        f"",
        f"## Risk Summary",
        f"",
        f"| Severity | Count |",
        f"|----------|-------|",
    ]
    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
        lines.append(f"| {sev} | {sev_counts.get(sev, 0)} |")

    lines += [
        f"",
        f"---",
        f"",
        f"## Scope & Reconnaissance",
        f"",
        f"- **Domain:** `{hilt.get('domain', target)}`",
        f"- **Subdomains discovered:** {len(hilt.get('subdomains', []))}",
        f"- **Live hosts:** {len(hilt.get('live_hosts', []))}",
        f"- **Endpoints (all sources):** {len(hilt.get('all_endpoints', []))}",
        f"- **Historical endpoints (gau/wayback):** {len(hilt.get('historical_endpoints', []))}",
        f"- **JS-crawled endpoints (katana):** {len(hilt.get('js_endpoints', []))}",
        f"- **Technologies:** {', '.join(hilt.get('technologies', [])) or 'N/A'}",
        f"",
        f"---",
        f"",
        f"## Exploit Chains",
        f"",
    ]

    if chains:
        for i, chain in enumerate(chains, 1):
            lines += [
                f"### Chain {i}: {chain['name']}",
                f"",
                f"**Severity:** {chain['severity']}  ",
                f"**CVSS Score:** {chain.get('cvss_score', 'N/A')}  ",
                f"",
                chain["description"],
                f"",
                f"**Contributing Findings:**",
            ]
            for ef in chain.get("evidence_findings", []):
                lines.append(f"- `{ef.get('severity')}` — {ef.get('title')} @ `{ef.get('url','N/A')}`")
            lines.append(f"")
    else:
        lines.append("No exploit chains identified.\n")

    lines += [
        f"---",
        f"",
        f"## Findings",
        f"",
    ]

    for i, f in enumerate(findings, 1):
        sev = f.get("severity", "INFO")
        lines += [
            f"### Finding {i}: {f.get('title', 'Unknown')}",
            f"",
            f"| Field | Value |",
            f"|-------|-------|",
            f"| **Severity** | {sev} |",
            f"| **Category** | {f.get('category', 'N/A')} |",
            f"| **URL** | `{f.get('url', 'N/A')}` |",
            f"| **CVSS Vector** | `{f.get('cvss_vector', 'N/A')}` |",
            f"| **CVSS Score** | {f.get('cvss_score', 'N/A')} |",
            f"| **Validated** | {'✅ Yes' if f.get('validated') else '⚠️ Unconfirmed'} |",
            f"",
            f"**Description:** {f.get('detail', '')}",
            f"",
        ]
        if f.get("evidence"):
            lines += [
                f"**Evidence:**",
                f"```",
                f"{f.get('evidence', '')[:400]}",
                f"```",
                f"",
            ]
        if f.get("screenshot"):
            lines += [
                f"**Screenshot:** `{f.get('screenshot')}`",
                f"",
            ]
        if f.get("validation_note"):
            lines.append(f"**Validation:** {f.get('validation_note')}")
            lines.append("")
        lines.append("---")
        lines.append("")

    lines += [
        f"## Remediation Priority",
        f"",
        f"1. Address all CRITICAL findings immediately — prioritize authentication bypasses and injection flaws.",
        f"2. Remediate HIGH findings within 7 days — IDOR, CORS, admin exposure.",
        f"3. Address MEDIUM within 30 days.",
        f"4. LOW/INFO findings to be tracked and scheduled.",
        f"",
        f"---",
        f"",
        f"*Report generated by LANCE v0.2 | aeternus*",
    ]

    output_path.write_text("\n".join(lines))
    ok(f"Markdown report → {output_path}")


def generate_pdf_report(markdown_path: Path, output_path: Path):
    """Convert Markdown report to PDF using weasyprint or reportlab fallback."""
    # Try weasyprint first (best quality)
    try:
        import markdown
        from weasyprint import HTML, CSS

        md_text = markdown_path.read_text()
        html_body = markdown.markdown(md_text, extensions=["tables", "fenced_code"])
        html = f"""<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<style>
  body {{ font-family: 'DejaVu Sans', sans-serif; font-size: 11px; margin: 40px; color: #1a1a1a; }}
  h1 {{ color: #c0392b; border-bottom: 2px solid #c0392b; }}
  h2 {{ color: #2c3e50; border-bottom: 1px solid #bdc3c7; }}
  h3 {{ color: #34495e; }}
  table {{ border-collapse: collapse; width: 100%; margin: 10px 0; }}
  th, td {{ border: 1px solid #bdc3c7; padding: 6px 10px; text-align: left; }}
  th {{ background: #2c3e50; color: white; }}
  tr:nth-child(even) {{ background: #f8f9fa; }}
  code, pre {{ background: #2d2d2d; color: #f8f8f2; padding: 2px 6px; border-radius: 3px; font-family: monospace; }}
  pre {{ padding: 10px; overflow-x: auto; }}
  hr {{ border: 1px solid #bdc3c7; }}
  .critical {{ color: #c0392b; font-weight: bold; }}
</style>
</head>
<body>{html_body}</body>
</html>"""

        HTML(string=html).write_pdf(str(output_path))
        ok(f"PDF report (weasyprint) → {output_path}")
        return

    except ImportError:
        warn("weasyprint not available — trying reportlab")
    except Exception as e:
        warn(f"weasyprint failed: {e} — trying reportlab")

    # Fallback: reportlab
    try:
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
        from reportlab.lib.units import cm
        from reportlab.lib import colors
        from reportlab.platypus import (
            SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable, Preformatted
        )

        doc = SimpleDocTemplate(str(output_path), pagesize=A4,
                                leftMargin=2*cm, rightMargin=2*cm,
                                topMargin=2*cm, bottomMargin=2*cm)
        styles = getSampleStyleSheet()
        story = []

        # Parse markdown into story elements (basic)
        for line in markdown_path.read_text().splitlines():
            if line.startswith("# "):
                story.append(Paragraph(line[2:], styles["Title"]))
            elif line.startswith("## "):
                story.append(Spacer(1, 0.3*cm))
                story.append(Paragraph(line[3:], styles["Heading2"]))
                story.append(HRFlowable(width="100%", thickness=1, color=colors.grey))
            elif line.startswith("### "):
                story.append(Paragraph(line[4:], styles["Heading3"]))
            elif line.startswith("---"):
                story.append(HRFlowable(width="100%", thickness=0.5, color=colors.lightgrey))
            elif line.strip():
                clean = re.sub(r"\*\*(.*?)\*\*", r"<b>\1</b>", line)
                clean = re.sub(r"`(.*?)`", r"<font name='Courier'>\1</font>", clean)
                story.append(Paragraph(clean, styles["Normal"]))
            else:
                story.append(Spacer(1, 0.2*cm))

        doc.build(story)
        ok(f"PDF report (reportlab) → {output_path}")

    except ImportError:
        warn("reportlab not available — PDF generation skipped. Install: pip install weasyprint markdown or pip install reportlab")
    except Exception as e:
        warn(f"PDF generation failed: {e}")


# ─── AVA ENGINE ──────────────────────────────────────────────────────────────

class AvaEngine:
    def __init__(self, target: str, output_dir: Path, model: str = "llama3"):
        self.target     = target
        self.output_dir = output_dir
        self.model      = model
        self.results: dict = {}

    def _load(self, filename: str) -> dict:
        path = self.output_dir / filename
        if path.exists():
            try:
                return json.loads(path.read_text())
            except Exception:
                return {}
        return {}

    def run_all(self) -> dict:
        print(f"\n{BOLD}{CYAN}{'='*60}{RESET}")
        print(f"{BOLD}{CYAN}  AVA SYNTHESIS ENGINE — {self.target}{RESET}")
        print(f"{BOLD}{CYAN}{'='*60}{RESET}")

        hilt_results = self._load("hilt_results.json")
        excalibur_results = self._load("excalibur_results.json")
        crux_results = self._load("crux_results.json")

        # Use validated findings if available, else raw findings
        findings = crux_results.get("validated_findings") or excalibur_results.get("findings", [])

        banner(f"Assigning CVSS scores to {len(findings)} findings")
        findings = [assign_cvss(f) for f in findings]

        banner("Analyzing exploit chains")
        chains = analyze_chains(findings)
        ok(f"Chains identified: {len(chains)}")
        for c in chains:
            print(f"    {RED}⛓  {c['name']}{RESET} [{c['severity']}] CVSS {c.get('cvss_score')}")

        banner("AI narrative synthesis")
        ai_summary = ai_summarize(findings, chains, self.model) if OLLAMA_AVAILABLE else ""
        if not ai_summary:
            warn("AI synthesis skipped (ollama unavailable or model error) — using fallback summary")

        # Generate reports
        md_path  = self.output_dir / f"LANCE_report_{self.target.replace('://', '_').replace('/', '_')[:50]}.md"
        pdf_path = md_path.with_suffix(".pdf")

        banner("Generating Markdown report")
        generate_markdown_report(self.target, hilt_results, excalibur_results, crux_results, chains, ai_summary, md_path)

        banner("Generating PDF report")
        generate_pdf_report(md_path, pdf_path)

        self.results = {
            "target": self.target,
            "timestamp": datetime.utcnow().isoformat(),
            "findings_count": len(findings),
            "chains_count": len(chains),
            "chains": chains,
            "severity_breakdown": {
                s: sum(1 for f in findings if f.get("severity") == s)
                for s in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
            },
            "report_md": str(md_path),
            "report_pdf": str(pdf_path),
        }

        ava_out = self.output_dir / "ava_results.json"
        ava_out.write_text(json.dumps(self.results, indent=2))

        print(f"\n{BOLD}{GREEN}[AVA COMPLETE]{RESET}")
        print(f"  Findings: {len(findings)}")
        print(f"  Chains:   {len(chains)}")
        print(f"  MD:       {md_path}")
        print(f"  PDF:      {pdf_path}")

        return self.results
