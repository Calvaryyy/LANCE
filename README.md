# LANCE v0.2 — AI-Powered Autonomous Penetration Testing Agent

> **Ollama Edition** | by aeternus

LANCE is a fully autonomous penetration testing agent with four chained engines:

| Engine | Role |
|--------|------|
| **HILT** | Recon — subdomains, ports, historical endpoints, JS crawling (Katana) |
| **EXCALIBUR** | Vulnerability scanning — XSS, SQLi, API testing, Nuclei, param fuzzing |
| **CRUX** | Exploitation — finding validation, auto-screenshot, Metasploit CVE check |
| **AVA** | Synthesis — CVSS scoring, exploit chaining, Markdown + PDF reporting |

---

## Installation

```bash
chmod +x setup.sh
sudo ./setup.sh
```

---

## Usage

```bash
# Full scan
python3 lance.py -t https://target.com

# Authenticated (cookie)
python3 lance.py -t https://target.com --cookie "session=abc123; csrf=xyz"

# Authenticated (Bearer JWT)
python3 lance.py -t https://target.com --bearer eyJhbGci...

# Browser login capture (Playwright)
python3 lance.py -t https://target.com \
    --login-url https://target.com/login \
    --login-user admin@target.com \
    --login-pass Password123

# Stealth scan with scope enforcement
python3 lance.py -t https://target.com --rate stealth --scope scope.conf

# Recon only
python3 lance.py -t https://target.com --phase hilt

# Scan only (uses existing HILT data)
python3 lance.py -t https://target.com --phase scan

# Report only
python3 lance.py -t https://target.com --phase report --model mistral
```

---

## Rate Profiles

| Profile | Delay | Jitter | Threads | Evasion |
|---------|-------|--------|---------|---------|
| `slow` | 3–8s | 2s | 1 | Full |
| `medium` | 0.8–2.5s | 0.5s | 3 | Full |
| `fast` | 0.1–0.5s | 0.1s | 10 | UA only |
| `stealth` | 8–20s | 5s | 1 | Googlebot + Full |

---

## Scope Configuration (`scope.conf`)

```
# Allow domain and all subdomains
target.com

# Wildcard only
*.target.com

# CIDR
10.0.0.0/8

# Exclude
!staging.target.com
```

---

## API Testing Coverage

- OpenAPI/Swagger spec auto-discovery
- GraphQL introspection, schema extraction, batch abuse
- JWT: none-alg, RS256→HS256 confusion, expired token, kid SQLi
- OAuth 2.0: open redirect_uri, state bypass, token leakage
- BOLA/IDOR: sequential + UUID object enumeration
- BFLA: horizontal/vertical privilege escalation
- Mass assignment: privilege field injection
- HTTP verb tampering
- Parameter pollution (HPP)
- Content-type confusion
- NoSQL injection
- SSRF (AWS IMDS canary)
- CORS: reflected origin, null origin, wildcard+credentials
- Security header audit
- Rate limit bypass via header rotation
- SSTI
- API key/secret exposure in JS

---

## Exploit Chains (AVA)

AVA automatically identifies and scores multi-finding exploit chains:

- JWT None + BFLA → Full Account Takeover (CVSS 10.0)
- IDOR + Mass Assignment → Privilege Escalation (CVSS 9.8)
- GraphQL Introspection + SSRF → Internal Network Access (CVSS 9.6)
- CORS + XSS → Cross-Origin Data Theft (CVSS 9.5)
- SSRF → AWS IMDS → Infrastructure Compromise (CVSS 10.0)
- API Key Exposure + BFLA → Unauthenticated Admin Control (CVSS 9.9)
- And more...

---

## Output Structure

```
results/
└── target_com_20250101_120000/
    ├── hilt_results.json
    ├── excalibur_results.json
    ├── crux_results.json
    ├── ava_results.json
    ├── all_endpoints.txt
    ├── historical_endpoints.txt
    ├── js_endpoints.txt
    ├── api_report.json
    ├── nuclei_results.jsonl
    ├── dalfox_results.json
    ├── LANCE_report_*.md
    ├── LANCE_report_*.pdf
    └── screenshots/
        └── CRITICAL_*.png
```

---

## Dependencies

**Python:** `requests`, `playwright`, `ollama`, `reportlab`, `weasyprint`, `markdown`

**Go tools:** `subfinder`, `httpx`, `nuclei`, `katana`, `gau`, `waybackurls`, `assetfinder`, `dalfox`, `ffuf`

**System:** `nmap`, `sqlmap`, `whatweb`, `amass`, `arjun`

**AI:** Ollama (local LLM inference — `llama3`, `mistral`, `mixtral`, etc.)

---

*LANCE v0.2 — For authorized penetration testing only.*
