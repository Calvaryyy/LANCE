#!/bin/bash
# LANCE v0.2 — Tool Installation Script
# Run as root or with sudo

set -e

BOLD="\033[1m"
GREEN="\033[92m"
CYAN="\033[96m"
YELLOW="\033[93m"
RESET="\033[0m"

info()  { echo -e "${CYAN}[*]${RESET} $1"; }
ok()    { echo -e "${GREEN}[+]${RESET} $1"; }
warn()  { echo -e "${YELLOW}[!]${RESET} $1"; }
header(){ echo -e "\n${BOLD}${CYAN}=== $1 ===${RESET}"; }

header "LANCE v0.2 — Dependency Setup"

# ── Python deps ──────────────────────────────────────────────────────────────
header "Python Dependencies"
pip install -r requirements.txt --break-system-packages -q
playwright install chromium --with-deps
ok "Python deps installed"

# ── Go tools ─────────────────────────────────────────────────────────────────
header "Go Tools"

if ! command -v go &>/dev/null; then
    warn "Go not found — installing"
    apt-get install -y golang-go 2>/dev/null || true
fi

GO_TOOLS=(
    "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"
    "github.com/projectdiscovery/httpx/cmd/httpx@latest"
    "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"
    "github.com/projectdiscovery/katana/cmd/katana@latest"
    "github.com/lc/gau/v2/cmd/gau@latest"
    "github.com/tomnomnom/waybackurls@latest"
    "github.com/tomnomnom/assetfinder@latest"
    "github.com/hahwul/dalfox/v2@latest"
    "github.com/ffuf/ffuf/v2@latest"
)

for tool in "${GO_TOOLS[@]}"; do
    name=$(basename ${tool%@*})
    if command -v "$name" &>/dev/null; then
        info "$name already installed"
    else
        info "Installing $name..."
        go install "$tool" 2>/dev/null && ok "$name installed" || warn "$name failed"
    fi
done

# Ensure ~/go/bin is in PATH
if [[ ":$PATH:" != *":$HOME/go/bin:"* ]]; then
    echo 'export PATH=$PATH:$HOME/go/bin' >> ~/.bashrc
    export PATH=$PATH:$HOME/go/bin
    info "Added ~/go/bin to PATH"
fi

# ── System tools ─────────────────────────────────────────────────────────────
header "System Tools"

APT_TOOLS="nmap sqlmap whatweb amass"
for tool in $APT_TOOLS; do
    if command -v "$tool" &>/dev/null; then
        info "$tool already installed"
    else
        info "Installing $tool..."
        apt-get install -y "$tool" -q 2>/dev/null && ok "$tool installed" || warn "$tool failed — install manually"
    fi
done

# Arjun
if ! command -v arjun &>/dev/null; then
    info "Installing arjun..."
    pip install arjun --break-system-packages -q && ok "arjun installed" || warn "arjun failed"
fi

# ── Wordlists ─────────────────────────────────────────────────────────────────
header "Wordlists"
if [ ! -d /usr/share/seclists ]; then
    info "Installing SecLists..."
    apt-get install -y seclists -q 2>/dev/null || \
    git clone --depth 1 https://github.com/danielmiessler/SecLists.git /usr/share/seclists 2>/dev/null && \
    ok "SecLists installed" || warn "SecLists failed — install manually"
else
    info "SecLists already present"
fi

# ── Nuclei templates ──────────────────────────────────────────────────────────
header "Nuclei Templates"
if command -v nuclei &>/dev/null; then
    nuclei -update-templates -silent 2>/dev/null && ok "Nuclei templates updated" || warn "Nuclei template update failed"
fi

# ── Ollama ────────────────────────────────────────────────────────────────────
header "Ollama"
if ! command -v ollama &>/dev/null; then
    info "Installing Ollama..."
    curl -fsSL https://ollama.ai/install.sh | sh
    ok "Ollama installed"
else
    info "Ollama already installed"
fi

info "Pulling default model (llama3)..."
ollama pull llama3 2>/dev/null && ok "llama3 ready" || warn "Could not pull llama3 — run: ollama pull llama3"

# ── Setup dirs ────────────────────────────────────────────────────────────────
header "Directory Structure"
mkdir -p results auth_sessions screenshots wordlists scope_profiles
ok "Directories created"

# ── Done ─────────────────────────────────────────────────────────────────────
echo -e "\n${BOLD}${GREEN}=============================="
echo -e "  LANCE v0.2 Setup Complete"
echo -e "==============================${RESET}"
echo -e "Usage: python3 lance.py -t https://target.com"
echo -e "       python3 lance.py --help"
