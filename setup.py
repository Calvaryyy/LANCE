#!/usr/bin/env python3
"""
LANCE - Setup Script
Installs system tools, Python dependencies, and optionally Ollama with model selection.
Run this once before using LANCE.
"""

import subprocess
import sys
import os
import json
from pathlib import Path

# ─────────────────────────────────────────────
# DISPLAY
# ─────────────────────────────────────────────

RESET  = "\033[0m"
RED    = "\033[91m"
GREEN  = "\033[92m"
YELLOW = "\033[93m"
CYAN   = "\033[96m"
BOLD   = "\033[1m"
DIM    = "\033[90m"

BANNER = f"""{CYAN}
██╗      █████╗ ███╗   ██╗ ██████╗███████╗
██║     ██╔══██╗████╗  ██║██╔════╝██╔════╝
██║     ███████║██╔██╗ ██║██║     █████╗  
██║     ██╔══██║██║╚██╗██║██║     ██╔══╝  
███████╗██║  ██║██║ ╚████║╚██████╗███████╗
╚══════╝╚═╝  ╚═╝╚═╝  ╚═══╝ ╚═════╝╚══════╝
  SETUP  |  aeternus  |  LANCE v0.1{RESET}
"""

OLLAMA_MODELS = [
    ("1",  "llama3.2",         "3B",    "Fast, lightweight — good for quick synthesis"),
    ("2",  "llama3.1:8b",      "8B",    "Balanced speed and quality"),
    ("3",  "llama3.1:70b",     "70B",   "High quality, needs 48GB+ RAM"),
    ("4",  "mistral",          "7B",    "Strong reasoning, low footprint"),
    ("5",  "mistral-nemo",     "12B",   "Improved Mistral — solid all-rounder"),
    ("6",  "deepseek-r1:7b",   "7B",    "DeepSeek reasoning model"),
    ("7",  "deepseek-r1:14b",  "14B",   "DeepSeek reasoning, higher quality"),
    ("8",  "gemma2:9b",        "9B",    "Google Gemma 2 — efficient and capable"),
    ("9",  "phi3:medium",      "14B",   "Microsoft Phi-3 — strong at analysis tasks"),
    ("10", "qwen2.5:7b",       "7B",    "Alibaba Qwen 2.5 — great for structured output"),
    ("11", "qwen2.5:14b",      "14B",   "Qwen 2.5 larger — recommended for synthesis"),
    ("12", "codellama:7b",     "7B",    "Code-focused — useful for exploit chain analysis"),
]

PYTHON_DEPS = [
    "requests",
]

# ─────────────────────────────────────────────
# HELPERS
# ─────────────────────────────────────────────

def run(cmd, show=True):
    if show:
        print(f"{DIM}  $ {cmd}{RESET}")
    result = subprocess.run(cmd, shell=True, capture_output=not show, text=True)
    return result.returncode == 0

def check(tool):
    import shutil
    return shutil.which(tool) is not None

def ok(msg):   print(f"{GREEN}[✓]{RESET} {msg}")
def warn(msg): print(f"{YELLOW}[!]{RESET} {msg}")
def err(msg):  print(f"{RED}[✗]{RESET} {msg}")
def info(msg): print(f"{CYAN}[*]{RESET} {msg}")

def divider():
    print(f"{DIM}{'─' * 50}{RESET}")

# ─────────────────────────────────────────────
# PHASES
# ─────────────────────────────────────────────

def install_system_tools():
    info("Updating package lists...")
    run("sudo apt-get update -qq", show=False)

    tools = {
        "nmap":     "sudo apt-get install -y nmap",
        "gobuster": "sudo apt-get install -y gobuster",
        "dirb":     "sudo apt-get install -y dirb wordlists",
    }

    for tool, cmd in tools.items():
        if check(tool):
            ok(f"{tool} already installed")
        else:
            info(f"Installing {tool}...")
            if run(cmd, show=False):
                ok(f"{tool} installed")
            else:
                warn(f"Could not install {tool}")

    # Go-based tools
    go_tools = {
        "subfinder": "go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest",
        "httpx":     "go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest",
        "nuclei":    "go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest",
        "amass":     "go install -v github.com/owasp-amass/amass/v4/...@master",
    }

    if not check("go"):
        warn("Go not found. Trying apt for Go tools...")
        run("sudo apt-get install -y subfinder httpx-toolkit nuclei 2>/dev/null", show=False)
    else:
        for tool, cmd in go_tools.items():
            if check(tool):
                ok(f"{tool} already installed")
            else:
                info(f"Installing {tool} (Go)...")
                if run(cmd, show=False):
                    # Move to PATH
                    run("sudo cp ~/go/bin/* /usr/local/bin/ 2>/dev/null", show=False)
                    ok(f"{tool} installed")
                else:
                    warn(f"Could not install {tool}")

    # wpscan
    if check("wpscan"):
        ok("wpscan already installed")
    else:
        info("Installing wpscan...")
        if check("gem"):
            if run("sudo gem install wpscan", show=False):
                ok("wpscan installed")
            else:
                warn("Could not install wpscan (gem install failed)")
        else:
            warn("Ruby/gem not found — wpscan skipped")

    # nuclei templates update
    if check("nuclei"):
        info("Updating nuclei templates...")
        run("nuclei -update-templates -silent", show=False)
        ok("Nuclei templates updated")


def install_python_deps():
    info("Installing Python dependencies...")
    for dep in PYTHON_DEPS:
        result = subprocess.run(
            f"python3 -c 'import {dep}'",
            shell=True, capture_output=True
        )
        if result.returncode == 0:
            ok(f"Python: {dep} already installed")
        else:
            if run(f"pip install {dep} --break-system-packages -q", show=False):
                ok(f"Python: {dep} installed")
            else:
                warn(f"Python: could not install {dep}")


def setup_ollama():
    divider()
    print(f"\n{BOLD}Local AI Inference (Ollama){RESET}")
    print("Ollama lets LANCE run AI synthesis fully offline — no API key needed.\n")

    choice = input("Would you like to install/use Ollama for local inference? [y/N]: ").strip().lower()
    if choice not in ("y", "yes"):
        info("Skipping Ollama setup.")
        return None

    # Install Ollama if not present
    if check("ollama"):
        ok("Ollama already installed")
    else:
        info("Installing Ollama...")
        if run("curl -fsSL https://ollama.com/install.sh | sh", show=True):
            ok("Ollama installed")
        else:
            err("Ollama installation failed. Install manually: https://ollama.com")
            return None

    # Model selection
    print(f"\n{BOLD}Select Ollama models to download:{RESET}")
    print(f"{DIM}(You can always pull more later with: ollama pull <model>){RESET}\n")

    print(f"  {'#':<4} {'Model':<22} {'Size':<6} Description")
    divider()
    for num, name, size, desc in OLLAMA_MODELS:
        print(f"  {num:<4} {name:<22} {size:<6} {DIM}{desc}{RESET}")
    divider()

    print("\nEnter model numbers separated by commas (e.g. 1,4,6)")
    print(f"{DIM}Tip: Models 1, 4, or 10 are good starting points on most machines.{RESET}\n")

    while True:
        raw = input("Your selection: ").strip()
        if not raw:
            warn("No models selected. You can pull models later with: ollama pull <model>")
            return None

        selected_nums = [x.strip() for x in raw.split(",")]
        model_map = {m[0]: m for m in OLLAMA_MODELS}
        selected = []
        invalid = []

        for n in selected_nums:
            if n in model_map:
                selected.append(model_map[n])
            else:
                invalid.append(n)

        if invalid:
            warn(f"Invalid selections: {', '.join(invalid)}. Try again.")
            continue

        break

    print()
    info(f"Pulling {len(selected)} model(s)...")
    first_model = None

    for num, name, size, desc in selected:
        info(f"Pulling {name} ({size})...")
        if run(f"ollama pull {name}", show=True):
            ok(f"{name} ready")
            if not first_model:
                first_model = name
        else:
            warn(f"Failed to pull {name}")

    return first_model


def write_initial_config(default_model=None):
    config_path = Path(__file__).parent / "lance.conf"
    if config_path.exists():
        info("lance.conf already exists — skipping config init")
        return

    lines = [
        "# LANCE Configuration File",
        "# Edit with: python3 lance_config.py --set <key> <value>",
        "",
    ]

    if default_model:
        lines += [
            "default_provider=ollama",
            f"ollama_model={default_model}",
            "ollama_host=http://localhost:11434",
            "",
        ]

    lines += [
        "# Uncomment and fill in API keys as needed:",
        "# openai_api_key=",
        "# gemini_api_key=",
        "# anthropic_api_key=",
        "# deepseek_api_key=",
    ]

    with open(config_path, "w") as f:
        f.write("\n".join(lines) + "\n")

    ok(f"Config initialized → {config_path}")


def final_summary():
    divider()
    print(f"\n{GREEN}{BOLD}  LANCE setup complete.{RESET}\n")
    tools = ["subfinder", "httpx", "nmap", "nuclei", "gobuster", "amass", "wpscan", "ollama"]
    for t in tools:
        status = f"{GREEN}✓{RESET}" if check(t) else f"{YELLOW}✗{RESET}"
        print(f"  [{status}] {t}")
    print(f"\n{DIM}Run LANCE with:{RESET}")
    print(f"  python3 lance.py -d target.com --ai ollama")
    print(f"  python3 lance.py -d target.com --ai gemini\n")
    divider()


# ─────────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────────

if __name__ == "__main__":
    print(BANNER)
    divider()
    info("Starting LANCE setup...")
    divider()

    print(f"\n{BOLD}[1/4] System Tools{RESET}")
    install_system_tools()

    print(f"\n{BOLD}[2/4] Python Dependencies{RESET}")
    install_python_deps()

    print(f"\n{BOLD}[3/4] Ollama (Local AI){RESET}")
    default_model = setup_ollama()

    print(f"\n{BOLD}[4/4] Config Init{RESET}")
    write_initial_config(default_model)

    final_summary()
