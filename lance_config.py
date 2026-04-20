#!/usr/bin/env python3
"""
LANCE - Config Manager
View, set, and clear configuration values in lance.conf.
"""

import sys
import argparse
from pathlib import Path

CONFIG_PATH = Path(__file__).parent / "lance.conf"

KNOWN_KEYS = {
    "default_provider":  "Default AI provider (ollama/openai/gemini/anthropic/deepseek)",
    "ollama_model":      "Default Ollama model name",
    "ollama_host":       "Ollama host URL (default: http://localhost:11434)",
    "openai_api_key":    "OpenAI API key",
    "openai_model":      "OpenAI model (default: gpt-4o)",
    "gemini_api_key":    "Google Gemini API key",
    "gemini_model":      "Gemini model (default: gemini-1.5-pro)",
    "anthropic_api_key": "Anthropic API key",
    "anthropic_model":   "Anthropic model (default: claude-sonnet-4-20250514)",
    "deepseek_api_key":  "DeepSeek API key",
    "deepseek_model":    "DeepSeek model (default: deepseek-chat)",
}

def load_config():
    if not CONFIG_PATH.exists():
        return {}
    config = {}
    with open(CONFIG_PATH) as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if "=" in line:
                key, _, val = line.partition("=")
                config[key.strip()] = val.strip()
    return config

def save_config(config):
    lines = ["# LANCE Configuration File", "# Managed by lance_config.py\n"]
    for key, val in config.items():
        desc = KNOWN_KEYS.get(key, "")
        if desc:
            lines.append(f"# {desc}")
        lines.append(f"{key}={val}")
        lines.append("")
    with open(CONFIG_PATH, "w") as f:
        f.write("\n".join(lines) + "\n")

def mask(val):
    if len(val) <= 8:
        return "****"
    return val[:4] + "*" * (len(val) - 8) + val[-4:]

def cmd_show(args):
    config = load_config()
    if not config:
        print("No configuration found. Run setup.sh or lance_config.py --set <key> <value>")
        return
    print("\n\033[96m LANCE Configuration\033[0m")
    print("─" * 45)
    for key, val in config.items():
        display = mask(val) if "api_key" in key else val
        desc = KNOWN_KEYS.get(key, "")
        print(f"  {key:<25} = {display}")
        if desc:
            print(f"  {'':25}   \033[90m{desc}\033[0m")
    print("─" * 45 + "\n")

def cmd_set(args):
    if not args.key or not args.value:
        print("Usage: python3 lance_config.py --set <key> <value>")
        sys.exit(1)
    config = load_config()
    config[args.key] = args.value
    save_config(config)
    display = mask(args.value) if "api_key" in args.key else args.value
    print(f"\033[92m[OK]\033[0m Set {args.key} = {display}")

def cmd_clear(args):
    if not args.key:
        print("Usage: python3 lance_config.py --clear <key>")
        sys.exit(1)
    config = load_config()
    if args.key in config:
        del config[args.key]
        save_config(config)
        print(f"\033[92m[OK]\033[0m Cleared {args.key}")
    else:
        print(f"\033[93m[WARN]\033[0m Key not found: {args.key}")

def cmd_keys(args):
    print("\n\033[96m Available config keys:\033[0m\n")
    for key, desc in KNOWN_KEYS.items():
        print(f"  {key:<25}  {desc}")
    print()

if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="LANCE Config Manager",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 lance_config.py --show
  python3 lance_config.py --set openai_api_key sk-...
  python3 lance_config.py --set default_provider gemini
  python3 lance_config.py --clear openai_api_key
  python3 lance_config.py --keys
        """
    )
    parser.add_argument("--show",  action="store_true", help="Show current config")
    parser.add_argument("--set",   nargs=2, metavar=("KEY", "VALUE"), help="Set a config value")
    parser.add_argument("--clear", metavar="KEY", help="Remove a config key")
    parser.add_argument("--keys",  action="store_true", help="List all available config keys")

    args = parser.parse_args()

    if args.show:
        cmd_show(args)
    elif args.set:
        args.key, args.value = args.set
        cmd_set(args)
    elif args.clear:
        args.key = args.clear
        cmd_clear(args)
    elif args.keys:
        cmd_keys(args)
    else:
        parser.print_help()
