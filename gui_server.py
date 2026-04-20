#!/usr/bin/env python3
"""
LANCE GUI - Backend Server
Flask + SocketIO backend that bridges the GUI to all four LANCE engines.
Runs on port 1337.
"""

import json
import os
import sys
import threading
import subprocess
import glob
from pathlib import Path
from datetime import datetime
from flask import Flask, render_template, request, jsonify, send_from_directory
from flask_socketio import SocketIO, emit

# Add lance directory to path
sys.path.insert(0, str(Path(__file__).parent))

app = Flask(__name__, template_folder="gui/templates", static_folder="gui/static")
app.config["SECRET_KEY"] = "lance-1337"
socketio = SocketIO(app, cors_allowed_origins="*", async_mode="threading")

CONFIG_PATH = Path(__file__).parent / "lance.conf"
RESULTS_DIR = Path(__file__).parent / "results"

SUPPORTED_PROVIDERS = ["ollama", "openai", "gemini", "anthropic", "deepseek"]

# ─────────────────────────────────────────────
# CONFIG HELPERS
# ─────────────────────────────────────────────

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
    lines = ["# LANCE Configuration File\n"]
    for key, val in config.items():
        lines.append(f"{key}={val}")
    with open(CONFIG_PATH, "w") as f:
        f.write("\n".join(lines) + "\n")

def mask_key(val):
    if len(val) <= 8:
        return "****"
    return val[:4] + "*" * (len(val) - 8) + val[-4:]

# ─────────────────────────────────────────────
# SCAN RUNNER (streams output via SocketIO)
# ─────────────────────────────────────────────

def stream_process(cmd, sid, phase_label):
    """Run a subprocess and stream stdout/stderr to the client via SocketIO."""
    socketio.emit("log", {"phase": phase_label, "line": f"$ {cmd}", "type": "cmd"}, to=sid)
    try:
        process = subprocess.Popen(
            cmd, shell=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True, bufsize=1
        )
        for line in iter(process.stdout.readline, ""):
            line = line.rstrip()
            if line:
                socketio.emit("log", {"phase": phase_label, "line": line, "type": "output"}, to=sid)
        process.wait()
        return process.returncode
    except Exception as e:
        socketio.emit("log", {"phase": phase_label, "line": f"Error: {e}", "type": "error"}, to=sid)
        return 1

def run_pipeline_thread(data, sid):
    """Run the selected LANCE phases in a background thread."""
    target = data.get("target", "").strip()
    input_type = data.get("input_type", "domain")
    phases = data.get("phases", ["hilt", "excalibur", "ava", "crux"])
    ai_provider = data.get("ai_provider", "")
    model = data.get("model", "")
    timeout = data.get("timeout", 300)
    skip_crux = data.get("skip_crux", False)

    if not target:
        socketio.emit("scan_error", {"msg": "No target specified"}, to=sid)
        return

    socketio.emit("scan_started", {"target": target, "phases": phases}, to=sid)

    lance_py = Path(__file__).parent / "lance.py"

    # Build command
    if input_type == "domain":
        target_flag = f"-d {target}"
    elif input_type == "ip":
        target_flag = f"-i {target}"
    elif input_type == "list":
        target_flag = f"-l {target}"
    else:
        target_flag = f"-d {target}"

    # Single phase or full pipeline
    if len(phases) == 1:
        phase_flag = f"--phase {phases[0]}"
    else:
        phase_flag = "--skip-crux" if skip_crux else ""

    ai_flag = f"--ai {ai_provider}" if ai_provider else ""
    model_flag = f"--model {model}" if model else ""
    timeout_flag = f"--timeout {timeout}"

    cmd = f"python3 {lance_py} {target_flag} {phase_flag} {ai_flag} {model_flag} {timeout_flag}"
    cmd = " ".join(cmd.split())  # clean up extra spaces

    rc = stream_process(cmd, sid, "LANCE")

    if rc == 0:
        socketio.emit("scan_complete", {"target": target}, to=sid)
    else:
        socketio.emit("scan_error", {"msg": f"Process exited with code {rc}"}, to=sid)

# ─────────────────────────────────────────────
# API ROUTES
# ─────────────────────────────────────────────

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/api/config", methods=["GET"])
def get_config():
    config = load_config()
    safe = {}
    for k, v in config.items():
        safe[k] = mask_key(v) if "api_key" in k else v
    return jsonify(safe)

@app.route("/api/config", methods=["POST"])
def set_config():
    data = request.json
    config = load_config()
    for key, val in data.items():
        if val and val != "****" and not all(c == "*" for c in val):
            config[key] = val
    save_config(config)
    return jsonify({"ok": True})

@app.route("/api/config/delete", methods=["POST"])
def delete_config_key():
    key = request.json.get("key")
    config = load_config()
    if key in config:
        del config[key]
        save_config(config)
    return jsonify({"ok": True})

@app.route("/api/results", methods=["GET"])
def list_results():
    if not RESULTS_DIR.exists():
        return jsonify([])
    targets = []
    for d in sorted(RESULTS_DIR.iterdir()):
        if d.is_dir():
            reports = {}
            if (d / "recon_report.json").exists():
                reports["hilt"] = str(d / "recon_report.json")
            if (d / "vuln_report.json").exists():
                reports["excalibur"] = str(d / "vuln_report.json")
            synthesis = sorted(d.glob("synthesis_*.md"), reverse=True)
            if synthesis:
                reports["ava"] = str(synthesis[0])
            if (d / "crux_report.json").exists():
                reports["crux"] = str(d / "crux_report.json")
            targets.append({"name": d.name, "reports": reports})
    return jsonify(targets)

@app.route("/api/report", methods=["GET"])
def get_report():
    path = request.args.get("path")
    if not path or not Path(path).exists():
        return jsonify({"error": "Report not found"}), 404
    with open(path) as f:
        content = f.read()
    ext = Path(path).suffix
    return jsonify({"content": content, "type": "markdown" if ext == ".md" else "json"})

@app.route("/api/ollama/models", methods=["GET"])
def get_ollama_models():
    try:
        result = subprocess.run("ollama list", shell=True, capture_output=True, text=True, timeout=5)
        lines = result.stdout.strip().splitlines()
        models = []
        for line in lines[1:]:
            parts = line.split()
            if parts:
                models.append(parts[0])
        return jsonify({"models": models})
    except Exception:
        return jsonify({"models": []})

# ─────────────────────────────────────────────
# SOCKETIO EVENTS
# ─────────────────────────────────────────────

@socketio.on("start_scan")
def handle_scan(data):
    sid = request.sid
    t = threading.Thread(target=run_pipeline_thread, args=(data, sid), daemon=True)
    t.start()

@socketio.on("connect")
def handle_connect():
    emit("connected", {"msg": "LANCE backend connected"})

# ─────────────────────────────────────────────
# ENTRY
# ─────────────────────────────────────────────

def start_server(open_gui=True):
    print("\033[96m[LANCE]\033[0m GUI backend starting on http://localhost:1337")
    if open_gui:
        # Launch PyQt window after short delay
        threading.Timer(1.0, launch_qt_window).start()
    socketio.run(app, host="127.0.0.1", port=1337, debug=False, use_reloader=False)

def launch_qt_window():
    try:
        import subprocess
        subprocess.Popen([sys.executable, str(Path(__file__).parent / "gui_window.py")])
    except Exception as e:
        print(f"\033[93m[WARN]\033[0m Could not launch Qt window: {e}")
        print("\033[94m[INFO]\033[0m Open http://localhost:1337 in your browser instead.")

if __name__ == "__main__":
    start_server()
