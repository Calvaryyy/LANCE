#!/usr/bin/env python3
"""
LANCE GUI Launcher
Starts the Flask backend on port 1337 and opens the PyQt desktop window.

Usage:
  python3 lance_gui.py           # full desktop app
  python3 lance_gui.py --browser # browser only, no Qt window
"""

import sys
import os
import threading
import argparse
from pathlib import Path

def check_deps():
    missing = []
    try:
        import flask
    except ImportError:
        missing.append("flask")
    try:
        import flask_socketio
    except ImportError:
        missing.append("flask-socketio")

    if missing:
        print(f"\033[91m[ERROR]\033[0m Missing Python packages: {', '.join(missing)}")
        print(f"Install with: pip install {' '.join(missing)} --break-system-packages")
        sys.exit(1)

def check_qt():
    try:
        from PyQt5.QtWidgets import QApplication
        from PyQt5.QtWebEngineWidgets import QWebEngineView
        return True
    except ImportError:
        return False

def main():
    parser = argparse.ArgumentParser(description="LANCE GUI Launcher")
    parser.add_argument("--browser", action="store_true",
                        help="Run backend only — open in your browser at http://localhost:1337")
    args = parser.parse_args()

    check_deps()

    print("\033[96m")
    print("██╗      █████╗ ███╗   ██╗ ██████╗███████╗")
    print("██║     ██╔══██╗████╗  ██║██╔════╝██╔════╝")
    print("██║     ███████║██╔██╗ ██║██║     █████╗  ")
    print("██║     ██╔══██║██║╚██╗██║██║     ██╔══╝  ")
    print("███████╗██║  ██║██║ ╚████║╚██████╗███████╗")
    print("╚══════╝╚═╝  ╚═╝╚═╝  ╚═══╝ ╚═════╝╚══════╝")
    print("\033[0m\033[90m  GUI  |  port 1337  |  aeternus\033[0m\n")

    has_qt = check_qt()

    if args.browser or not has_qt:
        if not has_qt and not args.browser:
            print("\033[93m[WARN]\033[0m PyQt5/PyQtWebEngine not found — running in browser mode.")
            print("\033[94m[INFO]\033[0m Install desktop mode: pip install PyQt5 PyQtWebEngine --break-system-packages\n")
        print("\033[94m[INFO]\033[0m Open \033[96mhttp://localhost:1337\033[0m in your browser.\n")
        from gui_server import start_server
        start_server(open_gui=False)
    else:
        # Start Flask in background thread, then launch Qt window
        from gui_server import socketio, app
        from PyQt5.QtWidgets import QApplication

        def run_flask():
            socketio.run(app, host="127.0.0.1", port=1337, debug=False, use_reloader=False)

        flask_thread = threading.Thread(target=run_flask, daemon=True)
        flask_thread.start()

        # Launch Qt app in main thread (required by Qt)
        qt_app = QApplication(sys.argv)
        qt_app.setApplicationName("LANCE")
        qt_app.setStyle("Fusion")

        from gui_window import make_splash, LanceWindow, ServerWatcher
        splash = make_splash()
        splash.show()
        qt_app.processEvents()

        window = LanceWindow()
        watcher = ServerWatcher()

        def on_ready():
            splash.finish(window)
            window.show()

        watcher.ready.connect(on_ready)
        watcher.start()

        sys.exit(qt_app.exec_())


if __name__ == "__main__":
    main()
