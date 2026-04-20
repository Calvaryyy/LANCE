#!/usr/bin/env python3
"""
LANCE GUI - PyQt5 Desktop Window
Embeds the Flask web UI in a native desktop window via QWebEngineView.
"""

import sys
import time
import requests
from PyQt5.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout,
    QSplashScreen, QLabel
)
from PyQt5.QtWebEngineWidgets import QWebEngineView
from PyQt5.QtCore import QUrl, Qt, QTimer, QThread, pyqtSignal
from PyQt5.QtGui import QPixmap, QColor, QFont, QPainter, QIcon

LANCE_URL = "http://127.0.0.1:1337"

# ─────────────────────────────────────────────
# SPLASH SCREEN
# ─────────────────────────────────────────────

def make_splash():
    pixmap = QPixmap(600, 340)
    pixmap.fill(QColor("#0a0a0f"))

    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.Antialiasing)

    # Grid lines
    painter.setPen(QColor("#1a1a2e"))
    for x in range(0, 600, 30):
        painter.drawLine(x, 0, x, 340)
    for y in range(0, 340, 30):
        painter.drawLine(0, y, 600, y)

    # Accent line
    painter.setPen(QColor("#00ff88"))
    painter.drawLine(0, 338, 600, 338)

    # Title
    font = QFont("Courier New", 28, QFont.Bold)
    painter.setFont(font)
    painter.setPen(QColor("#00ff88"))
    painter.drawText(pixmap.rect(), Qt.AlignCenter, "LANCE")

    # Subtitle
    font2 = QFont("Courier New", 10)
    painter.setFont(font2)
    painter.setPen(QColor("#4a4a6a"))
    painter.drawText(0, 220, 600, 40, Qt.AlignCenter,
                     "HILT  ·  EXCALIBUR  ·  AVA  ·  CRUX")

    # Loading text
    painter.setPen(QColor("#2a2a4a"))
    painter.drawText(0, 295, 600, 30, Qt.AlignCenter, "Initializing...")

    painter.end()
    return QSplashScreen(pixmap, Qt.WindowStaysOnTopHint)


# ─────────────────────────────────────────────
# SERVER WAIT THREAD
# ─────────────────────────────────────────────

class ServerWatcher(QThread):
    ready = pyqtSignal()

    def run(self):
        for _ in range(30):
            try:
                r = requests.get(LANCE_URL, timeout=1)
                if r.status_code == 200:
                    self.ready.emit()
                    return
            except Exception:
                pass
            time.sleep(0.5)


# ─────────────────────────────────────────────
# MAIN WINDOW
# ─────────────────────────────────────────────

class LanceWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("LANCE  —  Autonomous Penetration Testing Framework")
        self.setMinimumSize(1280, 800)
        self.resize(1440, 900)
        self.setStyleSheet("background-color: #0a0a0f;")

        central = QWidget()
        self.setCentralWidget(central)
        layout = QVBoxLayout(central)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)

        self.browser = QWebEngineView()
        self.browser.setUrl(QUrl(LANCE_URL))
        layout.addWidget(self.browser)

    def closeEvent(self, event):
        self.browser.setUrl(QUrl("about:blank"))
        event.accept()


# ─────────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────────

def main():
    app = QApplication(sys.argv)
    app.setApplicationName("LANCE")
    app.setStyle("Fusion")

    splash = make_splash()
    splash.show()
    app.processEvents()

    window = LanceWindow()

    watcher = ServerWatcher()

    def on_ready():
        splash.finish(window)
        window.show()

    watcher.ready.connect(on_ready)
    watcher.start()

    sys.exit(app.exec_())


if __name__ == "__main__":
    main()
