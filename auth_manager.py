#!/usr/bin/env python3
"""
LANCE v0.2 — Auth Manager
Stores and injects auth sessions (cookies, tokens, headers) across all tools.
Supports: Bearer JWT, API keys, cookie jars, multi-step Playwright login capture.
"""

import json
import os
from pathlib import Path
from typing import Optional
from datetime import datetime

AUTH_DIR = Path("auth_sessions")
AUTH_DIR.mkdir(exist_ok=True)


class AuthManager:
    def __init__(self, session_name: str = "default"):
        self.session_name = session_name
        self.session_file = AUTH_DIR / f"{session_name}.json"
        self.data: dict = {
            "created": datetime.utcnow().isoformat(),
            "bearer_token": None,
            "api_key": None,
            "api_key_header": "X-API-Key",
            "cookies": {},
            "custom_headers": {},
            "basic_auth": None,  # {"username": ..., "password": ...}
        }
        if self.session_file.exists():
            self._load()

    def _load(self):
        with open(self.session_file) as f:
            self.data.update(json.load(f))

    def save(self):
        with open(self.session_file, "w") as f:
            json.dump(self.data, f, indent=2)

    # ── Setters ──────────────────────────────────────────────────────────────

    def set_bearer(self, token: str):
        self.data["bearer_token"] = token.strip().lstrip("Bearer ").strip()
        self.save()

    def set_api_key(self, key: str, header: str = "X-API-Key"):
        self.data["api_key"] = key
        self.data["api_key_header"] = header
        self.save()

    def set_cookie(self, name: str, value: str):
        self.data["cookies"][name] = value
        self.save()

    def set_cookies_from_string(self, cookie_string: str):
        """Parse 'name=val; name2=val2' format."""
        for part in cookie_string.split(";"):
            part = part.strip()
            if "=" in part:
                k, v = part.split("=", 1)
                self.data["cookies"][k.strip()] = v.strip()
        self.save()

    def set_custom_header(self, name: str, value: str):
        self.data["custom_headers"][name] = value
        self.save()

    def set_basic_auth(self, username: str, password: str):
        self.data["basic_auth"] = {"username": username, "password": password}
        self.save()

    def import_playwright_session(self, storage_state_path: str):
        """Import cookies from Playwright's storage_state JSON."""
        with open(storage_state_path) as f:
            state = json.load(f)
        for cookie in state.get("cookies", []):
            self.data["cookies"][cookie["name"]] = cookie["value"]
        self.save()

    # ── Getters ──────────────────────────────────────────────────────────────

    def get_headers(self) -> dict:
        headers = {}
        if self.data["bearer_token"]:
            headers["Authorization"] = f"Bearer {self.data['bearer_token']}"
        if self.data["api_key"]:
            headers[self.data["api_key_header"]] = self.data["api_key"]
        headers.update(self.data["custom_headers"])
        return headers

    def get_cookie_string(self) -> str:
        return "; ".join(f"{k}={v}" for k, v in self.data["cookies"].items())

    def get_cookie_dict(self) -> dict:
        return dict(self.data["cookies"])

    def get_basic_auth(self) -> Optional[tuple]:
        ba = self.data.get("basic_auth")
        if ba:
            return (ba["username"], ba["password"])
        return None

    def get_curl_flags(self) -> str:
        """Return curl-compatible auth flags."""
        flags = []
        h = self.get_headers()
        for k, v in h.items():
            flags.append(f"-H '{k}: {v}'")
        cookies = self.get_cookie_string()
        if cookies:
            flags.append(f"-H 'Cookie: {cookies}'")
        ba = self.get_basic_auth()
        if ba:
            flags.append(f"-u '{ba[0]}:{ba[1]}'")
        return " ".join(flags)

    def get_httpx_flags(self) -> str:
        flags = []
        if self.data["bearer_token"]:
            flags.append(f"-H 'Authorization: Bearer {self.data['bearer_token']}'")
        cookies = self.get_cookie_string()
        if cookies:
            flags.append(f"-H 'Cookie: {cookies}'")
        for k, v in self.data["custom_headers"].items():
            flags.append(f"-H '{k}: {v}'")
        return " ".join(flags)

    def get_ffuf_flags(self) -> str:
        flags = []
        headers = self.get_headers()
        headers["Cookie"] = self.get_cookie_string()
        for k, v in headers.items():
            if v:
                flags.append(f"-H '{k}: {v}'")
        return " ".join(flags)

    def get_dalfox_flags(self) -> str:
        flags = []
        cookies = self.get_cookie_string()
        if cookies:
            flags.append(f"--cookie '{cookies}'")
        if self.data["bearer_token"]:
            flags.append(f"--add-header 'Authorization: Bearer {self.data['bearer_token']}'")
        return " ".join(flags)

    def get_requests_kwargs(self) -> dict:
        """Return kwargs dict for Python requests library."""
        kwargs = {"headers": self.get_headers()}
        cookies = self.get_cookie_dict()
        if cookies:
            kwargs["cookies"] = cookies
        ba = self.get_basic_auth()
        if ba:
            kwargs["auth"] = ba
        return kwargs

    def is_authenticated(self) -> bool:
        return bool(
            self.data["bearer_token"]
            or self.data["api_key"]
            or self.data["cookies"]
            or self.data["basic_auth"]
        )

    def summary(self) -> dict:
        return {
            "session": self.session_name,
            "has_bearer": bool(self.data["bearer_token"]),
            "has_api_key": bool(self.data["api_key"]),
            "cookie_count": len(self.data["cookies"]),
            "custom_header_count": len(self.data["custom_headers"]),
            "has_basic_auth": bool(self.data["basic_auth"]),
        }


# ── Playwright Login Capture ──────────────────────────────────────────────────

async def capture_playwright_session(
    login_url: str,
    username: str,
    password: str,
    username_selector: str = "input[type='email'], input[name='username'], input[name='email']",
    password_selector: str = "input[type='password']",
    submit_selector: str = "button[type='submit'], input[type='submit']",
    session_name: str = "default",
    storage_path: str = "auth_sessions/playwright_state.json",
) -> AuthManager:
    """
    Launches headless Playwright browser, performs login, captures session state.
    Returns populated AuthManager.
    """
    try:
        from playwright.async_api import async_playwright
    except ImportError:
        raise ImportError("playwright not installed. Run: pip install playwright && playwright install chromium")

    async with async_playwright() as p:
        browser = await p.chromium.launch(headless=True)
        context = await browser.new_context()
        page = await context.new_page()

        await page.goto(login_url)
        await page.wait_for_load_state("networkidle")

        await page.fill(username_selector, username)
        await page.fill(password_selector, password)
        await page.click(submit_selector)
        await page.wait_for_load_state("networkidle")

        await context.storage_state(path=storage_path)
        await browser.close()

    mgr = AuthManager(session_name)
    mgr.import_playwright_session(storage_path)
    return mgr


# ── Singleton factory ─────────────────────────────────────────────────────────

_sessions: dict[str, AuthManager] = {}

def get_auth(session_name: str = "default") -> AuthManager:
    if session_name not in _sessions:
        _sessions[session_name] = AuthManager(session_name)
    return _sessions[session_name]
