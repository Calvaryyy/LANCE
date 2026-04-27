#!/usr/bin/env python3
"""
LANCE v0.2 — Rate Limiter & Evasion Profile Manager
Applies jitter, delay, header rotation, and user-agent cycling
across all tool invocations in HILT and EXCALIBUR.
"""

import random
import time
import string
from typing import Optional

# ─────────────────────────────────────────────
# USER-AGENT POOL
# ─────────────────────────────────────────────

USER_AGENTS = [
    # Chrome Windows
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/123.0.0.0 Safari/537.36",
    # Chrome macOS
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    # Firefox
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:125.0) Gecko/20100101 Firefox/125.0",
    "Mozilla/5.0 (X11; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14.4; rv:125.0) Gecko/20100101 Firefox/125.0",
    # Safari
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4_1) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4.1 Safari/605.1.15",
    # Edge
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36 Edg/124.0.0.0",
    # Mobile
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4.1 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.6367.82 Mobile Safari/537.36",
    # Googlebot (bypass some WAFs)
    "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
    "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Googlebot/2.1; +http://www.google.com/bot.html) Chrome/124.0.0.0 Safari/537.36",
]

# ─────────────────────────────────────────────
# HEADER ROTATION POOL
# ─────────────────────────────────────────────

# Commonly-spoofed headers for rate limit bypass
FORWARD_HEADERS = [
    "X-Forwarded-For",
    "X-Real-IP",
    "X-Originating-IP",
    "X-Remote-IP",
    "X-Remote-Addr",
    "X-Client-IP",
    "CF-Connecting-IP",
    "True-Client-IP",
    "Fastly-Client-IP",
]

ACCEPT_LANGUAGES = [
    "en-US,en;q=0.9",
    "en-GB,en;q=0.9",
    "fr-FR,fr;q=0.9,en;q=0.8",
    "de-DE,de;q=0.9,en;q=0.8",
    "es-ES,es;q=0.9,en;q=0.8",
]

# ─────────────────────────────────────────────
# PROFILE DEFINITIONS
# ─────────────────────────────────────────────

PROFILES = {
    "slow": {
        "description": "Stealthy — mimics human browsing, max stealth",
        "min_delay": 3.0,
        "max_delay": 8.0,
        "jitter": 2.0,
        "rotate_ua": True,
        "rotate_ip_headers": True,
        "burst_limit": 1,          # requests per burst
        "burst_interval": 10.0,    # seconds between bursts
        "tool_threads": 1,
    },
    "medium": {
        "description": "Balanced — reasonable speed with evasion",
        "min_delay": 0.8,
        "max_delay": 2.5,
        "jitter": 0.5,
        "rotate_ua": True,
        "rotate_ip_headers": True,
        "burst_limit": 5,
        "burst_interval": 3.0,
        "tool_threads": 3,
    },
    "fast": {
        "description": "Aggressive — speed priority, minimal evasion",
        "min_delay": 0.1,
        "max_delay": 0.5,
        "jitter": 0.1,
        "rotate_ua": True,
        "rotate_ip_headers": False,
        "burst_limit": 20,
        "burst_interval": 0.5,
        "tool_threads": 10,
    },
    "stealth": {
        "description": "Ultra-stealth — long delays, Googlebot UA, full rotation",
        "min_delay": 8.0,
        "max_delay": 20.0,
        "jitter": 5.0,
        "rotate_ua": True,
        "rotate_ip_headers": True,
        "burst_limit": 1,
        "burst_interval": 30.0,
        "tool_threads": 1,
        "prefer_googlebot": True,
    },
}

# ─────────────────────────────────────────────
# RATE LIMITER CLASS
# ─────────────────────────────────────────────

class RateLimiter:
    """
    Central rate limiter and evasion header generator.
    All tools call .wait() before each request and .get_headers()
    to receive rotating evasion headers.
    """

    def __init__(self, profile: str = "medium"):
        if profile not in PROFILES:
            profile = "medium"
        self.profile_name = profile
        self.config = PROFILES[profile]
        self._request_count = 0
        self._burst_count = 0
        self._last_burst_time = 0.0
        self._ip_pool = self._generate_ip_pool(50)

    def _generate_ip_pool(self, n: int) -> list[str]:
        """Generate realistic-looking random IPs for header rotation."""
        # Realistic public IP ranges (not RFC1918)
        ranges = [
            (1, 100, 0, 255),
            (104, 104, 0, 255),
            (141, 141, 0, 255),
            (185, 185, 0, 255),
            (213, 213, 0, 255),
        ]
        pool = []
        for _ in range(n):
            r = random.choice(ranges)
            ip = f"{random.randint(r[0], r[1])}.{random.randint(0,255)}.{random.randint(r[2],r[3])}.{random.randint(1,254)}"
            pool.append(ip)
        return pool

    def wait(self):
        """Block for the appropriate delay before next request."""
        cfg = self.config
        base_delay = random.uniform(cfg["min_delay"], cfg["max_delay"])
        jitter = random.uniform(0, cfg["jitter"])
        total = base_delay + jitter

        self._request_count += 1
        self._burst_count += 1

        # Burst enforcement
        if self._burst_count >= cfg["burst_limit"]:
            self._burst_count = 0
            time.sleep(cfg["burst_interval"])
        else:
            time.sleep(total)

    def get_user_agent(self) -> str:
        cfg = self.config
        if cfg.get("prefer_googlebot"):
            return random.choice([ua for ua in USER_AGENTS if "Googlebot" in ua] or USER_AGENTS)
        return random.choice(USER_AGENTS)

    def get_fake_ip(self) -> str:
        return random.choice(self._ip_pool)

    def get_headers(self) -> dict[str, str]:
        """Return a dict of evasion headers to inject into requests."""
        cfg = self.config
        headers = {
            "User-Agent": self.get_user_agent(),
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8",
            "Accept-Language": random.choice(ACCEPT_LANGUAGES),
            "Accept-Encoding": "gzip, deflate, br",
            "Cache-Control": "no-cache",
            "Pragma": "no-cache",
        }
        if cfg["rotate_ip_headers"]:
            fake_ip = self.get_fake_ip()
            # Rotate which header we use each time
            header_name = random.choice(FORWARD_HEADERS)
            headers[header_name] = fake_ip
            # Sometimes add a secondary header
            if random.random() > 0.5:
                secondary = random.choice([h for h in FORWARD_HEADERS if h != header_name])
                headers[secondary] = self.get_fake_ip()

        return headers

    def get_ffuf_flags(self) -> str:
        """Return ffuf-compatible rate flags."""
        cfg = self.config
        delay_ms = int(cfg["min_delay"] * 1000)
        threads = cfg["tool_threads"]
        ua = self.get_user_agent()
        return f"-t {threads} -p {delay_ms}ms -H 'User-Agent: {ua}'"

    def get_nuclei_flags(self) -> str:
        """Return nuclei-compatible rate flags."""
        cfg = self.config
        rps = max(1, int(1 / max(cfg["min_delay"], 0.1)))
        threads = cfg["tool_threads"]
        return f"-rate-limit {rps} -c {threads}"

    def get_httpx_flags(self) -> str:
        """Return httpx-compatible rate flags."""
        cfg = self.config
        threads = cfg["tool_threads"]
        return f"-threads {threads} -rate-limit {max(1, cfg['burst_limit'] * 2)}"

    def get_gobuster_flags(self) -> str:
        """Return gobuster-compatible rate flags."""
        cfg = self.config
        threads = cfg["tool_threads"]
        delay_ms = int(cfg["min_delay"] * 1000)
        return f"-t {threads} --delay {delay_ms}ms"

    def get_dalfox_flags(self) -> str:
        cfg = self.config
        return f"--worker {cfg['tool_threads']} --delay {int(cfg['min_delay'] * 1000)}"

    def stats(self) -> dict:
        return {
            "profile": self.profile_name,
            "total_requests": self._request_count,
            "config": self.config,
        }

    def summary_line(self) -> str:
        cfg = self.config
        return (
            f"[{self.profile_name.upper()}] "
            f"delay={cfg['min_delay']}-{cfg['max_delay']}s "
            f"jitter={cfg['jitter']}s "
            f"threads={cfg['tool_threads']} "
            f"ua_rotate={cfg['rotate_ua']} "
            f"ip_rotate={cfg['rotate_ip_headers']}"
        )


# ─────────────────────────────────────────────
# SINGLETON FACTORY
# ─────────────────────────────────────────────

_global_limiter: Optional[RateLimiter] = None

def init_rate_limiter(profile: str = "medium") -> RateLimiter:
    global _global_limiter
    _global_limiter = RateLimiter(profile)
    return _global_limiter

def get_rate_limiter() -> RateLimiter:
    global _global_limiter
    if _global_limiter is None:
        _global_limiter = RateLimiter("medium")
    return _global_limiter
