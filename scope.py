#!/usr/bin/env python3
"""
LANCE v0.2 — Scope Enforcement Module
Consumed by ALL engines. No tool fires against an out-of-scope asset.
"""

import ipaddress
import re
from pathlib import Path
from urllib.parse import urlparse

# ─────────────────────────────────────────────
# SCOPE DEFINITION
# ─────────────────────────────────────────────

class ScopeManager:
    """
    Loads scope from scope.conf or programmatic definition.
    Provides in_scope() for domains, IPs, URLs.

    scope.conf format (one rule per line):
        # comment
        example.com               → exact domain + all subdomains
        *.example.com             → wildcard subdomain only
        192.168.1.0/24            → CIDR block
        10.0.0.5                  → single IP
        !staging.example.com      → explicit exclusion (prefix !)
        !10.0.0.99                → explicit IP exclusion
    """

    def __init__(self, scope_conf: str = "scope.conf"):
        self.allowed_domains: list[str] = []
        self.allowed_cidrs: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        self.excluded_domains: list[str] = []
        self.excluded_ips: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
        self.excluded_cidrs: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        self.wildcard_domains: list[str] = []
        self._loaded = False

        conf_path = Path(scope_conf)
        if conf_path.exists():
            self._load(conf_path)
        else:
            # No scope file — permissive mode (all in scope, warn once)
            self._permissive = True
            return

        self._permissive = False

    def _load(self, path: Path):
        with open(path) as f:
            for raw_line in f:
                line = raw_line.strip()
                if not line or line.startswith("#"):
                    continue

                exclusion = line.startswith("!")
                rule = line.lstrip("!").strip()

                # CIDR
                try:
                    net = ipaddress.ip_network(rule, strict=False)
                    if exclusion:
                        self.excluded_cidrs.append(net)
                    else:
                        self.allowed_cidrs.append(net)
                    continue
                except ValueError:
                    pass

                # Wildcard domain
                if rule.startswith("*."):
                    base = rule[2:]
                    if exclusion:
                        self.excluded_domains.append(base)
                    else:
                        self.wildcard_domains.append(base)
                    continue

                # Exact domain
                if exclusion:
                    self.excluded_domains.append(rule.lower())
                else:
                    self.allowed_domains.append(rule.lower())

        self._loaded = True

    def add_domain(self, domain: str, exclude: bool = False):
        domain = domain.lower().strip()
        if exclude:
            self.excluded_domains.append(domain)
        else:
            if domain.startswith("*."):
                self.wildcard_domains.append(domain[2:])
            else:
                self.allowed_domains.append(domain)

    def add_cidr(self, cidr: str, exclude: bool = False):
        try:
            net = ipaddress.ip_network(cidr, strict=False)
            if exclude:
                self.excluded_cidrs.append(net)
            else:
                self.allowed_cidrs.append(net)
        except ValueError:
            pass

    def in_scope(self, target: str) -> tuple[bool, str]:
        """
        Returns (bool, reason).
        reason explains why in/out of scope.
        """
        if self._permissive:
            return True, "permissive mode (no scope.conf)"

        target = target.strip()

        # Parse URL to get hostname
        if target.startswith("http://") or target.startswith("https://"):
            parsed = urlparse(target)
            host = parsed.hostname or ""
        else:
            host = target.split("/")[0].split(":")[0]

        # Check if host is IP
        ip_obj = None
        try:
            ip_obj = ipaddress.ip_address(host)
        except ValueError:
            pass

        if ip_obj:
            return self._check_ip(ip_obj)
        else:
            return self._check_domain(host.lower())

    def _check_ip(self, ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> tuple[bool, str]:
        # Exclusions first
        for exc_cidr in self.excluded_cidrs:
            if ip in exc_cidr:
                return False, f"IP {ip} excluded by {exc_cidr}"

        # Allowlist
        for net in self.allowed_cidrs:
            if ip in net:
                return True, f"IP {ip} in allowed CIDR {net}"

        # If no CIDR rules, domain-only scope → IPs out of scope unless explicitly listed
        if not self.allowed_cidrs and (self.allowed_domains or self.wildcard_domains):
            return False, f"IP {ip} not in any allowed CIDR"

        return False, f"IP {ip} not in scope"

    def _check_domain(self, domain: str) -> tuple[bool, str]:
        # Exclusions first
        for exc in self.excluded_domains:
            if domain == exc or domain.endswith("." + exc):
                return False, f"Domain {domain} excluded (rule: {exc})"

        # Exact match
        if domain in self.allowed_domains:
            return True, f"Exact match: {domain}"

        # Wildcard match (*.example.com → sub.example.com OK, example.com NOT)
        for base in self.wildcard_domains:
            if domain.endswith("." + base):
                return True, f"Wildcard match: *.{base}"

        # Subdomain of allowed domain (example.com → sub.example.com OK)
        for allowed in self.allowed_domains:
            if domain.endswith("." + allowed):
                return True, f"Subdomain of allowed: {allowed}"

        return False, f"Domain {domain} not in scope"

    def filter_targets(self, targets: list[str]) -> tuple[list[str], list[str]]:
        """Returns (in_scope_list, out_of_scope_list)."""
        in_scope = []
        out_of_scope = []
        for t in targets:
            ok, reason = self.in_scope(t)
            if ok:
                in_scope.append(t)
            else:
                out_of_scope.append(t)
        return in_scope, out_of_scope

    def summary(self) -> dict:
        return {
            "mode": "permissive" if self._permissive else "enforced",
            "allowed_domains": self.allowed_domains,
            "wildcard_domains": [f"*.{d}" for d in self.wildcard_domains],
            "allowed_cidrs": [str(c) for c in self.allowed_cidrs],
            "excluded_domains": self.excluded_domains,
            "excluded_cidrs": [str(c) for c in self.excluded_cidrs],
        }


# ─────────────────────────────────────────────
# SINGLETON FACTORY
# ─────────────────────────────────────────────

_global_scope: ScopeManager | None = None

def init_scope(scope_conf: str = "scope.conf") -> ScopeManager:
    global _global_scope
    _global_scope = ScopeManager(scope_conf)
    return _global_scope

def get_scope() -> ScopeManager:
    global _global_scope
    if _global_scope is None:
        _global_scope = ScopeManager()
    return _global_scope

def in_scope(target: str) -> bool:
    ok, _ = get_scope().in_scope(target)
    return ok
