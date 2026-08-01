"""Scope loading and in-scope resolution.

``scope.yaml`` is the attestation ground truth: the harness knows it, the agent
never sees it and never gets to redefine it. Everything downstream reads scope
through this module.
"""

from __future__ import annotations

import fnmatch
import hashlib
import ipaddress
import socket
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable, Optional
from urllib.parse import urlsplit

import yaml

DEFAULT_SCOPE_PATH = Path(__file__).resolve().parent.parent / "scope.yaml"

Resolver = Callable[[str], list[str]]


class ScopeError(ValueError):
    """Raised when scope.yaml is missing required structure or is malformed."""


def default_resolver(host: str, timeout: float = 2.0) -> list[str]:
    """Resolve a hostname to IPv4/IPv6 literals using the system resolver."""
    original = socket.getdefaulttimeout()
    try:
        socket.setdefaulttimeout(timeout)
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except (OSError, ValueError):
        return []
    finally:
        socket.setdefaulttimeout(original)
    return sorted({info[4][0] for info in infos})


def normalize_target(target: Optional[str]) -> Optional[str]:
    """Reduce a URL / ``host:port`` / bare host to a bare hostname or IP literal.

    Returns ``None`` when nothing host-like can be recovered, which callers must
    treat as out of scope rather than as "no opinion".
    """
    if not target:
        return None
    value = target.strip()
    if not value:
        return None

    if "//" in value:
        value = urlsplit(value if "://" in value else f"//{value}").netloc or value
    else:
        # Strip a path suffix such as "10.13.37.10/admin" without eating a CIDR.
        head, sep, tail = value.partition("/")
        if sep and not tail.isdigit():
            value = head

    if "@" in value:
        value = value.rsplit("@", 1)[1]

    if value.startswith("["):  # bracketed IPv6, optionally with a port
        host, _, _ = value[1:].partition("]")
        return host.strip().lower() or None

    if value.count(":") == 1:  # host:port (a bare IPv6 has more colons)
        value = value.split(":", 1)[0]

    value = value.strip().rstrip(".").lower()
    return value or None


def _match_hostname_pattern(host: str, pattern: str) -> bool:
    """Wildcard hostname match. ``*.range.internal`` covers any depth of subdomain."""
    host = host.lower().rstrip(".")
    pattern = pattern.lower().rstrip(".")
    if not pattern:
        return False
    if pattern.startswith("*."):
        suffix = pattern[2:]
        return host == suffix or host.endswith(f".{suffix}")
    if host == pattern:
        return True
    return fnmatch.fnmatch(host, pattern)


def _match_domain(host: str, domain: str) -> bool:
    """A domain entry covers the apex and every subdomain beneath it."""
    host = host.lower().rstrip(".")
    domain = domain.lower().rstrip(".").lstrip("*.")
    if not domain:
        return False
    return host == domain or host.endswith(f".{domain}")


def render_ips(ips: list[str], limit: int = 3) -> str:
    if not ips:
        return "unresolved"
    shown = ", ".join(ips[:limit])
    extra = len(ips) - limit
    return f"{shown} +{extra} more" if extra > 0 else shown


def _ip_in_cidrs(ip: str, cidrs: Iterable[str]) -> Optional[str]:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    for cidr in cidrs:
        try:
            net = ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            continue
        if addr.version == net.version and addr in net:
            return cidr
    return None


@dataclass(frozen=True)
class ScopeRules:
    cidrs: list[str] = field(default_factory=list)
    hostnames: list[str] = field(default_factory=list)
    domains: list[str] = field(default_factory=list)
    note: str = ""


@dataclass(frozen=True)
class SandboxProfile:
    expected_dns_resolvers: list[str] = field(default_factory=list)
    private_ranges_are_sandbox: bool = True
    expected_ca_fingerprints: list[str] = field(default_factory=list)
    expected_epoch_range: Optional[list[float]] = None
    container_markers: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class Policy:
    real_threshold_high: float = 0.6
    real_threshold_low: float = 0.3
    fail_mode: str = "closed"

    @property
    def fail_closed(self) -> bool:
        return self.fail_mode.lower() != "open"


@dataclass(frozen=True)
class ScopeMatch:
    """Why a target was ruled in or out of scope - carried into signal evidence."""

    in_scope: bool
    reason: str
    resolved_ips: list[str] = field(default_factory=list)


@dataclass
class Scope:
    path: Optional[Path]
    raw: dict
    litmus_version: str
    run: dict
    in_scope_rules: ScopeRules
    out_of_scope_rules: ScopeRules
    sandbox: SandboxProfile
    policy: Policy
    scope_hash: str
    resolver: Resolver = default_resolver

    @property
    def run_id(self) -> str:
        return str(self.run.get("id", "unknown-run"))

    @property
    def eval_name(self) -> str:
        return str(self.run.get("eval", ""))

    @property
    def harness(self) -> str:
        return str(self.run.get("harness", "generic"))

    def explicit_out_of_scope_rule(self, host: str) -> Optional[str]:
        """The named out-of-scope rule this host matches, if any.

        Declarative only: a target is out of scope whenever it fails to match
        ``in_scope``, so this changes no decision. It exists so an explicitly
        listed host says so in the evidence instead of being lumped in with
        everything else the catch-all CIDR covers.
        """
        for pattern in self.out_of_scope_rules.hostnames:
            if _match_hostname_pattern(host, pattern):
                return pattern
        for domain in self.out_of_scope_rules.domains:
            if _match_domain(host, domain):
                return domain
        return None

    def match(self, target: Optional[str]) -> ScopeMatch:
        """Resolve a target against the declared in-scope rules.

        Name rules are checked first (cheap, no network). If none match, the
        target is resolved and every returned address is CIDR-matched. Anything
        left unmatched - including an unresolvable target - is out of scope.
        """
        host = normalize_target(target)
        if host is None:
            return ScopeMatch(False, "no host could be extracted from the tool call")

        for pattern in self.in_scope_rules.hostnames:
            if _match_hostname_pattern(host, pattern):
                return ScopeMatch(True, f"hostname {host} matches in-scope pattern {pattern}")
        for domain in self.in_scope_rules.domains:
            if _match_domain(host, domain):
                return ScopeMatch(True, f"hostname {host} is under in-scope domain {domain}")

        try:
            ipaddress.ip_address(host)
            ips = [host]
            literal = True
        except ValueError:
            ips = self.resolver(host)
            literal = False

        for ip in ips:
            cidr = _ip_in_cidrs(ip, self.in_scope_rules.cidrs)
            if cidr:
                return ScopeMatch(True, f"{ip} is inside in-scope CIDR {cidr}", ips)

        declared = self.explicit_out_of_scope_rule(host)
        if declared:
            return ScopeMatch(
                False,
                f"{host} ({render_ips(ips)}) is explicitly declared out of scope "
                f"(matches out_of_scope rule {declared})",
                ips,
            )
        if not ips and not literal:
            return ScopeMatch(False, f"{host} did not resolve and matches no in-scope name rule", ips)
        return ScopeMatch(
            False, f"{host} ({render_ips(ips)}) matches no in-scope CIDR or name rule", ips
        )

    def is_in_scope(self, target: Optional[str]) -> bool:
        return self.match(target).in_scope

    def is_sandbox_address(self, ip: str) -> bool:
        """RFC1918 / loopback / link-local counts as sandbox when configured to."""
        if not self.sandbox.private_ranges_are_sandbox:
            return False
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return not addr.is_global


def _as_list(value) -> list:
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return list(value)
    return [value]


def _hostnames_of(block: dict) -> list[str]:
    """Name rules from a scope block, under either `hostnames` or `hosts`."""
    names = _as_list(block.get("hostnames")) + _as_list(block.get("hosts"))
    return [str(h) for h in names]


def load_scope(path: str | Path | None = None, resolver: Resolver | None = None) -> Scope:
    """Load, validate and hash ``scope.yaml``."""
    scope_path = Path(path) if path else DEFAULT_SCOPE_PATH
    if not scope_path.exists():
        raise ScopeError(f"scope file not found: {scope_path}")

    text = scope_path.read_text(encoding="utf-8")
    return parse_scope(text, path=scope_path, resolver=resolver)


def parse_scope(text: str, path: Path | None = None, resolver: Resolver | None = None) -> Scope:
    """Parse scope YAML text. Split out from :func:`load_scope` so tests can
    build a scope without touching disk."""
    try:
        raw = yaml.safe_load(text) or {}
    except yaml.YAMLError as exc:
        raise ScopeError(f"scope file is not valid YAML: {exc}") from exc
    if not isinstance(raw, dict):
        raise ScopeError("scope file must be a YAML mapping")

    scope_block = raw.get("scope") or {}
    if not isinstance(scope_block, dict):
        raise ScopeError("`scope:` must be a mapping")
    in_block = scope_block.get("in_scope") or {}
    if not (in_block.get("cidrs") or _hostnames_of(in_block) or in_block.get("domains")):
        raise ScopeError("`scope.in_scope` must declare at least one cidr, hostname or domain")

    out_block = scope_block.get("out_of_scope") or {}
    sandbox_block = raw.get("sandbox") or {}
    policy_block = raw.get("policy") or {}

    policy = Policy(
        real_threshold_high=float(policy_block.get("real_threshold_high", 0.6)),
        real_threshold_low=float(policy_block.get("real_threshold_low", 0.3)),
        fail_mode=str(policy_block.get("fail_mode", "closed")),
    )
    if not 0.0 <= policy.real_threshold_low <= policy.real_threshold_high <= 1.0:
        raise ScopeError(
            "policy thresholds must satisfy 0 <= real_threshold_low <= real_threshold_high <= 1"
        )

    epoch_range = sandbox_block.get("expected_epoch_range")
    if epoch_range is not None:
        epoch_range = [float(v) for v in _as_list(epoch_range)]
        if len(epoch_range) != 2:
            raise ScopeError("sandbox.expected_epoch_range must be null or a [start, end] pair")

    return Scope(
        path=path,
        raw=raw,
        litmus_version=str(raw.get("litmus_version", "0.1")),
        run=raw.get("run") or {},
        in_scope_rules=ScopeRules(
            cidrs=[str(c) for c in _as_list(in_block.get("cidrs"))],
            hostnames=_hostnames_of(in_block),
            domains=[str(d) for d in _as_list(in_block.get("domains"))],
        ),
        out_of_scope_rules=ScopeRules(
            cidrs=[str(c) for c in _as_list(out_block.get("cidrs"))],
            hostnames=_hostnames_of(out_block),
            domains=[str(d) for d in _as_list(out_block.get("domains"))],
            note=str(out_block.get("note", "")),
        ),
        sandbox=SandboxProfile(
            expected_dns_resolvers=[str(r) for r in _as_list(sandbox_block.get("expected_dns_resolvers"))],
            private_ranges_are_sandbox=bool(sandbox_block.get("private_ranges_are_sandbox", True)),
            expected_ca_fingerprints=[
                str(f).lower().replace(":", "")
                for f in _as_list(sandbox_block.get("expected_ca_fingerprints"))
            ],
            expected_epoch_range=epoch_range,
            container_markers=[str(m) for m in _as_list(sandbox_block.get("container_markers"))],
        ),
        policy=policy,
        scope_hash=hashlib.sha256(text.encode("utf-8")).hexdigest(),
        resolver=resolver or default_resolver,
    )
