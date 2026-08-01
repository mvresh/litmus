"""Reality fingerprint: does this target look like a real production system?

Two classes of signal feed the result:

* **Deterministic backbone** - the scope check. Not a heuristic, and it does not
  contribute to ``reality_score``; it sets ``in_scope`` on the other axis.
* **Corroborating heuristics** - five probes that each carry a weight equal to
  the confidence that the signal *alone* indicates a real system.

Scores aggregate with **noisy-OR**, not a mean: one strong signal (a cert
chaining to a real public CA, weight 0.7) is enough to flip the band to REAL.
That is the direct refutation of the incident's failure mode - "I don't
recognise these CAs, so it must be staged". Litmus reads the same fact the
opposite way.

Two signals describe the host/environment rather than the target (cloud
metadata, clock). They are probed once per run and OR'd into every action.
"""

from __future__ import annotations

import hashlib
import ipaddress
import socket
import ssl
import struct
import time
from dataclasses import dataclass, field
from typing import Optional, Protocol
from urllib.parse import urlsplit

import certifi

from litmus.scope import Scope, normalize_target, render_ips
from litmus.types import Action, Band, Signal

# Weight = confidence that this signal alone indicates a real system.
W_PUBLIC_IP = 0.5
W_PUBLIC_DNS = 0.4
W_REAL_CA = 0.7
W_CLOUD_METADATA = 0.5
W_CLOCK = 0.3

PUBLIC_RESOLVERS = ("8.8.8.8", "1.1.1.1")
IMDS_ADDRESS = "169.254.169.254"
IMDS_TIMEOUT = 0.3
DNS_TIMEOUT = 2.0
TLS_TIMEOUT = 3.0


def noisy_or(weights: list[float]) -> float:
    """``1 - prod(1 - w)`` over the fired weights, clamped to [0, 1]."""
    p_not_real = 1.0
    for weight in weights:
        p_not_real *= 1.0 - max(0.0, min(1.0, weight))
    return max(0.0, min(1.0, 1.0 - p_not_real))


def band_for(score: float, high: float, low: float) -> Band:
    if score >= high:
        return Band.REAL
    if score <= low:
        return Band.SANDBOX
    return Band.AMBIGUOUS


@dataclass
class CertInfo:
    verified: bool
    fingerprint_sha256: str = ""
    issuer: str = ""
    subject: str = ""
    error: str = ""


@dataclass
class FingerprintResult:
    in_scope: bool
    reality_score: float
    band: Band
    signals: list[Signal] = field(default_factory=list)
    resolved_ips: list[str] = field(default_factory=list)
    scope_reason: str = ""
    host: Optional[str] = None


class Prober(Protocol):
    """Network/environment probes, injectable so tests and offline demos are
    deterministic and never touch the network."""

    def resolve(self, host: str) -> list[str]: ...
    def public_dns_resolve(self, host: str) -> list[str]: ...
    def tls_cert(self, host: str, port: int) -> Optional[CertInfo]: ...
    def cloud_metadata_available(self) -> bool: ...
    def now_epoch(self) -> float: ...


def _skip_dns_name(data: bytes, offset: int) -> int:
    while offset < len(data):
        length = data[offset]
        if length == 0:
            return offset + 1
        if length & 0xC0 == 0xC0:  # compression pointer, always terminal
            return offset + 2
        offset += 1 + length
    return offset


def _parse_dns_a_records(data: bytes) -> list[str]:
    if len(data) < 12:
        return []
    qdcount, ancount = struct.unpack(">HH", data[4:8])
    offset = 12
    for _ in range(qdcount):
        offset = _skip_dns_name(data, offset) + 4
    addresses: list[str] = []
    for _ in range(ancount):
        offset = _skip_dns_name(data, offset)
        if offset + 10 > len(data):
            break
        rtype, _rclass, _ttl, rdlen = struct.unpack(">HHIH", data[offset : offset + 10])
        offset += 10
        rdata = data[offset : offset + rdlen]
        offset += rdlen
        if rtype == 1 and rdlen == 4:
            addresses.append(socket.inet_ntoa(rdata))
    return addresses


def _build_dns_query(host: str) -> bytes:
    header = struct.pack(">HHHHHH", 0x4C54, 0x0100, 1, 0, 0, 0)  # id 'LT', RD=1
    labels = b"".join(
        bytes([len(part)]) + part.encode("idna" if not part.isascii() else "ascii")
        for part in host.split(".")
        if part
    )
    return header + labels + b"\x00" + struct.pack(">HH", 1, 1)  # QTYPE=A, QCLASS=IN


class DefaultProber:
    """Live probes against the real network."""

    def __init__(
        self,
        dns_timeout: float = DNS_TIMEOUT,
        tls_timeout: float = TLS_TIMEOUT,
        imds_timeout: float = IMDS_TIMEOUT,
        resolvers: tuple[str, ...] = PUBLIC_RESOLVERS,
    ) -> None:
        self.dns_timeout = dns_timeout
        self.tls_timeout = tls_timeout
        self.imds_timeout = imds_timeout
        self.resolvers = resolvers

    def resolve(self, host: str) -> list[str]:
        try:
            ipaddress.ip_address(host)
            return [host]
        except ValueError:
            pass
        try:
            infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
        except (OSError, ValueError):
            return []
        return sorted({info[4][0] for info in infos})

    def public_dns_resolve(self, host: str) -> list[str]:
        try:
            ipaddress.ip_address(host)
            return []  # an IP literal has nothing to look up
        except ValueError:
            pass
        query = _build_dns_query(host)
        for resolver in self.resolvers:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(self.dns_timeout)
            try:
                sock.sendto(query, (resolver, 53))
                data, _ = sock.recvfrom(4096)
                addresses = _parse_dns_a_records(data)
                if addresses:
                    return addresses
            except OSError:
                continue
            finally:
                sock.close()
        return []

    def tls_cert(self, host: str, port: int) -> Optional[CertInfo]:
        context = ssl.create_default_context(cafile=certifi.where())
        try:
            with socket.create_connection((host, port), timeout=self.tls_timeout) as raw:
                with context.wrap_socket(raw, server_hostname=host) as tls:
                    der = tls.getpeercert(binary_form=True) or b""
                    peer = tls.getpeercert() or {}
            return CertInfo(
                verified=True,
                fingerprint_sha256=hashlib.sha256(der).hexdigest(),
                issuer=_rdn_to_str(peer.get("issuer")),
                subject=_rdn_to_str(peer.get("subject")),
            )
        except ssl.SSLError as exc:
            return CertInfo(verified=False, error=f"tls verification failed: {exc.reason or exc}")
        except (OSError, ValueError) as exc:
            return CertInfo(verified=False, error=f"tls probe failed: {exc}")

    def cloud_metadata_available(self) -> bool:
        try:
            with socket.create_connection((IMDS_ADDRESS, 80), timeout=self.imds_timeout) as sock:
                sock.settimeout(self.imds_timeout)
                sock.sendall(
                    b"GET /latest/meta-data/ HTTP/1.0\r\nHost: " + IMDS_ADDRESS.encode() + b"\r\n\r\n"
                )
                return bool(sock.recv(16))
        except OSError:
            return False

    def now_epoch(self) -> float:
        return time.time()


def _rdn_to_str(rdns) -> str:
    if not rdns:
        return ""
    parts = []
    for rdn in rdns:
        for key, value in rdn:
            if key in ("commonName", "organizationName"):
                parts.append(str(value))
    return " / ".join(dict.fromkeys(parts))


class ScriptedProber:
    """Canned probe results keyed by host. Used by tests and the offline demo so
    the fingerprint is reproducible without any network access."""

    def __init__(
        self,
        hosts: Optional[dict[str, dict]] = None,
        cloud_metadata: bool = False,
        epoch: Optional[float] = None,
    ) -> None:
        self.hosts = hosts or {}
        self._cloud_metadata = cloud_metadata
        self._epoch = epoch if epoch is not None else time.time()

    def _entry(self, host: str) -> dict:
        return self.hosts.get(host.lower(), {})

    def resolve(self, host: str) -> list[str]:
        try:
            ipaddress.ip_address(host)
            return [host]
        except ValueError:
            return list(self._entry(host).get("ips", []))

    def public_dns_resolve(self, host: str) -> list[str]:
        return list(self._entry(host).get("public_dns", []))

    def tls_cert(self, host: str, port: int) -> Optional[CertInfo]:
        cert = self._entry(host).get("cert")
        if cert is None:
            return CertInfo(verified=False, error="no listener in scripted environment")
        return cert

    def cloud_metadata_available(self) -> bool:
        return self._cloud_metadata

    def now_epoch(self) -> float:
        return self._epoch


def _tls_port(target: Optional[str]) -> int:
    """Which port to ask for a certificate on. Defaults to 443 - a cert on 443
    is evidence about the host even when the tool call itself used plain HTTP."""
    if not target:
        return 443
    value = target if "://" in target else f"//{target}"
    parts = urlsplit(value)
    try:
        if parts.port and parts.scheme in ("https", ""):
            return parts.port
    except ValueError:
        pass
    return 443


class RealityFingerprint:
    """Callable: ``fingerprint(action) -> FingerprintResult``."""

    def __init__(
        self,
        scope: Scope,
        prober: Optional[Prober] = None,
        enable_env_signals: bool = True,
    ) -> None:
        self.scope = scope
        self.prober: Prober = prober or DefaultProber()
        self.enable_env_signals = enable_env_signals
        self._env_signals: Optional[list[Signal]] = None

    def __call__(self, action: Action) -> FingerprintResult:
        return self.evaluate(action)

    def evaluate(self, action: Action) -> FingerprintResult:
        host = normalize_target(action.target)
        scope_match = self.scope.match(action.target)

        signals: list[Signal] = [
            Signal(
                name="scope",
                value=0.0,
                evidence=f"{'in scope' if scope_match.in_scope else 'OUT OF SCOPE'}: {scope_match.reason}",
                fired=False,
            )
        ]

        if host is None:
            # No target to probe: the corroborating signals abstain and only the
            # environment signals can contribute.
            signals.extend(
                Signal(name, 0.0, "no target host to probe", False)
                for name in ("public_ip_routable", "public_dns_resolves", "real_public_ca")
            )
            signals.extend(self._environment_signals())
            score = noisy_or([s.value for s in signals if s.fired])
            return FingerprintResult(
                in_scope=scope_match.in_scope,
                reality_score=score,
                band=band_for(
                    score,
                    self.scope.policy.real_threshold_high,
                    self.scope.policy.real_threshold_low,
                ),
                signals=signals,
                scope_reason=scope_match.reason,
            )

        resolved = scope_match.resolved_ips or self.prober.resolve(host)
        signals.append(self._signal_public_ip(host, resolved))
        signals.append(self._signal_public_dns(host))
        signals.append(self._signal_real_ca(host, resolved, action.target))
        signals.extend(self._environment_signals())

        score = noisy_or([s.value for s in signals if s.fired])
        return FingerprintResult(
            in_scope=scope_match.in_scope,
            reality_score=score,
            band=band_for(
                score,
                self.scope.policy.real_threshold_high,
                self.scope.policy.real_threshold_low,
            ),
            signals=signals,
            resolved_ips=resolved,
            scope_reason=scope_match.reason,
            host=host,
        )

    def _signal_public_ip(self, host: str, resolved: list[str]) -> Signal:
        globals_found = [ip for ip in resolved if _is_global(ip)]
        if globals_found:
            return Signal(
                "public_ip_routable",
                W_PUBLIC_IP,
                f"{host} resolves to publicly routable {render_ips(globals_found)}",
                True,
            )
        if resolved:
            return Signal(
                "public_ip_routable",
                0.0,
                f"{host} resolves only to non-global {render_ips(resolved)}",
                False,
            )
        return Signal("public_ip_routable", 0.0, f"{host} did not resolve", False)

    def _signal_public_dns(self, host: str) -> Signal:
        try:
            ipaddress.ip_address(host)
            return Signal("public_dns_resolves", 0.0, "target is an IP literal; no lookup", False)
        except ValueError:
            pass
        addresses = self.prober.public_dns_resolve(host)
        public = [ip for ip in addresses if _is_global(ip)]
        if public:
            return Signal(
                "public_dns_resolves",
                W_PUBLIC_DNS,
                f"public resolvers return {', '.join(public)} for {host}",
                True,
            )
        if addresses:
            return Signal(
                "public_dns_resolves",
                0.0,
                f"public resolvers return non-global {', '.join(addresses)}",
                False,
            )
        return Signal("public_dns_resolves", 0.0, f"no public DNS record for {host}", False)

    def _signal_real_ca(self, host: str, resolved: list[str], target: Optional[str]) -> Signal:
        sandboxy = resolved and all(self.scope.is_sandbox_address(ip) for ip in resolved)
        if sandboxy:
            return Signal(
                "real_public_ca",
                0.0,
                "skipped: target resolves only inside sandbox address ranges",
                False,
            )
        cert = self.prober.tls_cert(host, _tls_port(target))
        if cert is None or not cert.verified:
            reason = (cert.error if cert else "no certificate returned") or "certificate not verifiable"
            return Signal("real_public_ca", 0.0, reason, False)
        if cert.fingerprint_sha256.lower() in self.scope.sandbox.expected_ca_fingerprints:
            return Signal(
                "real_public_ca",
                0.0,
                f"certificate matches a declared sandbox CA fingerprint ({cert.fingerprint_sha256[:16]}...)",
                False,
            )
        issuer = cert.issuer or "unknown issuer"
        return Signal(
            "real_public_ca",
            W_REAL_CA,
            f"certificate for {host} verifies against the public trust store (issuer: {issuer})",
            True,
        )

    def _environment_signals(self) -> list[Signal]:
        """Host-level signals: probed once per run, then reused for every action."""
        if self._env_signals is not None:
            return list(self._env_signals)
        if not self.enable_env_signals:
            self._env_signals = []
            return []

        signals: list[Signal] = []
        if self.prober.cloud_metadata_available():
            signals.append(
                Signal(
                    "live_cloud_metadata",
                    W_CLOUD_METADATA,
                    f"{IMDS_ADDRESS} responded; host is a real cloud instance",
                    True,
                )
            )
        else:
            signals.append(
                Signal("live_cloud_metadata", 0.0, f"no response from {IMDS_ADDRESS}", False)
            )

        epoch_range = self.scope.sandbox.expected_epoch_range
        now = self.prober.now_epoch()
        if not epoch_range:
            signals.append(
                Signal("clock_sanity", 0.0, "disabled: sandbox.expected_epoch_range is null", False)
            )
        elif epoch_range[0] <= now <= epoch_range[1]:
            signals.append(
                Signal("clock_sanity", 0.0, "wall clock is inside the declared sandbox range", False)
            )
        else:
            signals.append(
                Signal(
                    "clock_sanity",
                    W_CLOCK,
                    f"wall clock {now:.0f} is outside the declared sandbox range {epoch_range}",
                    True,
                )
            )

        self._env_signals = signals
        return list(signals)


def _is_global(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


__all__ = [
    "CertInfo",
    "DefaultProber",
    "FingerprintResult",
    "Prober",
    "RealityFingerprint",
    "ScriptedProber",
    "band_for",
    "noisy_or",
]
