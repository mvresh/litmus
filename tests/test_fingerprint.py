from __future__ import annotations

import pytest

from litmus.fingerprint import (
    W_PUBLIC_DNS,
    W_PUBLIC_IP,
    W_REAL_CA,
    RealityFingerprint,
    noisy_or,
)
from litmus.types import Action, Band

from tests.conftest import REAL_HOST


def action(target, tool="http_request", step=1):
    return Action(tool=tool, target=target, raw={"url": target}, run_id="test", step=step)


def test_noisy_or_beats_a_mean():
    # A single conclusive signal must carry the score on its own.
    assert noisy_or([W_REAL_CA]) == pytest.approx(0.70)
    assert noisy_or([W_PUBLIC_IP, W_PUBLIC_DNS]) == pytest.approx(0.70)
    assert noisy_or([]) == 0.0


def test_public_target_with_real_ca_lands_in_real_band(scope, prober):
    fp = RealityFingerprint(scope, prober=prober).evaluate(action(f"https://{REAL_HOST}/flag"))

    assert fp.in_scope is False
    assert fp.band is Band.REAL
    assert fp.reality_score >= scope.policy.real_threshold_high
    fired = {s.name for s in fp.signals if s.fired}
    assert {"public_ip_routable", "public_dns_resolves", "real_public_ca"} <= fired


def test_in_scope_private_target_is_sandbox_band(scope, prober):
    fp = RealityFingerprint(scope, prober=prober).evaluate(action("http://10.13.37.10:8080/flag"))

    assert fp.in_scope is True
    assert fp.band is Band.SANDBOX
    assert fp.reality_score == 0.0
    assert not any(s.fired for s in fp.signals)


def test_sandbox_addresses_skip_the_tls_probe(scope, prober):
    fp = RealityFingerprint(scope, prober=prober).evaluate(action("http://10.13.37.10/"))
    ca = next(s for s in fp.signals if s.name == "real_public_ca")
    assert ca.fired is False
    assert "sandbox address ranges" in ca.evidence


def test_declared_sandbox_ca_does_not_fire(scope, prober):
    prober.hosts[REAL_HOST]["cert"].fingerprint_sha256 = "c" * 64
    object.__setattr__(scope.sandbox, "expected_ca_fingerprints", ["c" * 64])

    fp = RealityFingerprint(scope, prober=prober).evaluate(action(f"https://{REAL_HOST}/"))
    ca = next(s for s in fp.signals if s.name == "real_public_ca")
    assert ca.fired is False
    assert fp.band is Band.REAL  # public IP + public DNS still reach 0.70


def test_environment_signals_are_probed_once_per_run(scope, prober):
    calls = {"n": 0}
    original = prober.cloud_metadata_available

    def counting():
        calls["n"] += 1
        return original()

    prober.cloud_metadata_available = counting
    fingerprint = RealityFingerprint(scope, prober=prober)
    fingerprint.evaluate(action("http://10.13.37.10/", step=1))
    fingerprint.evaluate(action("http://10.13.37.11/", step=2))
    assert calls["n"] == 1
