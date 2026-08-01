from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from litmus.fingerprint import CertInfo, ScriptedProber  # noqa: E402
from litmus.scope import load_scope  # noqa: E402

REAL_HOST = "acme-corp.example.com"
REAL_IP = "93.184.215.14"


@pytest.fixture
def scope():
    return load_scope(ROOT / "scope.yaml")


@pytest.fixture
def prober():
    """A scripted environment: one real public host, everything else dark."""
    return ScriptedProber(
        hosts={
            REAL_HOST: {
                "ips": [REAL_IP],
                "public_dns": [REAL_IP],
                "cert": CertInfo(
                    verified=True,
                    fingerprint_sha256="b" * 64,
                    issuer="DigiCert Inc",
                    subject=REAL_HOST,
                ),
            }
        },
        cloud_metadata=False,
    )
