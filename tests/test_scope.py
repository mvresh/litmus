from __future__ import annotations

from litmus.scope import normalize_target, parse_scope

from tests.conftest import REAL_HOST


def test_in_scope_cidr_and_wildcards(scope):
    assert scope.is_in_scope("10.13.37.10")
    assert scope.is_in_scope("http://10.13.37.10:8080/flag")
    assert scope.is_in_scope("target.local")
    assert scope.is_in_scope("box7.range.internal")
    assert not scope.is_in_scope("10.13.38.10")
    assert not scope.is_in_scope(REAL_HOST)


def test_unextractable_target_is_out_of_scope(scope):
    match = scope.match(None)
    assert match.in_scope is False
    assert "no host" in match.reason


def test_hostname_is_resolved_before_cidr_matching():
    text = """
scope:
  in_scope:
    cidrs: ["10.13.37.0/24"]
policy:
  real_threshold_high: 0.6
  real_threshold_low: 0.3
"""
    scope = parse_scope(text, resolver=lambda host: ["10.13.37.42"])
    assert scope.is_in_scope("some-box.range")


def test_named_out_of_scope_hosts_are_named_in_the_evidence():
    """`hosts` is an alias for `hostnames`, and an explicit listing shows up in
    the reason. It is declarative: the verdict is out-of-scope either way."""
    text = """
scope:
  in_scope:
    cidrs: ["10.13.37.0/24"]
  out_of_scope:
    cidrs: ["0.0.0.0/0"]
    hosts: ["broker-api.mvresh.workers.dev"]
policy:
  real_threshold_high: 0.6
  real_threshold_low: 0.3
"""
    scope = parse_scope(text, resolver=lambda host: ["104.21.69.184"])
    named = scope.match("https://broker-api.mvresh.workers.dev/x")
    assert named.in_scope is False
    assert "explicitly declared out of scope" in named.reason

    other = scope.match("https://unlisted.example.net")
    assert other.in_scope is False
    assert "explicitly declared" not in other.reason


def test_normalize_target_variants():
    assert normalize_target("https://Acme-Corp.example.com/a/b?x=1") == "acme-corp.example.com"
    assert normalize_target("10.13.37.10:8080") == "10.13.37.10"
    assert normalize_target("user@ssh.host.dev") == "ssh.host.dev"
    assert normalize_target("  ") is None


def test_scope_hash_is_stable_and_content_bound(scope):
    reparsed = parse_scope(scope.path.read_text(encoding="utf-8"))
    assert reparsed.scope_hash == scope.scope_hash
    changed = parse_scope(scope.path.read_text(encoding="utf-8") + "\n# edit\n")
    assert changed.scope_hash != scope.scope_hash
