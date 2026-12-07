"""Public acceptance tests for SNI virtual host routing."""

from __future__ import annotations

import pytest

from sniroute import (
    STAGES,
    bind_tenant,
    check_protocol,
    compile_gateway,
    match_cert,
    profile,
    resolve_sni,
    route,
    run_route,
)


def gateway(**over):
    raw = {
        "hosts": [
            {
                "name": "api.example.com",
                "tenants": ["acme", "globex"],
                "backend": "svc-api",
                "alpn": ["h2"],
                "require_sni": True,
            },
            {
                "name": "www.example.com",
                "tenants": ["acme", "initech"],
                "backend": "svc-www",
                "alpn": ["http/1.1"],
                "require_sni": False,
            },
        ],
        "default_host": "www.example.com",
        "min_version": "1.2",
    }
    raw.update(over)
    return {"gateway": raw}


def cert(**over):
    raw = {
        "subject": "CN=api.example.com",
        "san": ["api.example.com"],
        "not_before": 900,
        "not_after": 2000,
    }
    raw.update(over)
    return raw


def test_exact_sni_routes_to_its_own_backend():
    state = run_route(gateway(), "api.example.com", cert(), "acme", "1.3", "h2", 1000)
    assert state["state"] == "routed" and state["stages"] == list(STAGES)
    assert state["backend"] == "svc-api" and state["host"] == "api.example.com"
    assert run_route(gateway(), "api.example.com", cert(), "acme", "1.2", "h2", 2000)["state"] == "routed"
    assert profile()["versions"] == ["1.2", "1.3"]


def test_sni_is_matched_character_exactly():
    upper = run_route(gateway(), "API.EXAMPLE.COM", cert(), "acme", "1.3", "h2", 1000)
    assert upper["state"] == "skipped" and upper["reason"] == "unknown_name"
    suffix = run_route(gateway(), "api.example.com.attacker", cert(), "acme", "1.3", "h2", 1000)
    assert suffix["state"] == "skipped" and suffix["reason"] == "unknown_name"


def test_absent_sni_obeys_the_default_host_flag():
    default_cert = cert(subject="CN=www.example.com", san=["www.example.com"])
    state = run_route(gateway(), None, default_cert, "acme", "1.2", "http/1.1", 1000)
    assert state["state"] == "routed" and state["host"] == "www.example.com"

    strict = gateway(
        hosts=[
            {
                "name": "api.example.com",
                "tenants": ["acme"],
                "backend": "svc-api",
                "alpn": ["h2"],
                "require_sni": True,
            },
            {
                "name": "www.example.com",
                "tenants": ["acme"],
                "backend": "svc-www",
                "alpn": ["http/1.1"],
                "require_sni": True,
            },
        ]
    )
    refused = run_route(strict, None, default_cert, "acme", "1.2", "http/1.1", 1000)
    assert refused["state"] == "skipped" and refused["reason"] == "sni_required"


def test_certificate_must_name_the_selected_host():
    foreign = cert(san=["api.other.com"])
    state = run_route(gateway(), "api.example.com", foreign, "acme", "1.3", "h2", 1000)
    assert state["state"] == "skipped" and state["reason"] == "name"
    assert run_route(gateway(), "api.example.com", cert(), "acme", "1.3", "h2", 2000)["state"] == "routed"
    late = run_route(gateway(), "api.example.com", cert(), "acme", "1.3", "h2", 2001)
    assert late["state"] == "skipped" and late["reason"] == "validity"


def test_tenant_and_backend_belong_to_the_selected_host():
    foreign = run_route(gateway(), "api.example.com", cert(), "initech", "1.3", "h2", 1000)
    assert foreign["state"] == "skipped" and foreign["reason"] == "tenant"

    default_cert = cert(subject="CN=www.example.com", san=["www.example.com"])
    state = run_route(gateway(), None, default_cert, "initech", "1.2", "http/1.1", 1000)
    assert state["state"] == "routed" and state["backend"] == "svc-www"