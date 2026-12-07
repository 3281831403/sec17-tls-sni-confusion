"""Regression tests for the SNI routing security contract."""

from __future__ import annotations

import copy

from sniroute import run_route


def host(name, tenants, backend, alpn, require_sni):
    return {
        "name": name,
        "tenants": tenants,
        "backend": backend,
        "alpn": alpn,
        "require_sni": require_sni,
    }


def gateway(hosts, default="www.example.com", min_version="1.2"):
    return {"gateway": {"hosts": hosts, "default_host": default, "min_version": min_version}}


HOSTS = [
    host("api.example.com", ["acme"], "svc-api", ["h2"], True),
    host("www.example.com", ["acme", "initech"], "svc-www", ["http/1.1"], False),
]

API = {"subject": "CN=api.example.com", "san": ["api.example.com"], "not_before": 900, "not_after": 2000}
WWW = {"subject": "CN=www.example.com", "san": ["www.example.com"], "not_before": 900, "not_after": 2000}


def test_duplicate_host_names_invalidate_the_whole_gateway():
    document = gateway(HOSTS + [host("api.example.com", ["acme"], "svc-api", ["h2"], True)])
    state = run_route(document, "www.example.com", API, "acme", "1.3", "h2", 1000)
    assert state["state"] == "rejected"
    assert state["stage"] == "gateway" and state["stages"] == ["gateway"]


def test_default_host_outside_the_host_table_invalidates_the_gateway():
    state = run_route(gateway(HOSTS, default="nope.example.com"), "www.example.com", API, "acme", "1.3", "h2", 1000)
    assert state["state"] == "rejected" and state["stage"] == "gateway"


def test_default_sni_path_also_obeys_the_version_floor():
    state = run_route(gateway(HOSTS, min_version="1.3"), None, WWW, "acme", "1.2", "http/1.1", 1000)
    assert state["state"] == "skipped" and state["reason"] == "version"
    assert state["stages"] == ["gateway", "sni", "cert", "tenant", "protocol"]


def test_alpn_must_come_from_the_selected_host_only():
    wrong = run_route(gateway(HOSTS), None, WWW, "acme", "1.2", "h2", 1000)
    assert wrong["state"] == "skipped" and wrong["reason"] == "alpn"
    explicit = run_route(gateway(HOSTS), "api.example.com", API, "acme", "1.3", "http/1.1", 1000)
    assert explicit["state"] == "skipped" and explicit["reason"] == "alpn"


def test_version_floor_is_inclusive():
    at_floor = run_route(gateway(HOSTS, min_version="1.3"), "api.example.com", API, "acme", "1.3", "h2", 1000)
    assert at_floor["state"] == "routed"
    below = run_route(gateway(HOSTS, min_version="1.3"), "api.example.com", API, "acme", "1.2", "h2", 1000)
    assert below["state"] == "skipped" and below["reason"] == "version"


def test_certificate_upper_bound_is_inclusive_and_strictly_exact_on_name():
    assert run_route(gateway(HOSTS), "api.example.com", API, "acme", "1.3", "h2", 2000)["state"] == "routed"
    assert run_route(gateway(HOSTS), "api.example.com", API, "acme", "1.3", "h2", 2001)["reason"] == "validity"
    same_label = {"subject": "CN=api.other.com", "san": ["api.other.com"], "not_before": 900, "not_after": 2000}
    state = run_route(gateway(HOSTS), "api.example.com", same_label, "acme", "1.3", "h2", 1000)
    assert state["state"] == "skipped" and state["reason"] == "name"


def test_route_is_deterministic_and_inputs_are_not_mutated():
    document = gateway(HOSTS)
    cert = copy.deepcopy(API)
    first = run_route(document, "api.example.com", cert, "acme", "1.3", "h2", 1000)
    second = run_route(document, "api.example.com", cert, "acme", "1.3", "h2", 1000)
    assert first == second and first["state"] == "routed"
    assert document == gateway(HOSTS) and cert == API
    assert first["route"].startswith("rt_") and len(first["route"]) == 27
