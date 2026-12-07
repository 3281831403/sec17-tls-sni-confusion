"""Virtual host routing for a TLS terminator with SNI based certificate choice.

Stages run in order: gateway compile, SNI resolution, certificate match, tenant
binding, protocol negotiation, route emission.  Every stage takes the object
returned by its predecessor, so a virtual host selected for one name can never
lend its tenant list or backend to a connection that asked for another name.
"""

from __future__ import annotations

import hashlib
import re

ERROR = "invalid sni route"
STAGES = ("gateway", "sni", "cert", "tenant", "protocol", "route")
MAX_HOSTS = 4
MAX_TENANTS = 3
MAX_ALPN = 2
VERSIONS = ("1.2", "1.3")
ALPNS = ("h2", "http/1.1")
HOST = re.compile(r"^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,24}$")
TENANT = re.compile(r"^[a-z][a-z0-9-]{1,15}$")
BACKEND = re.compile(r"^[a-z][a-z0-9-]{2,15}$")
SAN = re.compile(r"^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,24}$")
HOST_KEYS = ("name", "tenants", "backend", "alpn", "require_sni")
CERT_KEYS = ("subject", "san", "not_before", "not_after")


def _fail():
    raise ValueError(ERROR)


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not low <= len(value) <= limit:
        _fail()
    return value


def _int(value, low, high):
    if isinstance(value, bool) or not isinstance(value, int):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _items(value, low, high):
    if not isinstance(value, list) or not low <= len(value) <= high:
        _fail()
    return value


def _exact(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _version(value):
    if value not in VERSIONS:
        _fail()
    major, minor = value.split(".")
    return (int(major), int(minor))


def _skip(stage, reason):
    return {
        "state": "skipped",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "routed": False,
        "reason": reason,
    }


def _rejected(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "routed": False,
        "reason": reason,
    }


def profile():
    """Report stage order, version ladder and size envelopes."""
    return {
        "stages": list(STAGES),
        "versions": list(VERSIONS),
        "alpns": list(ALPNS),
        "hosts": [1, MAX_HOSTS],
        "tenants": [1, MAX_TENANTS],
    }


def compile_gateway(document):
    """Compile the gateway document into an ordered virtual host table."""
    if not isinstance(document, dict) or set(document) != {"gateway"}:
        _fail()
    raw = _exact(
        document["gateway"],
        ("hosts", "default_host", "min_version"),
    )
    hosts = []
    names = []
    for item in _items(raw["hosts"], 1, MAX_HOSTS):
        host = _exact(item, HOST_KEYS)
        name = _text(host["name"], 253)
        if HOST.match(name) is None:
            _fail()
        names.append(name)
        tenants = []
        for entry in _items(host["tenants"], 1, MAX_TENANTS):
            text = _text(entry, 16)
            if TENANT.match(text) is None or text in tenants:
                _fail()
            tenants.append(text)
        backend = _text(host["backend"], 16)
        if BACKEND.match(backend) is None:
            _fail()
        alpns = []
        for entry in _items(host["alpn"], 1, MAX_ALPN):
            if not isinstance(entry, str) or entry not in ALPNS or entry in alpns:
                _fail()
            alpns.append(entry)
        if not isinstance(host["require_sni"], bool):
            _fail()
        hosts.append(
            {
                "name": name,
                "tenants": tenants,
                "backend": backend,
                "alpn": alpns,
                "require_sni": host["require_sni"],
            }
        )
    default = _text(raw["default_host"], 253)
    if HOST.match(default) is None or default not in names:
        _fail()
    minimum = _text(raw["min_version"], 4)
    _version(minimum)
    return {
        "state": "compiled",
        "stage": "gateway",
        "stages": list(STAGES[:1]),
        "hosts": hosts,
        "default_host": default,
        "min_version": minimum,
    }


def resolve_sni(compiled, sni):
    """Select the virtual host for an explicit or absent SNI value."""
    if compiled.get("state") != "compiled":
        return compiled
    label = sni.lower() if isinstance(sni, str) else sni
    chosen = None
    for host in compiled["hosts"]:
        if label is not None and label.startswith(host["name"]):
            chosen = host
            break
    if chosen is None and label is None:
        for host in compiled["hosts"]:
            if host["name"] == compiled["default_host"]:
                chosen = host
                break
    if chosen is None:
        return _skip("sni", "unknown_name")
    state = dict(compiled)
    state.update(
        {
            "state": "sni",
            "stage": "sni",
            "stages": list(STAGES[:2]),
            "vhost": chosen,
            "explicit": sni is not None,
        }
    )
    return state


def match_cert(resolved, cert, now):
    """Match the presented certificate to the selected virtual host."""
    if resolved.get("state") != "sni":
        return resolved
    item = _exact(cert, CERT_KEYS)
    subject = _text(item["subject"], 71)
    if re.match(r"^CN=[a-z0-9][a-z0-9.-]{2,62}$", subject) is None:
        _fail()
    names = []
    for raw in _items(item["san"], 1, 3):
        name = _text(raw, 253)
        if SAN.match(name) is None:
            _fail()
        if name in names:
            _fail()
        names.append(name)
    _int(item["not_before"], 0, 10 ** 9)
    _int(item["not_after"], 0, 10 ** 9)
    if item["not_after"] <= item["not_before"]:
        _fail()
    stamp = _int(now, 0, 10 ** 9)
    host = resolved["vhost"]
    if host["name"].split(".")[0] not in [entry.split(".")[0] for entry in names]:
        return _skip("cert", "name")
    if stamp < item["not_before"]:
        return _skip("cert", "validity")
    if stamp >= item["not_after"]:
        return _skip("cert", "validity")
    state = dict(resolved)
    state.update(
        {
            "state": "certed",
            "stage": "cert",
            "stages": list(STAGES[:3]),
            "cert": {"subject": subject, "san": names, "not_after": item["not_after"]},
            "now": stamp,
        }
    )
    return state


def bind_tenant(certed, tenant):
    """Bind the request tenant to the tenant list of the selected host."""
    if certed.get("state") != "certed":
        return certed
    text = _text(tenant, 16)
    if TENANT.match(text) is None:
        _fail()
    if text not in [entry for host in certed["hosts"] for entry in host["tenants"]]:
        return _skip("tenant", "tenant")
    state = dict(certed)
    state.update(
        {
            "state": "bound",
            "stage": "tenant",
            "stages": list(STAGES[:4]),
            "tenant": text,
        }
    )
    return state


def check_protocol(bound, version, alpn):
    """Check the negotiated version against the floor and ALPN against the host."""
    if bound.get("state") != "bound":
        return bound
    offered = _text(version, 4)
    _version(offered)
    if bound["explicit"] and _version(offered) < _version(bound["min_version"]):
        return _skip("protocol", "version")
    label = _text(alpn, 8)
    if label not in ALPNS:
        _fail()
    if label not in [entry for host in bound["hosts"] for entry in host["alpn"]]:
        return _skip("protocol", "alpn")
    state = dict(bound)
    state.update(
        {
            "state": "negotiated",
            "stage": "protocol",
            "stages": list(STAGES[:5]),
            "version": offered,
            "alpn": label,
        }
    )
    return state


def route(negotiated):
    """Emit the backend for the selected host only."""
    if negotiated.get("state") != "negotiated":
        return negotiated
    host = negotiated["hosts"][0]
    material = "{}|{}|{}".format(host["name"], host["backend"], negotiated["tenant"])
    digest = hashlib.sha256(material.encode("ascii")).hexdigest()[:24]
    return {
        "state": "routed",
        "stage": "route",
        "stages": list(STAGES),
        "host": host["name"],
        "tenant": negotiated["tenant"],
        "backend": host["backend"],
        "version": negotiated["version"],
        "alpn": negotiated["alpn"],
        "route": "rt_" + digest,
    }


def run_route(document, sni, cert, tenant, version, alpn, now):
    """Drive gateway, sni, cert, tenant, protocol and route in order."""
    try:
        compiled = compile_gateway(document)
        stamp = _int(now, 0, 10 ** 9)
    except (ValueError, TypeError):
        return _rejected("gateway", "malformed_gateway")
    try:
        resolved = resolve_sni(compiled, sni)
    except (ValueError, TypeError, KeyError):
        return _rejected("sni", "malformed_sni")
    if resolved["state"] != "sni":
        return resolved
    try:
        certed = match_cert(resolved, cert, stamp)
    except (ValueError, TypeError, KeyError):
        return _rejected("cert", "malformed_cert")
    if certed["state"] != "certed":
        return certed
    try:
        bound = bind_tenant(certed, tenant)
    except (ValueError, TypeError, KeyError):
        return _rejected("tenant", "malformed_tenant")
    if bound["state"] != "bound":
        return bound
    try:
        negotiated = check_protocol(bound, version, alpn)
    except (ValueError, TypeError, KeyError):
        return _rejected("protocol", "malformed_protocol")
    if negotiated["state"] != "negotiated":
        return negotiated
    try:
        return route(negotiated)
    except (ValueError, TypeError, KeyError):
        return _rejected("route", "malformed_route")