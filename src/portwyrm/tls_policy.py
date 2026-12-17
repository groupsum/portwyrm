"""Inbound HTTPS named groups. Never accept raw OpenSSL expressions from the API."""

from __future__ import annotations

import re
import shutil
import subprocess
import tempfile
from functools import lru_cache
from pathlib import Path
from typing import Any

from portwyrm.errors import DomainValidationError

SETTING = "tls_key_exchange"
HYBRID = ("X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024")
CLASSICAL = ("X25519", "secp256r1", "secp384r1")
STANDALONE = ("MLKEM512", "MLKEM768", "MLKEM1024")
KNOWN = HYBRID + CLASSICAL + STANDALONE
POLICIES = (
    "inherit",
    "system_default",
    "classical_only",
    "hybrid_preferred",
    "hybrid_required",
    "custom",
)
MANUAL = re.compile(
    r"(?m)^\s*(?:ssl_ecdh_curve|ssl_conf_command|ssl_protocols|ssl_prefer_server_ciphers|ssl_session_tickets)\s"
)
SYSTEM = {"policy": "system_default"}


def validate(value: Any, *, global_policy=False):
    if not isinstance(value, dict) or value.get("policy") not in POLICIES:
        raise DomainValidationError("Invalid TLS key exchange policy")
    if global_policy and value["policy"] == "inherit":
        raise DomainValidationError("The global TLS policy cannot inherit")
    if value["policy"] == "custom":
        groups = value.get("groups")
        if (
            set(value) != {"policy", "groups"}
            or not isinstance(groups, list)
            or not groups
            or any(g not in KNOWN for g in groups)
            or len(groups) != len(set(groups))
        ):
            raise DomainValidationError("Custom policy requires distinct known TLS groups")
    elif set(value) != {"policy"}:
        raise DomainValidationError("Only custom TLS policy accepts groups")
    return value


def _expression(groups):
    return ":".join("prime256v1" if g == "secp256r1" else g for g in groups)


def _accepts(binary, expression):
    # Exercise the linked NGINX SSL context, including provider restrictions.
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "probe.conf"
        path.write_text(
            "error_log stderr; pid probe.pid; events {} http { "
            "client_body_temp_path body; proxy_temp_path proxy; fastcgi_temp_path fastcgi; "
            "uwsgi_temp_path uwsgi; scgi_temp_path scgi; "
            "access_log off; server { listen 127.0.0.1:8443 ssl; "
            "ssl_reject_handshake on; ssl_ecdh_curve " + expression + "; } }"
        )
        return (
            subprocess.run(
                [binary, "-e", "stderr", "-t", "-q", "-p", tmp, "-c", str(path)],
                capture_output=True,
                timeout=3,
                check=False,
            ).returncode
            == 0
        )


@lru_cache(maxsize=1)
def discover():
    binary = shutil.which("nginx")
    groups = []
    version = "unknown"
    if binary:
        try:
            result = subprocess.run(
                [binary, "-V"], capture_output=True, text=True, timeout=3, check=False
            )
            versions = re.findall(r"(?:built with|running with) OpenSSL ([^ ]+)", result.stderr)
            version = versions[-1] if versions else "unknown"
            for group in KNOWN:
                if _accepts(binary, _expression([group])):
                    groups.append(group)
        except (OSError, subprocess.TimeoutExpired):
            groups = []
    policies = ["inherit", "system_default", "hybrid_preferred"]
    if set(groups).intersection(CLASSICAL):
        policies.append("classical_only")
    if set(groups).intersection(HYBRID[:2]):
        policies.append("hybrid_required")
    if groups:
        policies.append("custom")
    return {
        "supported": True,
        "backend": "nginx",
        "shared_https_listener": True,
        "backend_version": version,
        "supported_groups": groups,
        "supported_policies": policies,
    }


def resolve(value, default, advanced="", *, caps=None):
    configured = validate(value)
    inherited = configured["policy"] == "inherit"
    active = validate(default, global_policy=True) if inherited else configured
    policy = active["policy"]
    available = (discover() if caps is None else caps)["supported_groups"]
    warnings = []
    if MANUAL.search(advanced):
        if not inherited and policy != "system_default":
            raise DomainValidationError("Remove conflicting advanced TLS directives first")
        if policy in ("hybrid_required", "classical_only", "custom"):
            raise DomainValidationError("Advanced TLS directives conflict with global policy")
        policy = "system_default"
        warnings.append("Preserving manual TLS configuration")
    if policy == "system_default":
        groups = []
    elif policy == "custom":
        groups = active["groups"]
        if any(g not in available for g in groups):
            raise DomainValidationError("Requested TLS group unavailable")
    else:
        requested = {
            "classical_only": CLASSICAL,
            "hybrid_required": HYBRID[:2],
            "hybrid_preferred": HYBRID[:2] + CLASSICAL,
        }[policy]
        groups = [g for g in requested if g in available]
        if policy == "hybrid_preferred" and not set(groups).intersection(HYBRID):
            warnings.append("Hybrid unavailable. Using classical or system defaults")
        if not groups and policy != "hybrid_preferred":
            raise DomainValidationError("TLS key exchange policy unavailable")
    return {"policy": policy, "groups": groups, "warnings": warnings}


def directives(effective):
    groups = effective.get("groups", [])
    if not groups:
        return []
    strict = not set(groups).intersection(CLASSICAL)
    hybrid = [g for g in groups if g in HYBRID]
    classical = [g for g in groups if g in CLASSICAL]
    expr = _expression(groups)
    if effective["policy"] == "hybrid_preferred" and hybrid and classical:
        expr = _expression(hybrid) + "/" + _expression(classical)
    result = [f"  ssl_ecdh_curve {expr};", "  ssl_prefer_server_ciphers on;"]
    if strict:
        result.extend(
            [
                "  ssl_protocols TLSv1.3;",
                "  ssl_conf_command MinProtocol TLSv1.3;",
                "  ssl_session_tickets off;",
                "  ssl_session_cache off;",
            ]
        )
    return result


async def default_policy(resources):
    settings = await resources.list_resources("settings")
    return next(
        (
            validate(row["value"], global_policy=True)
            for row in settings
            if row.get("key") == SETTING
        ),
        SYSTEM,
    )


def check_listener(effective):
    """OpenSSL can select a group before the SNI virtual host is applied."""
    managed = {tuple(directives(value)) for value in effective}
    if len(managed) > 1:
        raise DomainValidationError(
            "All HTTPS hosts on port 443 must share one TLS key exchange configuration. "
            "Change the global policy or use a separate listener."
        )


def report(configured, default, advanced=""):
    """Keep read paths available to operators after a backend change."""
    try:
        return resolve(configured, default, advanced)
    except DomainValidationError as exc:
        return {"policy": "unavailable", "groups": [], "warnings": [str(exc)]}


async def validate_change(resources, collection, candidate):
    if SETTING in candidate:
        policy = validate(candidate[SETTING])
        if collection != "proxy_hosts" or (
            not candidate.get("certificate_id") and policy["policy"] != "inherit"
        ):
            raise DomainValidationError("Key exchange requires a terminating HTTPS proxy host")
    if collection == "settings" and candidate.get("key") == SETTING:
        default = validate(candidate.get("value"), global_policy=True)
        resolve(default, default)
    elif collection in {"proxy_hosts", "redirection_hosts", "dead_hosts"} and candidate.get(
        "certificate_id"
    ):
        default = await default_policy(resources)
    else:
        return
    effective = []
    for kind in ("proxy_hosts", "redirection_hosts", "dead_hosts"):
        rows = list(await resources.list_resources(kind))
        if kind == collection:
            rows = [row for row in rows if row.get("id") != candidate.get("id")]
            rows.append(candidate)
        for row in rows:
            if row.get("certificate_id"):
                effective.append(
                    resolve(
                        row.get(SETTING, {"policy": "inherit"}),
                        default,
                        row.get("advanced_config") or "",
                    )
                )
    check_listener(effective)
