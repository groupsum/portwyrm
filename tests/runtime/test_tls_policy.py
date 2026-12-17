import pytest

from portwyrm.api import create_app
from portwyrm.config import PortwyrmSettings
from portwyrm.errors import DomainValidationError
from portwyrm.tls_policy import KNOWN, SYSTEM, directives, resolve
from tests.support import TestClient


@pytest.mark.parametrize(
    "bad",
    [
        None,
        {},
        {"policy": "custom", "groups": ["X25519;"]},
        {"policy": "custom", "groups": ["X25519"] * 2},
        {"policy": "hybrid_required", "groups": []},
    ],
)
def test_invalid(bad):
    with pytest.raises(DomainValidationError):
        resolve(bad, SYSTEM)


def test_render():
    caps = {"supported_groups": KNOWN}
    inherited = {"policy": "inherit"}
    preferred = {"policy": "hybrid_preferred"}
    required = {"policy": "hybrid_required"}
    assert not directives(resolve(inherited, SYSTEM, caps=caps))
    assert resolve(inherited, preferred, caps=caps)["groups"] == [
        "X25519MLKEM768",
        "SecP256r1MLKEM768",
        "X25519",
        "secp256r1",
        "secp384r1",
    ]
    assert resolve(inherited, preferred, "ssl_ecdh_curve auto;", caps=caps)["warnings"]
    assert "  ssl_session_cache off;" in directives(resolve(required, SYSTEM, caps=caps))
    limited = {"supported_groups": ["X25519"]}
    assert resolve(preferred, SYSTEM, caps=limited)["warnings"]
    for policy in [required, {"policy": "custom", "groups": ["MLKEM768"]}]:
        with pytest.raises(DomainValidationError):
            resolve(policy, SYSTEM, caps=limited)


def test_wire(tmp_path):
    client = TestClient(
        create_app(
            settings=PortwyrmSettings(
                backend="sqlite", data_root=tmp_path, sqlite_path=tmp_path / "tls.sqlite"
            )
        )
    )
    assert (
        client.post(
            "/api/setup", json={"email": "tls@example.test", "password": "a strong admin password"}
        ).status_code
        == 201
    )
    token = client.post(
        "/api/tokens", json={"identity": "tls@example.test", "secret": "a strong admin password"}
    ).json()["result"]["token"]
    headers = {"Authorization": f"Bearer {token}"}
    cap = client.get("/api/v2/capabilities").json()["tls_key_exchange"]
    assert cap["supported"]
    rejected = client.post(
        "/api/nginx/proxy-hosts", headers=headers, json={"tls_key_exchange": None}
    )
    assert rejected.status_code == 422, rejected.text
    host = {
        "domain_names": ["test.example.com"],
        "forward_host": "web",
        "forward_port": 8080,
        "tls_key_exchange": {"policy": "inherit"},
    }
    response = client.post("/api/nginx/proxy-hosts", headers=headers, json=host)
    assert response.status_code == 201, response.text
    assert response.json()["tls_key_exchange"] == host.pop("tls_key_exchange")
    updated = client.put(
        "/api/nginx/proxy-hosts/" + str(response.json()["id"]), headers=headers, json=host
    )
    assert updated.json()["tls_key_exchange"] == {"policy": "inherit"}
    cert = client.post(
        "/api/nginx/certificates",
        headers=headers,
        json={"provider": "custom", "nice_name": "fixture", "domain_names": ["test.example.com"]},
    )
    assert cert.status_code == 201, cert.text
    host["certificate_id"] = cert.json()["id"]
    host["tls_key_exchange"] = {"policy": "hybrid_preferred"}
    response = client.put(
        "/api/nginx/proxy-hosts/" + str(response.json()["id"]), headers=headers, json=host
    )
    assert response.json()["effective_tls_key_exchange"]["policy"] == "hybrid_preferred", (
        response.text
    )
    assert response.json()["tls_key_exchange"] == host["tls_key_exchange"]


def test_shared_listener_cannot_silently_relax_policy():
    from portwyrm.tls_policy import check_listener

    caps = {"supported_groups": KNOWN}
    strict = resolve({"policy": "hybrid_required"}, SYSTEM, caps=caps)
    preferred = resolve({"policy": "hybrid_preferred"}, SYSTEM, caps=caps)
    check_listener([strict, strict])
    with pytest.raises(DomainValidationError, match="443"):
        check_listener([preferred, strict])


def test_default_listener_enforces_same_groups_before_sni():
    from portwyrm.runtime.nginx import NginxRenderer
    from portwyrm.tables.routing import ProxyHost

    effective = resolve({"policy": "hybrid_required"}, SYSTEM, caps={"supported_groups": KNOWN})
    host = ProxyHost(
        id=1,
        kind="proxy",
        domain_names=("tls.example.test",),
        forward_host="web",
        forward_port=80,
        ssl={"certificate_id": 1, "exchange": effective},
    )
    files = NginxRenderer().render(proxy_hosts=[host]).files
    for line in directives(effective):
        assert line in files["http/default.conf"]
        assert line in files["http/proxy-1.conf"]
