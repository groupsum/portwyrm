"""Run inside an isolated NGINX/OpenSSL 3.5 image with no published ports."""

import shutil
import subprocess
import tempfile
import time
from pathlib import Path


def run():
    from portwyrm.runtime.nginx_models import PlatformConfig
    from portwyrm.runtime.nginx_platform import render_default_site
    from portwyrm.tls_policy import HYBRID, STANDALONE, SYSTEM, directives, discover, resolve

    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-nodes",
                "-newkey",
                "rsa:2048",
                "-days",
                "1",
                "-subj",
                "/CN=localhost",
                "-keyout",
                "key",
                "-out",
                "cert",
            ],
            cwd=root,
            check=True,
            capture_output=True,
        )
        cases = [
            ("preferred", {"policy": "hybrid_preferred"}),
            ("required", {"policy": "hybrid_required"}),
            ("classic", {"policy": "classical_only"}),
        ]
        cases.extend(
            (g.lower(), {"policy": "custom", "groups": [g]})
            for g in HYBRID + STANDALONE
            if g in discover()["supported_groups"]
        )
        config = (
            "pid nginx.pid; error_log stderr; events {} http { access_log off; "
            "client_body_temp_path body; proxy_temp_path proxy; fastcgi_temp_path fastcgi; "
            "uwsgi_temp_path uwsgi; scgi_temp_path scgi; "
        )
        ports = {name: 8443 + i for i, (name, _) in enumerate(cases)}
        for name, policy in cases:
            default = render_default_site(
                PlatformConfig(ipv6=False), tuple(directives(resolve(policy, SYSTEM)))
            )
            config += default.replace("listen 80 default_server;", "").replace(
                "listen 443 ", f"listen 127.0.0.1:{ports[name]} "
            )
            config += (
                f"server {{ listen 127.0.0.1:{ports[name]} ssl; server_name "
                + name
                + "; ssl_certificate cert; ssl_certificate_key key; "
                + " ".join(directives(resolve(policy, SYSTEM)))
                + " return 200 ok; }"
            )
        (root / "nginx.conf").write_text(config + "}")
        cmd = ["nginx", "-e", "stderr", "-p", str(root), "-c", str(root / "nginx.conf")]
        subprocess.run(cmd, check=True)
        try:

            def probe(name, group, success=True, version="-tls1_3"):
                result = subprocess.run(
                    [
                        "openssl",
                        "s_client",
                        "-brief",
                        "-CAfile",
                        "cert",
                        "-verify_return_error",
                        version,
                        "-connect",
                        f"127.0.0.1:{ports[name]}",
                        "-servername",
                        name,
                        "-groups",
                        group,
                    ],
                    cwd=root,
                    input=b"",
                    capture_output=True,
                    timeout=5,
                )
                print(name, group, result.returncode, result.stderr.decode()[-130:])
                assert (result.returncode == 0) == success
                return result.stderr.decode()

            probe("preferred", "X25519")
            probe("preferred", "X25519MLKEM768")
            assert "X25519MLKEM768" in probe("preferred", "X25519:X25519MLKEM768")
            probe("preferred", "X25519", True, "-tls1_2")
            probe("required", "X25519", False)
            probe("required", "X25519", False, "-tls1_2")
            probe("required", "X25519MLKEM768")
            probe("classic", "X25519MLKEM768", False)
            for name, policy in cases[3:]:
                probe(name, policy["groups"][0])
        finally:
            subprocess.run([*cmd, "-s", "stop"], check=True)
            # The signal sender exits before the master removes its PID file.
            for _ in range(100):
                if not (root / "nginx.pid").exists():
                    break
                time.sleep(0.02)
            assert not (root / "nginx.pid").exists()


def test_openssl_groups():
    import pytest

    from portwyrm.tls_policy import discover

    if not shutil.which("openssl") or "X25519MLKEM768" not in discover()["supported_groups"]:
        pytest.skip("Requires NGINX and OpenSSL with hybrid support")
    run()


if __name__ == "__main__":
    run()
