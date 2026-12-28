import json
from pathlib import Path


def test_container_distribution_declares_runtime_and_health_contract() -> None:
    dockerfile = (Path(__file__).parents[2] / "Dockerfile").read_text(encoding="utf-8")
    assert "HEALTHCHECK" in dockerfile
    assert "EXPOSE 80 81 443" in dockerfile
    assert '"pip==26.1.2"' in dockerfile
    assert "PORTWYRM_AUTO_BOOTSTRAP_ADMIN=1" in dockerfile
    assert "PORTWYRM_BOOTSTRAP_CREDENTIAL_FILE=/data/bootstrap-admin.json" in dockerfile
    assert "PORTWYRM_INITIAL_ADMIN_PASSWORD=" not in dockerfile
    assert 'ENTRYPOINT ["python", "/app/deploy/entrypoint.py"]' in dockerfile
    assert "org.opencontainers.image.source=" in dockerfile
    assert "org.opencontainers.image.revision=" in dockerfile


def test_ui_favicons_are_included_in_package_data() -> None:
    pyproject = (Path(__file__).parents[2] / "pyproject.toml").read_text(encoding="utf-8")
    for pattern in ('"static/*.png"', '"static/*.ico"'):
        assert pattern in pyproject


def test_container_publication_is_multiarch_attested_signed_and_verified() -> None:
    workflow = (Path(__file__).parents[2] / ".github" / "workflows" / "container.yml").read_text(
        encoding="utf-8"
    )

    assert "uses: cobycloud/actions/.github/workflows/reusable-ghcr-publish.yml@master" in workflow
    assert "platforms: linux/amd64,linux/arm64" in workflow
    assert "image: ghcr.io/groupsum/portwyrm" in workflow
    assert "package-api-path: /orgs/groupsum/packages/container/portwyrm" in workflow
    assert "certificate-identity-regexp:" in workflow
    assert "needs: [databases, protocols, vulnerability-scan]" in workflow


def test_container_vulnerability_scan_fails_closed_and_retains_evidence() -> None:
    workflow = (Path(__file__).parents[2] / ".github" / "workflows" / "container.yml").read_text(
        encoding="utf-8"
    )

    assert "severity: CRITICAL,HIGH" in workflow
    assert 'exit-code: "1"' in workflow
    assert "limit-severities-for-sarif: true" in workflow
    assert "output: trivy-results.sarif" in workflow
    assert "uses: actions/upload-artifact@v7.0.1" in workflow
    assert "uses: github/codeql-action/upload-sarif@v4" in workflow


def test_container_publication_has_only_protected_semver_channels() -> None:
    workflow = (Path(__file__).parents[2] / ".github" / "workflows" / "container.yml").read_text(
        encoding="utf-8"
    )

    assert "  workflow_dispatch:" in workflow
    assert "  pull_request:" in workflow
    assert "  push:" not in workflow
    assert "startsWith(github.ref, 'refs/tags/v')" in workflow
    assert "branches:" not in workflow
    assert "reusable-ghcr-publish.yml@master" in workflow


def test_pull_requests_cannot_publish_or_sign() -> None:
    workflow = (Path(__file__).parents[2] / ".github" / "workflows" / "container.yml").read_text(
        encoding="utf-8"
    )

    assert "permissions:\n  contents: read" in workflow
    checks, publish = workflow.split("\n  publish:\n")
    assert "actions: read" not in checks
    assert "actions: read" in publish
    assert "if: github.event_name == 'workflow_dispatch' &&" in publish


def test_container_build_forwards_reproducible_oci_metadata() -> None:
    workflow = (Path(__file__).parents[2] / ".github" / "workflows" / "container.yml").read_text(
        encoding="utf-8"
    )
    dockerfile = (Path(__file__).parents[2] / "Dockerfile").read_text(encoding="utf-8")

    for argument in ("OCI_REVISION", "OCI_VERSION", "OCI_SOURCE", "OCI_CREATED"):
        assert argument in workflow
        assert argument in dockerfile


def test_container_dispatch_has_linked_release_records() -> None:
    root = Path(__file__).parents[2]
    registry = json.loads((root / ".ssot/registry.json").read_text(encoding="utf-8"))

    def record(collection: str, identifier: str) -> dict:
        return next(row for row in registry[collection] if row["id"] == identifier)

    for collection, identifier in (("adrs", "adr:1007"), ("specs", "spc:1010")):
        document = (root / record(collection, identifier)["path"]).read_text(encoding="utf-8")
        assert "workflow_dispatch" in document
        assert "is the only publication trigger" not in document

    evidence = record("evidence", "evd:t1.distribution.oci.dispatch")
    assert (root / evidence["path"]).is_file()
    assert evidence["id"] in record("profiles", "prf:portwyrm-p100-t2")["body"]
    assert evidence["id"] in record("features", "feat:distribution.oci")["body"]
    assert evidence["test_ids"] and evidence["claim_ids"]
    for collection in ("tests", "claims"):
        for identifier in evidence[collection[:-1] + "_ids"]:
            assert evidence["id"] in record(collection, identifier)["evidence_ids"]
