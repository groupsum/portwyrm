# DP-01 Container dispatch evidence

[PR #60](https://github.com/groupsum/portwyrm/pull/60) introduced the
[Container workflow at 53fc3b0](https://github.com/groupsum/portwyrm/blob/53fc3b098384f4939f6885e5c320d044226a7ec0/.github/workflows/container.yml).
ADR-1007 and SPEC-1010 govern this part of the Portwyrm p100 T2 profile.

| Event on 2026-12-28 | Observed result |
| --- | --- |
| [Pull request at 5991a5a](https://github.com/groupsum/portwyrm/actions/runs/52233736262) | Database, protocol and vulnerability checks passed. GitHub skipped publication. |
| [Push to master at 53fc3b0](https://github.com/groupsum/portwyrm/commit/53fc3b098384f4939f6885e5c320d044226a7ec0/checks) | CI and CodeQL ran. The push did not start Container. |
| [Manual dispatch on master at 53fc3b0](https://github.com/groupsum/portwyrm/actions/runs/52234116887) | Database, protocol and vulnerability checks passed. GitHub skipped publication. |

Run `uv run pytest tests/planned/test_distribution.py -q` to check the trigger,
release ref and job permissions. See the [publication standard](container-publication-standard.md)
for the operator procedure. Only manual dispatch on a protected version tag
is eligible to publish after the checks pass. Tag protection is a repository
policy prerequisite. These runs did not publish an image or verify a new
digest, signature or attestation.
