# npmctl compatibility contract

Status: direct repository evidence, observed 2026-07-13

Portwyrm exposes a compatibility facade at `/api`; native features live under a separately
versioned API. npmctl is coupled to the facade, not to NPM's database or Nginx internals.

## Connection and authentication

- Existing `NPM_BASE_URL`, `NPM_IDENTITY`, `NPM_SECRET`, and optional
  `NPM_TIMEOUT_S` remain valid.
- `POST /tokens` accepts `identity`, `secret`, and `scope: user`; the response contains
  a non-empty token and numeric epoch or ISO-8601 expiry, directly or under `result`.
- `GET /tokens` refreshes a bearer token. Authenticated calls use
  `Authorization: Bearer <token>`.
- `GET /api/` returns JSON and `GET /api/schema` returns OpenAPI with `paths`.

## Required resources

| Collection | Compatibility behavior |
|---|---|
| `/nginx/proxy-hosts` | list/create and item update/delete; complete proxy behavior fields |
| `/nginx/certificates` | pass through provider/ACME fields and preserve unknown keys |
| `/nginx/access-lists` | pass through items, clients, satisfy-any, metadata, and unknown keys |
| `/nginx/redirection-hosts` | generic round-trip with domain natural key |
| `/nginx/dead-hosts` | generic round-trip with domain natural key |
| `/nginx/streams` | incoming port, upstream, and TCP/UDP protocol |
| `/users` | email natural key; list `403` is tolerated by npmctl |
| `/settings` | string or positive-integer IDs and name/value behavior |
| `/audit-log` | read-only list and verbatim `since` query |

The certificate request accepts native `dns_credentials` or NPM-style
`meta.dns_provider_credentials` for DNS-01. For Namecheap, set the provider to
`namecheap` and supply `dns_namecheap_username` and `dns_namecheap_api_key`.
Credentials are write-only. Certificate reads, ownership metadata, and audit
events exclude the values.

The container includes the Namecheap Certbot plugin. It checks active Namecheap
DNS-01 certificates hourly and attempts renewal within 30 days of expiry.
Renewal uses a private credential file tied to the certificate ID and domain set.
Reconciliation tracks the public certificate chain for each TLS route, so
renewal reloads Nginx when the chain changes under an existing certificate ID.
Keep the certificate volume and ACME configuration volume persistent and protect
their backups. Set `PORTWYRM_CERTIFICATE_RENEWAL=0` to disable the scheduler.
Reissue imported Namecheap certificates to establish their renewal credentials.

Create the wildcard A record through a separate Wyrmctl DNS apply or the DNS
provider console. Coordinate A-record edits with DNS-01 activity because
Namecheap replaces the zone's host record list on each write.

List operations return raw arrays. Creates and updates return objects containing IDs and
identifying fields. Delete may return `true`, an empty object, or an empty body. Non-2xx
responses are failures; error information must not be hidden in a 2xx envelope.

## Proxy payload and ownership

The facade supports domains, upstream scheme/host/port, access-list and certificate links,
forced SSL, cache, exploit blocking, WebSocket upgrade, HTTP/2, enabled state, HSTS,
advanced configuration, custom locations, and metadata. It accepts integer- and
boolean-compatible flag values where NPM does.

Every object has a stable positive integer ID, except settings may also use non-empty string
IDs. Import must preserve IDs because current desired state includes hard-coded certificate
references `161`, `187`, and `7`.

The exact metadata keys `meta.managed_by="npmctl"`, `meta.owner`, and
`meta.resource_id` survive every storage backend and round trip. Foreign or invalid
ownership is conflict-safe. Adoption and pruning remain explicit and owner-scoped.

## Zero-touch cutover acceptance

1. Preserve the existing base URL secret names and ports `80`, `81`, and `443`.
2. Inventory live resources and certificate files; export stable IDs and metadata.
3. Shadow-render all configurations and pass syntax validation.
4. Quiesce writes, apply the final delta, import or deliberately reissue certificates.
5. Swap the container endpoint.
6. Run current npmctl `doctor`, `schema check`, `plan`, `apply`, `adopt`, `drift`,
   and `audit-log`; the initial plan must show no unintended drift.
7. Verify HTTPS, HTTP-to-HTTPS, HSTS, cache semantics, WebSocket upgrades, and Basic Auth with
   both valid and incorrect credentials.

## Local evidence

- `groupsum/npmctl/packages/npmctl/src/npmctl/client/base.py`
- `groupsum/npmctl/packages/npmctl/src/npmctl/client/contracts.py`
- `groupsum/npmctl/packages/npmctl/src/npmctl/models.py`
- `groupsum/npmctl/packages/npmctl/src/npmctl/planner.py`
- `groupsum/npmctl/packages/npmctl/src/npmctl/schema.py`
- `groupsum/npmctl/packages/npmctl/tests/conftest.py`
- `groupsum/npmctl/docs/specs/npmctl-openapi-subset.md`

## Authoritative-Tigrbl certification

Verified 2026-07-19 against the current sibling `groupsum/npmctl` CLI and a fresh local image
built from the lifecycle-hook refactor as `portwyrm:npmctl-current`:

| npmctl command | Result |
|---|---|
| `doctor` | API reachable, configuration complete, all required capabilities detected |
| `schema check` | `ok=true`, compatibility profile `2.10.4` |
| `plan` | One expected proxy-host create, no conflicts |
| `apply` | One successful mutation |
| `adopt` | Already-converged no-op, no conflicts |
| `drift` | `ok=true`, `drift_count=0` |
| `audit-log` | Authentication, create, and applied-generation events returned |

The sibling repository's real opt-in npmctl suite passed against the fresh image on 2026-07-19:
`7 passed, 2 deselected`. It covers authentication/health, schema discovery, access-list and
certificate reference lifecycles, proxy-field readback/update, strict adoption, foreign-owner
conflict safety, domain collision protection, deletion, and owner-scoped prune. The replay
initially exposed a SQLite foreign-key failure when deleting hosts with health/config dependents;
the aggregate deletion hook now removes those owned dependents before the root row.

The SQLite image also passed container restart persistence using only its `/data` volume: the
Tigrbl-owned administrator credential and proxy host survived without bootstrap environment
variables, and `/ui/` remained available. A live disposable PostgreSQL 17 instance separately
proved that Tigrbl-owned identity and proxy-host state survive application reconstruction. The
MySQL gate still requires publication and installation of `tigrbl_engine_mysql` before equivalent
restart evidence can be produced.

The same 7-test replay also passed against the rebuilt PostgreSQL-backed image. SQLite and PostgreSQL are now verified for the current npmctl compatibility slice; MySQL/MariaDB remains the documented engine exception.

## NPM routing-host migration

The NPM migration endpoint retains source integer IDs for proxy, redirection,
and dead hosts. Those collections share Portwyrm's routing-host ID space. If an
ID is already used by a different host type, the import quarantines the row.

Preview and apply check canonical hostnames against the target and other rows
planned in the same import. The `conflicts` entries give the collection, source ID,
and reason for target-side conflicts. Preview performs no writes. Replaying an
unchanged routing host reports it as unchanged, and replacement cannot adopt an
owned target. NPM and npmctl resource routes continue to expose integer IDs.

For a single bcrypt-only proxy hostname, the container operator can set
`PORTWYRM_BASIC_AUTH_CACHE_HOST` to that hostname. NGINX uses a private verifier
with a 60-second in-memory cache of successful checks. Verification uses the
active generation’s credential file, so old credentials stop working at
rotation. The NPM access-list API and Basic Auth challenge remain compatible.

## Certificate ownership and downloads

A non-administrator can renew, delete, or download only certificates owned by
their Portwyrm account, even when their account can view metadata for all
certificates. Foreign and unassigned certificates return 404 on these routes
after the operation grant is checked. Administrators keep access to all
certificates.

Certificate metadata uses the existing read permission. Downloading an archive
requires an explicit `certificates.download` account grant and, for scoped API
keys, the `certificates:download` scope. Existing read scopes and legacy
`view` and `manage` grants do not grant downloads. Download-only keys can
retrieve an owned archive by ID without permission to list or read metadata.
The archive is served as an attachment and marked `Cache-Control: no-store`.

### Optional native TLS extension

PortWyrm capability version 2 adds `tls_key_exchange` to `GET /api/v2/capabilities`. The proxy-host extension accepts `inherit`, `system_default`, `hybrid_preferred`, `classical_only`, `hybrid_required` or `custom` with an ordered array of unique supported groups. Omission preserves the existing field on PUT and PATCH. [Policy tests](../../tests/runtime/test_tls_policy.py) cover inheritance and shared listeners.

### QUIC passthrough under concurrent opens

The opaque QUIC listener continues forwarding established sessions while
another upstream opens. The 250 ms first-response threshold records a slow
open without pausing the listener. This extension leaves the npmctl API,
resource ownership, and TLS termination unchanged.
[Local verification](../delivery/quic-concurrent-opens.md)
