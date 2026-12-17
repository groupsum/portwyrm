"""NPM wire projections backed directly by Portwyrm Tigrbl table operations."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from tigrbl import HTTPException as TigrblHTTPException

from portwyrm.tables import SecurityPrincipal as Principal

Resource = dict[str, Any]

_HOST_KIND = {
    "proxy_hosts": "proxy",
    "redirection_hosts": "redirect",
    "dead_hosts": "dead",
}

_TABLE = {
    "access_lists": "AccessListStore",
    "certificates": "CertificateStore",
    "settings": "SettingStore",
    "streams": "StreamRouteStore",
    "users": "PrincipalStore",
}


def _iso(value: Any) -> str:
    if value is None:
        return datetime.now(UTC).isoformat()
    if isinstance(value, datetime):
        return value.astimezone(UTC).isoformat()
    return str(value)


class TableResources:
    """Compatibility boundary; business state remains owned by table operations."""

    def __init__(self, app: Any) -> None:
        self.app = app

    async def authenticate(self, identity: str, secret: str) -> Principal | None:
        try:
            payload = await self.app.core.CredentialStore.authenticate(
                {"email": identity, "password": secret}
            )
        except ValueError:
            return None
        except TigrblHTTPException as exc:
            if "invalid credentials" in str(exc).casefold():
                return None
            raise
        return Principal(
            user_id=payload["principal_id"],
            identity=payload["email"],
            is_admin=bool(payload["is_admin"]),
            must_change_password=bool(payload.get("must_change_password")),
            permissions=dict(payload.get("permissions") or {}),
            visibility="all" if payload["is_admin"] else "user",
            scopes=frozenset(payload.get("scopes") or {"user"}),
        )

    async def bootstrap_admin(
        self,
        email: str,
        password: str,
        *,
        must_change_password: bool = False,
    ) -> Resource:
        return await self.create_resource(
            "users",
            {
                "email": email,
                "password": password,
                "name": "Administrator",
                "nickname": "admin",
                "is_admin": True,
                "must_change_password": must_change_password,
                "roles": ["admin"],
                "permissions": {},
                "visibility": "all",
            },
        )

    async def _tls_status(self, rows):
        from portwyrm.tls_policy import default_policy, report

        if any(row.get("certificate_id") for row in rows):
            default = await default_policy(self)
            for row in rows:
                if row.get("certificate_id"):
                    row["effective_tls_key_exchange"] = report(
                        row.get("tls_key_exchange", {"policy": "inherit"}),
                        default,
                        row.get("advanced_config") or "",
                    )
        return rows

    async def _validate_tls(self, collection, candidate):
        from tigrbl import HTTPException

        from portwyrm.errors import DomainValidationError
        from portwyrm.tls_policy import validate_change

        try:
            await validate_change(self, collection, candidate)
        except DomainValidationError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    async def list_resources(self, collection: str) -> list[Resource]:
        if collection in _HOST_KIND:
            rows = await self.app.core.RoutingHostStore.list({"kind": _HOST_KIND[collection]})
            return await self._tls_status(rows) if collection == "proxy_hosts" else rows
        if collection in {"access_lists", "certificates"}:
            return await getattr(self.app.core, self._table_name(collection)).list({})
        else:
            rows = await getattr(self.app.core, self._table_name(collection)).list({})
        projected = [self._project(collection, row) for row in rows]
        if collection == "users":
            for item in projected:
                await self._attach_authorization(item)
        return projected

    async def get_resource(self, collection: str, resource_id: int | str) -> Resource | None:
        try:
            if collection in _HOST_KIND:
                row = await self.app.core.RoutingHostStore.read({"id": int(resource_id)})
                if row.get("kind") != _HOST_KIND[collection]:
                    return None
                clean = self._clean_aggregate(collection, row)
                if collection == "proxy_hosts":
                    await self._tls_status([clean])
                return clean
            elif collection in {"access_lists", "certificates"}:
                row = await getattr(self.app.core, self._table_name(collection)).read(
                    {"id": int(resource_id)}
                )
                return self._clean_aggregate(collection, row)
            else:
                row = await getattr(self.app.core, self._table_name(collection)).read(
                    {"id": int(resource_id)}
                )
        except (LookupError, ValueError):
            return None
        except TigrblHTTPException as exc:
            if getattr(exc, "status_code", None) == 404 or "not found" in str(exc).casefold():
                return None
            raise
        projected = self._project(collection, row)
        if collection == "users":
            await self._attach_authorization(projected)
        return projected

    async def check_routing_import(self, collection: str, payload: Resource) -> Resource:
        return await self.app.core.RoutingHostStore.check_import(
            {**payload, "kind": _HOST_KIND[collection]}
        )

    async def create_routing_import(self, collection: str, payload: Resource) -> Resource:
        return await self.app.core.RoutingHostStore.create_with_id(
            {**payload, "kind": _HOST_KIND[collection]}
        )

    async def create_resource(
        self, collection: str, payload: Resource, *, actor: Any | None = None
    ) -> Resource:
        candidate = dict(payload)
        await self._validate_tls(collection, candidate)
        context = {"principal": actor}
        if collection in _HOST_KIND:
            candidate["kind"] = _HOST_KIND[collection]
            row = await self.app.core.RoutingHostStore.create(candidate, ctx=context)
        elif collection in {"access_lists", "certificates"}:
            table = getattr(self.app.core, self._table_name(collection))
            row = await table.create(candidate, ctx=context)
        elif collection == "users":
            row = await self.app.core.PrincipalStore.register(
                {
                    "email": candidate["email"],
                    "password": candidate.pop("password"),
                    "display_name": candidate.get("name", candidate.get("display_name", "")),
                    "nickname": candidate.get("nickname", ""),
                    "is_admin": bool(candidate.get("is_admin")),
                    "must_change_password": bool(candidate.get("must_change_password")),
                    "roles": candidate.get("roles") or [],
                    "permissions": candidate.get("permissions") or {},
                    "metadata_json": {"compat": candidate},
                },
                ctx=context,
            )
            row = {**row, "metadata_json": {"compat": candidate}}
        elif collection == "streams":
            values = self._values(collection, candidate)
            await self.app.core.StreamRouteStore.validate(values)
            row = await self.app.core.StreamRouteStore.create(values, ctx=context)
        else:
            row = await getattr(self.app.core, self._table_name(collection)).create(
                self._values(collection, candidate), ctx=context
            )
        result = self._project(collection, row)
        if collection in {*_HOST_KIND, "access_lists", "certificates"}:
            result = await self.get_resource(collection, row["id"]) or result
        elif collection == "users":
            await self._attach_authorization(result)
        return result

    async def update_resource(
        self,
        collection: str,
        resource_id: int | str,
        payload: Resource,
        *,
        actor: Any | None = None,
    ) -> Resource | None:
        current = await self.get_resource(collection, resource_id)
        if current is None:
            return None
        candidate = {**current, **payload}
        await self._validate_tls(collection, candidate)
        context = {"principal": actor}
        if collection in _HOST_KIND:
            candidate.update({"id": int(resource_id), "kind": _HOST_KIND[collection]})
            row = await self.app.core.RoutingHostStore.update(candidate, ctx=context)
        elif collection in {"access_lists", "certificates"}:
            table = getattr(self.app.core, self._table_name(collection))
            row = await table.update({"id": int(resource_id), **candidate}, ctx=context)
        elif collection == "users":
            values = self._values(collection, candidate)
            row = await self.app.core.PrincipalStore.update_identity(
                {
                    "principal_id": int(resource_id),
                    **values,
                    "roles": candidate.get("roles") or [],
                    "permissions": candidate.get("permissions") or {},
                },
                ctx=context,
            )
        elif collection == "streams":
            values = self._values(collection, candidate)
            await self.app.core.StreamRouteStore.validate({"id": int(resource_id), **values})
            row = await self.app.core.StreamRouteStore.update(
                {"id": int(resource_id), **values}, ctx=context
            )
        else:
            row = await getattr(self.app.core, self._table_name(collection)).update(
                {"id": int(resource_id), **self._values(collection, candidate)}, ctx=context
            )
        result = self._project(collection, row)
        if collection in {*_HOST_KIND, "access_lists", "certificates"}:
            result = await self.get_resource(collection, resource_id) or result
        elif collection == "users":
            await self._attach_authorization(result)
        return result

    async def replace_resource(
        self,
        collection: str,
        resource_id: int | str,
        payload: Resource,
        *,
        actor: Any | None = None,
    ) -> Resource | None:
        existing = await self.get_resource(collection, resource_id)
        if existing is None:
            return None
        candidate = {**payload, "id": int(resource_id)}
        if collection == "proxy_hosts" and "tls_key_exchange" in existing:
            candidate.setdefault("tls_key_exchange", existing["tls_key_exchange"])
        await self._validate_tls(collection, candidate)
        context = {"principal": actor}
        if collection in _HOST_KIND:
            candidate["kind"] = _HOST_KIND[collection]
            row = await self.app.core.RoutingHostStore.replace(candidate, ctx=context)
        elif collection in {"access_lists", "certificates"}:
            row = await getattr(self.app.core, self._table_name(collection)).replace(
                candidate, ctx=context
            )
        elif collection == "users":
            values = self._values(collection, candidate)
            row = await self.app.core.PrincipalStore.replace(
                {"id": int(resource_id), **values}, ctx=context
            )
        else:
            values = self._values(collection, candidate)
            row = await getattr(self.app.core, self._table_name(collection)).replace(
                {"id": int(resource_id), **values}, ctx=context
            )
        result = self._project(collection, row)
        if collection in {*_HOST_KIND, "access_lists", "certificates"}:
            result = await self.get_resource(collection, resource_id) or result
        elif collection == "users":
            await self._attach_authorization(result)
        return result

    async def set_enabled(
        self,
        collection: str,
        resource_id: int | str,
        *,
        enabled: bool,
        actor: Any | None = None,
    ) -> Resource | None:
        if collection in _HOST_KIND:
            table = self.app.core.RoutingHostStore
        elif collection == "streams":
            table = self.app.core.StreamRouteStore
        else:
            raise ValueError(f"collection {collection!r} does not support enable/disable")
        operation = table.enable if enabled else table.disable
        try:
            if collection == "streams":
                # Stream routes do not have an aggregate PRE_HANDLER like
                # routing hosts do. Pass the lifecycle value explicitly so
                # the compatibility toggle cannot silently persist the
                # column's default value.
                row = await table.update(
                    {"id": int(resource_id), "enabled": bool(enabled)},
                    ctx={"principal": actor},
                )
            else:
                row = await operation(
                    {"id": int(resource_id)},
                    ctx={"principal": actor},
                )
        except (LookupError, ValueError):
            return None
        if collection in {*_HOST_KIND, "streams"}:
            return await self.get_resource(collection, resource_id)
        return self._project(collection, row)

    async def change_password(
        self, principal_id: int | str, old_password: str, new_password: str
    ) -> dict[str, Any]:
        return await self.app.core.CredentialStore.change_password(
            {
                "principal_id": int(principal_id),
                "old_password": old_password,
                "new_password": new_password,
            }
        )

    async def set_password(self, principal_id: int | str, new_password: str) -> dict[str, Any]:
        return await self.app.core.CredentialStore.set_password(
            {"principal_id": int(principal_id), "new_password": new_password}
        )

    async def _attach_authorization(self, resource: Resource) -> None:
        authorization = await self.app.core.PrincipalStore.authorization(
            {"principal_id": int(resource["id"])}
        )
        resource["roles"] = authorization["roles"]
        resource["permissions"] = authorization["permissions"]

    async def delete_resource(
        self, collection: str, resource_id: int | str, *, actor: Any | None = None
    ) -> bool:
        current = await self.get_resource(collection, resource_id)
        if current is None:
            return False
        context = {"principal": actor}
        if collection in _HOST_KIND:
            await self.app.core.RoutingHostStore.delete({"id": int(resource_id)}, ctx=context)
        elif collection in {"access_lists", "certificates"}:
            table = getattr(self.app.core, self._table_name(collection))
            await table.delete({"id": int(resource_id)}, ctx=context)
        else:
            await getattr(self.app.core, self._table_name(collection)).delete(
                {"id": int(resource_id)}, ctx=context
            )
        return True

    async def list_audit(self, since: str | None = None) -> list[Resource]:
        rows = await self.app.core.AuditEventStore.list({})
        principals = {int(row["id"]): row for row in await self.app.core.PrincipalStore.list({})}
        projected = []
        for row in rows:
            snapshot = dict(row.get("actor_snapshot") or {})
            actor = _audit_actor(row.get("actor_principal_id"), principals)
            if snapshot:
                actor = {
                    "actor_id": snapshot.get("principal_id"),
                    "actor_kind": "user" if snapshot.get("principal_id") else "system",
                    "actor_name": snapshot.get("actor_name")
                    or snapshot.get("display_name")
                    or snapshot.get("email"),
                    "actor_email": snapshot.get("email"),
                }
            projected.append(
                {
                    "id": row["id"],
                    "created_on": _iso(row.get("created_at")),
                    "action": row["action"],
                    "object_type": row["object_type"],
                    "object_id": row["object_id"],
                    "resource_label": _audit_resource_label(row),
                    "summary": f"{row['action']} {_audit_resource_label(row)}",
                    "user_id": row.get("actor_principal_id"),
                    "target_principal_id": row.get("target_principal_id"),
                    "outcome": row.get("outcome") or "success",
                    **actor,
                    "executor_name": (row.get("details") or {})
                    .get("attribution", {})
                    .get("executor_name"),
                    "meta": row.get("details") or {},
                }
            )
        return [item for item in projected if since is None or item["created_on"] >= since]

    @staticmethod
    def _table_name(collection: str) -> str:
        try:
            return _TABLE[collection]
        except KeyError as exc:
            raise ValueError(f"unknown compatibility collection {collection!r}") from exc

    @staticmethod
    def _clean_aggregate(collection: str, row: Resource) -> Resource:
        ignored = {"metadata_json", "created_at", "updated_at"}
        if collection in _HOST_KIND:
            ignored |= {
                "force_ssl",
                "websocket_enabled",
                "cache_enabled",
                "http2_enabled",
                "redirect_target",
                "redirect_scheme",
                "redirect_code",
            }
        return {key: value for key, value in row.items() if key not in ignored}

    @staticmethod
    def _project(collection: str, row: Resource) -> Resource:
        metadata = dict(row.get("metadata_json") or {})
        payload = dict(metadata.get("compat") or {})
        payload.update({"id": row["id"]})
        payload.setdefault("created_on", _iso(row.get("created_at")))
        payload["modified_on"] = _iso(row.get("updated_at", row.get("created_at")))
        if collection in _HOST_KIND:
            payload["kind"] = _HOST_KIND[collection]
            payload["enabled"] = int(row.get("enabled", payload.get("enabled", 1)))
        if collection == "streams":
            payload.update(
                {
                    "incoming_port": row["incoming_port"],
                    "forwarding_host": row["target"],
                    "forwarding_port": row["target_port"],
                    "target_kind": row["target_kind"],
                    "tcp_forwarding": row["protocol"] in {"tcp", "tcp+udp"},
                    "udp_forwarding": row["protocol"] in {"udp", "tcp+udp"},
                    "enabled": bool(row["enabled"]),
                }
            )
        if collection == "users":
            payload.update(
                {
                    "email": row["email"],
                    "name": row.get("display_name", ""),
                    "nickname": row.get("nickname", ""),
                    "is_admin": bool(row.get("is_admin")),
                    "must_change_password": bool(row.get("must_change_password")),
                    "is_disabled": bool(row.get("is_disabled")),
                    "is_deleted": bool(row.get("is_deleted")),
                    "visibility": row.get("visibility", "user"),
                }
            )
        return payload

    @staticmethod
    def _values(collection: str, payload: Resource) -> Resource:
        compat = {
            key: value
            for key, value in payload.items()
            if key not in {"id", "created_at", "updated_at", "created_on", "modified_on"}
        }
        if collection == "access_lists":
            return {
                "name": str(payload.get("name") or ""),
                "satisfy_any": bool(payload.get("satisfy_any")),
                "pass_auth": bool(payload.get("pass_auth")),
                "metadata_json": {"compat": compat},
            }
        if collection == "certificates":
            return {
                "owner_principal_id": payload.get(
                    "owner_principal_id", payload.get("owner_user_id")
                ),
                "nice_name": str(payload.get("nice_name") or "Certificate"),
                "provider": str(payload.get("provider") or "custom"),
                "challenge_type": payload.get("challenge_type"),
                "key_type": str(payload.get("key_type") or "rsa"),
                "material_ref": payload.get("material_ref"),
                "expires_at": payload.get("expires_at"),
                "status": str(payload.get("status") or "pending"),
                "metadata_json": {"compat": compat},
            }
        if collection == "settings":
            if payload.get("key") == "tls_key_exchange":
                from portwyrm.tls_policy import resolve, validate

                policy = validate(payload.get("value"), global_policy=True)
                resolve(policy, policy)
            return {
                "key": str(payload.get("key", payload.get("id", ""))),
                "value": payload.get("value", compat),
                "metadata_json": {"compat": compat},
            }
        if collection == "streams":
            if payload.get("tcp_forwarding") and payload.get("udp_forwarding"):
                protocol = "tcp+udp"
            else:
                protocol = "udp" if payload.get("udp_forwarding") else "tcp"
            return {
                "owner_principal_id": payload.get("owner_principal_id"),
                "protocol": protocol,
                "incoming_port": int(payload.get("incoming_port") or 0),
                "target_kind": str(payload.get("target_kind") or "dns"),
                "target": str(payload.get("forwarding_host") or ""),
                "target_port": int(payload.get("forwarding_port") or 0),
                "certificate_id": int(payload.get("certificate_id") or 0) or None,
                "enabled": bool(payload.get("enabled", True)),
                "metadata_json": {"compat": compat},
            }
        if collection == "users":
            return {
                "email": str(payload["email"]).casefold(),
                "display_name": str(payload.get("name", payload.get("display_name", ""))),
                "nickname": str(payload.get("nickname") or ""),
                "is_admin": bool(payload.get("is_admin")),
                "is_disabled": bool(payload.get("is_disabled")),
                "is_deleted": bool(payload.get("is_deleted")),
                "visibility": str(payload.get("visibility") or "user"),
                "metadata_json": {"compat": compat},
            }
        raise ValueError(f"unknown compatibility collection {collection!r}")


def _audit_actor(actor_id: Any, principals: dict[int, Resource]) -> Resource:
    if actor_id is None:
        return {
            "actor_id": None,
            "actor_kind": "system",
            "actor_name": "System",
            "actor_email": None,
        }
    principal = principals.get(int(actor_id), {})
    return {
        "actor_id": int(actor_id),
        "actor_kind": "user",
        "actor_name": principal.get("nickname")
        or principal.get("display_name")
        or principal.get("email")
        or f"Principal {actor_id}",
        "actor_email": principal.get("email"),
    }


def _audit_resource_label(row: Resource) -> str:
    details = dict(row.get("details") or {})
    deleted = details.get("deleted_resource")
    source = deleted if isinstance(deleted, dict) else details
    domains = source.get("domain_names") if isinstance(source, dict) else None
    if isinstance(domains, list) and domains:
        return ", ".join(str(domain) for domain in domains)
    return f"{row['object_type']} #{row['object_id']}"


__all__ = ["TableResources"]
