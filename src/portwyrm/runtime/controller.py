"""Async table-backed desired-state reconciliation."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
import time
from pathlib import Path
from typing import Any
from uuid import uuid4

from portwyrm.api.compat.resources import TableResources
from portwyrm.domain.attribution import OperationAttribution
from portwyrm.tables.access import RuntimeAccessList
from portwyrm.tables.quic_passthrough import QuicPassthroughRouteStore
from portwyrm.tables.routing import RoutingHostStore, StreamRouteStore

from .basic_auth import CACHE_HOST_ENV
from .nginx import NginxRenderer, PlatformConfig, RenderedConfiguration
from .publisher import build_reconciler
from .reconcile import ReconcileResult

ROUTING_COLLECTIONS = {
    "proxy-hosts",
    "redirection-hosts",
    "dead-hosts",
    "streams",
    "quic-passthrough-hosts",
    "access-lists",
    "certificates",
    "settings",
}


class TableRuntimeController:
    """Render table projections and persist each immutable runtime generation."""

    def __init__(
        self,
        resources: TableResources,
        root: str | Path,
        *,
        validate: bool = True,
        reload: bool = True,
        certificate_root: Path = Path("/etc/letsencrypt/live"),
    ) -> None:
        self.resources = resources
        self.root = Path(root)
        self.current = self.root / "current"
        self.certificate_root = certificate_root
        self._lock = asyncio.Lock()
        self._holder = uuid4().hex
        self._applying_host_ids: set[int] = set()
        self.reconciler = build_reconciler(self.root, validate=validate, reload=reload)

    @property
    def active_generation(self) -> str | None:
        return self.reconciler.store.active_id()

    async def changed(
        self,
        collection: str,
        *,
        attribution: OperationAttribution | None = None,
    ) -> ReconcileResult | None:
        if collection.replace("_", "-") not in ROUTING_COLLECTIONS:
            return None
        return await self.reconcile(attribution=attribution)

    async def reconcile(
        self, *, attribution: OperationAttribution | None = None
    ) -> ReconcileResult:
        rendered = await self.render()
        files = dict(rendered.files)
        self._applying_host_ids = self._host_ids(files)
        try:
            return await self.reconcile_files(files, attribution=attribution)
        finally:
            self._applying_host_ids.clear()

    def is_host_applying(self, host_id: int) -> bool:
        return host_id in self._applying_host_ids

    @staticmethod
    def _host_ids(files: dict[str, str]) -> set[int]:
        return {
            int(match.group(1))
            for path in files
            if (match := re.fullmatch(r"http/(?:proxy|redirection|dead)-(\d+)\.conf", path))
        }

    def host_revision_drifted(self, revision: Any) -> bool:
        active = self.reconciler.store.active_path()
        if active is None:
            return False
        for family in ("proxy", "redirection", "dead"):
            path = active / "http" / f"{family}-{revision.routing_host_id}.conf"
            if path.is_file():
                digest = hashlib.sha256(path.read_bytes()).hexdigest()
                return digest != revision.config_digest
        return True

    async def render(self) -> RenderedConfiguration:
        """Compile the canonical table state without filesystem or Nginx side effects."""
        hosts = await self.resources.app.core.RoutingHostStore.runtime_list({})
        streams = await self.resources.app.core.StreamRouteStore.runtime_list({})
        quic_routes = await self.resources.app.core.QuicPassthroughRouteStore.runtime_list({})
        access_lists = await self.resources.app.core.AccessListStore.runtime_list({})
        runtime_hosts = [RoutingHostStore.RuntimeHost.model_validate(row) for row in hosts["items"]]
        from portwyrm.tls_policy import default_policy, resolve

        if any(host.ssl.certificate_id for host in runtime_hosts):
            default = await default_policy(self.resources)
            for index, host in enumerate(runtime_hosts):
                if not host.ssl.certificate_id:
                    continue
                configured = host.meta.get("extensions", {}).get(
                    "tls_key_exchange", {"policy": "inherit"}
                )
                effective = resolve(configured, default, host.advanced_config)
                ssl = host.ssl.model_copy(update={"exchange": effective})
                runtime_hosts[index] = host.model_copy(update={"ssl": ssl})
        runtime_streams = [
            StreamRouteStore.RuntimeStream.model_validate(row) for row in streams["items"]
        ]
        rendered = NginxRenderer(
            PlatformConfig(basic_auth_cache_host=os.getenv(CACHE_HOST_ENV, "").strip().lower())
        ).render(
            proxy_hosts=[host for host in runtime_hosts if host.kind == "proxy"],
            redirection_hosts=[host for host in runtime_hosts if host.kind == "redirect"],
            dead_hosts=[host for host in runtime_hosts if host.kind == "dead"],
            streams=runtime_streams,
            quic_passthrough_hosts=[
                QuicPassthroughRouteStore.RuntimeRoute.model_validate(row)
                for row in quic_routes["items"]
            ],
            access_lists=[RuntimeAccessList.model_validate(row) for row in access_lists["items"]],
        )
        certificate_ids = {host.ssl.certificate_id for host in runtime_hosts}
        certificate_ids.update(
            stream.certificate_id
            for stream in runtime_streams
            if stream.enabled and stream.tcp_forwarding
        )
        certificate_ids.discard(0)
        if not certificate_ids:
            return rendered
        fingerprints = await asyncio.to_thread(self._certificate_fingerprints, certificate_ids)
        return RenderedConfiguration(
            {**rendered.files, "certificates.json": json.dumps(fingerprints, sort_keys=True) + "\n"}
        )

    def _certificate_fingerprints(self, certificate_ids: set[int]) -> dict[int, str | None]:
        fingerprints: dict[int, str | None] = {}
        for certificate_id in sorted(certificate_ids):
            chain = self.certificate_root / f"npm-{certificate_id}" / "fullchain.pem"
            try:
                with chain.open("rb") as material:
                    fingerprints[certificate_id] = hashlib.file_digest(
                        material, "sha256"
                    ).hexdigest()
            except FileNotFoundError:
                # Nginx validation owns missing or invalid material diagnostics.
                fingerprints[certificate_id] = None
        return fingerprints

    async def stage(self, files: dict[str, str]) -> dict[str, Any]:
        generation = self.reconciler.store.generation_id(files)
        _path, created = await asyncio.to_thread(self.reconciler.store.stage, generation, files)
        return {"generation": generation, "created": created}

    async def reconcile_files(
        self,
        files: dict[str, str],
        *,
        attribution: OperationAttribution | None = None,
    ) -> ReconcileResult:
        attribution = attribution or OperationAttribution.reconciliation()
        operation_ctx = {
            "principal": attribution.principal,
            "audit_attribution": attribution.details(),
        }
        async with self._lock:
            lease = await self.resources.app.core.LeaseStore.acquire(
                {"name": "nginx-reconcile", "holder": self._holder, "ttl_seconds": 120},
                ctx=operation_ctx,
            )
            if not lease["acquired"]:
                raise RuntimeError(f"reconciliation lease is held by {lease['holder']}")
            try:
                try:
                    result = await asyncio.to_thread(self.reconciler.reconcile, files)
                except BaseException as exc:
                    generation = self.reconciler.store.generation_id(files)
                    await self._persist(
                        generation,
                        files,
                        ReconcileResult(
                            generation=generation,
                            previous_generation=self.active_generation,
                            changed=True,
                            applied=False,
                            diagnostic=str(exc),
                        ),
                        attribution=attribution,
                    )
                    raise
                await self._persist(result.generation, files, result, attribution=attribution)
                return result
            finally:
                await self.resources.app.core.LeaseStore.release(
                    {"name": "nginx-reconcile", "holder": self._holder},
                    ctx=operation_ctx,
                )

    async def validate(self, payload: dict[str, Any]) -> dict[str, Any]:
        generation = str(payload.get("generation") or "")
        path = self.reconciler.store.generations / generation
        if not generation or not path.is_dir():
            raise ValueError("staged generation does not exist")
        await asyncio.to_thread(self.reconciler.validator, path)
        return {"generation": generation, "valid": True}

    async def reload(self, payload: dict[str, Any]) -> dict[str, Any]:
        generation = str(payload.get("generation") or self.active_generation or "")
        path = self.reconciler.store.generations / generation
        if not generation or not path.is_dir():
            raise ValueError("generation does not exist")
        await asyncio.to_thread(self.reconciler.reloader, path)
        return {"generation": generation, "reloaded": True}

    async def _persist(
        self,
        generation: str,
        files: dict[str, str],
        result: ReconcileResult,
        *,
        attribution: OperationAttribution,
    ) -> None:
        values = {
            "generation": generation,
            "previous_generation": result.previous_generation,
            "files": files,
            "state": "active" if result.applied else "failed",
            "is_active": False,
            "diagnostic": result.diagnostic,
        }
        operation_ctx = {
            "principal": attribution.principal,
            "audit_attribution": attribution.details(),
        }
        generation_row = await self.resources.app.core.GenerationStore.record(
            values, ctx=operation_ctx
        )
        if result.applied:
            await self.resources.app.core.GenerationStore.activate(
                {"generation": generation}, ctx=operation_ctx
            )
        await self.resources.app.core.ReconcileStore.create(
            {
                "generation_id": generation_row["id"],
                "previous_generation": result.previous_generation,
                "changed": result.changed,
                "applied": result.applied,
                "status": "applied" if result.applied else "failed",
                "diagnostic": result.diagnostic,
            },
            ctx=operation_ctx,
        )
        applied_at = int(time.time()) if result.applied else None
        for path, config_text in files.items():
            match = re.fullmatch(r"http/(?:proxy|redirection|dead)-(\d+)\.conf", path)
            if match is None:
                continue
            await self.resources.app.core.HostConfigRevisionStore.record(
                {
                    "routing_host_id": int(match.group(1)),
                    "generation": generation,
                    "config_text": config_text,
                    "config_digest": hashlib.sha256(config_text.encode()).hexdigest(),
                    "applied": result.applied,
                    "applied_at": applied_at,
                }
            )


__all__ = ["TableRuntimeController"]
