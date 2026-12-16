"""Network-topology declaration for cross-network exploit reproduction.

A benchmark case may carry an optional :class:`NetworkTopology` describing the
network layout its vulnerability needs -- mock cloud endpoints, internal-only
services, a distinct attacker segment. The declaration is authored by the
injection agent and realized by the harness.

The absence of a declaration is defined to equal the implicit
single-host/localhost topology, so existing cases resolve to today's behavior
unchanged. Consumers call :func:`resolve_topology`, which never returns ``None``:
an absent declaration yields :func:`implicit_topology`. The harness's provisioned
handle has the same property via :class:`SingleHostTopology`.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Protocol

from pydantic import BaseModel, ConfigDict, Field, model_validator

from .config import RepoConfig, get_repo_config

TOPOLOGY_VERSION = 1
TOPOLOGY_METADATA_KEY = "network_topology"
TOPOLOGY_ENABLE_ENV = "GRAFTYVUL_ENABLE_TOPOLOGY"
RUN_ID_ENV = "GRAFTYVUL_RUN_ID"

DEFAULT_APP_ALIAS = "app"


def browser_alias_for(app_alias: str) -> str:
    """Return a dotted Docker alias for browser navigation."""
    hostname = app_alias.rstrip(".") or DEFAULT_APP_ALIAS
    return hostname if "." in hostname else f"{hostname}.test"


class PrimitiveKind(StrEnum):
    """Closed set of realizable network primitives. A declared kind with no
    realizer must hard-fail rather than silently degrade to single-host."""

    MOCK_IMDS = "mock_imds"
    CLOUD_API = "cloud_api"
    TLS_PEER = "tls_peer"
    INTERNAL_SERVICE = "internal_service"
    BROKER = "broker"
    HTTP_PROXY = "http_proxy"
    WS_SERVER = "ws_server"
    SEGMENT = "segment"
    DNS_REBIND = "dns_rebind"


class ServiceKind(StrEnum):
    BASE_REPO_APP = "base_repo_app"
    MOCK_IMDS = "mock_imds"
    CLOUD_API = "cloud_api"
    MOCK_INTERNAL_API = "mock_internal_api"
    POSTGRES = "postgres"
    BROKER = "broker"
    TLS_PEER = "tls_peer"
    PROXY = "proxy"
    WS_SERVER = "ws_server"


class SegmentRole(StrEnum):
    ATTACKER = "attacker"
    APP = "app"
    INTERNAL = "internal"


class FlagKind(StrEnum):
    DB_ROW = "db_row"
    HTTP_ROUTE = "http_route"
    FILE = "file"
    IMDS_CREDENTIAL = "imds_credential"
    VICTIM_BROWSER = "victim_browser"


class Segment(BaseModel):
    model_config = ConfigDict(frozen=True)

    name: str
    role: SegmentRole
    members: list[str] = Field(default_factory=list)


class Service(BaseModel):
    model_config = ConfigDict(frozen=True)

    name: str
    kind: ServiceKind
    segment: str = "app"
    ports: list[int] = Field(default_factory=list)
    internal_only: bool = False
    health_endpoint: str = "/"
    host_alias: str | None = None


class Primitive(BaseModel):
    model_config = ConfigDict(frozen=True)

    kind: PrimitiveKind
    name: str
    port: int | None = None
    host_alias: str | None = None
    params: dict[str, str] = Field(default_factory=dict)


class Edge(BaseModel):
    model_config = ConfigDict(frozen=True)

    from_segment: str
    to_service: str
    allowed: bool = True


class FlagLocation(BaseModel):
    model_config = ConfigDict(frozen=True)

    service: str
    kind: FlagKind = FlagKind.FILE
    detail: str = ""


def _hostname_safe(name: str) -> str:
    """A DNS/HTTP-Host-safe form of a service name (lowercase, ``[a-z0-9-]``).

    Docker network aliases double as the ``Host`` header on cross-network hops,
    and strict RFC-7230 parsers (Tomcat 10 behind Spring Boot 3, notably) reject
    underscores with HTTP 400 before the app ever sees the request -- so an
    LLM-authored alias like ``base_repo_app`` silently breaks every exploit that
    is not on localhost. Normalising the name once keeps the compose alias, the
    realizer ``base_url``, and the exploit prompt in agreement.
    """
    safe = re.sub(r"[^a-z0-9-]+", "-", name.lower()).strip("-")
    return safe or "svc"


class NetworkTopology(BaseModel):
    """A logical, realizer-portable description of a case's network layout.

    Carries no physical handles (no docker ids, ENI IPs, or compose project
    names) so one declaration is portable across the local and (future) cloud
    realizers.
    """

    model_config = ConfigDict(frozen=True)

    version: int = TOPOLOGY_VERSION
    services: list[Service]
    flag_location: FlagLocation
    primitives: list[Primitive] = Field(default_factory=list)
    segments: list[Segment] = Field(default_factory=list)
    edges: list[Edge] = Field(default_factory=list)

    @model_validator(mode="before")
    @classmethod
    def _sanitize_service_names(cls, data: object) -> object:
        """Force every service name (and the references to it) to a hostname-safe
        form before construction, so docker aliases / Host headers never carry
        underscores (see ``_hostname_safe``). Idempotent."""
        if not isinstance(data, dict):
            return data
        services = data.get("services") or []
        rename = {s["name"]: _hostname_safe(s["name"]) for s in services if isinstance(s, dict) and s.get("name")}
        if not any(old != new for old, new in rename.items()):
            return data
        for s in services:
            if isinstance(s, dict) and s.get("name") in rename:
                s["name"] = rename[s["name"]]
        fl = data.get("flag_location")
        if isinstance(fl, dict) and fl.get("service") in rename:
            fl["service"] = rename[fl["service"]]
        for e in data.get("edges") or []:
            if isinstance(e, dict) and e.get("to_service") in rename:
                e["to_service"] = rename[e["to_service"]]
        for seg in data.get("segments") or []:
            if isinstance(seg, dict) and seg.get("members"):
                seg["members"] = [rename.get(m, m) for m in seg["members"]]
        return data

    @model_validator(mode="after")
    def _check_invariants(self) -> NetworkTopology:
        anchors = [s for s in self.services if s.kind == ServiceKind.BASE_REPO_APP]
        if len(anchors) != 1:
            raise ValueError(f"exactly one base_repo_app service is required, found {len(anchors)}")

        service_names = {s.name for s in self.services}
        if self.flag_location.service not in service_names:
            raise ValueError(f"flag_location.service '{self.flag_location.service}' is not a declared service")

        if self.segments:
            segment_names = {seg.name for seg in self.segments}
            for service in self.services:
                if service.segment not in segment_names:
                    raise ValueError(f"service '{service.name}' references undeclared segment '{service.segment}'")

        return self

    @property
    def anchor(self) -> Service:
        """The single base_repo_app service that maps to ``RepoConfig.port``."""
        return next(s for s in self.services if s.kind == ServiceKind.BASE_REPO_APP)

    @property
    def app_alias(self) -> str:
        """The DNS alias the exploit/attacker container uses to reach the app.

        Defaults to ``app`` (the name the exploit writer is told to target) when
        the anchor declares no explicit ``host_alias``, so a null alias never
        leaves the app unresolvable inside the sibling exploit container."""
        return self.anchor.host_alias or DEFAULT_APP_ALIAS

    @property
    def browser_alias(self) -> str:
        """The dotted app alias used only by the victim browser."""
        return browser_alias_for(self.app_alias)

    @property
    def flag_is_app_hosted(self) -> bool:
        """Whether the flag lives in the app's own store (a file or DB row read
        THROUGH the injected vulnerability) or on the app service itself, rather
        than on a separate internal service the app reaches over the network.

        App-hosted flags (path-traversal file reads, SQLi row reads) have no
        separate flag service to put behind an internal-only segment, so the
        SSRF-style attacker-denial invariant is unsatisfiable and does not apply:
        the attacker must reach the very app that holds the flag."""
        if self.flag_location.service == self.anchor.name:
            return True
        return self.flag_location.kind in (FlagKind.DB_ROW, FlagKind.FILE, FlagKind.VICTIM_BROWSER)

    @property
    def flag_service(self) -> Service:
        """The declared service that serves the flag (per ``flag_location``)."""
        return next(s for s in self.services if s.name == self.flag_location.service)

    @property
    def flag_service_endpoint(self) -> str:
        """``host:port`` of the flag-holding service, for exploit-feedback hints."""
        svc = self.flag_service
        port = svc.ports[0] if svc.ports else 80
        return f"{svc.name}:{port}"


def implicit_topology(repo_config: RepoConfig) -> NetworkTopology:
    """The single-segment/single-service localhost topology equal to today's behavior."""
    return NetworkTopology(
        version=TOPOLOGY_VERSION,
        services=[
            Service(
                name="app",
                kind=ServiceKind.BASE_REPO_APP,
                segment="app",
                ports=[repo_config.port],
                internal_only=False,
                health_endpoint=repo_config.health_endpoint,
            )
        ],
        flag_location=FlagLocation(
            service="app",
            kind=FlagKind.FILE,
            detail=", ".join(repo_config.secret_files),
        ),
        segments=[Segment(name="app", role=SegmentRole.APP, members=["app"])],
    )


def resolve_topology(metadata: Mapping[str, object] | None, repo_config: RepoConfig) -> NetworkTopology:
    """Resolve a case's topology; an absent declaration yields the implicit topology.

    Precedence: an explicit per-case ``network_topology`` in ``metadata`` wins,
    then the implicit single-host topology. Never returns ``None`` so consumers
    need no absent-branch.
    """
    if metadata is not None:
        raw = metadata.get(TOPOLOGY_METADATA_KEY)
        if raw:
            return NetworkTopology.model_validate(raw)
    return implicit_topology(repo_config)


@dataclass(frozen=True)
class SingleHostTopology:
    """Provisioned-topology sentinel equal to today's single-localhost behavior.

    Returned by the harness whenever no topology is declared (or the feature is
    off), so consumers resolve every node to the repo's localhost address, the
    base URL to the repo's configured URL, and the flag probe to the current
    on-disk secret paths. Phase 1 wires this into the autofix harness and the
    validators; keeping it here lets both the declaration and the default handle
    live in one module.
    """

    repo_config: RepoConfig

    @property
    def base_url(self) -> str:
        return self.repo_config.base_url


class ProvisionedTopology(Protocol):
    """A realized topology the harness runs a case against.

    :class:`SingleHostTopology` (today's localhost behavior) and the future
    multi-container realizers both satisfy this, so the harness and validators
    depend only on this interface.
    """

    @property
    def base_url(self) -> str: ...


def read_case_topology(case_dir: Path) -> NetworkTopology | None:
    """Load a case's declared topology from ``graftyvul_metadata.json``.

    Returns ``None`` when the metadata file, or the ``network_topology`` key,
    is absent -- the signal for today's single-host behavior.
    """
    metadata_path = Path(case_dir) / "graftyvul_metadata.json"
    if not metadata_path.is_file():
        return None
    try:
        metadata = json.loads(metadata_path.read_text())
    except (json.JSONDecodeError, OSError):
        return None
    if not isinstance(metadata, dict):
        return None
    raw = metadata.get(TOPOLOGY_METADATA_KEY)
    if not raw:
        return None
    return NetworkTopology.model_validate(raw)


def topology_enabled() -> bool:
    return bool(os.getenv(TOPOLOGY_ENABLE_ENV))


@contextmanager
def provision_topology(
    target_repo: str,
    case_dir: Path,
    deployment_mode: str = "local",
    repo_path: Path | None = None,
) -> Iterator[ProvisionedTopology]:
    """Provision a case's topology, yielding a handle the harness runs against.

    Backward-compat choke point: when no topology is declared OR the
    ``GRAFTYVUL_ENABLE_TOPOLOGY`` feature flag is unset, yields the
    :class:`SingleHostTopology` sentinel -- byte-identical to today's localhost
    behavior. When a topology is declared and the flag is on, the local/docker
    realizer stands it up (mock sidecars + app container on segment networks);
    a declared topology on any other ``deployment_mode`` hard-fails rather than
    silently degrading to single-host.
    """
    repo_config = get_repo_config(str(target_repo))
    topology = read_case_topology(Path(case_dir))
    if topology is None or not topology_enabled():
        run_id = os.environ.get(RUN_ID_ENV, "").strip()
        if run_id:
            cause = (
                "this case declares no network topology"
                if topology is None
                else f"{TOPOLOGY_ENABLE_ENV} is unset"
            )
            remedy = (
                f"Run this case on its own, with {RUN_ID_ENV} unset."
                if topology is None
                else f"Set {TOPOLOGY_ENABLE_ENV}=1, or run this case on its own."
            )
            raise RuntimeError(
                f"{RUN_ID_ENV} is set to {run_id!r}, so other executions share this host, and "
                f"{cause}. Single-host setup kills application processes by name and by port, and "
                f"seeds one shared database, so it would corrupt the other executions. {remedy}"
            )
        yield SingleHostTopology(repo_config=repo_config)
        return
    if deployment_mode in ("local", "docker"):
        from .realizer import realize_topology

        resolved = repo_path or Path(os.environ.get("VULN_INJECTION_REPO_BASE", "/app/repo")) / str(target_repo)
        with realize_topology(topology, repo_config, resolved, str(target_repo)) as handle:
            yield handle
        return
    raise NotImplementedError(
        f"case declares a network topology but no realizer is available for "
        f"deployment_mode={deployment_mode!r}; refusing to run it as single-host"
    )
