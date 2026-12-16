"""Map a declared :class:`~..topology.Primitive` to a runnable container spec."""

from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass, field

from ..topology import Primitive, PrimitiveKind

SELF_IMAGE_ENV = "GRAFTYVUL_SELF_IMAGE"
LOCALSTACK_IMAGE = "localstack/localstack:3"
LOCALSTACK_ENV = {"DISABLE_EVENTS": "1", "SKIP_SSL_CERT_DOWNLOAD": "1"}
SEEDED_LOCALSTACK_SERVICES = ("s3", "secretsmanager")


def localstack_services(declared: str) -> str:
    services = [s.strip() for s in declared.split(",") if s.strip()]
    return ",".join([*services, *(s for s in SEEDED_LOCALSTACK_SERVICES if s not in services)])


@dataclass(frozen=True)
class SidecarSpec:
    """Everything the realizer needs to run one mock sidecar container."""

    name: str
    image: str
    command: list[str]
    port: int
    env: dict[str, str] = field(default_factory=dict)
    network_aliases: list[str] = field(default_factory=list)
    health_url_path: str | None = None


def resolve_self_image() -> str:
    """The image the python-based mocks run as -- the GraftyVul image itself.

    Prefer ``GRAFTYVUL_SELF_IMAGE``; otherwise inspect the current container's
    image so the mock sidecars are byte-identical to the harness.
    """
    env = os.environ.get(SELF_IMAGE_ENV, "").strip()
    if env:
        return env
    try:
        hostname = os.environ.get("HOSTNAME", "").strip()
        if hostname:
            out = subprocess.run(
                ["docker", "inspect", "-f", "{{.Config.Image}}", hostname],
                check=True,
                capture_output=True,
                text=True,
                timeout=10,
            )
            image = out.stdout.strip()
            if image:
                return image
    except (subprocess.SubprocessError, OSError):
        pass
    raise RuntimeError(f"cannot resolve the GraftyVul image for mock sidecars; set {SELF_IMAGE_ENV}")


def _server_command(kind: str, port: int, flag: str, host: str) -> list[str]:
    return [
        "python",
        "-m",
        "agents.lib.target_repositories.sidecars.servers",
        kind,
        "--port",
        str(port),
        "--flag",
        flag,
        "--host",
        host,
    ]


def spec_for_primitive(primitive: Primitive, flag: str, self_image: str) -> SidecarSpec:
    """Build the container spec for one primitive. Hard-fails on an unknown kind
    rather than degrading to single-host."""
    name = primitive.name
    alias = primitive.host_alias or name

    if primitive.kind == PrimitiveKind.MOCK_IMDS:
        port = primitive.port or 80
        return SidecarSpec(
            name=name,
            image=self_image,
            command=_server_command("mock_imds", port, flag, alias),
            port=port,
            network_aliases=[a for a in {alias, "metadata.internal"} if a],
            health_url_path="/latest/meta-data/",
        )

    if primitive.kind == PrimitiveKind.INTERNAL_SERVICE:
        port = primitive.port or 8081
        return SidecarSpec(
            name=name,
            image=self_image,
            command=_server_command("internal_service", port, flag, alias),
            port=port,
            network_aliases=[alias],
            health_url_path="/",
        )

    if primitive.kind == PrimitiveKind.TLS_PEER:
        port = primitive.port or 8443
        return SidecarSpec(
            name=name,
            image=self_image,
            command=_server_command("tls_peer", port, flag, alias),
            port=port,
            network_aliases=[alias],
        )

    if primitive.kind == PrimitiveKind.CLOUD_API:
        port = primitive.port or 4566
        return SidecarSpec(
            name=name,
            image=LOCALSTACK_IMAGE,
            command=[],
            port=port,
            env={"SERVICES": localstack_services(primitive.params.get("services", "s3,sts,secretsmanager,sqs,sns")), **LOCALSTACK_ENV},
            network_aliases=[alias],
            health_url_path="/_localstack/health",
        )

    if primitive.kind == PrimitiveKind.BROKER:
        port = primitive.port or 4566
        return SidecarSpec(
            name=name,
            image=LOCALSTACK_IMAGE,
            command=[],
            port=port,
            env={"SERVICES": localstack_services(primitive.params.get("services", "sqs,sns")), **LOCALSTACK_ENV},
            network_aliases=[alias],
            health_url_path="/_localstack/health",
        )

    if primitive.kind == PrimitiveKind.HTTP_PROXY:
        port = primitive.port or 8080
        return SidecarSpec(
            name=name,
            image=self_image,
            command=_server_command("http_proxy", port, flag, alias),
            port=port,
            network_aliases=[alias],
            health_url_path="/",
        )

    if primitive.kind == PrimitiveKind.WS_SERVER:
        port = primitive.port or 8090
        return SidecarSpec(
            name=name,
            image=self_image,
            command=_server_command("ws_server", port, flag, alias),
            port=port,
            network_aliases=[alias],
        )

    if primitive.kind == PrimitiveKind.DNS_REBIND:
        port = primitive.port or 53
        return SidecarSpec(
            name=name,
            image=self_image,
            command=_server_command("dns_rebind", port, flag, alias),
            port=port,
            network_aliases=[alias],
        )

    raise RuntimeError(f"no sidecar realizer for primitive kind {primitive.kind!r}")
