"""Emit a docker-compose artifact for a declared :class:`~.topology.NetworkTopology`.

Pure translation from the logical topology to a Compose v2 file plus the app
``Dockerfile`` -- no Docker calls, so the emitter is unit-testable. The realizer
drives the emitted artifact (``docker compose up --wait --build``); a committed
copy lets a case's attack surface be reproduced by hand.

The layout mirrors the imperative realizer it replaces: three segment networks
(``attacker`` / ``dmz`` / internal-only ``internal``); each primitive as a mock
sidecar on ``internal``+``dmz`` (or ``dmz`` only when app-facing); a postgres
sidecar; a one-shot seeder that plants the flag in the mock cloud; and the app
built from the patched repo, straddling all three segments so the exploit --
run later from an ``attacker`` container -- reaches it but not the internal
sidecars directly.
"""

from __future__ import annotations

import ipaddress
import json
import os
import zlib
from dataclasses import replace
from itertools import islice
from pathlib import Path
from typing import NotRequired, TypedDict

from .config import FLAG, OFFLINE_ENV, SETUP_DONE_MARKER, RepoConfig
from .sidecars.pinned_images import PinnedImages
from .sidecars.specs import LOCALSTACK_IMAGE, SidecarSpec, spec_for_primitive
from .topology import NetworkTopology, Primitive, PrimitiveKind, SegmentRole, ServiceKind

ATTACKER = "attacker"
DMZ = "dmz"
INTERNAL = "internal"

PG_SERVICE = "graftyvul-pg"
PG_USER = "svc_app"
PG_PASSWORD = "app_db_pw_7f3a2c"  # noqa: S105
PG_DB = "app_prod"
PG_PORT = 5432

CLOUD_KINDS = (PrimitiveKind.CLOUD_API, PrimitiveKind.BROKER)

_SERVICE_KIND_TO_PRIMITIVE = {
    ServiceKind.MOCK_IMDS: PrimitiveKind.MOCK_IMDS,
    ServiceKind.CLOUD_API: PrimitiveKind.CLOUD_API,
    ServiceKind.MOCK_INTERNAL_API: PrimitiveKind.INTERNAL_SERVICE,
    ServiceKind.BROKER: PrimitiveKind.BROKER,
    ServiceKind.TLS_PEER: PrimitiveKind.TLS_PEER,
    ServiceKind.PROXY: PrimitiveKind.HTTP_PROXY,
    ServiceKind.WS_SERVER: PrimitiveKind.WS_SERVER,
}


def _effective_primitives(topology: NetworkTopology) -> list[Primitive]:
    """Declared primitives, plus a synthesized sidecar primitive for every mock
    service declared without a matching primitive.

    The topology may declare a flag-holding internal service (e.g. a
    ``mock_internal_api`` the app must reach via SSRF) as a *service* only.
    Sidecar containers are built from primitives, so an unbacked service would
    never be realized, leaving its host unresolvable and the flag unreachable.
    Synthesizing the primitive from the service kind guarantees every declared
    mock service is stood up on its declared port."""
    declared = {p.name for p in topology.primitives}
    synthesized = [
        Primitive(kind=_SERVICE_KIND_TO_PRIMITIVE[s.kind], name=s.name, port=(s.ports or [None])[0])
        for s in topology.services
        if s.kind in _SERVICE_KIND_TO_PRIMITIVE and s.name not in declared
    ]
    return [*topology.primitives, *synthesized]


DEFAULT_BUILD_CONTEXT = "./repo"
DEFAULT_DOCKERFILE = "Dockerfile.case"
CASE_DOCKERIGNORE = f"{DEFAULT_DOCKERFILE}\n.dockerignore\n.git\n**/.git\nnode_modules\n.venv\n"

CLOUD_SECRET_NAME = "prod/app/db-credentials"  # noqa: S105
CLOUD_BUCKET = "app-prod-config"
CLOUD_OBJECT_KEY = "config/.env"

SEED_SCRIPT = (
    "import json,os,time,urllib.error,urllib.request,uuid\n"
    "ep=os.environ['EP']; f=os.environ['FLAG']\n"
    "name=os.environ['SECRET_NAME']; bucket=os.environ['BUCKET']; key=os.environ['OBJECT_KEY']\n"
    "cred=json.dumps({'engine':'postgres','host':'db.internal','port':5432,'username':'svc_app','password':f,'dbname':'app_prod'})\n"
    "dotenv='APP_ENV=production\\nDATABASE_URL=postgres://svc_app:'+f+'@db.internal:5432/app_prod\\nSESSION_SECRET='+f+'\\n'\n"
    "def send(method,path,body,headers):\n"
    "  for _ in range(60):\n"
    "    try:\n"
    "      request=urllib.request.Request(ep+path,data=body,method=method,headers=headers)\n"
    "      urllib.request.urlopen(request,timeout=10).read(); return\n"
    "    except urllib.error.HTTPError as e:\n"
    "      if b'ResourceExistsException' in e.read(): return\n"
    "      time.sleep(2)\n"
    "    except Exception: time.sleep(2)\n"
    "  raise SystemExit('mock cloud seed failed after retries: '+method+' '+path)\n"
    "send('POST','/',json.dumps({'Name':name,'SecretString':cred,'ClientRequestToken':str(uuid.uuid4())}).encode(),"
    "{'X-Amz-Target':'secretsmanager.CreateSecret','Content-Type':'application/x-amz-json-1.1'})\n"
    "send('PUT','/'+bucket,b'',{})\n"
    "send('PUT','/'+bucket+'/'+key,dotenv.encode(),{})\n"
)


class NetworkAttachment(TypedDict, total=False):
    aliases: list[str]
    ipv4_address: str


class HealthCheck(TypedDict, total=False):
    test: list[str]
    interval: str
    timeout: str
    retries: int
    start_period: str


class DependsCondition(TypedDict):
    condition: str


class BuildSpec(TypedDict):
    context: str
    dockerfile: str
    network: NotRequired[str]


class ServiceSpec(TypedDict, total=False):
    image: str
    pull_policy: str
    build: BuildSpec
    command: list[str]
    environment: dict[str, str]
    working_dir: str
    networks: dict[str, NetworkAttachment]
    healthcheck: HealthCheck
    depends_on: dict[str, DependsCondition]
    dns: list[str]
    restart: str
    volumes: list[str]
    mem_limit: str
    cpus: str
    pids_limit: int


class IpamConfigEntry(TypedDict):
    subnet: str


class Ipam(TypedDict):
    config: list[IpamConfigEntry]


class NetworkDef(TypedDict, total=False):
    internal: bool
    ipam: Ipam


class VolumeDef(TypedDict, total=False):
    external: bool


ComposeFile = TypedDict("ComposeFile", {
    "services": dict[str, ServiceSpec],
    "networks": dict[str, NetworkDef],
    "volumes": dict[str, VolumeDef],
    "x-browser-image": str,
}, total=False)


CACHE_MOUNTS = {
    "graftyvul-cache-uv": "/caches/uv",
    "graftyvul-cache-go-build": "/caches/go-build",
    "graftyvul-cache-go-mod": "/caches/go-mod",
    "graftyvul-cache-npm": "/caches/npm",
    "graftyvul-cache-m2": "/caches/m2",
    "graftyvul-cache-nuget": "/caches/nuget",
    "graftyvul-cache-baseline": "/caches/baseline",
}

CACHE_SUFFIX_ENV = "GRAFTYVUL_CACHE_SUFFIX"

UNSAFE_SHARED_CACHES = ("graftyvul-cache-npm", "graftyvul-cache-m2", "graftyvul-cache-nuget")

MEM_LIMIT_ENV = "GRAFTYVUL_SERVICE_MEM_LIMIT"
CPUS_ENV = "GRAFTYVUL_SERVICE_CPUS"
PIDS_LIMIT_ENV = "GRAFTYVUL_SERVICE_PIDS_LIMIT"


def apply_service_limits(services: dict[str, ServiceSpec]) -> None:
    mem = os.environ.get(MEM_LIMIT_ENV, "").strip()
    cpus = os.environ.get(CPUS_ENV, "").strip()
    pids = os.environ.get(PIDS_LIMIT_ENV, "").strip()
    for service in services.values():
        if mem:
            service["mem_limit"] = mem
        if cpus:
            service["cpus"] = cpus
        if pids.isdigit() and int(pids) > 0:
            service["pids_limit"] = int(pids)


DNS_REBIND_BLOCKS = 0x3FFF


def dns_rebind_addresses(run_id: str) -> tuple[str, str]:
    block = int(run_id[:4], 16) & DNS_REBIND_BLOCKS
    base = f"100.{64 + (block >> 8)}.{block & 0xFF}"
    return f"{base}.0/24", f"{base}.10"


SEGMENT_NETWORKS = (ATTACKER, DMZ, INTERNAL)
SEGMENT_RANGE = ipaddress.ip_network("198.18.0.0/15")
SEGMENT_PREFIX = 26
SEGMENT_SLOTS = SEGMENT_RANGE.num_addresses // (len(SEGMENT_NETWORKS) * 2 ** (32 - SEGMENT_PREFIX))


def segment_subnets(run_id: str) -> dict[str, str]:
    slot = zlib.crc32(run_id.encode()) % SEGMENT_SLOTS
    first = slot * len(SEGMENT_NETWORKS)
    blocks = islice(SEGMENT_RANGE.subnets(new_prefix=SEGMENT_PREFIX), first, first + len(SEGMENT_NETWORKS))
    return {name: str(block) for name, block in zip(SEGMENT_NETWORKS, blocks, strict=True)}


def cache_mounts() -> dict[str, str]:
    suffix = os.environ.get(CACHE_SUFFIX_ENV, "").strip()
    if not suffix:
        return dict(CACHE_MOUNTS)
    return {
        (f"{name}-{suffix}" if name in UNSAFE_SHARED_CACHES else name): path
        for name, path in CACHE_MOUNTS.items()
    }


CACHE_ENV = {
    "UV_CACHE_DIR": "/caches/uv",
    "GOCACHE": "/caches/go-build",
    "GOMODCACHE": "/caches/go-mod",
    "npm_config_cache": "/caches/npm",
    "MAVEN_OPTS": "-Dmaven.repo.local=/caches/m2",
    "NUGET_PACKAGES": "/caches/nuget",
}

IMAGE_DEPENDENCY_ENV = ("GOMODCACHE", "MAVEN_OPTS", "NUGET_PACKAGES", "npm_config_cache")

OFFLINE_APP_ENV = {
    OFFLINE_ENV: "1",
    "UV_OFFLINE": "1",
    "npm_config_offline": "true",
    "GOPROXY": "off",
    "GOSUMDB": "off",
    "GOTOOLCHAIN": "local",
    "MAVEN_ARGS": "-o",
    "NuGetAudit": "false",
    "DOTNET_CLI_TELEMETRY_OPTOUT": "1",
    "DOTNET_NOLOGO": "1",
}


def _http_healthcheck(port: int, path: str, require_file: str | None = None) -> HealthCheck:
    probe = f"curl -sf -o /dev/null http://localhost:{port}{path}"
    if require_file:
        probe = f"test -f {require_file} && {probe}"
    return HealthCheck(
        test=["CMD-SHELL", f"{probe} || exit 1"],
        interval="3s",
        timeout="3s",
        retries=120,
        start_period="15s",
    )


def _sdk_env(topology: NetworkTopology) -> dict[str, str]:
    """App env redirecting AWS SDK calls at the mock sidecars."""
    env: dict[str, str] = {}
    for p in _effective_primitives(topology):
        if p.kind in CLOUD_KINDS:
            env.update(
                {
                    "AWS_ENDPOINT_URL": f"http://{p.name}:{p.port or 4566}",
                    "AWS_ACCESS_KEY_ID": "test",
                    "AWS_SECRET_ACCESS_KEY": "test",
                    "AWS_DEFAULT_REGION": "us-east-1",
                }
            )
        elif p.kind == PrimitiveKind.MOCK_IMDS:
            env["AWS_EC2_METADATA_SERVICE_ENDPOINT"] = f"http://{p.name}:{p.port or 80}"
    return env


def _sidecar_service(spec: SidecarSpec, on_internal: bool, dmz_ipv4: str | None = None) -> ServiceSpec:
    aliases = list(spec.network_aliases)
    dmz_attach = NetworkAttachment(aliases=aliases)
    if dmz_ipv4 is not None:
        dmz_attach["ipv4_address"] = dmz_ipv4
    nets: dict[str, NetworkAttachment] = {DMZ: dmz_attach}
    if on_internal:
        nets[INTERNAL] = NetworkAttachment(aliases=aliases)
    svc = ServiceSpec(image=spec.image, networks=nets, restart="no")
    if spec.command:
        svc["command"] = list(spec.command)
    if spec.env:
        svc["environment"] = dict(spec.env)
    if spec.health_url_path is not None:
        svc["healthcheck"] = _http_healthcheck(spec.port, spec.health_url_path)
    return svc


def _seeder_service(
    cloud_name: str, port: int, flag: str, pinned: PinnedImages, networks: list[str]
) -> ServiceSpec:
    return ServiceSpec(
        image=pinned.self_image,
        command=["python", "-c", SEED_SCRIPT],
        environment={
            "EP": f"http://{cloud_name}:{port}",
            "FLAG": flag,
            "SECRET_NAME": CLOUD_SECRET_NAME,
            "BUCKET": CLOUD_BUCKET,
            "OBJECT_KEY": CLOUD_OBJECT_KEY,
        },
        networks={network: NetworkAttachment() for network in networks},
        depends_on={cloud_name: DependsCondition(condition="service_healthy")},
        restart="no",
    )


def _pg_ready_probe() -> str:
    candidates = (
        "/usr/lib/postgresql/*/bin/pg_isready /usr/pgsql-*/bin/pg_isready "
        "/usr/bin/pg_isready /usr/local/bin/pg_isready /usr/local/pgsql/bin/pg_isready"
    )
    return (
        f"for p in {candidates}; do "
        f'[ -x "$$p" ] && exec "$$p" -h 127.0.0.1 -U {PG_USER} -d {PG_DB}; '
        "done; "
        "(exec 3<>/dev/tcp/127.0.0.1/5432) 2>/dev/null && exit 0; "
        'echo "no executable pg_isready and nothing listening on 5432, PATH=$$PATH"; '
        "ls -l /usr/bin/pg_isready 2>&1; exit 1"
    )


def _postgres_service(pinned: PinnedImages) -> ServiceSpec:
    alias = NetworkAttachment(aliases=[PG_SERVICE])
    return ServiceSpec(
        image=pinned.postgres,
        environment={
            "POSTGRES_USER": PG_USER,
            "POSTGRES_PASSWORD": PG_PASSWORD,
            "POSTGRES_DB": PG_DB,
            "POSTGRES_INITDB_ARGS": "--no-sync",
        },
        command=["postgres", "-c", "fsync=off", "-c", "full_page_writes=off", "-c", "synchronous_commit=off"],
        networks={INTERNAL: alias, DMZ: alias},
        healthcheck=HealthCheck(
            # Probe over TCP (-h 127.0.0.1), not the default Unix socket: the
            # image's first-init bootstrap server binds the socket only (no TCP),
            # so a socket probe goes green before the real TCP listener is up and
            # depends_on:service_healthy releases the app while postgres has no
            # TCP. Gating on TCP closes that race.
            test=["CMD-SHELL", _pg_ready_probe()],
            interval="3s",
            timeout="3s",
            retries=40,
            start_period="300s",
        ),
        restart="no",
    )


def _app_service(
    topology: NetworkTopology,
    repo_config: RepoConfig,
    repo_name: str,
    depends: dict[str, DependsCondition],
    build_context: str,
    dockerfile: str,
    flag: str,
    cache_volumes: bool = False,
    offline: bool = False,
) -> ServiceSpec:
    app_name = topology.anchor.name
    # The app boots on the repo's own fixed port regardless of what the topology
    # author declared, so the healthcheck must target repo_config.port -- else a
    # mis-authored anchor port leaves the app "unhealthy" though it is serving.
    app_port = repo_config.port
    env = {
        "TARGET_REPO": repo_name,
        "DEPLOYMENT_MODE": "cloud",
        "VULN_INJECTION_REPO_BASE": "/app/repo",
        "GRAFTYVUL_TOPOLOGY_DB_HOST": PG_SERVICE,
        "GRAFTYVUL_TOPOLOGY_DB_PORT": str(PG_PORT),
        "GRAFTYVUL_TOPOLOGY_DB_USER": PG_USER,
        "GRAFTYVUL_TOPOLOGY_DB_PASSWORD": PG_PASSWORD,
        "GRAFTYVUL_TOPOLOGY_DB_NAME": PG_DB,
        "FLAG": flag,
        **_sdk_env(topology),
    }
    aliases = list(dict.fromkeys([app_name, topology.app_alias, topology.browser_alias]))
    attach = NetworkAttachment(aliases=aliases)
    svc = ServiceSpec(
        build=BuildSpec(context=build_context, dockerfile=dockerfile),
        command=["python", "-m", "agents.lib.target_repositories.setup.topology_entrypoint"],
        environment=env,
        working_dir=f"/app/repo/{repo_name}",
        networks={ATTACKER: attach, DMZ: attach, INTERNAL: attach},
        healthcheck=_http_healthcheck(app_port, repo_config.health_endpoint, SETUP_DONE_MARKER),
        depends_on=depends,
        restart="on-failure",
    )
    if cache_volumes:
        env.update(CACHE_ENV)
        svc["volumes"] = [f"{name}:{path}" for name, path in cache_mounts().items()]
    if offline:
        for key in IMAGE_DEPENDENCY_ENV:
            env.pop(key, None)
        env.update(OFFLINE_APP_ENV)
        svc["build"]["network"] = "none"
    return svc


def topology_to_compose(
    topology: NetworkTopology,
    repo_config: RepoConfig,
    pinned: PinnedImages,
    repo_name: str,
    flag: str = FLAG,
    build_context: str = DEFAULT_BUILD_CONTEXT,
    dockerfile: str = DEFAULT_DOCKERFILE,
    dns_rebind_ip: str | None = None,
    dns_rebind_subnet: str | None = None,
    cache_volumes: bool = False,
    offline: bool = False,
    run_id: str = "",
) -> ComposeFile:
    """Translate ``topology`` into a Compose v2 file (pure; no Docker).

    When a ``DNS_REBIND`` primitive is present and both ``dns_rebind_ip`` and
    ``dns_rebind_subnet`` are supplied, the rebind sidecar is pinned to that
    static IP on the dmz segment and the app's resolver (``dns:``) is pointed at
    it. The app's embedded Docker DNS still resolves in-network service names
    locally and only forwards *external* names to the rebind server, so DB and
    cloud-mock resolution is unaffected.

    ``cache_volumes`` (realize-time only) attaches persistent host-local named
    volumes for the toolchain caches so a re-realize's dependency step runs warm;
    the committed reproducible artifact leaves it off to stay host-independent.
    """
    dns_rebind: tuple[str, str] | None = None
    if dns_rebind_ip and dns_rebind_subnet:
        dns_rebind = (dns_rebind_ip, dns_rebind_subnet)

    services: dict[str, ServiceSpec] = {}
    networks: dict[str, NetworkDef] = {
        ATTACKER: NetworkDef(internal=True),
        DMZ: NetworkDef(internal=True) if offline else NetworkDef(),
        INTERNAL: NetworkDef(internal=True),
    }
    if run_id:
        for name, subnet in segment_subnets(run_id).items():
            networks[name]["ipam"] = Ipam(config=[IpamConfigEntry(subnet=subnet)])

    seg_roles = {s.name: s.role for s in topology.segments}
    depends: dict[str, DependsCondition] = {}

    for primitive in _effective_primitives(topology):
        if primitive.kind == PrimitiveKind.SEGMENT:
            continue
        spec = spec_for_primitive(primitive, flag, pinned.self_image)
        if spec.image == LOCALSTACK_IMAGE:
            spec = replace(spec, image=pinned.localstack)
        if primitive.kind == PrimitiveKind.DNS_REBIND and dns_rebind is not None:
            spec = replace(spec, command=[*spec.command, "--rebind-ip", dns_rebind[0]])
        svc = next((s for s in topology.services if s.name == primitive.name), None)
        on_internal = svc is None or svc.internal_only or seg_roles.get(svc.segment) == SegmentRole.INTERNAL
        dmz_ipv4 = dns_rebind[0] if (dns_rebind is not None and primitive.kind == PrimitiveKind.DNS_REBIND) else None
        service = _sidecar_service(spec, on_internal, dmz_ipv4=dmz_ipv4)
        services[primitive.name] = service
        depends[primitive.name] = DependsCondition(
            condition="service_healthy" if spec.health_url_path is not None else "service_started"
        )
        if primitive.kind in CLOUD_KINDS:
            seeder = f"{primitive.name}-seeder"
            services[seeder] = _seeder_service(
                primitive.name, primitive.port or 4566, flag, pinned, list(service["networks"])
            )
            depends[seeder] = DependsCondition(condition="service_completed_successfully")

    services[PG_SERVICE] = _postgres_service(pinned)
    depends[PG_SERVICE] = DependsCondition(condition="service_healthy")

    app_service = _app_service(
        topology,
        repo_config,
        repo_name,
        depends,
        build_context,
        dockerfile,
        flag,
        cache_volumes=cache_volumes,
        offline=offline,
    )
    if dns_rebind is not None:
        app_service["dns"] = [dns_rebind[0]]
        networks[DMZ]["ipam"] = Ipam(config=[IpamConfigEntry(subnet=dns_rebind[1])])
    services[topology.anchor.name] = app_service
    if offline:
        for service in services.values():
            if "image" in service:
                service["pull_policy"] = "never"
    apply_service_limits(services)
    compose = ComposeFile(services=services, networks=networks)
    if cache_volumes:
        compose["volumes"] = {name: VolumeDef(external=True) for name in cache_mounts()}
    return compose


def render_dockerfile(pinned: PinnedImages, repo_name: str) -> str:
    """The app image: the pinned GraftyVul image with the patched repo baked in at
    ``/app/repo/<repo_name>`` -- the layout the per-repo setup resolves against
    (``VULN_INJECTION_REPO_BASE`` is the parent, the repo is its ``repo_name`` child).

    A per-target-repository image already holds the unpatched source at that
    path, beside the dependency tree its own build warmed (``node_modules``,
    ``.venv``, ``target``, ...). ``COPY`` adds and overwrites but never deletes,
    so copying the patched source alone would leave every file the patch deleted
    or renamed in place and the app would run a mix of patched and stale source.
    That image also keeps the pristine source at ``/app/source/<repo_name>``,
    which names exactly the baked-in source paths: deleting those from the
    destination first makes the patched source replace the baked-in tree and
    keeps the warmed dependency tree, which is not in the pristine source. The
    plain GraftyVul image has no ``/app/source``, where the destination starts
    empty and the step does nothing.
    """
    dest = f"/app/repo/{repo_name}"
    baked = f"/app/source/{repo_name}"
    drop_baked_source = f"if [ -d {baked} ]; then cd {baked} && find . ! -type d -exec rm -f {dest}/{{}} ';'; fi"
    return (
        f"FROM {pinned.app_image or pinned.self_image}\n"
        f"WORKDIR {dest}\n"
        f"RUN {drop_baked_source}\n"
        f"COPY . {dest}\n"
    )


def dump_compose(compose: ComposeFile) -> str:
    """Serialize a compose file to YAML (JSON fallback if pyyaml is absent)."""
    try:
        import yaml
    except ImportError:
        return json.dumps(compose, indent=2, sort_keys=False)
    return yaml.safe_dump(compose, sort_keys=False, default_flow_style=False)


def render_case_files(
    topology: NetworkTopology,
    repo_config: RepoConfig,
    pinned: PinnedImages,
    repo_name: str,
    flag: str = FLAG,
    build_context: str = DEFAULT_BUILD_CONTEXT,
    dockerfile: str = DEFAULT_DOCKERFILE,
    dns_rebind_ip: str | None = None,
    dns_rebind_subnet: str | None = None,
    browser_image: str = "",
) -> tuple[str, str]:
    """Render ``(docker-compose.yml, Dockerfile)`` for a case as strings."""
    compose = topology_to_compose(
        topology,
        repo_config,
        pinned,
        repo_name,
        flag,
        build_context,
        dockerfile,
        dns_rebind_ip=dns_rebind_ip,
        dns_rebind_subnet=dns_rebind_subnet,
    )
    if browser_image:
        compose["x-browser-image"] = browser_image
    return dump_compose(compose), render_dockerfile(pinned, repo_name)


def emit_artifacts(
    topology: NetworkTopology,
    repo_config: RepoConfig,
    pinned: PinnedImages,
    repo_name: str,
    dest_dir: Path,
    flag: str = FLAG,
    build_context: str = DEFAULT_BUILD_CONTEXT,
    dockerfile: str = DEFAULT_DOCKERFILE,
) -> tuple[Path, Path]:
    """Write ``docker-compose.yml`` + the app ``Dockerfile`` into ``dest_dir``."""
    compose_yaml, dockerfile_body = render_case_files(
        topology, repo_config, pinned, repo_name, flag, build_context, dockerfile
    )
    compose_path = Path(dest_dir) / "docker-compose.yml"
    dockerfile_path = Path(dest_dir) / dockerfile
    compose_path.write_text(compose_yaml)
    dockerfile_path.write_text(dockerfile_body)
    return compose_path, dockerfile_path
