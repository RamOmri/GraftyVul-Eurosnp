ARG BASE
FROM python:3.13-slim@sha256:1245b6c39d0b8e49e911c7d07b60cd9ed26016b0e439b6903d5e08730e417553 AS graftyvul-curl
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
RUN set -e; export DEBIAN_FRONTEND=noninteractive; \
    apt-get update; \
    apt-get install -y --no-install-recommends curl; \
    curl --version | grep -q '^curl 7\.88\.1 '; \
    mkdir -p /opt/graftyvul-curl/bin /opt/graftyvul-curl/lib; \
    cp /usr/bin/curl /opt/graftyvul-curl/bin/curl; \
    ldd /usr/bin/curl | awk '$3 ~ /^\// { print $3 }' | grep -Ev '/(libc|libm|libdl|libpthread|librt|libresolv)\.so\.' \
      | xargs -r cp -L -t /opt/graftyvul-curl/lib; \
    printf '#!/bin/sh\nLD_LIBRARY_PATH=/opt/graftyvul-curl/lib exec /opt/graftyvul-curl/bin/curl "$@"\n' > /opt/graftyvul-curl/curl; \
    chmod 0755 /opt/graftyvul-curl/curl

FROM ${BASE}

LABEL org.opencontainers.image.description="Deliberately vulnerable research sample. Run it only in an isolated test environment."
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
RUN --mount=type=cache,id=sample-images-npm,target=/root/.npm \
    set -e; export DEBIAN_FRONTEND=noninteractive; \
    apt-get update; \
    apt-get install -y --no-install-recommends \
      ca-certificates curl gnupg git ripgrep lsof iproute2 procps psmisc postgresql-client build-essential openssl \
      gcc-12 g++-12 binutils-gold dpkg-dev patch bzip2 xz-utils pinentry-curses rpcsvc-proto \
      gnupg-utils gpgv gpg-wks-server e2fsprogs logsave util-linux-extra wtmpdb python3 apt-transport-https media-types \
      docker-compose-plugin=5.8.0-1~debian.13~trixie; \
    if ! command -v node > /dev/null; then \
      curl -fsSL https://deb.nodesource.com/setup_20.x | bash -; \
      apt-get install -y --no-install-recommends nodejs=20.20.2-1nodesource1; \
    fi; \
    npm install -g typescript@5.7.3 apidoc@1.2.0; \
    rm -rf /var/lib/apt/lists/*

RUN --mount=type=bind,from=golang:1.26.5@sha256:3aff6657219a4d9c14e27fb1d8976c49c29fddb70ba835014f477e1c70636647,source=/usr/local/go,target=/mnt/go \
    --mount=type=bind,from=maven:3.9-eclipse-temurin-21@sha256:1bb51c5ed28b95aef2bc7b46bff6940da43747cdaf838ce4afc2081ce9403750,source=/,target=/mnt/maven \
    --mount=type=bind,from=mcr.microsoft.com/dotnet/sdk:9.0.306-bookworm-slim@sha256:81f6d622fe21ed9d31375167f62a3538ff4d6835f9d5e6da9c2defa8a84b7687,source=/usr/share/dotnet,target=/mnt/dotnet-sdk \
    --mount=type=bind,from=mcr.microsoft.com/dotnet/aspnet:8.0@sha256:b0beb9cc1dee1c1b0749796110d4734292071b814207ad0d4f40611f7db04f7b,source=/usr/share/dotnet,target=/mnt/dotnet-aspnet \
    --mount=type=bind,from=ghcr.io/astral-sh/uv:0.10.10@sha256:cbe0a44ba994e327b8fe7ed72beef1aaa7d2c4c795fd406d1dbf328bacb2f1c5,source=/uv,target=/mnt/uv \
    set -e; \
    [ -e /usr/local/go ] || cp -a /mnt/go /usr/local/go; \
    [ -e /usr/share/maven ] || cp -a /mnt/maven/usr/share/maven /usr/share/maven; \
    [ -e /opt/java/openjdk ] || { mkdir -p /opt/java; cp -a /mnt/maven/opt/java/openjdk /opt/java/openjdk; }; \
    [ -e /usr/local/bin/mvn ] || ln -s /usr/share/maven/bin/mvn /usr/local/bin/mvn; \
    if [ ! -e /usr/share/dotnet ]; then \
      cp -a /mnt/dotnet-sdk /usr/share/dotnet; \
      cp -a /mnt/dotnet-aspnet/shared/. /usr/share/dotnet/shared/; \
      cp -a /mnt/dotnet-aspnet/host/fxr/. /usr/share/dotnet/host/fxr/; \
    fi; \
    [ -e /usr/local/bin/dotnet ] || ln -s /usr/share/dotnet/dotnet /usr/local/bin/dotnet; \
    [ -e /usr/local/bin/uv ] || install -m 0755 /mnt/uv /usr/local/bin/uv; \
    /usr/local/bin/uv pip install --python /opt/venv/bin/python --no-cache \
      awscli==1.46.2 colorama==0.4.6 docutils==0.19 jmespath==1.1.0 pyasn1==0.6.5 python-dateutil==2.9.0.post0 \
      rsa==4.7.2 six==1.17.0 urllib3==2.8.0
ENV JAVA_HOME=/opt/java/openjdk \
    MAVEN_HOME=/usr/share/maven \
    DOTNET_SKIP_FIRST_TIME_EXPERIENCE=true \
    DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1 \
    DOTNET_CLI_HOME=/tmp/data \
    PATH="${PATH}:/opt/java/openjdk/bin:/usr/share/maven/bin:/usr/local/go/bin"

COPY --from=graftyvul-curl /opt/graftyvul-curl /opt/graftyvul-curl
RUN set -e; ln -sf /opt/graftyvul-curl/curl /usr/local/bin/curl; \
    [ "$(command -v curl)" = /usr/local/bin/curl ]; \
    curl --version | grep -q '^curl 7\.88\.1 '

COPY --from=harness --chmod=0644 runcase.py harness.py config.py output.py /graftyvul/agents/lib/target_repositories/
COPY --from=harness --chmod=0644 setup/topology_entrypoint.py /graftyvul/agents/lib/target_repositories/setup/topology_entrypoint.py
COPY --from=harness --chmod=0644 setup/__init__.py setup/run_setup.py /graftyvul/agents/lib/target_repositories/setup/
COPY --from=harness --chmod=0644 testing/__init__.py testing/eshop_onweb.py testing/express_ts_sqlite.py \
    testing/fastapi_realworld_example_app.py testing/huginn.py testing/microservices_go.py \
    testing/spring_support_portal.py /graftyvul/agents/lib/target_repositories/testing/
COPY --from=harness --chmod=0644 exploit_validators/common.py /graftyvul/agents/lib/target_repositories/exploit_validators/common.py
RUN set -e; \
    for pair in "apply-sample:apply" "setup-repo:setup" "run-tests:tests" "run-exploit:exploit"; do \
      name="${pair%%:*}"; step="${pair##*:}"; \
      printf '#!/bin/sh\nPATH="/opt/venv/bin:$PATH" exec python -m agents.lib.target_repositories.runcase %s "$@"\n' "$step" \
        > "/usr/local/bin/$name"; \
      chmod 0755 "/usr/local/bin/$name"; \
    done; \
    python -B -c 'import agents.lib.target_repositories.runcase, agents.lib.target_repositories.harness, agents.lib.target_repositories.config, agents.lib.target_repositories.output, agents.lib.target_repositories.testing, agents.lib.target_repositories.setup.topology_entrypoint, agents.lib.target_repositories.setup.run_setup, agents.lib.target_repositories.testing.eshop_onweb, agents.lib.target_repositories.testing.express_ts_sqlite, agents.lib.target_repositories.testing.fastapi_realworld_example_app, agents.lib.target_repositories.testing.huginn, agents.lib.target_repositories.testing.microservices_go, agents.lib.target_repositories.testing.spring_support_portal, agents.lib.target_repositories.exploit_validators.common'
