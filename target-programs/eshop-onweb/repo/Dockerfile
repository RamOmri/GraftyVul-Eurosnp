FROM mcr.microsoft.com/dotnet/sdk:8.0

WORKDIR /app

# Full source tree is COPYed into the runtime image (not just the published
# output) so source-relative assets resolve at runtime, same layout as the
# other service images. Tradeoff: bigger image, simpler debugging.
COPY . .

RUN dotnet restore eShopOnWeb.sln

RUN dotnet publish src/Web/Web.csproj \
        -c Release \
        -o /app/web \
        --no-restore \
        /p:UseAppHost=false \
 && dotnet publish src/PublicApi/PublicApi.csproj \
        -c Release \
        -o /app/publicapi \
        --no-restore \
        /p:UseAppHost=false

ENV ASPNETCORE_ENVIRONMENT=Docker
ENV DOTNET_USE_POLLING_FILE_WATCHER=true

EXPOSE 5106 5200

# curl needed by docker-compose healthcheck
RUN apt-get update && apt-get install -y --no-install-recommends curl && rm -rf /var/lib/apt/lists/*

WORKDIR /app/web
CMD ["dotnet", "/app/web/Web.dll"]
