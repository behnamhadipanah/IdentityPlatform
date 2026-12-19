# syntax=docker/dockerfile:1
FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src
COPY global.json Directory.Build.props Directory.Packages.props .editorconfig IdentityPlatform.slnx ./
COPY src/ src/
RUN dotnet restore src/Host/IdentityPlatform.Api/IdentityPlatform.Api.csproj
RUN dotnet publish src/Host/IdentityPlatform.Api/IdentityPlatform.Api.csproj -c Release -o /app --no-restore

FROM mcr.microsoft.com/dotnet/aspnet:10.0 AS runtime
WORKDIR /app
ENV ASPNETCORE_URLS=http://+:8080 \
    DOTNET_RUNNING_IN_CONTAINER=true \
    DataProtection__KeysPath=/var/lib/identityplatform/dataprotection
RUN mkdir -p /var/lib/identityplatform/dataprotection && chown -R app:app /var/lib/identityplatform
COPY --from=build /app .
USER app
EXPOSE 8080
ENTRYPOINT ["dotnet", "IdentityPlatform.Api.dll"]
