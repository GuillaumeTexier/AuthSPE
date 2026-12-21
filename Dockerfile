# AuthSPE: .NET 10 API that also serves the static frontend (HTML + Vue + Tailwind).
# Build context: repository root (the API project publishes ../../../frontend into wwwroot).

# --- 1. Tailwind CSS (the only Node step; no JS bundler) ---
FROM node:22-alpine AS css
WORKDIR /frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build:css

# --- 2. Restore, test and publish the API ---
FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src
COPY backend/AuthSPE.slnx backend/
COPY backend/src/AuthSPE.Api/AuthSPE.Api.csproj backend/src/AuthSPE.Api/
COPY backend/tests/AuthSPE.Api.Tests/AuthSPE.Api.Tests.csproj backend/tests/AuthSPE.Api.Tests/
RUN dotnet restore backend/AuthSPE.slnx

COPY backend/ backend/
COPY frontend/ frontend/
COPY --from=css /frontend/css/tailwind.css frontend/css/tailwind.css

RUN dotnet test backend/AuthSPE.slnx --no-restore \
 && dotnet publish backend/src/AuthSPE.Api/AuthSPE.Api.csproj -c Release --no-restore -o /app/publish

# --- 3. Runtime ---
FROM mcr.microsoft.com/dotnet/aspnet:10.0 AS runtime
WORKDIR /app
COPY --from=build /app/publish .

ENV ASPNETCORE_ENVIRONMENT=Production \
    ASPNETCORE_HTTP_PORTS=8080
EXPOSE 8080

# Non-root user provided by the .NET images.
USER $APP_UID
ENTRYPOINT ["dotnet", "AuthSPE.Api.dll"]
