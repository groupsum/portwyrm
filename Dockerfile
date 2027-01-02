FROM node:22-bookworm-slim AS frontend
WORKDIR /build/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

FROM python:3.12-slim-trixie AS wheel
COPY --from=ghcr.io/astral-sh/uv:0.8.4 /uv /usr/local/bin/uv
WORKDIR /build
COPY pyproject.toml uv.lock README.md LICENSE setup.py ./
COPY src/ src/
COPY --from=frontend /build/src/portwyrm/uix/static/ src/portwyrm/uix/static/
COPY scripts/check_ui_distribution.py scripts/
RUN uv build && python scripts/check_ui_distribution.py dist \
    && uv export --frozen --no-dev --no-emit-project --no-hashes -o dist/runtime.txt

FROM python:3.12-slim-trixie

ARG OCI_REVISION=unknown
ARG OCI_VERSION=dev
ARG OCI_SOURCE=https://github.com/groupsum/portwyrm
ARG OCI_CREATED=unknown

LABEL org.opencontainers.image.title="Portwyrm" \
      org.opencontainers.image.description="Nginx Proxy Manager compatible control and data plane" \
      org.opencontainers.image.source="${OCI_SOURCE}" \
      org.opencontainers.image.revision="${OCI_REVISION}" \
      org.opencontainers.image.version="${OCI_VERSION}" \
      org.opencontainers.image.created="${OCI_CREATED}" \
      org.opencontainers.image.licenses="MIT"

COPY --from=ghcr.io/astral-sh/uv:0.8.4 /uv /usr/local/bin/uv

RUN apt-get update \
    && apt-get install --no-install-recommends -y ca-certificates git nginx libnginx-mod-stream libzstd1 zlib1g \
        libc-bin libc6 libssl3t64 openssl openssl-provider-legacy login.defs passwd \
    && zstd_version="$(dpkg-query -W -f='${Version}' libzstd1)" \
    && dpkg --compare-versions "$zstd_version" ge '1.5.7+dfsg-1+deb13u1' \
    && nginx_version="$(dpkg-query -W -f='${Version}' nginx)" \
    && dpkg --compare-versions "$nginx_version" ge '1.26.3-3+deb13u11' \
    && test "$(dpkg-query -W -f='${Version}' nginx-common)" = "$nginx_version" \
    && test "$(dpkg-query -W -f='${Version}' libnginx-mod-stream)" = "$nginx_version" \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY deploy/ /app/deploy/
# Supply locked runtime requirements explicitly so uv accepts pinned transitive
# prereleases without enabling prereleases globally.
RUN --mount=type=bind,from=wheel,source=/build/dist,target=/dist \
    uv pip install --system --no-cache -r /dist/runtime.txt "pip==26.1.2" "certbot==5.9.0" "certbot-dns-namecheap==1.0.0" "setuptools<81" /dist/*.whl \
    && certbot plugins --authenticators | grep -F dns-namecheap

COPY deploy/nginx.conf /etc/nginx/nginx.conf
RUN mkdir -p /data/acme /data/acme-challenge /data/nginx /data/logs /etc/letsencrypt/live /var/lib/nginx/cache/public

ENV PYTHONUNBUFFERED=1 \
    PORTWYRM_DB_BACKEND=sqlite \
    PORTWYRM_DATA_ROOT=/data \
    PORTWYRM_ADMIN_PORT=81 \
    PORTWYRM_NGINX_RUNTIME=1 \
    PORTWYRM_NGINX_RELOAD=1 \
    PORTWYRM_HOST_PROBES=1 \
    PORTWYRM_NGINX_ROOT=/data/nginx \
    PORTWYRM_CERTIFICATE_ROOT=/etc/letsencrypt/live \
    PORTWYRM_ACME_CONFIG_ROOT=/data/acme \
    PORTWYRM_CERTIFICATE_RENEWAL=1 \
    PORTWYRM_ACME_WEBROOT=/data/acme-challenge \
    PORTWYRM_AUTO_BOOTSTRAP_ADMIN=1 \
    PORTWYRM_BOOTSTRAP_CREDENTIAL_FILE=/data/bootstrap-admin.json \
    PORTWYRM_SECURE_COOKIES=1

VOLUME ["/data", "/etc/letsencrypt"]
EXPOSE 80 81 443
EXPOSE 443/udp
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:81/health/ready', timeout=3)"

ENTRYPOINT ["python", "/app/deploy/entrypoint.py"]
