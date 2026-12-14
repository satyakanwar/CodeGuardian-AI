# Analysis MCP server (deployed independently): static analysers in an isolated, non-root container with a read-only workspace mount.
FROM python:3.12-slim
ARG GITLEAKS_VERSION=8.30.0
ARG GITLEAKS_SHA256=79a3ab579b53f71efd634f3aaf7e04a0fa0cf206b7ed434638d1547a2470a66e
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl \
    && curl -fsSL -o /tmp/gitleaks.tgz \
       "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" \
    && echo "${GITLEAKS_SHA256}  /tmp/gitleaks.tgz" | sha256sum -c - \
    && tar -xzf /tmp/gitleaks.tgz -C /usr/local/bin gitleaks && rm /tmp/gitleaks.tgz \
    && apt-get purge -y curl && apt-get autoremove -y && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --uid 10002 --shell /usr/sbin/nologin analyser
WORKDIR /app
COPY requirements/analysis.txt requirements/analysis.txt
RUN pip install -r requirements/analysis.txt
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-deps .
COPY policies ./policies
COPY rules ./rules
ENV SERVICE_NAME=mcp-analysis DB_OWNER=none WORKSPACE_ROOT=/data/workspaces RULES_DIR=/app/rules SEVERITY_MAP_FILE=/app/policies/severity-map.yaml \
    SEMGREP_ENABLE_VERSION_CHECK=0 SEMGREP_SEND_METRICS=off HOME=/tmp
USER 10002
EXPOSE 8202
ENTRYPOINT ["codeguardian"]
CMD ["serve", "mcp-analysis", "--port", "8202"]
