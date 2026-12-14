# Shared base image for every CodeGuardian Python service (not run on its own).
# Each service image (deploy/docker/<service>.Dockerfile) builds FROM this and sets its own command.
FROM python:3.12-slim AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --uid 10001 --shell /usr/sbin/nologin cg
WORKDIR /app
COPY requirements/app.txt requirements/app.txt
RUN pip install -r requirements/app.txt
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-deps .
COPY policies ./policies
COPY rules ./rules
COPY knowledge ./knowledge
COPY samples ./samples
ENV DATA_DIR=/data WORKSPACE_ROOT=/data/workspaces PR_POLICY_FILE=/app/policies/pr-policy.yaml \
    SEVERITY_MAP_FILE=/app/policies/severity-map.yaml RULES_DIR=/app/rules KNOWLEDGE_DIR=/app/knowledge
RUN mkdir -p /data/workspaces /demo-repos && chown -R cg:cg /data /demo-repos
USER 10001
ENTRYPOINT ["codeguardian"]
CMD ["--help"]
