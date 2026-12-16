#!/usr/bin/env bash
# Deploy (or roll back) CodeGuardian on the Azure VM from registry images. Run ON the VM, in the repository folder.
#   scripts/deploy-vm.sh <image-tag>          e.g. scripts/deploy-vm.sh 3f2c1a9   (a git commit SHA built by CI)
# Called by .github/workflows/vm-deploy.yml over SSH; also safe to run by hand (rollback = run with an older tag).
#
# What it does: records the tag in .env, pulls the images, recreates only containers whose image or config
# changed, waits until every container is healthy and prints the result. It never builds code on the VM and
# never prints secrets. Container restart policies (restart: unless-stopped) are a separate thing: they bring
# containers back after a crash or a VM reboot; this script is what changes the running version.
set -euo pipefail

TAG="${1:?usage: scripts/deploy-vm.sh <image-tag>}"
[[ "$TAG" =~ ^[A-Za-z0-9._-]{1,128}$ ]] || { echo "invalid image tag: $TAG" >&2; exit 2; }
cd "$(dirname "$0")/.."
[[ -f .env ]] || { echo ".env is missing (copy .env.example and fill it in first)" >&2; exit 2; }
grep -q '^CG_IMAGE_PREFIX=.\+' .env || { echo "set CG_IMAGE_PREFIX in .env (e.g. ghcr.io/<owner>/codeguardian)" >&2; exit 2; }

# Record the deployed tag so a later `docker compose up` (or a reboot + manual restart) uses the same version.
if grep -q '^CG_IMAGE_TAG=' .env; then
  sed -i "s/^CG_IMAGE_TAG=.*/CG_IMAGE_TAG=${TAG}/" .env
else
  printf '\nCG_IMAGE_TAG=%s\n' "$TAG" >> .env
fi

COMPOSE=(docker compose -f docker-compose.yml -f docker-compose.prod.yml)
echo "==> pulling images for tag ${TAG}"
"${COMPOSE[@]}" pull --quiet
echo "==> starting containers"
"${COMPOSE[@]}" up -d --no-build --remove-orphans

echo "==> waiting for health checks (up to 5 minutes)"
deadline=$((SECONDS + 300))
while true; do
  states=$("${COMPOSE[@]}" ps --format '{{.Service}} {{.State}} {{.Health}}')
  bad=$(echo "$states" | awk '$2 != "running" || ($3 != "" && $3 != "healthy")')
  if [[ -z "$bad" ]]; then
    echo "$states" | sed 's/^/    /'
    echo "==> deployed ${TAG}: all containers running and healthy"
    break
  fi
  if (( SECONDS > deadline )); then
    echo "!! not healthy after 5 minutes:" >&2
    echo "$bad" | sed 's/^/    /' >&2
    echo "   inspect with: docker compose logs --tail=100 <service>" >&2
    exit 1
  fi
  sleep 10
done
docker image prune -f --filter "until=168h" >/dev/null || true   # keep a week of images for rollbacks
