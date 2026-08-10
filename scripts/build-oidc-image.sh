#!/usr/bin/env bash
# Build the OIDC-modified Plane AIO image from THIS fork's source and tag it
# for our registry.
#
# WHY THIS EXISTS: Plane's stock AIO Dockerfile
# (deployments/aio/community/Dockerfile) assembles its final image from
# per-service images pulled from Docker Hub (makeplane/plane-backend etc.),
# not from source. Building that Dockerfile against this checkout would
# silently produce an image WITHOUT our OIDC changes. See OIDC.md ("AIO
# build path") for the full explanation.
#
# This script instead:
#   1. Builds the six per-service images from this fork's source, using the
#      same Dockerfiles + build contexts as docker-compose.yml.
#   2. Prepares the AIO dist/ files (plane.env, Caddyfile) the same way
#      deployments/aio/community/build.sh does.
#   3. Builds deployments/aio/community/Dockerfile.oidc, which is the stock
#      AIO Dockerfile with the Docker Hub FROM lines swapped for the local
#      images built in step 1.
#
# Run this on the stage VM (192.168.86.58) — our in-cluster registry
# (localhost:32000) is only reachable from there, not from external CI.
#
# Usage:
#   ./scripts/build-oidc-image.sh [--tag oidc-v1.4.1] [--registry localhost:32000/maestro/plane-aio] [--push]
#
# Env overrides: TAG, REGISTRY_IMAGE, PLANE_VERSION (upstream tag we're pinned
# to, cosmetic — used only for the plane.env APP_RELEASE_VERSION fields).

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

TAG="${TAG:-oidc-v1.4.1}"
REGISTRY_IMAGE="${REGISTRY_IMAGE:-localhost:32000/maestro/plane-aio}"
PLANE_VERSION="${PLANE_VERSION:-v1.4.1}"
PUSH=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --tag) TAG="$2"; shift 2 ;;
    --tag=*) TAG="${1#*=}"; shift ;;
    --registry) REGISTRY_IMAGE="$2"; shift 2 ;;
    --registry=*) REGISTRY_IMAGE="${1#*=}"; shift ;;
    --push) PUSH=1; shift ;;
    -h|--help)
      sed -n '2,26p' "$0"
      exit 0
      ;;
    *) echo "Unknown arg: $1" >&2; exit 1 ;;
  esac
done

FINAL_IMAGE="${REGISTRY_IMAGE}:${TAG}"

echo "==> Building OIDC-modified Plane AIO image: ${FINAL_IMAGE}"
echo "    (pinned upstream base: ${PLANE_VERSION})"
echo

echo "--> [1/7] backend/api  (apps/api/Dockerfile.api, context ./apps/api)"
echo "    includes the psycopg-c/libpq build-deps gap check — see OIDC.md"
docker build -f apps/api/Dockerfile.api -t plane-backend-oidc:local ./apps/api

echo "--> [2/7] web          (apps/web/Dockerfile.web, context .)"
docker build -f apps/web/Dockerfile.web -t plane-web-oidc:local .

echo "--> [3/7] admin        (apps/admin/Dockerfile.admin, context .)"
docker build -f apps/admin/Dockerfile.admin -t plane-admin-oidc:local .

echo "--> [4/7] space        (apps/space/Dockerfile.space, context .)"
docker build -f apps/space/Dockerfile.space -t plane-space-oidc:local .

echo "--> [5/7] live         (apps/live/Dockerfile.live, context .)"
docker build -f apps/live/Dockerfile.live -t plane-live-oidc:local .

echo "--> [6/7] proxy        (apps/proxy/Dockerfile.ce, context ./apps/proxy)"
docker build -f apps/proxy/Dockerfile.ce -t plane-proxy-oidc:local ./apps/proxy

echo "--> [7/7] AIO assembly (deployments/aio/community/Dockerfile.oidc)"

AIO_DIR="deployments/aio/community"
DIST_DIR="${AIO_DIR}/dist"
rm -rf "$DIST_DIR"
mkdir -p "$DIST_DIR"

cp "${AIO_DIR}/variables.env" "${DIST_DIR}/plane.env"
cp apps/proxy/Caddyfile.aio.ce "${DIST_DIR}/Caddyfile"

{
  echo ""
  echo "APP_RELEASE_VERSION=${PLANE_VERSION}"
  echo "APP_RELEASE=${PLANE_VERSION}"
  echo "APP_VERSION=${PLANE_VERSION}"
  echo "API_BASE_URL=http://localhost:3004"
} >> "${DIST_DIR}/plane.env"

docker build \
  -f "${AIO_DIR}/Dockerfile.oidc" \
  --build-arg WEB_IMAGE=plane-web-oidc:local \
  --build-arg BACKEND_IMAGE=plane-backend-oidc:local \
  --build-arg SPACE_IMAGE=plane-space-oidc:local \
  --build-arg ADMIN_IMAGE=plane-admin-oidc:local \
  --build-arg LIVE_IMAGE=plane-live-oidc:local \
  --build-arg PROXY_IMAGE=plane-proxy-oidc:local \
  -t "$FINAL_IMAGE" \
  "$AIO_DIR"

echo
echo "==> Built ${FINAL_IMAGE}"

if [[ "$PUSH" -eq 1 ]]; then
  echo "==> Pushing ${FINAL_IMAGE}"
  docker push "$FINAL_IMAGE"
else
  echo "    (not pushed — pass --push, or run: docker push ${FINAL_IMAGE})"
fi

echo
echo "Next: microk8s kubectl rollout restart deployment/plane -n <namespace>"
echo "      (imagePullPolicy: Always, per CLAUDE.md convention)"
