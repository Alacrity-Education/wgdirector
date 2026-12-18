#!/usr/bin/env bash
# Creates a test release, watches the release workflow, then checks that the image
# is pullable anonymously from GHCR. Usage: scripts/verify-release.sh [version]  (default 0.1.0)
set -euo pipefail

REPO=alacrity-education/wgdirector
VERSION="${1:-0.1.0}"
IMAGE="ghcr.io/${REPO}:${VERSION}"

gh release create "v${VERSION}" --repo "$REPO" --title "v${VERSION}" \
  --notes "Test release ${VERSION}" --target main

# Give GitHub a moment to queue the run triggered by the release.
sleep 10
RUN_ID=$(gh run list --repo "$REPO" --workflow release.yml --event release --limit 1 --json databaseId --jq '.[0].databaseId')
gh run watch "$RUN_ID" --repo "$REPO" --exit-status

# The package may be private after its first push. GitHub has no REST endpoint for package visibility, so this is best effort; otherwise use the org package settings.
gh api -X PATCH "/orgs/alacrity-education/packages/container/wgdirector" -f visibility=public 2>/dev/null \
  || echo "NOTE: could not set package visibility via API; set it public in the org package settings." >&2

docker logout ghcr.io || true
docker pull "$IMAGE"
docker image inspect "$IMAGE" --format 'image size: {{.Size}} bytes'
docker images "$IMAGE"
