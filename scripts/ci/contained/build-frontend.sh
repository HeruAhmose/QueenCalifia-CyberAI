#!/bin/bash
set -euo pipefail
# This is a hosted qualification harness, never a local operator command.
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted ]]
[[ "${GITHUB_SHA:-}" =~ ^[0-9a-f]{40}$ && "$(git rev-parse HEAD)" == "$GITHUB_SHA" ]]
test "$(git rev-parse HEAD)" = "$GITHUB_SHA"
mkdir "$RUNNER_TEMP/qc-front-context"
git archive HEAD | tar -xf - -C "$RUNNER_TEMP/qc-front-context"
grep -vxF -e 'tests/' -e 'frontend/' "$RUNNER_TEMP/qc-front-context/.dockerignore" > "$RUNNER_TEMP/qc-front-context/scripts/ci/native_qualification_frontend.Dockerfile.dockerignore"
docker build --file "$RUNNER_TEMP/qc-front-context/scripts/ci/native_qualification_frontend.Dockerfile" --tag "qc-native-frontend:$GITHUB_SHA" "$RUNNER_TEMP/qc-front-context"
