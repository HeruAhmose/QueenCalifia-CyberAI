#!/bin/bash
set -euo pipefail
# This is a hosted qualification harness, never a local operator command.
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted ]]
[[ "${GITHUB_SHA:-}" =~ ^[0-9a-f]{40}$ && "$(git rev-parse HEAD)" == "$GITHUB_SHA" ]]
test "$(git rev-parse HEAD)" = "$GITHUB_SHA"
mkdir "$RUNNER_TEMP/qc-full-context"
git archive HEAD | tar -xf - -C "$RUNNER_TEMP/qc-full-context"
grep -vxF -e 'tests/' -e 'smoketest/' -e 'loadtest/' -e 'docs/' -e '.github' -e '.githooks' -e 'frontend/' -e 'CONTRIBUTING.md' -e 'SECURITY.md' -e 'SECURITY_HARDENING.md' "$RUNNER_TEMP/qc-full-context/.dockerignore" > "$RUNNER_TEMP/qc-full-context/scripts/ci/native_qualification_backend.Dockerfile.dockerignore"
docker build --file "$RUNNER_TEMP/qc-full-context/scripts/ci/native_qualification_backend.Dockerfile"             --tag "qc-native-backend:$GITHUB_SHA" "$RUNNER_TEMP/qc-full-context"
