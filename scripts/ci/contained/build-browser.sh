#!/bin/bash
set -euo pipefail
# This is a hosted qualification harness, never a local operator command.
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted ]]
[[ "${GITHUB_SHA:-}" =~ ^[0-9a-f]{40}$ && "$(git rev-parse HEAD)" == "$GITHUB_SHA" ]]
test "$(git rev-parse HEAD)" = "$GITHUB_SHA"
mkdir "$RUNNER_TEMP/qc-browser-context"
git archive HEAD | tar -xf - -C "$RUNNER_TEMP/qc-browser-context"
# Keep original data/secrets exclusions, adding only test and frontend source.
grep -vxF -e 'tests/' -e 'frontend/' "$RUNNER_TEMP/qc-browser-context/.dockerignore" > "$RUNNER_TEMP/qc-browser-context/scripts/ci/native_qualification_browser.Dockerfile.dockerignore"
docker build --file "$RUNNER_TEMP/qc-browser-context/scripts/ci/native_qualification_browser.Dockerfile"             --tag "qc-native-browser:$GITHUB_SHA" "$RUNNER_TEMP/qc-browser-context"
docker image inspect "qc-native-browser:$GITHUB_SHA" --format 'EXACT_BROWSER_RUNTIME_IMAGE={{.Id}}'
