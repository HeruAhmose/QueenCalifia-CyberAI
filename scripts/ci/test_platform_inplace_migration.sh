#!/usr/bin/env bash
# Disposable hosted kind only; never run against an operator's cluster.
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted ]]
[[ "$(kubectl config current-context)" == kind-qc-migration-review ]]
[[ "$(kind get clusters)" == qc-migration-review ]]
[[ "${QC_INSTALL_CLUSTER_ISSUERS:-}" == 0 ]]
root="$RUNNER_TEMP/qc-platform-migration-evidence"
mkdir -m 0700 "$root"
trap '(cd "$root" && find . -maxdepth 1 -type f ! -name SHA256SUMS -printf "%f\\0" | sort -z | xargs -0 -r sha256sum > SHA256SUMS)' EXIT
pins=scripts/bootstrap/versions.env
git rev-parse HEAD > "$root/tested-commit.txt"
cp "$pins" "$root/baseline-versions.env"
# Verify exact reviewed baseline; do not silently test a different upgrade.
grep -Fx 'CERT_MANAGER_CHART_VERSION=v1.21.1' "$pins"
grep -Fx 'ARGOCD_CHART_VERSION=10.4.0' "$pins"
grep -Fx 'ARGOCD_IMAGE_UPDATER_CHART_VERSION=1.2.4' "$pins"
grep -Fx 'INGRESS_NGINX_CHART_VERSION=4.15.1' "$pins"
kubectl version -o json > "$root/kubernetes-version.json"
helm version --short > "$root/helm-version.txt"
bash scripts/bootstrap/bootstrap_cluster.sh
snapshot() {
  local phase="$1"
  helm list -A -o json > "$root/$phase-releases.json"
  kubectl get crd -o json | jq -S '[.items[] | {name:.metadata.name, uid:.metadata.uid, spec:.spec, storedVersions:.status.storedVersions}] | sort_by(.name)' > "$root/$phase-crds.json"
}
for pair in 'jetstack/cert-manager v1.21.1 v1.21.3' 'argo/argo-cd 10.4.0 10.20.12' 'argo/argocd-image-updater 1.2.4 1.5.3'; do
  read -r chart old new <<< "$pair"
  stem="${chart##*/}"
  helm show chart "$chart" --version "$old" > "$root/$stem-before-chart.yaml"
  helm show chart "$chart" --version "$new" > "$root/$stem-after-chart.yaml"
done
# Only synthetic, no ACME, no external registry credentials, no Git writeback.
kubectl create namespace qc-migration-fixture
kubectl apply -f - <<'YAML'
apiVersion: cert-manager.io/v1
kind: Issuer
metadata:
  name: migration-selfsigned
  namespace: qc-migration-fixture
spec:
  selfSigned: {}
---
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: migration-cert
  namespace: qc-migration-fixture
spec:
  secretName: migration-cert
  dnsNames: [migration.invalid]
  issuerRef:
    name: migration-selfsigned
---
apiVersion: argoproj.io/v1alpha1
kind: AppProject
metadata:
  name: migration-fixture
  namespace: argocd
spec:
  sourceRepos: []
  destinations: []
YAML
kubectl -n qc-migration-fixture wait certificate/migration-cert --for=condition=Ready --timeout=180s
fixture_identity() {
  kubectl -n qc-migration-fixture get certificate migration-cert -o jsonpath='{.metadata.uid}'
  printf '\n'
  kubectl -n argocd get appproject migration-fixture -o jsonpath='{.metadata.uid}'
  printf '\n'
}
fixture_identity > "$root/before-fixture-uids.txt"
snapshot before
# Exercise the repository's exact legacy namespace shape without creating an
# ImageUpdater or allowing registry/Git reconciliation. Replace only placeholders
# in the local disposable copy; never modify the canonical manifest.
legacy="$RUNNER_TEMP/qc-legacy-image-updater.yaml"
migrated="$RUNNER_TEMP/qc-migrated-image-updater.yaml"
sed 's/YOUR_ORG/dummy/g' k8s/argocd/image-updater-queen-califia-staging.yaml > "$legacy"
grep -Fx '  namespace: argocd-image-updater' "$legacy"
grep -Fx '  namespace: argocd' "$legacy"
kubectl create --dry-run=server --validate=strict -f "$legacy" -o name > "$root/baseline-image-updater-admission.txt"
# Existing-release migration must not rely on stale CRDs. Prepare a fixture
# with metadata.namespace aligned to Applications and spec.namespace removed.
python3 - "$legacy" "$migrated" <<'PY'
import pathlib, sys
s = pathlib.Path(sys.argv[1]).read_text()
assert s.count("  namespace: argocd-image-updater\\n") == 1
assert s.count("  namespace: argocd\\n") == 1
s = s.replace("  namespace: argocd\\n", "").replace("  namespace: argocd-image-updater\\n", "  namespace: argocd\\n")
pathlib.Path(sys.argv[2]).write_text(s)
PY
# Explicit upgrades of existing releases, not upgrade --install.
helm upgrade cert-manager jetstack/cert-manager -n cert-manager --version v1.21.3 --set crds.enabled=true --wait --timeout 10m
kubectl -n cert-manager rollout status deploy/cert-manager --timeout=10m
kubectl -n qc-migration-fixture wait certificate/migration-cert --for=condition=Ready --timeout=180s
helm upgrade argocd argo/argo-cd -n argocd --version 10.20.12 --wait --timeout 10m
kubectl -n argocd rollout status deploy/argocd-server --timeout=10m
helm upgrade argocd-image-updater argo/argocd-image-updater -n argocd-image-updater --version 1.5.3 --wait --timeout 10m
kubectl -n argocd-image-updater rollout status deployment -l app.kubernetes.io/instance=argocd-image-updater --timeout=10m
snapshot after
# Refuse promotion if the installed CRD still admits the removed field. The
# migrated fixture must pass strict server admission; neither is persisted.
if kubectl create --dry-run=server --validate=strict -f "$legacy" -o name > "$root/legacy-image-updater-admission.txt" 2>&1; then
  echo QC_IMAGE_UPDATER_LEGACY_NAMESPACE=STILL_ACCEPTED
  exit 1
fi
grep -Ei 'unknown field.*spec.namespace|strict decoding error.*spec.namespace' "$root/legacy-image-updater-admission.txt"
kubectl create --dry-run=server --validate=strict -f "$migrated" -o name > "$root/migrated-image-updater-admission.txt"
echo QC_IMAGE_UPDATER_NAMESPACE_ADMISSION=PASS
fixture_identity > "$root/after-fixture-uids.txt"
cmp "$root/before-fixture-uids.txt" "$root/after-fixture-uids.txt"
kubectl -n qc-migration-fixture wait certificate/migration-cert --for=condition=Ready --timeout=180s
# Existing CRDs must remain present with their original UID. Record schema
# differences for human review; do not mistake Helm rollback for CRD recovery.
python3 - "$root" <<'PY'
import json, pathlib, sys
p = pathlib.Path(sys.argv[1])
before = {r["name"]: r for r in json.loads((p/"before-crds.json").read_text())}
after = {r["name"]: r for r in json.loads((p/"after-crds.json").read_text())}
assert before and all(n in after and after[n]["uid"] == r["uid"] for n,r in before.items()), "CRD identity lost"
assert all(set(r["storedVersions"]) <= {v["name"] for v in after[n]["spec"]["versions"]} for n,r in before.items()), "stored version removed"
releases = {r["name"]: r for r in json.loads((p/"after-releases.json").read_text())}
for name, chart in {"cert-manager":"cert-manager-v1.21.3","argocd":"argo-cd-10.20.12","argocd-image-updater":"argocd-image-updater-1.5.3","ingress-nginx":"ingress-nginx-4.15.1"}.items():
    r = releases[name]
    assert r["status"] == "deployed" and r["chart"] == chart, (name, r["chart"], r["status"])
report = {"baseline_crds":len(before), "candidate_crds":len(after), "changed_specs":[n for n in before if before[n]["spec"] != after[n]["spec"]], "fixture_uid_retention":True, "production_authorization":False, "rollback_certified":False, "image_updater_behavior_certified":False}
(p/"migration-summary.json").write_text(json.dumps(report,indent=2)+"\n")
PY
git diff --exit-code -- "$pins"
echo QC_PLATFORM_INPLACE_MIGRATION=PASS
