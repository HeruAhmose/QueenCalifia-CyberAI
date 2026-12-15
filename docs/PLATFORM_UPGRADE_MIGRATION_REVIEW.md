# Platform upgrade migration review — December 14, 2026

Review-only; no operational authorization, production cluster access, or version pin promotion.

## Evidence and scope

The tested fresh-install artifact from PR #214 (run 49402408019, artifact 16813676644, ZIP SHA-256 42046ccd248c73c28a675629d67122823aca1fc14d55dca569f67c862f266ef4) proposes cert-manager v1.21.1 → v1.21.3, Argo CD chart 10.4.0 → 10.20.12 and Image Updater chart 1.2.4 → 1.5.3; ingress-nginx remains 4.15.1. Main 09d12bf95169d0051005ea3c42ce24dd177ef535 retains baseline pins. The original smoke created a fresh cluster, so it did not exercise state migration.

## New disposable review

Install baseline first, create a synthetic self-signed Certificate and an empty AppProject, upgrade the three releases in sequence, check rollout and exact deployed chart identities, confirm fixture UIDs and certificate readiness, retain before/after CRD specifications and stored versions, and collect checksummed non-secret metadata. Actual chart-to-application version mappings are recorded via helm show chart. The workflow uses a dedicated hosted kind context, read-only repository access, no production credentials or ACME, and never changes the version manifest.

## Repository-specific compatibility blocker

Exact upstream Helm Chart.yaml mappings: Argo CD 10.4.0 = v3.5.1; 10.20.12 = v3.6.6. Image Updater 1.2.4 = v1.2.2; 1.5.3 = v1.5.1. The current repository manifest k8s/argocd/image-updater-queen-califia-staging.yaml (main blob 5b5701b8f7a2c2e76be715682d01382ebc5446b8) declares metadata.namespace argocd-image-updater and spec.namespace argocd. The latter is removed in the target API. The new disposable test exercises strict server dry-run admission of the legacy shape at baseline, requires explicit unknown-field rejection after upgrade, then checks a migrated copy with metadata.namespace argocd and no spec.namespace. Neither object is persisted, so no real registry or Git writeback is exercised. This is a migration blocker until the CRD and namespace/RBAC behavior are reviewed; source deployment manifests remain unchanged.

## Unresolved migration requirements

- Argo CD: map actual app versions and review all intervening upgrade notes, including configuration, repository rendering and RBAC.
- cert-manager: verify managed CRD updates and issuer/certificate behavior with representative operator configuration. No external issuer or renewal policy certification from synthetic self-signed fixture.
- Image Updater: upstream documents changed commonUpdateSettings inheritance from v1.4 CRDs and removal of spec.namespace. Existing stored values require explicit migration review; controller rollout alone is not behavior certification. Inventory actual ImageUpdater resources and app namespace mapping; verify isolated registry and writeback behavior before adoption.
- Helm CRDs under crds/ are not automatically upgraded or rolled back. Compare chart CRD packaging, stored versions and schema changes; rehearse recovery of representative state separately. No automatic destructive CRD deletion, no claim of rollback certification.
- Toolchain/version skew and full production topology remain separate gates. Do not promote chart pins until compatibility, recovery, inventory, independent review and explicit operator authorization are established.

References (consulted December 14, 2026):
- https://argo-cd.readthedocs.io/en/latest/operator-manual/upgrading/overview/
- https://cert-manager.io/docs/installation/upgrade/
- https://argocd-image-updater.readthedocs.io/en/latest/
- https://helm.sh/docs/topics/charts/

## Status

Candidate test source prepared; hosted execution and review pending. This diagnostic PR must remain draft and is not a production upgrade.
