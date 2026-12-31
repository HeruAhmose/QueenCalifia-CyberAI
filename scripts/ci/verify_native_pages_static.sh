#!/bin/bash
set -euo pipefail
grep -R -q 'qc.tamerian-materials.com' /qc-pages-dist
grep -R -q 'SOVEREIGN COGNITIVE DEFENSE' /qc-pages-dist
grep -R -q 'HUMAN AUTHORITY' /qc-pages-dist
grep -Fq '/QueenCalifia-CyberAI/assets/' /qc-pages-dist/index.html
grep -Fq '/QueenCalifia-CyberAI/manifest.json' /qc-pages-dist/index.html
grep -Fq '/QueenCalifia-CyberAI/trai-organism-v5.js' /qc-pages-dist/index.html
test -s /qc-pages-dist/trai-portal-sfx-v1.js
node --check /qc-pages-dist/trai-organism-v5.js
node --check /qc-pages-dist/trai-portal-sfx-v1.js
grep -Fq '/QueenCalifia-CyberAI/qc-assets/branding/sigil/sigil_icon_32.png' /qc-pages-dist/index.html
grep -Fq '/QueenCalifia-CyberAI/qc-assets/branding/sigil/sigil_icon_512.png' /qc-pages-dist/index.html
grep -R -Fq '/QueenCalifia-CyberAI/qc-assets' /qc-pages-dist/assets
grep -R -Fq 'data-qc-sovereign-portrait' /qc-pages-dist/assets
grep -R -Fq 'qc-awaken-holo-scan' /qc-pages-dist/assets
grep -R -Fq 'qc-ring-spin' /qc-pages-dist/assets
for state in idle_avatar active_avatar staff_raised_avatar ascended_avatar; do
  grep -R -Fq "$state" /qc-pages-dist/assets
done
for file in idle_avatar_sm.png active_avatar_sm.png staff_raised_avatar_sm.png ascended_avatar_sm.png; do
  test -s "/qc-pages-dist/qc-assets/$file"
done
test -s /qc-pages-dist/qc-assets/branding/sigil/sigil_icon_32.png
test -s /qc-pages-dist/qc-assets/branding/sigil/sigil_icon_512.png
! grep -R -Fq '"/qc-assets/' /qc-pages-dist/assets
! grep -R -Fq 'd2xsxph8kpxj0f.cloudfront.net' /qc-pages-dist

echo QC_NATIVE_PAGES_STATIC_PASS
