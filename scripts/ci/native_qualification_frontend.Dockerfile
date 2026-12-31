FROM node:22-bookworm-slim
WORKDIR /qc-src/frontend
COPY frontend/package*.json ./
RUN npm ci
COPY frontend/ ./
COPY tests/test_remediation_ui_inert.mjs /qc-src/tests/test_remediation_ui_inert.mjs
COPY tests/test_sovereignty*.py /qc-src/tests/
COPY sovereignty/ /qc-src/sovereignty/
COPY scripts/ci/verify_native_frontend.mjs /qc-src/scripts/ci/verify_native_frontend.mjs
COPY scripts/ci/verify_native_pages_static.sh /qc-src/scripts/ci/verify_native_pages_static.sh
ENV VITE_SAME_ORIGIN_API=1 VITE_API_URL="" VITE_QC_API_URL=""
RUN npm run build && test -s dist/index.html
RUN env -u VITE_SAME_ORIGIN_API -u VITE_API_URL -u VITE_QC_API_URL npm run build -- --base /QueenCalifia-CyberAI/ --outDir /qc-pages-dist --emptyOutDir
RUN test -s /qc-pages-dist/index.html
USER 65532:65532
