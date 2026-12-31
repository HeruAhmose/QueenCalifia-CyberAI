FROM node:22-bookworm-slim
WORKDIR /qc-src/frontend
COPY frontend/package*.json ./
RUN npm ci
COPY frontend/ ./
COPY tests/test_remediation_ui_inert.mjs /qc-src/tests/test_remediation_ui_inert.mjs
COPY scripts/ci/verify_native_frontend.mjs /qc-src/scripts/ci/verify_native_frontend.mjs
ENV VITE_SAME_ORIGIN_API=1 VITE_API_URL="" VITE_QC_API_URL=""
RUN npm run build && test -s dist/index.html
USER 65532:65532
