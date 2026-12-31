FROM node:22-bookworm-slim AS dashboard
WORKDIR /build/frontend
COPY frontend/package*.json ./
RUN npm ci
COPY frontend/ ./
ENV VITE_SAME_ORIGIN_API=1 VITE_API_URL="" VITE_QC_API_URL=""
RUN npm run build
RUN env -u VITE_SAME_ORIGIN_API -u VITE_API_URL -u VITE_QC_API_URL npm run build -- --base /QueenCalifia-CyberAI/ --outDir /build/frontend/pages-dist --emptyOutDir

FROM python:3.12-slim-bookworm
ENV PYTHONDONTWRITEBYTECODE=1 PIP_DISABLE_PIP_VERSION_CHECK=1 PLAYWRIGHT_BROWSERS_PATH=/opt/pw-browsers
WORKDIR /qc-src
COPY backend/requirements.txt /qc-src/backend/requirements.txt
COPY scripts/bootstrap/requirements.txt /qc-src/scripts/bootstrap/requirements.txt
RUN python -m pip install --no-cache-dir -r backend/requirements.txt -r scripts/bootstrap/requirements.txt pytest playwright==1.66.1
RUN apt-get update && apt-get install -y --no-install-recommends libatomic1 && rm -rf /var/lib/apt/lists/*
RUN python -m playwright install --with-deps chromium && chmod -R a+rX /opt/pw-browsers
COPY . /qc-src
COPY --from=dashboard /build/frontend/dist /qc-frontend-dist
COPY --from=dashboard /build/frontend/pages-dist /qc-pages-dist
COPY --from=dashboard /usr/local/bin/node /usr/local/bin/node
RUN node --version && test -s /qc-pages-dist/index.html
RUN test -f /qc-frontend-dist/index.html && chmod -R a+rX /qc-src /qc-frontend-dist
USER 65532:65532
