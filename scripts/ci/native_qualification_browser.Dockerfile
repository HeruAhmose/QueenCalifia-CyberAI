FROM node:22-bookworm-slim AS dashboard
WORKDIR /build/frontend
COPY frontend/package*.json ./
RUN npm ci
COPY frontend/ ./
ENV VITE_SAME_ORIGIN_API=1 VITE_API_URL="" VITE_QC_API_URL=""
RUN npm run build

FROM mcr.microsoft.com/playwright/python:v1.51.1-noble
ENV PYTHONDONTWRITEBYTECODE=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /qc-src
COPY backend/requirements.txt /qc-src/backend/requirements.txt
COPY scripts/bootstrap/requirements.txt /qc-src/scripts/bootstrap/requirements.txt
RUN python -m pip install --no-cache-dir -r backend/requirements.txt -r scripts/bootstrap/requirements.txt pytest playwright==1.51.1
COPY . /qc-src
COPY --from=dashboard /build/frontend/dist /qc-frontend-dist
RUN test -f /qc-frontend-dist/index.html && chmod -R a+rX /qc-src /qc-frontend-dist
USER 65532:65532
