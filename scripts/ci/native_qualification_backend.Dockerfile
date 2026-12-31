FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /qc-src
COPY backend/requirements.txt /qc-src/backend/requirements.txt
COPY scripts/bootstrap/requirements.txt /qc-src/scripts/bootstrap/requirements.txt
RUN python -m pip install --no-cache-dir -r backend/requirements.txt -r scripts/bootstrap/requirements.txt pytest
COPY . /qc-src
RUN test -f /qc-src/tests/test_primary_database_contract.py && test -f /qc-src/tests/test_live_scanner.py
RUN chmod -R a+rX /qc-src
USER 65532:65532
