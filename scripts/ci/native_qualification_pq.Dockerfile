ARG BASE_IMAGE
FROM ${BASE_IMAGE}
USER root
COPY scripts/bootstrap/requirements.txt /tmp/qc-bootstrap-requirements.txt
RUN python -m pip install --no-cache-dir -r /tmp/qc-bootstrap-requirements.txt pytest
COPY tests/ /opt/queen-califia/tests/
COPY scripts/ci/run_native_qualification_pq.sh /opt/queen-califia/scripts/ci/run_native_qualification_pq.sh
WORKDIR /opt/queen-califia
USER 65532:65532
