## Third-Party Notices

Queen Califia CyberAI repository source is intended to remain repo-owned and
proprietary unless a file explicitly states otherwise.

This repository does use third-party software as dependencies, build tools,
frameworks, runtimes, and hosted services. Those third-party components are not
vendored into the repository as copied upstream source unless explicitly noted.

Examples in current use include:

- Python packages installed from `backend/requirements.txt`
- JavaScript packages installed from `frontend/package.json`
- Google Cloud Storage (dashboard static hosting; optional legacy Firebase Hosting config in repo)
- Render
- Redis, Celery, Gunicorn, Flask, React, Vite, and related ecosystem tooling

This third-party content is included in the repository:

- SigmaHQ detection rules in `config/sigma/` and recorded events in
  `tests/fixtures/sigma/`, under the Detection Rule License (DRL) 1.1. See
  `config/sigma/README.md`. Rule authors are named in each rule.
- Sample log records in `tests/fixtures/log_sources/real-samples.json`, under the
  Apache License 2.0. Each sample names its source file, and the exact source
  versions are at the top of the file. One access key ID was masked; the records are
  otherwise unchanged. Sources: splunk/attack_data, DataDog/stratus-red-team and
  panther-labs/panther-analysis.
- Windows event records in `tests/fixtures/log_sources/windows-samples.json`, from
  OTRF/Security-Datasets, under the MIT License in `LICENSE-MIT-OTRF.txt` in the same
  folder. The records are unchanged, and each sample names its source file.
- `tests/fixtures/log_sources/ocsf-1.10.0-extract.json`, a shortened copy of the Open
  Cybersecurity Schema Framework 1.10.0 definitions, under the Apache License 2.0.
  The Apache license text is in the same folder.
  Stratus Red Team: Copyright 2021-Present Datadog, Inc. This product includes software
  developed at Datadog (https://www.datadoghq.com/).

Each third-party dependency remains subject to its own license terms from its
respective owner. This file does not modify or replace those licenses.

Operational provenance posture:

- Queen Califia CyberAI application code is original to this repository unless
  a file explicitly states otherwise.
- Third-party software is consumed as dependencies and services, not as copied
  external repository source, unless documented here.
- No third-party dependency license grants any rights to the repo-owned source
  beyond what applicable law or a separate written agreement allows.
