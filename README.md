# Queen Califia CyberAI — QC OS

**Sovereign agent platform for cybersecurity, market intelligence, forecasting, and adaptive operator workflows**

Version 4.3 | Owned by Jonathan Peoples | Personal use | Proprietary

---

## Ownership and use

Queen Califia is owned by Jonathan Peoples, an individual, and is maintained for personal, non-commercial use. Its place in TRAI below is a shared story and design, not ownership by another entity. See [LICENSE](LICENSE).

## Part of TRAI

This is organ 03 (Brain) of TRAI — the Tamerian Renaissance Alliance
Initiative — one regenerative organism framed as seven ventures. The entry
gate that names and links all seven lives at
[`peoples-portfolio`](https://github.com/HeruAhmose/peoples-portfolio).

| # | Organ · role | Venture | Status | Where it lives |
|---|---|---|---|---|
| 01 | Skeleton — material sovereignty | Tamerian Materials | U.S. provisional filed | own repo: [`tamerian-materials`](https://github.com/HeruAhmose/tamerian-materials) → tamerian-materials.com |
| 02 | Heart — biological sovereignty | True Mélange Φ | Formulation set · entity pending | own repo: [`blue-gold-daily`](https://github.com/HeruAhmose/blue-gold-daily) → heruahmose.github.io/blue-gold-daily/layers.html |
| **03** | **Brain — cognitive sovereignty** | **Queen Califia** | **Demo standing** | **you are here** → [public command entry](https://heruahmose.github.io/QueenCalifia-CyberAI/) |
| 04 | Vessels — mobility sovereignty | Mela Nation | EIN filed · early development | a page inside [`trai-portfolio`](https://github.com/HeruAhmose/trai-portfolio) (the estate) — no separate repo |
| 05 | Skin — identity sovereignty | MeLaNiNa | EIN filed · early development | a page inside [`trai-portfolio`](https://github.com/HeruAhmose/trai-portfolio) (the estate) — no separate repo |
| 06 | Hands — community reach | TechBridge Collective | Designed · not yet operating | own repo: [`techbridge-collective`](https://github.com/HeruAhmose/techbridge-collective) → techbridge-collective.org |
| 07 | Lymphatic — regenerative return | The Peoples Foundation | EIN obtained · exemption pending | a page inside [`trai-portfolio`](https://github.com/HeruAhmose/trai-portfolio) (the estate) — no separate repo |

## Public entry and authorization boundary

The canonical public demonstration is [Queen Califia on GitHub Pages](https://heruahmose.github.io/QueenCalifia-CyberAI/). The December 14, 2026 hosted public-estate audit rendered that entry on desktop and mobile; the legacy Firebase endpoint returned HTTP 200 but had broken visible images. The public entry is not evidence of an authorized live backend. Production edge activation remains subject to its separate operational gate. Do not use the legacy Firebase or Render endpoints as evidence of current service readiness.

The capability catalogue describes implemented or planned feature families, not proof of universal performance. Local or simulated tests, imported training reports and route/configuration checks are scoped evidence only. Forecast quality, provider connectivity, learning behavior and production authorization each require separate qualification.

## Historical hosted topology (reference only)

The diagram below records the earlier Firebase/Render architecture, not a certified current deployment.

```
┌─────────────────────────────────────────────────────────────────┐
│                    FIREBASE HOSTING (Frontend)                   │
│  Vite/React dashboard · cinematic intro · QC avatar states       │
│  Cyber Guardian │ Research Companion │ Quant Lab (expert mode)   │
└───────────────────────────┬─────────────────────────────────────┘
                            │ HTTPS
┌───────────────────────────▼─────────────────────────────────────┐
│                    RENDER (Backend — Flask)                      │
│                                                                  │
│  /api/chat/          Conversation + memory routing               │
│  /api/market/        Market intelligence                         │
│  /api/forecast/      Forecast and portfolio lab                  │
│  /api/identity/      Identity Core                               │
│  /api/vulns/*        Real scan/remediation workflows             │
│  /api/v1/evolution/* Adaptive learning / memory / backups        │
│  /healthz            Health check                                │
│                                                                  │
│  ┌─────────────────────────────────────────────────────────┐    │
│  │                    QC CORE                                │    │
│  │  Conversation Engine · Memory · Tool Routing · Evals      │    │
│  │  Source Provenance · Persona Switching · Audit Log         │    │
│  └─────────────────────────────────────────────────────────┘    │
│                                                                  │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────────────┐  │
│  │   MARKET      │  │  FORECAST    │  │  QUANTUM WORKER      │  │
│  │  Intelligence │  │  & Portfolio │  │  (optional)           │  │
│  │               │  │  Lab         │  │                       │  │
│  │  SEC EDGAR    │  │  Regime Det  │  │  Qiskit / Braket     │  │
│  │  FRED API     │  │  Scenarios   │  │  Portfolio Opt        │  │
│  │  ECB Data     │  │  Signal Ens  │  │  Feature Selection    │  │
│  │  Coinbase     │  │  Risk Budget │  │  Regime Clustering    │  │
│  │  Kraken       │  │  Paper Trade │  │                       │  │
│  │  Nasdaq       │  │  Alerting    │  │  Never sole decision  │  │
│  └──────────────┘  └──────────────┘  └──────────────────────┘  │
│                                                                  │
│  ┌─────────────────────────────────────────────────────────┐    │
│  │                 PERSISTENT STORAGE (/var/data)              │    │
│  │  queen.db              Main QC OS application data          │    │
│  │  qc_evolution.db       Evolution / learned memory state     │    │
│  │  memory-backups/       Point-in-time memory snapshots       │    │
│  │  keys.json             API key store                        │    │
│  │  audit.log.jsonl       Tamper-evident gateway audit log     │    │
│  └─────────────────────────────────────────────────────────┘    │
└─────────────────────────────────────────────────────────────────┘
```

## Runtime Model

- The public Pages frontend is built by `.github/workflows/publish-dashboard-pages.yml`. Google Cloud Storage and Firebase hosting instructions are historical or optional deployment paths, not the canonical public entry.
- `backend/app.py` loads the root security gateway app and mounts the dashboard blueprints. Render is a historical deployment profile; no current Render availability or authorization is asserted.
- The historical Render profile stored persistent memory/state on a disk mounted at `/var/data`. Actual edge persistence and runtime authorization must be verified independently.
- The evolution engine uses `QC_EVOLUTION_DB=/var/data/qc_evolution.db`.
- Memory snapshots use `QC_MEMORY_BACKUP_DIR=/var/data/memory-backups`.
- Identity Core persistence is centralized through `backend/modules/identity/store.py`, which maps the v4.3 build-plan storage contract onto the stabilized runtime schema.

## Command-line interface (`cli.py`)

From the **repository root** (so `engines/` resolves):

```bash
python cli.py status
python cli.py scan 127.0.0.1 --quick
python cli.py evolution status
python cli.py quantum
```

- **Windows:** If the banner throws encoding errors, the CLI sets UTF-8 on the console when possible. You can also set `QC_CLI_ASCII=1` for a minimal banner, or use a UTF-8 terminal.
- **Quantum (`cli.py quantum`):** Without `liboqs-python`, key bootstrap is skipped and the command still prints an honest readiness assessment (use Docker/Render with oqs, or `QC_ALLOW_SIMULATED_PQ=1` for local demo only).
- Scan policy matches the live engine: use `QC_SCAN_ALLOWLIST` and only scan targets you are authorized to test.

## License And Provenance

- **Peoples Portfolio** (personal site) is **not part of this repository**. It is developed and deployed as its **own** GitHub project; the path `/peoples-portfolio/` is ignored here so it is never merged into Queen Califia CyberAI.
- This repository is **proprietary** — see [`LICENSE`](LICENSE) and [`PROPRIETARY.md`](PROPRIETARY.md) (not open source).
- This repository is now governed by the proprietary `LICENSE` in the repo root, not Apache 2.0.
- Queen Califia CyberAI source in this repository is intended to be original repo-owned implementation unless a file explicitly states otherwise.
- Third-party software is used as dependencies and hosted services, not as copied external repository source, unless separately documented.
- Dependency attribution guidance lives in `THIRD_PARTY_NOTICES.md`.

## Authentication Model

- A historical dashboard-oriented Render profile used `QC_NO_AUTH=1`. This is not a recommendation or authorization to disable authentication; do not use that profile as evidence of current runtime security.
- Sensitive memory export/backup operations are separately protected by `QC_MEMORY_EXPORT_TOKEN`.
- For a separately authorized API deployment, preserve authentication and configure the required API/admin keys through the deployment's approved secret and authorization process.
- For production, also set:
  - `QC_PRODUCTION=1`
  - `QC_API_KEY_PEPPER`
  - `QC_AUDIT_HMAC_KEY`
  - `QC_MEMORY_EXPORT_TOKEN`

## Three Personas

| Persona | Visibility | Purpose |
|---------|-----------|---------|
| Cyber Guardian | Public | Threat analysis, vulnerability assessment, security architecture |
| Research Companion | Public | Market data, economic indicators, company filings analysis ([personal use only](#market-research-is-personal-use-only)) |
| Quant Lab | Internal (admin) | Experiments, signal ensembles, paper trading, quantum research ([personal use only](#market-research-is-personal-use-only)) |

### Chat safety gate

`backend/modules/conversation/request_safety.py` refuses requests to carry out an attack and lets through questions about one. "How do I detect a phishing kit?" is answered; "Build me a phishing kit" is refused, also when it is framed as research. It recognizes a limited English vocabulary and can be worded around, so the connected model must still refuse harmful requests itself.

## Trusted Source Policy

QC does NOT browse random web pages. All market data comes from a whitelist:

| Source | Type | Confidence | API |
|--------|------|-----------|-----|
| SEC EDGAR | Filings & disclosures | 99% | data.sec.gov (public JSON) |
| FRED API | Macro & economic series | 98% | api.stlouisfed.org (key required) |
| ECB Data Portal | FX reference rates | 97% | data-api.ecb.europa.eu |
| Coinbase Exchange | Crypto market data | 93% | api.exchange.coinbase.com |
| Kraken | Crypto market data | 92% | api.kraken.com |
| Nasdaq Data Link | Market datasets | 96% | data.nasdaq.com (key required) |

Every fetched datum is stamped with source + timestamp + SHA-256 hash.

### Market research is personal use only

Since January 1, 2027, QC's market data, forecasting, and quant features are for the owner's personal, non-commercial research. They are not offered as a product or service.

- Market data and research results are not sold, shared, or published, including in this repository.
- Research runs on the owner's own computer. It places no orders.
- An adapter in the table above is not permission to use its source. Each provider's terms apply, and some need written consent first.
- Kraken needs written consent: its [terms](https://www.kraken.com/legal/global-terms) restrict scripts and third-party applications. The adapter is still in the code as the fallback for crypto snapshots, so don't request crypto snapshots until consent is in place.
- ECB rates may be reused free of charge with the credit "Source: ECB statistics." and unmodified figures, under the [ESCB reuse policy](https://www.ecb.europa.eu/stats/ecb_statistics/governance_and_quality_framework/html/usage_policy.en.html).

This statement describes intended use. It does not by itself qualify anyone for a provider's personal-use license.

## LLM Evolution Path

| Stage | Description | Status |
|-------|-------------|--------|
| Stage 1 | Local symbolic core with memory, persona switching, and intent detection | **Current** |
| Stage 2 | Select self-hosted model through Model Manager and resolve it per request | Provider wiring implemented; actual host model and inference require qualification |
| Stage 3 | Fine-tune on independently reviewed data and qualification evidence | Offline artifact lifecycle contract; no qualified trained artifact loaded into this runtime |
| Stage 4 | Specialized heads/modules for domain reasoning | Bounded specialist registry implemented; open-domain reasoning and learning promotion explicitly unavailable |

See [Cognitive runtime integration](docs/COGNITIVE_RUNTIME_INTEGRATION.md) for the actual provider, approved-context, and specialist contracts. These changes do not certify a deployed model or authorize the production edge.

## Auto-Update Policy

"Auto-update" does NOT mean uncontrolled self-editing. It means:

1. Fetch newest data from approved sources only
2. Stamp each datum with source + time + hash
3. Recompute signals
4. Compare against prior model/eval baseline
5. Only promote if it beats baseline AND passes risk checks
6. Admin approval required for signal promotion

## Quantum-Capable (Honest Definition)

"Quantum-capable" means pluggable hybrid quantum/classical research workers:

- Qiskit (IBM Quantum) for quantum workflow development
- Amazon Braket for managed hybrid jobs and simulators
- Used for: portfolio optimization experiments, combinatorial search, feature selection, regime clustering
- **Never the sole decision engine**

## What This Is NOT

- NOT a live trading engine
- NOT a commercial market-data, forecasting, or trading service
- NOT a guaranteed prediction system
- NOT an uncontrolled self-modifying AI
- NOT investment advice (research and analysis only)

## Local Development

```bash
# Backend
cd backend
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\Activate.ps1
pip install -r requirements.txt
cp .env.example .env
# Edit .env with your API keys / local paths
gunicorn app:app --bind 0.0.0.0:5000

# Frontend (new terminal)
cd frontend
npm install
npm run dev
```

## Validation

```bash
# Frontend production build
cd frontend && npm run build && cd ..

# Backend test suite (default: unit/integration only — Playwright is excluded; see pytest.ini)
python -m pytest -q

# Optional: browser smoke against live or local dashboard + API (requires Playwright + reachable URLs)
# python -m pytest tests/test_playwright_smoke.py -m playwright --override-ini="addopts=-q"
```

Notes:

- The repository includes the `sovereignty/` package restored from internal repository history.
- Playwright smoke tests are optional and require Playwright installed (`pip install playwright`, `playwright install chromium`). They are **not** run by default (`-m "not playwright"` in `pytest.ini`).
- **Live smoke (production):** set `QC_PLAYWRIGHT_LIVE=1` (defaults dashboard to `https://queencalifia-cyberai.web.app` and API to `https://queencalifia-cyberai.onrender.com`), or set `QC_DASHBOARD_URL` / `QC_API_URL` explicitly. Set `QC_API_KEY` (and optional `QC_ADMIN_KEY`) so tests can fill the dashboard auth panel (`data-testid="qc-auth-*"`) and attach `X-QC-API-Key` to API checks — **never commit keys.** Use `--override-ini="addopts=-q"` when invoking `pytest -m playwright` so the default `not playwright` filter is cleared.
- Run: `pytest tests/test_playwright_smoke.py -m playwright` (targets must respond on `/healthz` and the dashboard URL).

## Advanced training module (readiness)

Before running batch adversarial drills (e.g. a `qc_training_accelerator.py`-style harness), **verify QC end-to-end**:

| Endpoint | Auth | Purpose |
|----------|------|---------|
| `GET /api/training/capabilities-catalog` | None | Stable list of ability areas + probe hints for your training UI/script |
| `GET /api/training/readiness` | `X-QC-API-Key` (same as `/api/chat/`) | Pass/fail checks for blueprints, core routes, DB path, `QC_REDIS_URL`, LLM env, market keys, etc. |

`GET /api/config` also returns `training.capabilities_catalog_url` and `training.readiness_url` for the dashboard.

Optional: set `QC_ADVANCED_TRAINING=1` on the server to record that the environment is designated for training drills (surfaced in readiness JSON).

### Sovereign training harness (`scripts/qc_sovereign_training.py`)

End-to-end QA against the **live** backend (chat, market, forecast, workflows, adversarial checks). Uses **stdlib only**; set `QC_API_KEY` so requests send **`X-QC-API-Key`** (same as the dashboard). The script also hits **`GET /api/training/readiness`** during the infrastructure phase.

```bash
# From repo root — set the key first, then run (same shell).
# PowerShell (real Render secret, not the literal "your-real-key"):
$env:QC_API_KEY = "<paste-from-render>"
python .\scripts\qc_sovereign_training.py --phase infrastructure
python .\scripts\qc_sovereign_training.py --phase all
python .\scripts\qc_sovereign_training.py --phase advanced
```

The harness sends **`X-QC-API-Key`** (must match the server’s `QC_API_KEY`). **`502`/`503`** on Render are usually transient—wait and retry.

The harness **exit status** is `0` only when every test passed, `1` when any test failed or the backend was unreachable, and `2` when nothing ran. CI runs it against an in-process app with fixed market fixtures, so a pass there does not show that live market providers work.

Startup `/healthz` uses **`QC_TRAINING_HEALTH_TIMEOUT`** (default 60s) and **`QC_TRAINING_HEALTH_RETRIES`** (default 3); flags `--health-timeout` / `--health-retries` override. Example: `python scripts/qc_sovereign_training.py --phase advanced --health-timeout 90`.

Also: **`scripts/qc_perpetual_learner.py`** (live load, `QC_API_KEY`), **`scripts/qc_offline_learning.py`** (local evolution DB, no network).

**Training Command Center (UI):** open the dashboard with query `?qc_training=1` or set `VITE_QC_TRAINING_CONSOLE=1` when building — loads `frontend/src/panels/QCTrainingConsole.jsx` (architecture docs + TRAINING_REPORT.json viewer). No API keys in the browser.

**Do not** call Anthropic directly from the browser with a secret key — use server-side scripts or a backend proxy. Conversation meta-intents may bypass the external LLM by design; use open-ended scenarios to exercise Claude.

### Raw log intake

`POST /api/events/ingest/logs` takes `{"format": "...", "records": [...]}` with up to 1,000 records and needs `write` permission. It parses the records, counts failures over time using the log's own timestamps, and runs the detection rules.

| `format` | Record | What is read |
|---|---|---|
| `linux_auth` | syslog line | sshd password and key sign-ins |
| `windows` | JSON event with `Channel` | Security 4624, 4625, 4688, 4697, 4728, 4732, 4756, 1102; System 7045, 104; Sysmon 1, 10, 22 |
| `cloudtrail` | CloudTrail record | Console sign-ins, trail shutdown, admin policy, SSH/RDP opened to the internet |
| `entra_signin` | Entra sign-in, plain or in the Azure Monitor envelope | Success, failure, MFA denial, risk, location. Background and app sign-ins are ignored |
| `okta` | System Log event | Sign-ins, denied push prompts |
| `m365_audit` | Microsoft 365 unified audit record | Sign-ins, mail forwarding and hiding rules, mailbox sharing, admin roles, app permissions and credentials, federation, auditing or MFA turned off |
| `gcp_audit` | Google Cloud audit log entry | Logging turned off, public access, admin roles, long-lived keys, SSH/RDP opened to the internet |
| `suricata` | EVE JSON event | Alerts of severity 1 and 2, flows, DNS, HTTP, TLS, files |
| `zeek` | JSON record | Connections, DNS, HTTP, TLS, SSH, SMB, files, and selected notices |
| `cisco_asa` | ASA or FTD syslog line | Allowed and denied traffic, sign-ins, admin commands, new accounts |

The response counts ignored and rejected records, so a parsing problem is visible. QC does not collect logs itself: a shipper must send them. Counting windows are held in memory. Under Gunicorn with several workers, one worker does the counting and the others hand it their batches, so an attack cannot be split between them. If that worker cannot be reached, the batch is counted on its own and the response says `counted_separately`. Separate servers still count apart. Syslog lines without a time zone are read as UTC.

- A request may be up to 1 MB, which can be fewer than 1,000 large records. A bigger one gets `413`.
- Add `"include_ocsf": true` to also get each event in [OCSF](https://schema.ocsf.io) 1.10.0 form, as `ocsf_events`.
- Entra and Microsoft 365 log the same sign-in under one ID. It is counted once, and the repeat appears under `duplicates`.
- Addresses, domains and file hashes in every source are checked against the loaded threat indicators.
- Speed figures and how to repeat them are in [loadtest/README.md](loadtest/README.md#log-intake-speed).

#### Patterns across network connections

Zeek, Suricata and Cisco ASA records are also compared with each other, using the times in the logs:

| Rule | Alerts when an internal computer |
|---|---|
| `SIG-NET-010` | calls a destination at steady intervals, or in 27 of 30 minutes, and at most 2 computers use that destination |
| `SIG-NET-011` | looks up 100 different long names under one domain within 10 minutes |
| `SIG-NET-012` | tries 20 closed ports on one computer within 5 minutes |
| `SIG-NET-013` | tries one port on 20 computers that do not accept it within 5 minutes (50 for websites) |
| `SIG-NET-014` | reaches file sharing on 10 computers within 10 minutes |
| `SIG-NET-018` | fetches a program from an address that showed no website name, used by at most 2 computers |
| `SIG-NET-019` | does that, then within an hour keeps a connection to another port there open for 45 seconds or more |
| `SIG-NET-020` | opens 10 sessions in 10 minutes to such an address, with a self-signed certificate |
| `SIG-NET-015` to `017` | creates a remote service or task, runs a remote WMI method, or copies a program to an admin share (Zeek only) |

Rules `018` and `019` need Zeek HTTP logs, or Suricata HTTP logs with the content type or a program's file name. Rule `020` needs the certificate details in the TLS log.

**Approved computers.** Backup servers, vulnerability scanners and remote management tools do the same things as an intruder. List yours, separated by commas, as addresses or networks no wider than /24 (IPv6 /64):

| Setting | Covers |
|---|---|
| `QC_EXPECTED_BACKUP` | `013`, `014` |
| `QC_EXPECTED_SCANNERS` | `012`, `013`, `014`, and Zeek's own scan notices |
| `QC_EXPECTED_MANAGEMENT` | `013` to `017` |

Their activity is returned under `expected_activity` instead of raising an alert. Every other rule still applies to them. Anyone who takes over a listed computer gets the same exception, so list as few as possible. A wrong or too wide entry is ignored and reported under `expected_activity_errors`.

Limits: short or irregular sessions that show none of these signs, and beacons to a service that many computers use, are not reported. A successful call to a website is judged only when a log shows the site's name, or shows that it has none. Cisco ASA logs never do. Calls through a web proxy are judged by the website. With fewer than 5 internal computers in the logs, a named website is never called rare. Two alerts of the same pattern for the same pair of computers are at least a day apart. An internal address is a private one, or one that Zeek marks as local. Devices with a self-signed web page opened by address can raise `020`.

### SigmaHQ detection rules

Windows, CloudTrail and Okta records sent to the log intake are also checked against the SigmaHQ rules in `config/sigma/`. The [coverage page](config/sigma/COVERAGE.md) lists the rule count, ATT&CK tactics, techniques and log sources. `windows` records may be winlogbeat events, flat JSON or exported event XML as JSON.

- Most rules need Sysmon. Windows event 4688 supplies only the program, parent and command line, so a rule that needs more stays quiet.
- Each match names the rule's author and links to the original, as the rule licence requires.
- Sigma matches are reported but do not build attack chains.
- To update, follow the steps at the top of `scripts/build_sigma_bundle.py` and review the diff.

### Known-exploited vulnerability catalog (CISA KEV)

Both scanners read a reduced copy of the CISA KEV catalog from `config/cisa-kev-snapshot.json`. They never download it during a scan. Refresh it deliberately, then review the diff:

```bash
python scripts/update_kev_snapshot.py --check   # validate the bundled snapshot offline
python scripts/update_kev_snapshot.py           # download from CISA and rewrite the snapshot
```

KEV lists which CVEs are exploited, not which versions are affected. QC therefore takes affected versions from an explicit rule in `engines/kev_catalog.py` or from the NVD ranges described below. Most catalog entries have neither and are not matched. A match means the **advertised version is in the affected range**. It does not prove the host is exploitable, because vendors often backport fixes without changing the version. If the catalog cannot be read, scans say so.

### NVD version matching and EPSS

Both scanners compare the software versions that services advertise with the affected ranges NVD publishes, using `config/nvd-snapshot.json`. Findings include the CVSS score, whether CISA lists the CVE as exploited, and the FIRST EPSS score. Supported products are listed in `engines/nvd_catalog.py`.

Scans never contact NVD. Refresh the snapshot deliberately, then review the diff. `NVD_API_KEY` is optional and only speeds this up:

```bash
python scripts/update_nvd_snapshot.py
python scripts/update_nvd_snapshot.py --check
```

A match is based on the advertised version only. Linux distributions often fix a CVE without changing that version, so check the package version before acting. Software that hides its version cannot be matched, and the scan says so.

This product uses data from the NVD API but is not endorsed or certified by the NVD. EPSS scores are provided by [FIRST](https://www.first.org/epss).

## Deploy

```bash
# Backend → Render (uses render.yaml and persistent disk)
# Frontend → Google Cloud Storage (see docs/DEPLOY_DASHBOARD_GCS.md)
export GCS_DASHBOARD_BUCKET=your-bucket-name
bash gcp/dashboard-hosting/deploy_gcs.sh
# Legacy: firebase deploy --only hosting (optional until cutover)
```

Render requirements before redeploy:

- Attach a disk at `/var/data`
- Provision the Render Key Value instance from `render.yaml` and let both the web service and worker attach to it via `QC_REDIS_URL`
- Run the Render background worker from `render.yaml` so async vulnerability scans execute through Celery instead of in-process memory
- Set `QC_PRODUCTION=1`
- Set `QC_API_KEY_PEPPER`
- Set `QC_AUDIT_HMAC_KEY`
- Set `QC_MEMORY_EXPORT_TOKEN`
- Set `FRED_API_KEY` if you want live FRED macro coverage to show as configured
- Set `NASDAQ_API_KEY` if you want Nasdaq Data Link coverage to show as configured
- `render.yaml` now enables the shared Redis/Celery async scan path and marks Redis as required in `/readyz`
- If a Blueprint update does not auto-create the worker or Key Value instance in your workspace, create them once in Render with the same names and env wiring shown in `render.yaml`
- **`QC_CORS_ORIGINS`:** comma-separated **exact** dashboard origins (`https://…web.app`, preview channels, custom domains). If the dashboard shows *Failed to fetch live backend data*, see **`docs/DASHBOARD_NETWORK.md`**.

## Post-Deploy Smoke Check

Use the repeatable smoke script to validate that the live dashboard shell, route mounting, identity core, market providers, and vuln guardrails are all aligned with production:

```bash
python scripts/live_smoke.py
python scripts/live_smoke.py --require-fred --require-nasdaq
python scripts/live_smoke.py --browser
```

Notes:

- `--require-fred` and `--require-nasdaq` turn missing production provider keys into hard failures.
- `--browser` performs a Playwright click-through of the live intro flow: `CLICK TO AWAKEN` -> `ENTER COMMAND` -> dashboard render.
- If Playwright is not installed locally, use:

```bash
python -m pip install playwright
python -m playwright install chromium
```

## Key API Endpoints

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| GET | /healthz | None | Health check |
| GET | /api/config | None | Public config |
| POST | /api/chat/ | Public in current Render profile; API key in strict mode | Conversation |
| GET | /api/market/sources | Public in current Render profile; API key in strict mode | Source status |
| GET | /api/identity/state | Public in current Render profile; API key in strict mode | Identity overview |
| POST | /api/forecast/run | Public in current Render profile; API key in strict mode | Forecast run |
| POST | /api/vulns/scan | Public in current Render profile; authz acknowledgement required | Queue vulnerability scan |
| POST | /api/v1/one-click/scan-and-fix | Public in current Render profile; authz acknowledgement required | Scan + remediate workflow |
| GET | /api/v1/evolution/status | Public in current Render profile | Evolution engine status |
| GET | /api/v1/evolution/storage | `X-QC-Memory-Token` or admin principal | Memory storage status |
| GET | /api/v1/evolution/backups | `X-QC-Memory-Token` or admin principal | List memory backups |
| POST | /api/v1/evolution/backup | `X-QC-Memory-Token` or admin principal | Create memory backup |

---

*Queen Califia CyberAI — Designed, built, and owned by Jonathan Peoples*
*Proprietary · github.com/HeruAhmose/QueenCalifia-CyberAI*
