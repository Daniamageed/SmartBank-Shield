# SmartBank Shield — Backend Starter

This is the first integration step for the academic/demo project. It combines:
- the NIDS backend (FastAPI, trained Random Forest artifacts, flow feature extraction, SQLite logging, synthetic traffic simulator), and
- the ATM simulation business logic (demo PIN authentication and bank transaction rules).

It intentionally contains **no frontend/dashboard**. The dashboard will be built separately and consume this API.

> **Scope and safety:** This is a local educational simulation, not a banking product. Do not connect it to a real bank, ATM, payment network, customer account, or production traffic. Use only synthetic data and demo cards. The included ML artifacts are pickle/joblib files; loading untrusted pickle files can execute arbitrary code. Only load artifacts obtained from a repository/source you have reviewed and trust. No model artifact was executed during preparation of this integration.

## 1) Setup

Python 3.10 or 3.11 is recommended. Use a virtual environment:

```bash
python -m venv .venv
# Windows PowerShell: .venv\Scripts\Activate.ps1
# macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
```

The source repository's original `requirements.txt` was a large notebook environment rather than a focused backend dependency list. This project uses a curated list. Scikit-learn compatibility with the supplied serialized model may vary; if the model reports a version warning/error, use the training environment/version documented by the original model owner rather than blindly upgrading packages.

## 2) Run the API

```bash
uvicorn api.main:app --reload --host 127.0.0.1 --port 8000
```

Open the interactive API docs at `http://127.0.0.1:8000/docs`.

## 3) Useful endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/` | API status |
| GET | `/health` | Load/check NIDS model |
| POST | `/predict` | Classify a network flow feature vector |
| POST | `/explain` | Explain a prediction with SHAP/fallback |
| GET | `/logs` | Network security logs |
| GET | `/statistics` | NIDS statistics |
| POST | `/capture/start` | Start synthetic traffic simulator |
| POST | `/capture/stop` | Stop simulator |
| GET | `/atm/devices` | List simulated ATM devices |
| POST | `/atm/authenticate` | Authenticate a demo card against a simulated ATM |
| POST | `/atm/transactions` | Simulated balance/deposit/withdrawal |
| POST | `/atm/logout/{session_id}` | End demo ATM session |
| GET | `/atm/events` | ATM audit events (card number masked to last 4) |
| POST | `/atm-behavior/analyze` | Analyze recent demo ATM transaction behavior with Isolation Forest + transparent rules |
| GET | `/atm-behavior/alerts` | List persisted ATM behavioral alerts |
| GET | `/atm-behavior/summary` | Behavioral alert counts |
| GET | `/atm-behavior/model-info` | Model and training-data provenance |

### Demo ATM credentials

The ATM source includes demo-only seeded cards. One test card is:
- Card: `1111-2222-3333-4444`
- PIN: `1234`

These are public sample credentials for local simulation only. Never use real card/PIN data.

Example authentication request:

```json
{
  "atm_id": "ATM-001",
  "card_number": "1111-2222-3333-4444",
  "pin": "1234"
}
```

Example transaction request (use the returned `session_id`):

```json
{
  "session_id": "<returned-session-id>",
  "transaction_type": "WITHDRAW",
  "amount": 1000
}
```

## 4) Current integration boundaries

- ATM sessions and account balances are in memory and reset when the API process restarts.
- ATM devices are simulated records; there is no physical ATM connection.
- Network capture remains the original synthetic traffic simulator. Live packet capture/Scapy integration is a later development task and requires explicit interface selection and authorization.
- ATM events are stored in the same SQLite database file as NIDS logs, in a separate `atm_events` table. Full card numbers and PINs are not written to this audit table.
- The original ATM Flask UI, NIDS Streamlit dashboard, notebook, and ATM CSV transaction-history module were excluded. This is a backend-only starter.
- NIDS model artifacts are included from the supplied archive but were not loaded/executed during preparation. Verify their provenance before running `/health`, `/predict`, or `/explain`.

## 5) Tests and checks

```bash
python -m compileall -q api atm_core database feature_extraction packet_capture predictor utils
python -m pytest -q tests
```

The original upstream test suites are retained in `tests_nids_original/` for reference. They are not all run by the command above because some load serialized model artifacts. ATM core tests are in `tests/`.

## 6) Next steps

1. Verify the supplied NIDS model artifacts and run prediction tests in a trusted local environment.
2. Add authorized live packet capture and improve ATM/network event correlation.
3. Build the separate SmartBank Shield dashboard.

## Upstream source notes

- NIDS source: https://github.com/strongsuman/NIDS
- ATM simulation source archive supplied in this conversation: `ATM_Simulation_System-main`
- No LICENSE file was present in either supplied ZIP at inspection time. Confirm reuse/redistribution permissions with the respective authors before publishing this combined repository publicly.

## 7) Security Correlation Engine (added)

The `security_engine/` package correlates ATM audit events, ATM behavioral alerts, and NIDS intrusion records. It is a transparent rule-based MVP (not an additional trained
AI model). It currently evaluates a configurable recent time window and applies
these rules:

- **ATM_AUTH_FAILURE_BURST**: at least 3 failed ATM authentication events for
  the same ATM within the window -> HIGH, risk score 75.
- **NIDS_INTRUSION_ATM_IP**: an NIDS record marked as an intrusion whose source
  or destination IP matches a registered demo ATM IP -> MEDIUM or HIGH.
- **CROSS_LAYER_ATM_NETWORK**: at least 2 failed ATM authentication events and
  a linked NIDS intrusion for the same ATM within the window -> CRITICAL, risk
  score 95.
- **ATM_BEHAVIOR_ANOMALY**: one or more HIGH/CRITICAL ATM behavioral alerts ->
  a review incident with the maximum behavioral risk score.
- **CROSS_LAYER_ATM_BEHAVIOR_NETWORK**: a HIGH/CRITICAL ATM behavioral alert
  and a linked NIDS intrusion for the same ATM -> CRITICAL, risk score 98.

Incidents are stored in `security_incidents` in the existing SQLite database.
Fingerprints prevent the same evidence set from creating duplicate incidents
when the correlation job is run repeatedly. Risk scores are demo prioritization
indicators, not fraud probabilities or proof of compromise.

### New security endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| POST | `/security/correlations/run` | Run correlation rules; optional `window_minutes` (1–1440) |
| GET | `/security/overview` | Security incident summary and highest ATM risk |
| GET | `/security/incidents` | List incidents; supports `limit`, `severity`, `atm_id`, `status` |
| GET | `/security/atm/{atm_id}/risk` | Return demo risk indicator for a registered ATM |
| GET | `/security/network/threats` | List NIDS intrusion records; `atm_only=true` by default |

Run the correlation job after new ATM and NIDS events have been recorded:

```bash
curl -X POST "http://127.0.0.1:8000/security/correlations/run?window_minutes=10"
```

Then retrieve incidents:

```bash
curl "http://127.0.0.1:8000/security/incidents"
```

The current registered demo ATM IP mapping is defined in
`security_engine/correlation.py`; keep it synchronized with
`api/atm_routes.py` when adding or changing simulated devices.

## 8) Updated tests

Run the integrated suite from the project root:

```bash
python -m compileall -q api atm_core database feature_extraction packet_capture predictor security_engine utils tests
python -m pytest -q tests
```

The integrated tests use temporary SQLite databases and synthetic events. They verify ATM authentication and transactions, behavioral feature extraction, Isolation Forest metadata and scoring, behavioral alert deduplication, ATM/network/behavior correlation, unrelated network traffic isolation, risk scoring, and API availability.


## 9) ATM Behavioral Analytics (added)

The `atm_behavior/` package adds transaction-level behavioral anomaly analysis.
It extracts features from recent `WITHDRAW` and `DEPOSIT` audit events, groups
context by demo ATM and masked card suffix, scores the transaction pattern
with an Isolation Forest, and applies transparent review rules for velocity,
failed transaction frequency, and unusually large demo amounts. Alerts are
persisted in `atm_behavior_alerts` and deduplicated by evidence fingerprint.

The Isolation Forest baseline is fitted deterministically from 5,000 generated
synthetic-normal rows in `atm_behavior/model.py`. The upstream ATM repository's
`transactions.csv` contains only six demo/sample rows; a sanitized version is
retained at `data/atm_transactions_sample_sanitized.csv`, but it is not enough
to train or validate a reliable model. No real customer or verified bank data
is included. Scores are educational anomaly indicators, not fraud probabilities
or proof of fraud.

### ATM behavioral endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| POST | `/atm-behavior/analyze?atm_id=ATM-002&window_minutes=60` | Analyze recent transactions for one ATM (omit `atm_id` for all ATMs) |
| GET | `/atm-behavior/alerts` | Retrieve stored behavioral alerts |
| GET | `/atm-behavior/summary` | Alert summary for dashboard cards |
| GET | `/atm-behavior/model-info` | Inspect model version, features, and synthetic training provenance |

To insert clearly labelled local demo events, run `python scripts/seed_atm_behavior_demo.py`,
then call the analysis endpoint. The seed script writes synthetic records to the
local SQLite audit database; it does not contact any bank or physical ATM. After
behavior analysis, call `POST /security/correlations/run` to promote high-risk
behavior and matching network evidence into unified security incidents.

To replay the six sanitized source-repository sample rows, run
`python scripts/replay_sanitized_atm_sample.py`, then call
`POST /atm-behavior/analyze?atm_id=ATM-001&window_minutes=10080`. The replay
shifts timestamps so the most recent source row ends now while preserving the
original time gaps. This is still sample/demo data, not verified bank records.

## 10) ATM-Aware Network Monitoring (added)

The `atm_network/` package introduces a controlled synthetic network-flow
simulator tied to the three registered demo ATMs. Benign flows originate from
the selected ATM IP toward a simulated bank gateway; suspicious scenarios use
external documentation-range source IPs and target that ATM IP. Each generated
flow is sent through the existing NIDS predictor and persisted in
`intrusion_logs`, allowing the Security Correlation Engine to associate network
signals with the correct ATM.

This feature generates **flow metadata only**. It does not open a network
interface, capture packets, or transmit traffic. A NIDS label is a model
prediction and must not be interpreted as ground truth.

### ATM network endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| POST | `/atm-network/simulate` | Generate and classify 1–50 synthetic flows for a selected ATM |
| GET | `/atm-network/summary` | Per-ATM counts of logged flows and predicted intrusions |

Example request for a suspicious demo scenario:

```json
{
  "atm_id": "ATM-002",
  "scenario": "PORTSCAN",
  "count": 5
}
```

Send it to `POST /atm-network/simulate`. Supported scenarios are `BENIGN`,
`PORTSCAN`, `DOS`, `DDOS`, and `BRUTEFORCE`. After generating ATM behavioral
alerts and ATM-aware NIDS events, run `POST /security/correlations/run` to
create unified incidents when the evidence and time window match.

## PDF Security Reports

The backend exposes a downloadable PDF report endpoint:

- `GET /reports/security.pdf?days=7` — report for all demo ATMs over the last 7 days.
- `GET /reports/security.pdf?days=30&atm_id=ATM-002` — report filtered to one ATM.

The PDF includes an executive summary, network flow/intrusion metrics, ATM audit activity,
behavioral alerts, recent security incidents, network intrusion records, and scope/limitations.
The report is generated from records currently stored in the local SQLite database. It clearly
states that simulated/demo data may be present and that alerts are not proof of fraud or attack.

Install the added PDF dependency with `pip install -r requirements.txt`. The endpoint can be
connected to a future dashboard "Reports" section using a normal browser download or an HTTP GET.

## React Security Dashboard

A responsive React + Vite dashboard is included in `frontend/`. It follows the supplied Holst pink palette (`#4B0F1E` through `#F7D6DC`) and the clean card-based dashboard reference.

### Run the backend

From the project root:

```bash
pip install -r requirements.txt
uvicorn api.main:app --reload
```

### Run the React frontend

In a second terminal:

```bash
cd frontend
npm install
npm run dev
```

Open the Vite URL shown in the terminal (normally `http://localhost:5173`). The frontend reads the API base URL from `frontend/.env`; copy `.env.example` to `.env` if you need to change it. The default is `http://127.0.0.1:8000`.

The dashboard connects to the existing FastAPI endpoints for ATM network summaries, behavioral analytics, security overview, incidents, and PDF reporting. The network simulation card posts synthetic scenarios to `/atm-network/simulate`. The PDF report page opens `/reports/security.pdf` with the selected period and optional ATM filter.

**Demo-data note:** if the backend has no records yet, the overview uses clearly illustrative sample trend and incident rows for visual layout; live summary metrics are loaded from the API when available. The weekly chart is illustrative and is not represented as measured historical telemetry.

## Dashboard users (auto-increment IDs)

The `users` table is initialized automatically when the API starts. Its `id` column is
`INTEGER PRIMARY KEY AUTOINCREMENT`, so SQLite assigns the next ID when a new account
is registered. A returning user keeps the same ID on login. Passwords are stored as
PBKDF2-HMAC-SHA256 hashes with individual random salts; plaintext passwords are never
stored or returned.

Demo endpoints:

- `POST /users/register` — create an account (`username`, `password`, optional `email`).
- `POST /users/login` — verify credentials and return the existing user ID.

These are basic prototype account endpoints, not production-grade authentication:
add HTTPS, rate limiting, secure session/JWT handling, password-reset controls, and
role-based authorization before any real deployment.

## 7) UNSW-NB15 binary model and Passed / Unpassed logging

A second NIDS model trained on `UNSW-NB15_3.csv` is installed separately under
`models/unsw_nb15/`. The existing CICIDS2017 predictor and its 47-feature flow
contract are intentionally preserved: the two datasets have different schemas
and must not share feature vectors.

- `GET /health/unsw` checks whether the UNSW-NB15 model can be loaded.
- `POST /predict/unsw` accepts the 43 trained UNSW-NB15 feature columns under
  `features`. It returns `status: "Unpassed"` for predicted attacks and
  `status: "Passed"` for predicted normal traffic, then persists the result in
  `intrusion_logs`.
- New log rows include `status` and `model_source` (`UNSW-NB15`). The database
  migration only adds columns and retains existing records.

The UNSW endpoint requires a feature object matching the trained UNSW schema;
raw CICIDS2017 flow features from the existing synthetic sniffer cannot be sent
there directly. A capture/feature-extraction adapter for UNSW-NB15 must be built
before live/simulated sniffer traffic can use this model. Do not treat the
UNSW-NB15 benchmark as proof of performance on real bank traffic.

Example request shape (all 43 feature fields are required):

```json
{
  "src_ip": "192.0.2.10",
  "dst_ip": "198.51.100.20",
  "src_port": 49152,
  "dst_port": 80,
  "features": {
    "sport": 49152, "dsport": 80, "proto": "tcp", "state": "FIN",
    "dur": 0.12, "sbytes": 120, "dbytes": 340, "sttl":  64,
    "dttl":  64, "sloss": 0, "dloss": 0, "service": "http",
    "Sload": 1000, "Dload": 2000, "Spkts": 2, "Dpkts": 3,
    "swin": 0, "dwin": 0, "stcpb": 0, "dtcpb": 0,
    "smeansz": 60, "dmeansz": 113, "trans_depth": 0,
    "res_bdy_len": 0, "Sjit": 0, "Djit": 0, "Sintpkt": 0,
    "Dintpkt": 0, "tcprtt": 0, "synack": 0, "ackdat": 0,
    "is_sm_ips_ports": 0, "ct_state_ttl": 0, "ct_flw_http_mthd": 0,
    "is_ftp_login": 0, "ct_ftp_cmd": 0, "ct_srv_src": 1,
    "ct_srv_dst": 1, "ct_dst_ltm": 1, "ct_src_ltm": 1,
    "ct_src_dport_ltm": 1, "ct_dst_sport_ltm": 1, "ct_dst_src_ltm": 1
  }
}
```

Replace the illustrative values (including `sttl` and `dttl`) with measured
flow values. Never send placeholder values as if they were captured traffic.
