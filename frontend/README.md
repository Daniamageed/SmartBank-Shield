# SmartBank Shield Frontend

React 18 + Vite dashboard for the existing FastAPI backend. The frontend is separated into named dashboard components under `src/components/dashboards/` and uses shared layout/common components.

## Requirements
- Node.js 20.19+ or 22.12+
- npm 10+
- SmartBank Shield FastAPI backend running at `http://127.0.0.1:8000` (default)

## Run on Windows (PowerShell)
Open two terminals in the project root.

### Terminal 1 — backend
```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
py -m pip install -r requirements.txt
py -m uvicorn api.main:app --reload --host 127.0.0.1 --port 8000
```

### Terminal 2 — frontend
```powershell
cd frontend
Copy-Item .env.example .env
npm install
npm run dev
```
Open the Vite URL printed in the terminal (normally `http://localhost:5173`).

## Pages
- Landing and Login / account registration
- Overview
- ATM Management (administrator role)
- ATM Monitoring
- Network Threats
- Transactions
- Security Incidents
- AI Analytics
- Reports & Analytics (downloads the backend PDF report)
- Simulation Lab (submits synthetic ATM network scenarios)
- Settings

## Accounts and dashboard data
Use **Create account** on the sign-in screen to register multiple local demo accounts. A unique username and password are required; email is optional and may be shared. Sign in with the username when accounts share an email; otherwise, either the username or email works. Account records are stored in the project's local SQLite database.

Dashboard totals, event tables, and risk labels are loaded from the FastAPI endpoints and refresh automatically. Risk scores are demo prioritization indicators, not fraud probabilities or proof of compromise. Use the Simulation Lab to generate synthetic events and refresh ATM risk indicators.

### ATM Management access

ATM Management API requests require a signed-in account with the `ADMIN` or `ADMINISTRATOR` role. New accounts are analysts by default. To grant a local account administrator access, run this from the project root and replace `your-username`:

```powershell
py -c "import sqlite3; c=sqlite3.connect('database/nids.db'); c.execute('UPDATE users SET role=? WHERE username=?', ('ADMIN','your-username')); c.commit(); c.close()"
```

Sign out and back in after changing the role. The API issues an expiring bearer session at login. ATM records use the existing `database/nids.db`; the backend creates the `atm_devices` table without dropping tables or inserting sample ATMs. Any previously registered records are preserved. Device connectivity is not checked, so new devices show **Not Checked**.

ATM Monitoring recalculates registered-device risk from the last 24 hours of network logs matching the registered IP, ATM events matching the ATM ID, open behavioral alerts, and open correlated incidents. ATMs without sufficient recent security data show **Not Assessed**, not a low-risk score. Assessments use the existing rule-based scores and event associations; no AI risk predictions are generated. Last activity is based on the latest associated log, ATM event, behavior alert, or incident. The existing correlation rules evaluate every registered ATM; incident records are inserted idempotently and historical records are retained. The dashboard refreshes on entry, manual refresh, and its existing 30-second cycle.

## API integration
The API base URL is configured with `VITE_API_BASE_URL`. The default is `http://127.0.0.1:8000`. ATM Management uses the protected `GET/POST /atm-management/devices` and `GET/PUT/DELETE /atm-management/devices/{atm_id}` endpoints; ATM Monitoring uses `/atm-network/summary`. ATM risk details are available at `/security/atm/{atm_id}/risk`, and `/security/correlations/run` evaluates all registered devices. Other dashboard endpoints include `/security`, `/atm-behavior`, `/atm/events`, and `/users`. The simulation page sends synthetic flows to `/atm-network/simulate`; report downloads use `/reports/security.pdf`.

## Data and safety
This is an educational/demo system. The ATM network simulator creates synthetic flow metadata and does not capture or transmit real network traffic. No real bank or customer data is connected.

## Build for production
```powershell
npm run build
```
The production bundle is written to `dist/`.
