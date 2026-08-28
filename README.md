# SecureSight AI

**Scan. Monitor. Understand. Fix.**

AI-powered security monitoring for small-business websites.

> Traditional scanners tell you what's wrong. SecureSight AI monitors your website, alerts you when its security posture changes, explains the risk, and provides actionable AI-powered remediation guidance.

This is an **authorized defensive security tool**. It performs non-destructive posture checks (HTTPS, TLS metadata, security headers, cookie flags, redirects, information disclosure). It does **not** exploit, brute-force, steal credentials, or run denial-of-service attacks.

**Only scan websites you own or are authorized to assess.**

## Problem

Small businesses ship websites without a dedicated security team. They need a simple way to scan, watch for change, and understand how to fix issues.

## Solution

Two modes:

1. **Quick Scan** — log in, enter a URL, get a score, findings, evidence, and AI guidance. No website registration required.
2. **Continuous monitoring** — optionally save a site, schedule scans, compare fingerprints, raise in-app/email alerts, rescan after a fix.

Core loop: **SCAN → DETECT → ALERT → EXPLAIN → FIX → RESCAN → VERIFY**

## Features

- JWT auth (bcrypt password hashing)
- Safe SSRF-protected scanner
- Deterministic risk score (0–100) with severity bands
- Groq AI copilot + remediation (with fallback if the API is down)
- Optional website inventory and APScheduler worker
- Change detection via finding fingerprints
- In-app notifications + Resend email
- PDF security reports
- Demo Environment for hackathon walkthroughs

## Architecture

- **Frontend:** React, Vite, TypeScript, Tailwind, React Router, TanStack Query, Recharts, Framer Motion
- **Backend:** FastAPI, Pydantic, SQLAlchemy, Alembic, httpx
- **Worker:** APScheduler (`python -m app.workers.scheduler`)
- **Database:** PostgreSQL (SQLite fallback for local/dev)
- **AI:** Groq (backend only)
- **Email:** Resend (backend only)

```
securesight-ai/
├── frontend/          Vite React app
├── backend/           FastAPI app, scanners, worker, tests
├── docker-compose.yml
└── README.md
```

## Environment variables

Copy `backend/.env.example` to `backend/.env`.

| Variable | Purpose |
| --- | --- |
| `APP_ENV` | `development` or `production` |
| `DEMO_MODE` | Enables demo host + simulate-change control |
| `DATABASE_URL` | Postgres URL, or `sqlite:///./securesight.db` |
| `JWT_SECRET` | Signing key for access tokens |
| `GROQ_API_KEY` / `GROQ_MODEL` | Groq chat completions |
| `RESEND_API_KEY` / `EMAIL_FROM` / `EMAIL_FROM_NAME` | Alert email |
| `FRONTEND_URL` / `CORS_ORIGINS` | Links in email + CORS |
| `SCAN_TIMEOUT` / `MAX_REDIRECTS` / `MAX_RESPONSE_BYTES` | Scanner safety |
| `RATE_LIMIT` | Scan endpoint sliding window |

Frontend only needs `VITE_API_URL` (empty string uses Vite's `/api` proxy in local dev).

**Never commit `.env`. Never put Groq or Resend keys in the React app.**

## Local installation

### Backend

```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
# Tables are created on API startup. Optional: alembic upgrade head
uvicorn app.main:app --reload --port 8000
```

API docs: http://127.0.0.1:8000/docs

### Frontend

```bash
cd frontend
npm install
npm run dev
```

App: http://localhost:5173

### Worker

In a second terminal, from `backend/` with the venv active:

```bash
python -m app.workers.scheduler
```

If the worker is down, the dashboard shows **Monitoring worker unavailable**. Quick Scan still works.

### Seed demo data

```bash
cd backend
python -m seed
```

Demo login: `demo@securesight.local` / `DemoPass123!`  
This is a labeled **Demo Environment**, not a live production assessment of a real business.

## Docker

```bash
docker compose up --build
```

- Frontend: http://localhost:5173
- Backend: http://localhost:8000
- Postgres: localhost:5432

## Groq setup

1. Create an API key at https://console.groq.com
2. Set `GROQ_API_KEY` and optionally `GROQ_MODEL` (default `openai/gpt-oss-20b`) in `backend/.env`
3. Restart the API

If the key is missing or Groq fails, the UI still shows deterministic remediation and the banner: *AI analysis temporarily unavailable. Showing standard remediation guidance.*

## Resend setup

1. Create an API key at https://resend.com
2. Set `RESEND_API_KEY`, `EMAIL_FROM`, and `EMAIL_FROM_NAME`
3. Verify the sending domain in Resend for production

Emails are sent only for meaningful events (new high/critical findings, score drops, certificate issues) and only if the user enabled that preference. Email failures never block scans; the in-app alert remains.

## Deployment

- **Frontend:** Vercel — set `VITE_API_URL` to the public API origin
- **Backend / worker:** Render or Railway — run `uvicorn app.main:app --host 0.0.0.0 --port $PORT` and a second process `python -m app.workers.scheduler`
- **Database:** Managed PostgreSQL (`DATABASE_URL=postgresql+psycopg2://...`)

Set `APP_ENV=production` and `DEMO_MODE=false` so `/api/demo/simulate-change` returns 404.

## Security limitations

- Not a crawler, authenticated scanner, or penetration test
- No exploitation, payload delivery, password attacks, or DoS
- Private/loopback/metadata targets are blocked (SSRF protection)
- Cookie **values** are never stored — only names and flags
- Findings are configuration signals, not proof of exploitability

## Hackathon demo flow

1. Open the landing page, then sign in as the demo user (or register).
2. **Quick Scan** `https://demo-business.securesight.local` (Demo Environment).
3. Show score, open a finding, inspect evidence.
4. Click **Generate AI Fix**.
5. Open **Websites** → Demo Business, enable monitoring.
6. Click **Simulate Security Change** (development/demo only).
7. Show the new alert, score drop, and comparison (CSP removed).
8. Generate AI remediation, then simulate again to **resolve**.
9. Rescan / show improved score and PDF report.

## Tests

```bash
cd backend
pytest -q
```

## Future enhancements

- Authenticated-page scanning with operator-supplied cookies stored in a vault
- Multi-page sampling with a strict URL allowlist
- Slack/Teams connectors
- Organization/team workspaces
