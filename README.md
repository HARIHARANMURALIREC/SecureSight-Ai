<div align="center">

<img src="frontend/public/favicon.svg" alt="SecureSight AI shield" width="72" />

# SecureSight AI

### Scan. Monitor. Understand. Fix.

AI-powered security posture monitoring for small-business websites.

<p>
  <a href="#quick-start">Quick start</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#security-model">Security model</a>
</p>

<img src="docs/assets/security-loop.png" alt="SecureSight security improvement loop" width="900" />

</div>

SecureSight AI turns security maintenance into a clear feedback loop:

> **SCAN → DETECT → ALERT → EXPLAIN → FIX → RESCAN → VERIFY**

Traditional scanners leave small teams with a list of intimidating findings. SecureSight AI watches for changes, shows evidence, explains the impact in plain language, and gives an actionable next step.

> **Authorized defensive use only.** Scan websites you own or are explicitly authorized to assess. SecureSight performs non-destructive posture checks; it is not an exploitation or penetration-testing tool.

## See it in action

<p align="center">
  <img src="docs/assets/dashboard.png" alt="SecureSight AI security dashboard" width="48%" />
  <img src="docs/assets/quick-scan.png" alt="SecureSight AI quick scan screen" width="48%" />
</p>

<p align="center">
  <img src="docs/assets/scan-detail.png" alt="SecureSight AI scan findings and remediation view" width="80%" />
</p>

The interface is designed for fast decisions: health at a glance, evidence behind every finding, and remediation guidance beside the result.

## Why SecureSight?

| Challenge | SecureSight answer |
| --- | --- |
| “What changed?” | Finding fingerprints, scan history, and comparisons |
| “Is my site actually safer?” | Deterministic 0–100 score plus rescan verification |
| “What does this warning mean?” | AI explanations written for non-security specialists |
| “What about vendors and scripts?” | Third-Party Risk Inheritance Score with domain-level findings |
| “How do I watch many sites?” | Website inventory, bulk CSV import, scheduling, and alerts |

## Feature highlights

### Security scanning

- HTTPS, TLS metadata, certificate expiry, redirects, and uptime signals
- Security headers: CSP, HSTS, clickjacking, referrer, permissions, and content type protection
- Cookie flags and information-disclosure checks without storing cookie values
- Mixed-content detection and CORS/CSP quality scoring
- DNS and email posture checks for SPF, DMARC, and DKIM signals
- Technology fingerprinting and passive certificate-transparency subdomain discovery
- SSRF protection with safe redirect validation and blocked private, metadata, and unsafe-port targets

### Risk intelligence and communication

- Deterministic security score with severity bands and evidence
- Separate **Your Security Score**, **Vendor Risk Score**, and **Combined Exposure**
- Third-party script, stylesheet, iframe, and tag-manager detection
- Shared vendor assessment cache with configurable TTL and a per-scan domain cap
- Groq-powered remediation, Copilot, Security Coach, and plain-language explanations
- In-app notifications, meaningful-event email alerts, digests, and nudges
- PDF assessment reports

### Operations

- Quick Scan without website registration
- Saved websites with continuous monitoring and APScheduler worker
- Bulk import from CSV or pasted URL lists with preview, validation, deduplication, and limits
- Demo Environment for repeatable product walkthroughs

## How it works

1. **Enter a URL** — run a Quick Scan or add the site to monitored inventory.
2. **Collect safe signals** — the scanner uses bounded GET/HEAD requests, strict timeouts, redirect limits, and SSRF validation.
3. **Score and explain** — findings are deduplicated, severity-weighted, and paired with evidence and remediation.
4. **Assess exposure** — external resources are normalized to vendor domains and assessed separately from the primary score.
5. **Alert on change** — the worker compares fingerprints and notifies the user about meaningful changes.
6. **Rescan to verify** — confirm that the security posture improved after the fix.

## Architecture

<p align="center">
  <img src="docs/assets/architecture.png" alt="SecureSight AI architecture diagram" width="900" />
</p>

| Layer | Technology | Responsibility |
| --- | --- | --- |
| Frontend | React, Vite, TypeScript, Tailwind | Dashboard, scans, reports, settings, visualizations |
| API | FastAPI, Pydantic | Authenticated REST endpoints and orchestration |
| Scanner | Python, httpx, BeautifulSoup | Passive website and third-party posture checks |
| Data | SQLAlchemy, PostgreSQL / SQLite | Users, websites, scans, findings, alerts, vendor cache |
| Worker | APScheduler | Monitoring schedules, comparisons, notifications, heartbeat |
| AI | Groq, deterministic fallback | Remediation and non-technical explanations |
| Notifications | Resend + in-app inbox | Meaningful security alerts and summaries |

## Technology stack

<p align="center">
  <a href="https://react.dev/" title="React"><img src="https://img.shields.io/badge/React-20232A?style=for-the-badge&logo=react&logoColor=61DAFB" alt="React" /></a>
  <a href="https://www.typescriptlang.org/" title="TypeScript"><img src="https://img.shields.io/badge/TypeScript-3178C6?style=for-the-badge&logo=typescript&logoColor=white" alt="TypeScript" /></a>
  <a href="https://vite.dev/" title="Vite"><img src="https://img.shields.io/badge/Vite-646CFF?style=for-the-badge&logo=vite&logoColor=white" alt="Vite" /></a>
  <a href="https://tailwindcss.com/" title="Tailwind CSS"><img src="https://img.shields.io/badge/Tailwind_CSS-06B6D4?style=for-the-badge&logo=tailwindcss&logoColor=white" alt="Tailwind CSS" /></a>
</p>
<p align="center">
  <a href="https://www.python.org/" title="Python"><img src="https://img.shields.io/badge/Python-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python" /></a>
  <a href="https://fastapi.tiangolo.com/" title="FastAPI"><img src="https://img.shields.io/badge/FastAPI-009688?style=for-the-badge&logo=fastapi&logoColor=white" alt="FastAPI" /></a>
  <a href="https://www.sqlalchemy.org/" title="SQLAlchemy"><img src="https://img.shields.io/badge/SQLAlchemy-D71F00?style=for-the-badge&logo=sqlalchemy&logoColor=white" alt="SQLAlchemy" /></a>
  <a href="https://www.postgresql.org/" title="PostgreSQL"><img src="https://img.shields.io/badge/PostgreSQL-4169E1?style=for-the-badge&logo=postgresql&logoColor=white" alt="PostgreSQL" /></a>
  <a href="https://www.sqlite.org/" title="SQLite"><img src="https://img.shields.io/badge/SQLite-003B57?style=for-the-badge&logo=sqlite&logoColor=white" alt="SQLite" /></a>
</p>
<p align="center">
  <a href="https://www.docker.com/" title="Docker"><img src="https://img.shields.io/badge/Docker-2496ED?style=for-the-badge&logo=docker&logoColor=white" alt="Docker" /></a>
  <a href="https://tanstack.com/query/latest" title="TanStack Query"><img src="https://img.shields.io/badge/TanStack_Query-FF4154?style=for-the-badge&logo=reactquery&logoColor=white" alt="TanStack Query" /></a>
  <a href="https://recharts.org/" title="Recharts"><img src="https://img.shields.io/badge/Recharts-22C55E?style=for-the-badge&logo=chartdotjs&logoColor=white" alt="Recharts" /></a>
  <a href="https://console.groq.com/" title="Groq"><img src="https://img.shields.io/badge/Groq_AI-F55036?style=for-the-badge&logo=lightning&logoColor=white" alt="Groq AI" /></a>
  <a href="https://resend.com/" title="Resend"><img src="https://img.shields.io/badge/Resend-000000?style=for-the-badge&logo=resend&logoColor=white" alt="Resend" /></a>
</p>

```text
SecureSight-Ai/
├── frontend/                 React + Vite application
├── backend/
│   ├── app/api/              Authenticated API routes
│   ├── app/scanners/         Passive scanner modules
│   ├── app/services/         Scan, alert, AI, and import orchestration
│   ├── app/models/           SQLAlchemy models
│   └── tests/                Backend test suite
├── docs/assets/              README screenshots and diagrams
├── docker-compose.yml
└── README.md
```

## Quick start

### 1. Start the backend

```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
uvicorn app.main:app --reload --port 8000
```

API documentation: <http://127.0.0.1:8000/docs>

### 2. Start the frontend

In a second terminal:

```bash
cd frontend
npm install
npm run dev
```

Open <http://127.0.0.1:5174>. The Vite proxy forwards `/api` requests to the backend on port `8000`.

### 3. Start continuous monitoring

In another terminal, from `backend/` with the virtual environment active:

```bash
python -m app.workers.scheduler
```

Quick Scan works without the worker. The dashboard reports when continuous monitoring is unavailable.

### 4. Seed the demo environment

```bash
cd backend
python -m seed
```

Default demo login: `demo@securesight.local` / `DemoPass123!`

## Configuration

Copy `backend/.env.example` to `backend/.env`.

| Variable group | Purpose |
| --- | --- |
| `APP_ENV`, `DEMO_MODE` | Environment and demo-only behavior |
| `DATABASE_URL` | PostgreSQL URL or local SQLite fallback |
| `JWT_SECRET`, `JWT_EXPIRE_MINUTES` | Authentication token settings |
| `GROQ_API_KEY`, `GROQ_MODEL` | Backend-only AI remediation |
| `RESEND_API_KEY`, `EMAIL_FROM` | Backend-only email notifications |
| `SCAN_TIMEOUT`, `MAX_REDIRECTS`, `MAX_RESPONSE_BYTES` | Scanner safety limits |
| `THIRD_PARTY_HTML_BYTES`, `THIRD_PARTY_DOMAIN_CAP`, `THIRD_PARTY_CACHE_TTL_HOURS` | Vendor risk controls |
| `MAX_WEBSITES_PER_USER`, `MAX_BULK_IMPORT_ROWS`, `MAX_BULK_IMPORT_BYTES` | Inventory and import limits |

Never commit `.env` files or place Groq/Resend credentials in the React application.

## Docker

```bash
docker compose up --build
```

The compose stack exposes the frontend on port `5173`, the API on port `8000`, and PostgreSQL on port `5432`. For the Vite development server, use the `5174` command above.

## Demo walkthrough

1. Open the landing page and sign in with the demo account.
2. Run **Quick Scan** against `https://demo-business.securesight.local`.
3. Open a finding and inspect its evidence and AI fix.
4. Add the Demo Business site under **Websites** and enable monitoring.
5. Use **Simulate Security Change** in development/demo mode.
6. Show the score drop, comparison, inbox alert, and email notification.
7. Apply the suggested remediation, rescan, and generate a PDF report.
8. Open **Third-Party Risk** to show inherited vendor exposure separately from the primary score.

## Security model

- Only non-destructive GET/HEAD-style posture checks are performed.
- Private, loopback, link-local, metadata, unsafe-port, and suspicious redirect targets are blocked.
- DNS resolution is validated before requests; IPv4-mapped and DNS64/NAT64 public addresses are handled safely.
- Cookie values are never persisted; only names and security attributes are inspected.
- Third-party checks are passive, bounded, cached, and capped per scan.
- AI output is advisory. Findings are configuration signals, not proof of exploitability.
- In production, set `APP_ENV=production`, `DEMO_MODE=false`, use a strong `JWT_SECRET`, and keep all secrets server-side.

## Tests

```bash
cd backend
pytest -q
```

The suite covers scanner behavior, SSRF protections, bulk import validation, scoring, caching, alerts, and third-party risk extraction.

## Deployment

- **Frontend:** Vercel with `VITE_API_URL` set to the public API origin
- **Backend:** Render, Railway, or another ASGI host using `uvicorn app.main:app --host 0.0.0.0 --port $PORT`
- **Worker:** a separate process running `python -m app.workers.scheduler`
- **Database:** managed PostgreSQL

## Roadmap

- Authenticated-page scanning with operator-supplied cookies stored in a vault
- Multi-page sampling with strict URL allowlists
- Organization and team workspaces
- Optional Slack/Teams connectors

## License and responsible use

SecureSight AI is intended for authorized defensive security monitoring. Do not scan systems without permission, attempt exploitation, or use the project to disrupt services.
