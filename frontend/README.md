# Cypherion — Frontend

React 18 + TypeScript + Vite 6 + Tailwind CSS 3 dashboard for the Cypherion CSPM platform (AWS).

## Stack

- React 18.3, react-router-dom 6, axios
- Tailwind CSS 3 (deep navy `#0A1628`, cyan `#22D3EE`, violet `#8B5CF6`)
- Recharts (posture charts), @xyflow/react (attack-path graphs), lucide-react icons

## Run

```bash
npm install
npm run dev        # http://localhost:5173, /api proxied to http://localhost:8000
npm run build      # tsc + vite build
npm run preview    # serve the production build
```

## Config

Copy `.env.example` to `.env` and set `VITE_API_URL` (default `http://localhost:8000/api/v1`).

## Auth & demo

- Login at `/login`. Demo account: `demo@cypherion.local` / `Demo@1234` — use the
  "Login with demo account" button, and "Seed demo data" (POST `/demo/seed`) to populate
  synthetic findings/assets/scans.
- Access token + refresh token are stored in `localStorage`. On 401 the client retries
  once via `POST /auth/refresh`, then redirects to `/login`.

## Pages

Overview (score gauge, severity donut, service bar chart, posture history, recent scans,
top risky resources, remediation progress) · Assets (search/service filter/pagination/detail
drawer) · Findings (filters + detail drawer with evidence, CIS mapping, remediation steps,
copyable CLI/Terraform blocks, status change) · Attack Paths (React Flow graph) ·
Risk Intelligence (score + formula explanation) · Compliance (CIS/NIST/ISO 27001) ·
Remediation (approve/execute with confirm modal, simulated result) · Monitoring (manual
scan + cron schedules) · Reports (CSV/JSON/PDF blob download) · Notifications ·
Settings (AWS connect via role ARN + external ID, accounts, regions, demo seed/reset).

Every page fetches the real backend API — no mock data. API-down is handled with an
error banner and retry, never a crash. The DEMO/LIVE mode pill is shown in the topbar
on every page.
