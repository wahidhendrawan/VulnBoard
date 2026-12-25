# VulnBoard – Professional VAPT Report & Engagement Dashboard

[![CI](https://github.com/wahidhendrawan/VulnBoard/actions/workflows/ci.yml/badge.svg)](https://github.com/wahidhendrawan/VulnBoard/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/wahidhendrawan/VulnBoard?sort=semver)](https://github.com/wahidhendrawan/VulnBoard/releases/latest)
[![License](https://img.shields.io/github/license/wahidhendrawan/VulnBoard)](LICENSE)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/wahidhendrawan/VulnBoard/badge)](https://scorecard.dev/viewer/?uri=github.com/wahidhendrawan/VulnBoard)
[![Pages](https://img.shields.io/badge/docs-🌐-orange.svg)](https://wahidhendrawan.github.io/VulnBoard/)

A self-hosted vulnerability management platform for VAPT consultants. Generate professional reports across multiple security frameworks, manage engagements, import scanner results, and export ready-to-deliver PDFs — all with authentication and persistent storage.

---

## Features

| Category | Features |
|---|---|
| **Frameworks** | OWASP Top 10 2021 (all 10), NIST CSF 2.0, ISO 27001:2022, PCI DSS 4.0, SANS/CWE Top 25 |
| **Templates** | Executive, Technical, Full Pentest — in English and Bahasa Indonesia |
| **Authentication** | JWT + bcrypt — per-consultant workspaces |
| **Persistence** | SQLite via Prisma — all engagements, findings, reports survive restarts |
| **PDF Export** | One-click PDF via Puppeteer (Chromium headless) |
| **Scanner Import** | Burp Suite XML, OWASP ZAP JSON, Nmap XML, Nessus (.nessus), Nuclei (JSON) |
| **Remediation Tracking** | Lifecycle + retest workflow, SLA due dates, priority queue, CVSS v4.0/v3.1 base scoring, EPSS, CISA KEV, activity timeline |
| **Remediation UI** | Queue with summary cards, filters and SLA badges; finding workspace for owner/due date/status/note, retest actions, ticket links and timeline |
| **Ticket Creation** | Create Jira, Linear or GitHub issues from a finding with its remediation context; stores the ticket link and audits the action |
| **Ticket State Sync** | Poll linked Jira/Linear/GitHub tickets, post remediation comments and auto-close tickets of findings closed in VulnBoard; a closed ticket never auto-resolves a finding |
| **Scheduled Intel Refresh** | Refresh FIRST EPSS + CISA KEV from the public feeds via CLI, opt-in scheduler, automation endpoint or daily workflow; clears KEV flags that left the catalog |
| **Standard Export** | `security-findings` v0.1 bundle export (validated against the shared schemas) |
| **Findings Library** | 40+ reusable finding templates (EN + ID), searchable by category |
| **White-label** | Per-engagement logo URL + brand color |
| **Multi-language** | Reports in English and Bahasa Indonesia |
| **Docker** | Fully containerized with persistent volumes |

---

## Quick Start (Docker Compose)

```bash
cp .env.example .env
# Edit .env — set JWT_SECRET, e.g. `openssl rand -hex 32` (compose and the backend refuse to start without a 32+ char secret)

docker compose up -d
```

- Frontend: http://localhost:5173 (the browser reaches the API through nginx at `/api`)
- Backend API: http://localhost:4000 (bound to 127.0.0.1 only)

**Upgrading from an image that ran as root:** the backend now runs as the `node` user, so existing volumes need a one-time ownership fix:
```bash
docker compose run --rm --user root backend chown -R node:node /app/data
```

**Seed demo data (optional):**
```bash
docker compose exec backend npm run db:seed
# Demo login: demo@vulnboard.local / demo1234
```

---

## Development Setup

### Backend

```bash
cd backend
cp .env.example .env
npm install
npx prisma migrate dev --name init
npm run db:seed   # optional: seed finding templates + demo user
npm test          # Jest suite (remediation, CVSS, export schema validation)
npm run build
npm run dev
```

### Frontend

```bash
cd frontend
npm install
npm run dev       # UI on http://localhost:5173
npm run typecheck
npm test          # Vitest + Testing Library (remediation UI)
npm run build
```

---

## Architecture

```
VulnBoard/
├── docker-compose.yml       # Orchestration (backend + frontend + volumes)
├── .env.example             # Environment variables template
├── backend/
│   ├── Dockerfile
│   ├── prisma/
│   │   └── schema.prisma    # User, Tenant, Engagement, Finding(+Activity), Report, FindingTemplate
│   └── src/
│       ├── server.ts        # Express app entry
│       ├── scheduler.ts     # Opt-in in-process refresh/ticket-sync schedule
│       ├── db.ts            # Prisma singleton
│       ├── schemas.ts       # Zod validation schemas
│       ├── middleware/
│       │   ├── auth.ts      # JWT middleware
│       │   └── serviceAuth.ts # Static bearer token for /api/automation
│       ├── routes/
│       │   ├── auth.ts      # POST /register, /login
│       │   ├── engagements.ts
│       │   ├── findings.ts  # Remediation queue, retest, EPSS/KEV enrichment
│       │   ├── automation.ts # POST /threat-intel/refresh, /tickets/sync
│       │   ├── reports.ts   # Generate + persist report
│       │   ├── pdf.ts       # GET /reports/:id/pdf
│       │   ├── scanner.ts   # POST /burp, /zap, /nmap
│       │   ├── findingTemplates.ts
│       │   ├── frameworks.ts
│       │   └── templates.ts
│       ├── services/
│       │   ├── reportGenerator.ts       # Markdown generation engine
│       │   ├── risk.ts                  # Priority, SLA and derived risk view
│       │   ├── remediation.ts           # Lifecycle rules and change planning
│       │   ├── cvss.ts                  # CVSS v4.0 / v3.1 base scoring
│       │   ├── threatIntel.ts           # EPSS/KEV snapshot builder
│       │   ├── threatIntelApply.ts      # Validated EPSS/KEV snapshot application
│       │   ├── threatIntelRefresh.ts    # Feed download, refresh job + scheduler
│       │   ├── ticketProviders.ts       # Jira/Linear/GitHub ticket creation
│       │   ├── ticketSync.ts            # Ticket polling, comments and auto-close
│       │   ├── jobLock.ts               # In-process overlap guard for jobs
│       │   └── securityFindingsExport.ts # security-findings v0.1 bundle
│       ├── scripts/
│       │   ├── buildThreatIntel.ts      # CLI: EPSS CSV + KEV JSON -> snapshot
│       │   ├── refreshThreatIntel.ts    # CLI: scheduled EPSS/KEV refresh
│       │   └── syncTickets.ts           # CLI: poll linked tickets once
│       ├── data/
│       │   ├── frameworks.ts      # 5 frameworks, 67+ controls
│       │   ├── templates.ts       # 8 report templates (EN + ID)
│       │   └── findingTemplates.ts # 40 reusable finding templates
│       └── seed.ts          # DB seeder
└── frontend/
    ├── Dockerfile           # Multi-stage: Vite build → nginx
    ├── nginx.conf           # SPA routing + API proxy
    └── src/
        ├── api.ts           # Typed API client (axios + interceptors)
        ├── AuthContext.tsx  # Auth state management
        ├── ProtectedRoute.tsx
        ├── App.tsx          # Router + layout
        ├── pages/
        │   ├── Login.tsx
        │   ├── Register.tsx
        │   └── Remediation.tsx      # remediation queue and finding workspace
        └── components/
            └── SeverityBadge.tsx
```

---

## API Reference

| Method | Endpoint | Auth | Description |
|---|---|---|---|
| POST | `/api/auth/register` | No | Create account |
| POST | `/api/auth/login` | No | Get JWT token |
| GET | `/api/frameworks` | No | List frameworks |
| GET | `/api/templates?frameworkId=` | No | List templates |
| GET | `/api/engagements` | Yes | List user engagements |
| POST | `/api/engagements` | Yes | Create engagement |
| GET | `/api/engagements/:id` | Yes | Get engagement + findings |
| DELETE | `/api/engagements/:id` | Yes | Delete engagement |
| POST | `/api/reports` | Yes | Generate + persist report |
| GET | `/api/reports/:id/pdf` | Yes | Download PDF |
| POST | `/api/scanner/burp` | Yes | Import Burp XML |
| POST | `/api/scanner/zap` | Yes | Import ZAP JSON |
| POST | `/api/scanner/nmap` | Yes | Import Nmap XML |
| POST | `/api/scanner/nessus` | Yes | Import Nessus (.nessus) |
| POST | `/api/scanner/nuclei` | Yes | Import Nuclei JSON |
| GET | `/api/finding-templates` | No | List finding templates |
| GET | `/api/findings` | Yes | List remediation queue (filters, priority sort, summary) |
| GET | `/api/findings/:id` | Yes | Finding detail with derived risk and activity timeline |
| GET | `/api/findings/:id/activity` | Yes | Remediation activity feed |
| PATCH | `/api/findings/:id` | Yes | Update lifecycle, retest, owner, ticket, CVSS/EPSS/KEV |
| POST | `/api/findings/:id/retest` | Yes | Record a passed/failed retest outcome |
| GET | `/api/findings/ticket-providers` | Yes | Which Jira/Linear/GitHub providers are configured (missing variable names only) |
| POST | `/api/findings/:id/ticket` | Yes | Create a Jira/Linear/GitHub issue and link it to the finding |
| POST | `/api/findings/enrich` | Yes | Import an EPSS/KEV snapshot for findings with matching CVE |
| POST | `/api/automation/threat-intel/refresh` | Service token | Download EPSS/KEV feeds and refresh all tenants (CLI/workflow job) |
| POST | `/api/automation/tickets/sync` | Service token | Poll linked Jira/Linear/GitHub tickets, comment and auto-close (CLI/workflow job) |
| GET | `/api/engagements/:id/export/security-findings` | Yes | Download a `security-findings` v0.1 bundle |

---

## Remediation Tracking & Standard Export

Findings created from reports (or written directly) can be worked through a
lifecycle with retest validation, owners, due dates, ticket links, CVSS
scoring, and EPSS/CISA KEV enrichment. A finding can only be resolved after a
passed retest; accepted and false-positive outcomes require a note. The
`/api/findings` queue derives an explainable priority (`P0`–`P3`) and SLA
status from severity, CVSS, EPSS, and KEV, and records every change in a
`FindingActivity` timeline.

```bash
# flag a finding, score a CVSS v4.0 vector, and link a ticket
curl -X PATCH http://localhost:4000/api/findings/$FINDING_ID \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"cve":"CVE-2026-12345","cvssVersion":"4.0","cvssVector":"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N","ticketUrl":"https://github.com/acme/portal/issues/7"}'

# build and import an EPSS + CISA KEV snapshot (feeds downloaded separately)
node backend/dist/scripts/buildThreatIntel.js --epss epss.csv --kev kev.json -o snapshot.json
curl -X POST http://localhost:4000/api/findings/enrich \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  --data-binary @snapshot.json

# or let VulnBoard download the public feeds itself (CLI; same job exposed at
# POST /api/automation/threat-intel/refresh and by the daily workflow)
cd backend && npm run threat-intel:refresh -- --dry-run
# in Docker (dev dependencies are pruned):
# docker compose exec backend node dist/scripts/refreshThreatIntel.js --dry-run

# resolve after a passed retest and export the standard bundle
curl -X POST http://localhost:4000/api/findings/$FINDING_ID/retest \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"result":"passed","note":"Verified fixed on staging."}'
curl -H "Authorization: Bearer $TOKEN" \
  http://localhost:4000/api/engagements/$ENGAGEMENT_ID/export/security-findings \
  -o bundle.json
```

Open **Remediation** in the header (or "Open remediation queue" from an
engagement) to work the queue: filter by status/severity/KEV/SLA, update the
owner, due date, status and note, request or record retests, follow the
timeline, and create a ticket when a provider is configured.

```bash
# check which ticket providers are configured
curl -H "Authorization: Bearer $TOKEN" http://localhost:4000/api/findings/ticket-providers

# create a Jira/Linear/GitHub issue and link it to the finding
curl -X POST http://localhost:4000/api/findings/$FINDING_ID/ticket \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"provider": "jira"}'

# poll linked tickets: record state, comment on and auto-close closed findings
cd backend && npm run tickets:sync -- --provider github
# in Docker (dev dependencies are pruned):
# docker compose exec backend node dist/scripts/syncTickets.js --provider github
```

Ticket credentials come from the backend environment (`GITHUB_TICKET_*`,
`JIRA_*`, `LINEAR_*`); set one provider, or several and choose per request.
Nothing is sent to a provider until an editor clicks "Create ... issue" or
calls the endpoint, or until a ticket sync poll runs. Ticket sync uses the same
credential variables and only touches the configured targets; tokens are never
stored in the database or written to logs.

Both jobs can also run on a schedule: set `THREAT_INTEL_REFRESH_ENABLED=true`
and/or `TICKET_SYNC_ENABLED=true` for the opt-in in-process scheduler, or use
the CLI commands from cron, or configure the `VULNBOARD_URL` repository
variable and `VULNBOARD_SERVICE_TOKEN` secret for the scheduled GitHub Actions
workflows (`threat-intel-refresh.yml`, `ticket-sync.yml`). See
[docs/remediation.md](docs/remediation.md#automation-endpoints-and-workflows).

See [docs/remediation.md](docs/remediation.md) for the priority formula, SLA
table, workflow rules, ticket creation and ticket state sync, scheduled
EPSS/KEV refresh, automation endpoints and workflows, the remediation UI,
EPSS/KEV snapshot format, CVSS support, field mapping of the
`security-findings` export, and current limitations.

> CI runs the backend test suite and type-check, the frontend type-check,
> Vitest suite and production build, and the Docker Compose smoke test
> exercises the remediation workflow, ticket configuration checks, automation
> auth gating and bundle export end to end.

---

## Persistent Volumes

| Volume | Path in container | Contents |
|---|---|---|
| `db_data` | `/app/data/vulnboard.db` | SQLite database |
| `reports_data` | `/app/data/reports/` | Generated PDF files |

---

## Environment Variables

| Variable | Default | Description |
|---|---|---|
| `JWT_SECRET` | — (required) | JWT signing key, 32+ random chars (`openssl rand -hex 32`); placeholders are refused |
| `DATABASE_URL` | `file:/app/data/vulnboard.db` | Prisma SQLite path |
| `ALLOWED_ORIGIN` | `http://localhost:5173` | CORS allowed origin |
| `PORT` | `4000` | Backend port |
| `VITE_API_BASE` | `/api` | Frontend API base (build-time); `/api` goes through the nginx proxy |
| `GITHUB_TICKET_TOKEN` / `GITHUB_TICKET_REPO` | — | Optional: GitHub token (`issues: write`) and target `owner/repo` for ticket creation |
| `JIRA_BASE_URL` / `JIRA_EMAIL` / `JIRA_API_TOKEN` / `JIRA_PROJECT_KEY` | — | Optional: Jira base URL (`https://...`), account email, API token and project key |
| `JIRA_ISSUE_TYPE` / `JIRA_ALLOW_HTTP` | `Task` / `false` | Optional: Jira issue type; allow plain http only for a trusted self-hosted Jira |
| `LINEAR_API_KEY` / `LINEAR_TEAM_ID` | — | Optional: Linear personal API key and target team id |
| `VULNBOARD_PUBLIC_URL` | — | Optional: browser URL used for ticket backlinks to `/remediation?finding=<id>` |
| `VULNBOARD_SERVICE_TOKEN` | — | Optional: static bearer token (32+ chars, `openssl rand -hex 32`) for `POST /api/automation/*`; blank disables automation (503) |
| `THREAT_INTEL_REFRESH_ENABLED` / `THREAT_INTEL_REFRESH_INTERVAL_MINUTES` | `false` / `1440` | Optional: in-process EPSS/KEV refresh schedule (15–10080 min); runs on startup |
| `THREAT_INTEL_REFRESH_TENANT` | — | Optional: restrict the refresh to one tenant (blank = all tenants) |
| `THREAT_INTEL_EPSS_URL` / `THREAT_INTEL_KEV_URL` / `THREAT_INTEL_ALLOW_HTTP` | public feeds / `false` | Optional: feed mirrors (`https://` required; `ALLOW_HTTP=true` only for a trusted internal mirror) |
| `TICKET_SYNC_ENABLED` / `TICKET_SYNC_INTERVAL_MINUTES` | `false` / `15` | Optional: in-process ticket poll schedule (5–1440 min); runs on startup |
| `TICKET_SYNC_TENANT` / `TICKET_SYNC_AUTO_CLOSE` / `TICKET_SYNC_COMMENT` | — / `true` / `true` | Optional: tenant scope, auto-close and comment switches for scheduled ticket sync |

---

## Tech Stack

- **Backend**: Node.js 24 · Express · TypeScript · Prisma ORM · SQLite
- **Auth**: JWT (`jsonwebtoken`) + bcryptjs
- **Validation**: Zod
- **PDF**: Puppeteer (Chromium headless, pre-installed in Docker)
- **Frontend**: React 18 · Vite · TypeScript · react-router-dom · axios · Vitest + Testing Library
- **Containerization**: Docker Compose · nginx-unprivileged (frontend) · node:24-slim (backend), both non-root

## Security

Please report vulnerabilities privately as described in [SECURITY.md](SECURITY.md), not in a public issue.

## License

GPL-3.0. See [LICENSE](LICENSE).
