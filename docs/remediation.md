# Remediation Tracking & Standard Export

VulnBoard stores findings imported from scanners or written by a pentester.
This increment turns those findings into a remediation workflow:

- lifecycle state (`open` → `triaged` → `in_progress` → `resolved` / `accepted` / `false_positive`);
- retest tracking (`not_requested` → `requested` → `passed` / `failed`);
- owner, remediation due date, notes, and a link to a Jira / Linear / GitHub issue;
- one-click ticket creation in Jira, Linear or GitHub (the issue link is stored
  on the finding, no copy/paste required);
- a remediation queue and finding workspace in the web UI (filters, SLA badges,
  retest actions, owner/note editing, activity timeline and ticket creation);
- CVSS v4.0 and v3.1 base scoring, EPSS probability, and CISA KEV enrichment;
- a prioritised remediation queue with SLA status and an activity timeline;
- a standard [`security-findings` v0.1](https://github.com/wahidhendrawan/security-findings)
  bundle export for downstream tooling.

Everything below is backed by tests in `backend/src/**/*.test.ts` and
`frontend/src/**/*.test.tsx`, and runs in CI (`.github/workflows/ci.yml`) and
the Docker Compose smoke test.

## Data model

The `Finding` model gains these columns (migration
`20261224114414_add_remediation_tracking`):

| Group | Fields |
| --- | --- |
| Lifecycle | `status` (`open`, `triaged`, `in_progress`, `resolved`, `accepted`, `false_positive`), `retestStatus` (`not_requested`, `requested`, `passed`, `failed`), `resolvedAt`, `retestedAt` |
| Ownership | `owner`, `dueDate`, `remediationNote` |
| Ticket | `ticketProvider` (`github`, `jira`, `linear`, `other`), `ticketKey`, `ticketUrl` |
| CVSS | `cvssVersion` (`4.0` or `3.1`), `cvssScore`, `cvssVector` |
| EPSS | `epssScore`, `epssPercentile`, `epssUpdatedAt` |
| KEV | `kevListed`, `kevDueDate`, `kevRansomware` |
| CVE | `cve` |
| Audit | `updatedAt` and a `FindingActivity` child table (timeline) |

Existing findings are migrated with `status = open`, `retestStatus =
not_requested`, and one backfilled `finding.imported` activity so the timeline
works for data that existed before the migration.

`FindingActivity` rows record `finding.created`, `finding.imported`,
`status.changed`, `retest.requested`, `retest.passed`, `retest.failed`,
`retest.reset`, `risk.updated`, `risk.enriched`, `ticket.linked`,
`ticket.unlinked`, `ticket.created`, and `remediation.updated`, with the actor
and a JSON change map.

## Workflow rules

`PATCH /api/findings/:id` enforces these rules; the retest endpoint applies
them too:

1. A finding can only be `resolved` after a passed retest. Set
   `status: "resolved"` together with `retestStatus: "passed"`, or call
   `POST /api/findings/:id/retest` with `{"result": "passed"}`.
2. `retestStatus: "passed"` is only valid while `status` is `resolved`.
3. `accepted` and `false_positive` require a non-empty `remediationNote`.
4. Reopening a `resolved` finding resets `retestStatus` to `not_requested`
   and clears `resolvedAt` / `retestedAt`, unless the request names a retest
   outcome explicitly (for example `{"status":"in_progress","retestStatus":"failed"}`).
5. `resolvedAt` is set when a finding becomes `resolved`; `retestedAt` is set
   when a retest passes or fails. Clearing `status` below `resolved` clears
   `resolvedAt`.
6. KEV metadata (`kevDueDate`, `kevRansomware`) cannot be set while
   `kevListed` is false. Setting `kevListed: false` clears inherited KEV
   metadata unless it is supplied in the same request.
7. Removing `ticketUrl` clears `ticketProvider` and `ticketKey` unless they
   are supplied in the same request. When a ticket URL is added without a
   provider, the provider is inferred from the host:
   `github.com` → `github`, `*.atlassian.net` → `jira`,
   `*.linear.app` → `linear`, anything else (including self-hosted Jira) →
   `other`. Set `ticketProvider` explicitly for self-hosted URLs.
8. Patching a nullable field with `null` clears it; omitting the field keeps
   the stored value. Unknown fields are rejected with HTTP 400.

`POST /api/findings/:id/retest` takes `{"result": "passed" | "failed",
"note"?: "..."}`:

| Result | Effect |
| --- | --- |
| `passed` | `status = resolved`, `retestStatus = passed`, sets `retestedAt` and `resolvedAt`, optionally replaces `remediationNote` |
| `failed` | `status = in_progress`, `retestStatus = failed`, sets `retestedAt`, clears `resolvedAt`, optionally replaces `remediationNote` |

## Priority and SLA

Risk derived fields are computed on read; they are never stored stale. Each
finding response from `/api/findings*` carries a `risk` object.

**Priority** is deterministic and explainable:

```
severity base: Critical 90 · High 70 · Medium 45 · Low 20
+ CVSS uplift:  max(0, cvssScore × 10 − severity base)
+ EPSS boost:   epssScore × 15                    (0–15)
+ KEV bonus:    20, or 25 when kevRansomware=true
-----------------------------------------------------
score = min(100, raw)        closed findings score 0 and get label "closed"
P0 ≥ 85 · P1 65–84 · P2 40–64 · P3 < 40
```

Closed statuses are `resolved`, `accepted`, and `false_positive`. Their
priority factors are still returned for display, but they are scored 0 and
excluded from the `byPriority` summary buckets.

**SLA due date** is derived from creation time by severity:

| Severity | Target |
| --- | --- |
| Critical | 7 days |
| High | 14 days |
| Medium | 30 days |
| Low | 90 days |

The effective due date is `min(explicit dueDate ?? SLA due date, kevDueDate if
present)`. `risk.sla` reports `effectiveDueDate`, `dueSource`
(`sla`, `explicit`, or `kev`), `status` (`on_track`, `due_soon`, `overdue`, or
`closed`), `overdue`, and `daysUntilDue` (rounded up; negative when overdue).
A finding is `due_soon` within three days of the effective due date.

## API

All endpoints require a Bearer JWT and are tenant scoped. Reads need `viewer`;
writes need `editor`. Super admins can add `?all_tenants=true`; such reads are
audited.

### List the remediation queue

`GET /api/findings?status=in_progress&severity=high&kev=true&overdue=true&sort=priority&limit=50&offset=0`

Filters: `engagementId`, `status`, `retestStatus`, `severity`, `owner`, `cve`,
`kev` (`true`/`false`), `overdue` (`true`/`false`). Sorts: `priority`
(default), `due`, `created`. `limit` is 1–500 (default 100).

The response is `{ items, total, limit, offset, summary }`. `summary` contains
`total`, `open`, `overdue`, `dueSoon`, `kevListed`, `byStatus`, `bySeverity`,
and `byPriority`. `overdue` filtering is applied after the risk calculation
(see limitations).

### Read a finding and its timeline

- `GET /api/findings/:id` → finding + `risk` + up to 200 `activities`, newest first.
- `GET /api/findings/:id/activity` → `{ findingId, items }`.

Activity `metadata` is parsed from the stored JSON string.

### Update remediation state

```bash
curl -X PATCH http://localhost:4000/api/findings/$FINDING_ID \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{
    "cve": "CVE-2026-12345",
    "owner": "appsec@example.test",
    "dueDate": "2026-12-31",
    "cvssVersion": "4.0",
    "cvssVector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
    "ticketUrl": "https://github.com/acme/portal/issues/7"
  }'
```

The response is the updated finding with `risk` and the new `activity` (or
`activity: null` for a no-op patch). The request is audited as
`finding.update`.

### Record a retest

```bash
curl -X POST http://localhost:4000/api/findings/$FINDING_ID/retest \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"result": "passed", "note": "Verified fixed on staging."}'
```

Audited as `finding.retest`.

### Check ticket provider configuration

`GET /api/findings/ticket-providers` reports which ticket providers have their
credentials configured:

```json
{
  "providers": [
    { "provider": "github", "configured": false, "missing": ["GITHUB_TICKET_TOKEN", "GITHUB_TICKET_REPO"] },
    { "provider": "jira", "configured": false, "missing": ["JIRA_BASE_URL", "JIRA_EMAIL", "JIRA_API_TOKEN", "JIRA_PROJECT_KEY"] },
    { "provider": "linear", "configured": false, "missing": ["LINEAR_API_KEY", "LINEAR_TEAM_ID"] }
  ]
}
```

Only missing variable *names* are returned; values are never exposed. The
remediation UI uses this to show the available "Create ... issue" actions.

### Create a ticket

`POST /api/findings/:id/ticket` creates an issue in a configured provider and
links it to the finding:

```bash
curl -X POST http://localhost:4000/api/findings/$FINDING_ID/ticket \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"provider": "jira"}'
```

`provider` is optional. When it is omitted, the only configured provider is
used; when several are configured the API returns HTTP 400 and asks for one.
The finding must not already have a `ticketUrl` (HTTP 409 otherwise). See
[Ticket creation](#ticket-creation) for credentials, payload and error
semantics.

### Import EPSS / CISA KEV enrichment

`POST /api/findings/enrich` accepts a normalized snapshot and updates every
finding in scope whose `cve` appears in it:

```json
{
  "epss": [
    { "cve": "CVE-2026-12345", "score": 0.42, "percentile": 0.91, "updatedAt": "2026-12-23" }
  ],
  "kev": [
    { "cve": "CVE-2026-12345", "dueDate": "2026-12-30", "ransomware": true }
  ]
}
```

`epss[].updatedAt` is optional (defaults to import time), as are
`kev[].dueDate` and `kev[].ransomware` (defaults to `false`). Each array is
capped at 1,000 entries. The response reports `epssEntries`, `kevEntries`,
`matchedCves`, `unmatchedCves`, `findingsMatched`, `findingsUpdated`,
`epssUpdated`, `kevUpdated`, and `unchanged`. Updates happen in one
transaction; each changed finding gets a `risk.enriched` activity. The import
is audited as `finding.enrich`.

To build that snapshot from the public feeds, download them first (the threat
intel path performs no outbound network calls; only an explicit ticket-create
request calls a provider) and run the converter:

```bash
# FIRST EPSS CSV (epss_scores-current.csv.gz) and CISA KEV JSON
node dist/scripts/buildThreatIntel.js --epss epss.csv --kev kev.json -o snapshot.json
# or from a dev checkout:
npm run threat-intel:snapshot -- --epss epss.csv --kev kev.json -o snapshot.json

curl -X POST http://localhost:4000/api/findings/enrich \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  --data-binary @snapshot.json
```

The EPSS converter reads the `cve,epss,percentile,date` header (reordered
columns are fine) and skips `#` comment lines. The KEV converter accepts the
CISA `{ "vulnerabilities": [...] }` document or a bare array and reads
`cveID`/`cve`, `dueDate`, and `knownRansomwareCampaignUse` (or `ransomware`).
Malformed rows fail with a clear error instead of being silently dropped.

### Export a `security-findings` v0.1 bundle

```bash
curl -H "Authorization: Bearer $TOKEN" \
  http://localhost:4000/api/engagements/$ENGAGEMENT_ID/export/security-findings \
  -o bundle.json
```

The response is an attachment named
`vulnboard-<engagement-id>-security-findings.json`, audited as
`engagement.export_security_findings`. The bundle validates against the shared
`security-findings` v0.1 schemas; see the mapping table below.

## Ticket creation

`POST /api/findings/:id/ticket` turns a finding into a real issue. VulnBoard
builds the title and Markdown body (summary, remediation context table, impact,
recommendation, evidence, backlink) and calls the provider's API. The returned
key and URL are stored as `ticketKey` / `ticketUrl` / `ticketProvider`, an
activity row with action `ticket.created` is appended, and the request is
audited as `finding.ticket_create`.

### Credentials

Ticket credentials are read from the backend environment only; they are never
accepted from a request, and the destination endpoints are fixed. Configure at
least one provider:

| Provider | Variables | Notes |
| --- | --- | --- |
| GitHub | `GITHUB_TICKET_TOKEN`, `GITHUB_TICKET_REPO` | Token needs `issues: write` on the repo (`owner/repo`). Calls `POST https://api.github.com/repos/<repo>/issues`. |
| Jira | `JIRA_BASE_URL`, `JIRA_EMAIL`, `JIRA_API_TOKEN`, `JIRA_PROJECT_KEY` | `JIRA_BASE_URL` must be `https://` (Cloud `https://<site>.atlassian.net` or self-hosted); `JIRA_ISSUE_TYPE` defaults to `Task`. Uses `POST <base>/rest/api/2/issue` with basic auth and stores `<base>/browse/<key>`. Set `JIRA_ALLOW_HTTP=true` only for a trusted self-hosted Jira over `http://`. |
| Linear | `LINEAR_API_KEY`, `LINEAR_TEAM_ID` | Calls `https://api.linear.app/graphql` (`issueCreate`). The team id is the target team. |

`VULNBOARD_PUBLIC_URL` is optional; when set, the issue body links back to
`<url>/remediation?finding=<id>`.

### Behaviour and errors

| Situation | Response |
| --- | --- |
| Finding is outside the caller tenant / unknown | 404 |
| Caller lacks `editor` | 403 |
| Unknown request fields or unsupported provider | 400 |
| Several providers configured and `provider` omitted | 400 with the configured list |
| Requested provider (or all providers) not configured | 503 with `missing` variable names |
| Finding already has a ticket link | 409 with the existing link |
| Provider rejects the request or is unreachable | 502 with a sanitized provider message and `provider`; the finding is left untouched |
| Success | 201 with the updated finding, `risk`, `activity` and `ticket` |

The body is capped at 12,000 characters and the title at 250; an oversized body
is truncated with a note and `ticket.truncated` is `true`. Both success and
failure responses are safe to show to an editor: tokens and authorization
headers are never echoed.

Security notes: only fixed provider endpoints are called (no user-supplied
destination URL or token), the Jira base URL rejects embedded credentials and
plain `http://` unless `JIRA_ALLOW_HTTP=true`, and provider requests time out
after 15 seconds. Outbound calls happen only on an explicit create request.

Limitations: creation is one-way. VulnBoard does not poll issue state, sync
comments or reopen/close findings from the ticket, and Jira descriptions are
sent as the REST v2 plain-text field (Markdown renders as readable text, not
rich formatting). Only one target per provider is configurable (one GitHub repo,
one Jira project, one Linear team), and labels/assignees are not set. Evidence
text is included in the issue body, so only create tickets for findings whose
evidence is safe to share with the ticket audience. There is no distributed
lock; two simultaneous create requests for the same finding could both create
an issue, although the second link update is last-write-wins. If the database
update fails after the provider accepted the issue, the issue exists without a
link; create the link with `PATCH /api/findings/:id` using the issue URL.

## Remediation UI

The frontend adds a **Remediation** page (`/remediation`, linked from the header
and from each engagement detail) that talks only to the APIs above:

- summary cards for total, open, overdue, due-soon and KEV-listed findings;
- status, severity, KEV, SLA and sort controls mapped to the queue query
  parameters, plus an engagement filter via `/remediation?engagementId=<id>`;
- queue rows showing priority, severity, status, SLA countdown, owner, due
  date, CVE and ticket indicators;
- a finding workspace with the risk summary, owner/due date/status/note form,
  retest actions ("Request retest", "Record retest passed/failed"), ticket link
  or provider create buttons, finding content and the activity timeline;
- deep links via `/remediation?finding=<id>`, the same URL used in ticket
  backlinks.

Resolving is still server-gated: selecting `resolved` without a passed retest
returns the workflow error and shows it in the workspace. Ticket creation shows
the returned issue link or the sanitized provider error, and hides buttons when
no provider is configured (the page explains which environment variables to
set).

Tests: `frontend/src/pages/Remediation.test.tsx` (Vitest + Testing Library,
jsdom) covers queue loading and filters, engagement filtering, error/retry,
detail loading, owner/status/note updates, passed/requested retests, workflow
error display, ticket creation for a configured provider, provider failures and
the unconfigured hint. CI runs `npm run typecheck`, `npm test` and `npm run
build` for the frontend.

## CVSS support

CVSS values are accepted through `PATCH /api/findings/:id`:

| Input | Behaviour |
| --- | --- |
| `cvssVersion` + `cvssVector` | Vector is validated, base score is calculated, and the canonical vector + score are stored |
| `cvssVersion` + `cvssScore` | Score is stored as supplied (0–10); no vector |
| Both vector and score | Score must match the calculated base score within 0.1, otherwise HTTP 400 |
| `cvssVersion: "4.0"` and `cvssVector` / `cvssScore` mismatch | Rejected |
| `cvssVersion: null` | Clears version, score, and vector |

Supported base vectors:

- **CVSS v4.0**: `AV AC AT PR UI VC VI VA SC SI SA` (the 11 mandatory base
  metrics). Score calculation was cross-checked against 104,976 base
  combinations from the reference implementation.
- **CVSS v3.1**: `AV AC PR UI S C I A` (the 8 mandatory base metrics), cross-checked
  against all 2,592 base combinations.

**Limitation:** only base metrics are supported. A vector that includes Threat
(`E`) or Environmental (`CR`, `IR`, `AR`, `MAV`, ..., `MSI`, `MSA`) metrics is
rejected with HTTP 400 instead of being silently scored incorrectly. Base
scores use the CVSS defaults for those groups (E=Attacked, CR/IR/AR=High), as
the specification requires.

## `security-findings` export mapping

| Shared field | VulnBoard source |
| --- | --- |
| `id` | `vulnboard:<engagementId>:<findingId>` (stable, unique per bundle) |
| `source` | `{ tool: "VulnBoard", version, url }` |
| `title` | `finding.title` (trimmed to the 512-char schema limit) |
| `description` | `finding.description` when non-empty |
| `severity` | `Critical/High/Medium/Low` → `critical/high/medium/low`; `Info`/`Informational` → `info` |
| `status` | `finding.status` (same lifecycle vocabulary) |
| `category` | `vulnerability` |
| `created_at` / `updated_at` | `finding.createdAt` / `updatedAt`, RFC 3339 UTC |
| `asset` | Engagement scope. Exactly an http(s) URL → `type: "web_application"`, `id: scope`; any other scope → `type: "other"`, `id: scope`. `name` is the project name |
| `identifiers` | Valid `CVE-*` in `cve` → `cve: [..]`; `controlId` (≤128 chars) → `control_id` |
| `evidence` | One deterministic evidence ID per finding |
| `remediation` | `finding.recommendation` when non-empty |
| `references` | `https://nvd.nist.gov/vuln/detail/<CVE>` when a valid CVE is present |
| `attributes` | Everything else: impact, control ID, remediation state, retest, owner, due date, note, ticket, CVSS/EPSS/KEV, original severity, engagement metadata |

Evidence mapping:

- With `Finding.evidence` text: one `kind: "other"` record whose `content` is
  the text, `hash` is `sha256:<hex>` of the UTF-8 content, and `size_bytes` is
  the UTF-8 byte length. `reference` is
  `vulnboard://engagements/<engagement>/findings/<finding>`.
- Without evidence text: one `kind: "reference"` record with no `content`,
  `hash`, or `size_bytes`, so the finding still satisfies the schema's
  "at least one evidence" rule.
- Evidence `collected_at` is the finding's `createdAt`; VulnBoard does not
  record a separate evidence capture time.

Bundle `summary` counts every status and severity bucket, including zeros.
Bundle `attributes.engagement` carries the engagement metadata. Stored values
that cannot be mapped (unknown severity/status, empty title) fail the export
with HTTP 422 instead of being guessed.

Validation:

- CI validates every exported bundle in tests with Ajv against the vendored
  `security-findings` v0.1 schemas plus the upstream referential-integrity
  rules (`backend/test/schemas/security-findings/`, pinned to upstream commit
  `9a94773`).
- You can also validate a downloaded bundle with the upstream validator:

```bash
python3 /path/to/security-findings/scripts/validate.py bundle.json
# OK bundle.json (bundle)
```

## Authorization, tenants and audit

- Tenant members can read and export their tenant's findings; `editor` (and
  above) can mutate. `viewer` receives 403 on mutation endpoints.
- All queries include the tenant clause. Cross-tenant IDs return 404.
  `super_admin` with `all_tenants=true` can read across tenants, and those
  reads are written to the audit log.
- Mutations and exports write `AuditLog` rows:
  `finding.update`, `finding.retest`, `finding.ticket_create`, `finding.enrich`,
  `engagement.export_security_findings`; super-admin list/read activity is
  audited as `finding.list_all_tenants`, `finding.read_all_tenants`,
  `finding.activity_all_tenants`.

## Limitations and follow-ups

- **CVSS is base-only** (see above). Temporal/Threat and Environmental
  vectors are rejected; supporting them would need the full CVSS v4.0 macro
  scoring.
- **EPSS/KEV are snapshot driven.** VulnBoard does not poll FIRST or CISA on a
  schedule. An operator (or a cron job) downloads the feeds, runs the converter
  and posts the snapshot. Enrichment only updates CVEs present in the snapshot;
  it does not clear KEV flags for CVEs missing from a later snapshot. A
  scheduled in-app refresh remains a follow-up.
- **Ticket creation is one-way.** Issues can be created in one configured
  Jira/Linear/GitHub target and their link is stored; VulnBoard does not poll
  state, sync comments or close findings from the ticket. See
  [Ticket creation](#ticket-creation) for credentials and limitations.
- **Queue filtering/pagination:** DB filters (`status`, `severity`, `owner`,
  `kev`, `cve`, `engagementId`) run in SQL; `overdue` and priority sorting run
  in memory over the filtered set. This is appropriate for a consultant's
  tenant but would need SQL-side scoring for very large datasets. The UI
  requests the API's default page (100 items) and has no paging controls; use
  the filters to narrow a larger queue.
- **One evidence record per finding.** VulnBoard stores evidence as one text
  field; multiple attachments per finding are not modelled yet.
- **Asset granularity is the engagement scope.** Per-finding assets (host,
  endpoint, file) are not stored separately.
- **The remediation UI covers the queue and workspace, not report authoring.**
  Findings created from reports appear in the queue; the engagement detail view
  still edits draft findings for report generation. Bulk actions and
  per-finding evidence attachments are not modelled.
- **Activity retention:** the detail endpoint returns the latest 200 events.
