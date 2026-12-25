# Remediation Tracking & Standard Export

VulnBoard stores findings imported from scanners or written by a pentester.
This increment turns those findings into a remediation workflow:

- lifecycle state (`open` → `triaged` → `in_progress` → `resolved` / `accepted` / `false_positive`);
- retest tracking (`not_requested` → `requested` → `passed` / `failed`);
- owner, remediation due date, notes, and a link to a Jira / Linear / GitHub issue;
- one-click ticket creation in Jira, Linear or GitHub (the issue link is stored
  on the finding, no copy/paste required);
- ticket state sync: polling linked Jira / Linear / GitHub tickets, posting a
  remediation update comment and auto-closing tickets whose finding is closed
  in VulnBoard;
- scheduled EPSS / CISA KEV refresh (opt-in in-process scheduler, CLI,
  automation endpoint and scheduled GitHub Actions workflow), including stale
  KEV flag cleanup;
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

Scheduled refresh and ticket sync reuse the existing columns and record their
state in `FindingActivity`; no additional migration is required.

`FindingActivity` rows record `finding.created`, `finding.imported`,
`status.changed`, `retest.requested`, `retest.passed`, `retest.failed`,
`retest.reset`, `risk.updated`, `risk.enriched`, `ticket.linked`,
`ticket.unlinked`, `ticket.created`, `ticket.synced`, `ticket.commented`,
`ticket.auto_closed`, and `remediation.updated`, with the actor and a JSON
change map. System jobs record `actorEmail` values such as
`automation:threat-intel-refresh` and `automation:ticket-sync` with `actorId =
null`.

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

To build that snapshot from the public feeds, download them first (the snapshot
converter performs no outbound network calls; the scheduled refresh below and
explicit ticket create/sync requests are the only outbound paths) and run the
converter:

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

### Scheduled EPSS / KEV refresh

`POST /api/findings/enrich` remains the snapshot-import path. For routine
updates VulnBoard can download the public feeds itself and apply only the
entries relevant to existing findings:

| Feed | Default URL | Notes |
| --- | --- | --- |
| EPSS | `https://epss.empiricalsecurity.com/epss_scores-current.csv.gz` | FIRST EPSS gzip CSV. The current feed has no `date` column; the `score_date` from the `#` comment header is stored as `epssUpdatedAt`. |
| CISA KEV | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` | CISA catalog JSON. |

`THREAT_INTEL_EPSS_URL` / `THREAT_INTEL_KEV_URL` override the URLs (for example
an internal mirror). Both must be `https://`; `THREAT_INTEL_ALLOW_HTTP=true`
permits a trusted internal `http://` mirror. URLs with embedded credentials are
refused, and feed URLs, tokens and raw feed contents are never stored or
logged.

Each run:

1. loads every finding with a CVE in scope (`THREAT_INTEL_REFRESH_TENANT`, or
   every tenant when unset) and downloads the enabled feeds;
2. validates every feed row and retains only entries for those CVEs, so the
   400k-row EPSS catalog is not held in memory or written to the database;
3. applies the snapshot through the same validated planner as
   `POST /api/findings/enrich` (one transaction, `risk.enriched` activities
   with `source: "threat-intel-refresh"`);
4. when the KEV feed was downloaded and contains entries, clears `kevListed`,
   `kevDueDate` and `kevRansomware` for findings whose CVE is no longer in the
   catalog (activity metadata carries `stale: true`). Stale flags are **not**
   cleared when the KEV feed is skipped, empty or not fetched, so a broken or
   truncated catalog cannot wipe flags.

A failed download, an oversized feed (default 64 MiB download / 128 MiB
decompressed, 30 s timeout), a non-2xx response or a malformed row aborts the
run before anything is written. An empty `epss` feed plus a populated KEV feed
still refreshes KEV; an empty KEV feed does not clear anything.

Three ways to run it:

```bash
# 1. CLI (cron/systemd or a sidecar); prints a JSON summary to stdout.
cd backend
npm run threat-intel:refresh -- [--tenant <id>] [--dry-run] [--epss-only|--kev-only] [--no-clear-stale-kev]
#    In the Docker image (dev dependencies are pruned) use the compiled script:
#    docker compose exec backend node dist/scripts/refreshThreatIntel.js --dry-run
# 2. Opt-in in-process scheduler (runs on startup, then every interval):
#    THREAT_INTEL_REFRESH_ENABLED=true
#    THREAT_INTEL_REFRESH_INTERVAL_MINUTES=1440   (15–10080)
#    THREAT_INTEL_REFRESH_TENANT=                 (blank = all tenants)
# 3. Automation endpoint for external schedulers/workflows (see below):
curl -X POST http://localhost:4000/api/automation/threat-intel/refresh \
  -H "Authorization: Bearer $VULNBOARD_SERVICE_TOKEN" \
  -H 'Content-Type: application/json' -d '{}'
```

The CLI `--dry-run` flag downloads and plans without writing findings,
activities or audit rows. `--epss-only` / `--kev-only` refresh a single feed;
stale KEV clearing is disabled whenever the KEV feed is not part of the run.

The summary (CLI stdout, automation response and workflow log) contains
`refreshedAt`, `tenantId`, `dryRun`, `feedEntries` (`epss`, `kev` rows
downloaded), `relevantEntries` (entries retained for the scoped findings),
`findingsInScope`, `findingsMatched`, `findingsUpdated`, `epssUpdated`,
`kevUpdated`, `kevCleared`, `unchanged`, `byTenant`, and `skipped`
(`no-findings-with-cve` when there is nothing to enrich). Each affected tenant
gets an `AuditLog` row with action `finding.enrich_refresh` (system actor
`automation:threat-intel-refresh` or `automation:service-token`). A second
refresh in the same process is rejected with HTTP 409; a run already in flight
in another replica is not detected (both runs are idempotent).

The scheduled workflow `.github/workflows/threat-intel-refresh.yml` runs daily
and on `workflow_dispatch`: its `feed-check` job always downloads the live feeds
and validates them with the snapshot converter (catching feed-format drift),
then the `refresh` job calls the automation endpoint when the `VULNBOARD_URL`
repository variable and `VULNBOARD_SERVICE_TOKEN` secret are configured. Without
those settings the job prints a notice and succeeds.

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
after 15 seconds. Outbound calls in this section happen only on an explicit
create request; the opt-in background paths are described under
[Scheduled EPSS / KEV refresh](#scheduled-epss--kev-refresh) and
[Ticket state sync](#ticket-state-sync).

Limitations: creation is one-way; polling, remediation comments and auto-close
live in [Ticket state sync](#ticket-state-sync). Jira descriptions are sent as
the REST v2 plain-text field (Markdown renders as readable text, not rich
formatting). Only one target per provider is configurable (one GitHub repo,
one Jira project, one Linear team), and labels/assignees are not set. Evidence
text is included in the issue body, so only create tickets for findings whose
evidence is safe to share with the ticket audience. There is no distributed
lock; two simultaneous create requests for the same finding could both create
an issue, although the second link update is last-write-wins. If the database
update fails after the provider accepted the issue, the issue exists without a
link; create the link with `PATCH /api/findings/:id` using the issue URL.

## Ticket state sync

Ticket sync polls linked Jira, Linear and GitHub tickets and reconciles them
with the VulnBoard remediation workflow. It reuses the provider credentials and
target configuration from [Ticket creation](#ticket-creation); a provider must
be fully configured before any of its tickets are polled.

### What a poll does

For every finding in scope that has a `ticketUrl` and a supported provider:

1. **Poll** the remote ticket state:
   - GitHub: `/repos/<repo>/issues/<n>` → `open` / `closed`;
   - Jira: `<JIRA_BASE_URL>/rest/api/2/issue/<key>?fields=status` → closed when
     the status category is `done`;
   - Linear: `issue(id:)` → closed when the workflow state type is `completed`
     or `canceled`.
2. **Record state changes.** The first observation and every later change
   writes a `ticket.synced` activity with the provider key/URL, remote state and
   previous state. The state is derived from the newest `ticket.synced` /
   `ticket.auto_closed` activity, so no schema change is needed.
3. **Comment and auto-close closed findings.** When the finding is closed in
   VulnBoard (`resolved`, `accepted`, `false_positive`) and the ticket is still
   open:
   - with `comment` enabled (default), post one remediation-update comment
     (status, retest, priority, owner, CVE, effective due date and a backlink to
     the finding; no description/evidence payload);
   - with `autoClose` enabled (default), transition the ticket to a done state
     (GitHub PATCH `state: "closed"`; Jira first transition whose target category
     is `done`; Linear first team workflow state of type `completed`).

   The comment carries a `ticket.commented` activity and the close carries a
   `ticket.auto_closed` activity, both keyed by a closure identity
   (`resolved:<resolvedAt ISO>` for resolved findings, otherwise the closed
   status). That makes the actions idempotent: a repeat poll only reads the
   ticket; if a previous run posted the comment but failed to close, the retry
   skips the comment and only closes; and once VulnBoard has auto-closed a
   ticket for a closure, a manual reopen is respected (it is not closed again
   for that closure).

4. **A closed ticket never resolves a finding.** The retest-gated lifecycle
   stays authoritative: when the ticket is closed but the finding is still open
   the sync only records `ticket.synced` and reports the finding in
   `remoteClosedOpenFindings` for an operator to triage. Findings are never
   mutated by ticket sync.

Provider failures (network, HTTP errors, unexpected payloads, missing done
transition/state) are isolated per finding: the run continues, the failure is
counted in `failed`, and a sanitized message is returned in `errors`. Any
configured provider secret (and the Jira basic-auth blob) is redacted from
those messages before they are returned, audited or logged.

### Targets and safety rails

- Only tickets at the configured provider targets are polled: GitHub URLs must
  be `github.com` issues in `GITHUB_TICKET_REPO`, Jira URLs must be on the
  `JIRA_BASE_URL` origin (key from `/browse/<KEY>` or `ticketKey`), and Linear
  URLs must be on `linear.app` with the issue's team matching
  `LINEAR_TEAM_ID`. Mismatched links are counted as
  `skippedWrongTarget`; `ticketProvider: "other"` (for example self-hosted
  Jira without a known API base) is skipped as `skippedUnsupportedProvider`.
- All provider calls use fixed endpoints derived from configuration; request
  bodies and URLs never supply a destination or token. Tokens are never stored
  in findings/activities/audit rows, returned in responses, or logged.
- GitHub and Jira requests use the existing 15-second timeout; each finding is
  handled independently, so one bad ticket does not stop the batch.
- `autoClose` and `comment` default to `true`; both can be turned off (CLI
  `--no-auto-close` / `--no-comment`, the automation request body or
  `TICKET_SYNC_AUTO_CLOSE=false` / `TICKET_SYNC_COMMENT=false`).
- `provider` limits a run to one configured provider. Findings linked to other
  providers are counted as `skippedUnconfiguredProvider`.

### Running a sync

```bash
# CLI (cron/sidecar): exit code 1 when any ticket failed, 0 otherwise.
cd backend
npm run tickets:sync -- [--tenant <id>] [--provider github|jira|linear] \
  [--no-auto-close] [--no-comment]
# In the Docker image (dev dependencies are pruned) use the compiled script:
#   docker compose exec backend node dist/scripts/syncTickets.js

# Opt-in in-process scheduler:
#   TICKET_SYNC_ENABLED=true
#   TICKET_SYNC_INTERVAL_MINUTES=15           (5–1440)
#   TICKET_SYNC_TENANT=                       (blank = all tenants)
#   TICKET_SYNC_AUTO_CLOSE=true
#   TICKET_SYNC_COMMENT=true

# Automation endpoint (external scheduler/workflow; always all tenants):
curl -X POST http://localhost:4000/api/automation/tickets/sync \
  -H "Authorization: Bearer $VULNBOARD_SERVICE_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"provider":"github","autoClose":true,"comment":true}'
```

The summary contains `syncedAt`, `tenantId`, `autoClose`, `comment`,
`providers` (configured/unconfigured/missing variable names/config errors),
`findingsScanned`, `linkedFindings`, the skip counters
(`skippedUnsupportedProvider`, `skippedUnconfiguredProvider`,
`skippedWrongTarget`), `remoteOpen`, `remoteClosed`,
`remoteClosedOpenFindings`, `stateSynced`, `commentsPosted`, `autoClosed`,
`failed`, sanitized `errors` (capped at the first 50 failures), `byTenant`, and `skipped`
(`no-configured-provider` or `no-linked-tickets`). Each tenant with linked
tickets gets an `AuditLog` row with action `finding.ticket_sync`; repeated
no-op polls are audited too, so cron health is visible. An overlapping sync in
the same process is rejected with HTTP 409.

The scheduled workflow `.github/workflows/ticket-sync.yml` runs every six hours
and on `workflow_dispatch` (optional `provider`, `auto_close`, `comment`
inputs). It calls the automation endpoint when `VULNBOARD_URL` and
`VULNBOARD_SERVICE_TOKEN` are configured and otherwise prints a notice and
succeeds. A run with failed tickets fails the workflow after printing the
sanitized errors.

## Automation endpoints and workflows

External schedulers trigger the jobs through two service-token endpoints; the
same jobs are available as CLI commands for self-hosted cron and as opt-in
in-process schedulers:

| Endpoint | Body | Scope |
| --- | --- | --- |
| `POST /api/automation/threat-intel/refresh` | `{}` (no fields) | all tenants |
| `POST /api/automation/tickets/sync` | optional `provider`, `autoClose`, `comment` | all tenants |

Authentication is a single static bearer token from `VULNBOARD_SERVICE_TOKEN`
(at least 32 characters; generate with `openssl rand -hex 32`). It is compared
in constant time and is deliberately separate from user JWTs: the token can
only trigger these two jobs and cannot read findings, engagements or reports.
When the variable is unset, too short or a placeholder, both endpoints answer
HTTP 503; a missing or wrong token answers HTTP 401. Tokens are never echoed or
logged; requests are recorded in the audit log under the system actor
`automation:service-token`. The endpoints are covered by the global `/api`
rate limit and reject overlapping runs with HTTP 409.

To enable the scheduled workflows, configure on the repository:

- repository variable `VULNBOARD_URL` — base URL of the deployment, e.g.
  `https://vulnboard.example.com`;
- repository secret `VULNBOARD_SERVICE_TOKEN` — the same value as the backend's
  `VULNBOARD_SERVICE_TOKEN`.

Without them the workflows skip the remote call with a notice. Provider
credentials stay on the backend and are never passed to GitHub Actions. Never
commit the service token or provider credentials; `.env.example` leaves them
blank.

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
  `finding.enrich_refresh`, `finding.ticket_sync`,
  `engagement.export_security_findings`; super-admin list/read activity is
  audited as `finding.list_all_tenants`, `finding.read_all_tenants`,
  `finding.activity_all_tenants`. Automation runs are attributed to the system
  actor (`automation:service-token` or the job's `automation:*` actor) and are
  written per affected tenant; a refresh with no candidate findings and no
  explicit tenant has no tenant to attribute and is not audited.

## Limitations and follow-ups

- **CVSS is base-only** (see above). Temporal/Threat and Environmental
  vectors are rejected; supporting them would need the full CVSS v4.0 macro
  scoring. Ticket sync does not change CVSS behaviour.
- **EPSS/KEV refresh limitations.** The refresh downloads the full public
  feeds on every run (no conditional requests or incremental updates) and
  validates every row, so a malformed row anywhere in a feed aborts the whole
  run. Only CVEs already present on findings are stored. EPSS scores are never
  cleared when a CVE disappears from the EPSS file; only KEV flags are cleared,
  and only when the KEV feed itself was downloaded, non-empty and `clearStaleKev`
  is enabled. In-process scheduling is per replica: the 409 lock only guards
  one process, and multiple replicas, the CLI and the automation endpoint can
  run concurrently (both are idempotent, but feed downloads are duplicated).
  The scheduler runs on startup by default, so an operator should use either
  the scheduler or an external cron, not both. Default feed URLs and sizes are
  not configurable from a request; size/timeout tuning variables
  (`THREAT_INTEL_MAX_FEED_BYTES`, `THREAT_INTEL_MAX_UNCOMPRESSED_BYTES`,
  `THREAT_INTEL_FEED_TIMEOUT_MS`) are read from the environment only.
- **Ticket sync is one-way and poll-based.** VulnBoard posts comments and closes
  tickets, but it does not import ticket comments into the timeline, reopen
  tickets for reopened findings, or react to provider webhooks; changes are
  observed on the next poll. Findings are never auto-resolved from a closed
  ticket. GitHub tickets must belong to `GITHUB_TICKET_REPO` and Jira tickets
  must be on `JIRA_BASE_URL`; self-hosted Jira links and other providers are
  skipped. Comment/close are separate provider calls, so a partial failure can
  leave a comment without a close until the next poll retries the close; no
  distributed lock prevents concurrent polls across replicas, and two
  simultaneous replicas could both attempt a comment before either records the
  `ticket.commented` activity. Jira comments are posted as REST v2 text
  (Markdown shows literally), Linear closes with the team's first `completed`
  state, and labels/assignees are not changed. Activity-based idempotency is
  per closure: reopening and re-closing as `accepted`/`false_positive` reuses
  the same closure key and therefore does not comment/close again unless the
  finding was `resolved` with a new `resolvedAt`.
- **Ticket creation remains one-way.** See [Ticket creation](#ticket-creation)
  and [Ticket state sync](#ticket-state-sync) for credentials, behaviour and
  limits.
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
