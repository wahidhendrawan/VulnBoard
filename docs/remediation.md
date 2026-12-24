# Remediation Tracking & Standard Export

VulnBoard stores findings imported from scanners or written by a pentester.
This increment turns those findings into a remediation workflow:

- lifecycle state (`open` → `triaged` → `in_progress` → `resolved` / `accepted` / `false_positive`);
- retest tracking (`not_requested` → `requested` → `passed` / `failed`);
- owner, remediation due date, notes, and a link to a Jira / Linear / GitHub issue;
- CVSS v4.0 and v3.1 base scoring, EPSS probability, and CISA KEV enrichment;
- a prioritised remediation queue with SLA status and an activity timeline;
- a standard [`security-findings` v0.1](https://github.com/wahidhendrawan/security-findings)
  bundle export for downstream tooling.

Everything below is backed by tests in `backend/src/**/*.test.ts` and runs in
CI (`.github/workflows/ci.yml`) and the Docker Compose smoke test.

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
`ticket.unlinked`, and `remediation.updated`, with the actor and a JSON change
map.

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

To build that snapshot from the public feeds, download them first (VulnBoard
performs no outbound network calls) and run the converter:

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
  `finding.update`, `finding.retest`, `finding.enrich`,
  `engagement.export_security_findings`; super-admin list/read activity is
  audited as `finding.list_all_tenants`, `finding.read_all_tenants`,
  `finding.activity_all_tenants`.

## Limitations and follow-ups

- **CVSS is base-only** (see above). Temporal/Threat and Environmental
  vectors are rejected; supporting them would need the full CVSS v4.0 macro
  scoring.
- **EPSS/KEV are snapshot driven.** VulnBoard does not poll FIRST or CISA on a
  schedule. The operator downloads feeds and runs the converter. Enrichment
  only updates CVEs present in the snapshot; it does not clear KEV flags for
  CVEs missing from a later snapshot.
- **Ticket sync is link-only.** `ticketUrl`/`ticketKey`/`ticketProvider` store
  and display a link to Jira/Linear/GitHub; VulnBoard does not create tickets
  or poll their state. That keeps the deployment free of external credentials.
- **Queue filtering/pagination:** DB filters (`status`, `severity`, `owner`,
  `kev`, `cve`, `engagementId`) run in SQL; `overdue` and priority sorting run
  in memory over the filtered set. This is appropriate for a consultant's
  tenant but would need SQL-side scoring for very large datasets.
- **One evidence record per finding.** VulnBoard stores evidence as one text
  field; multiple attachments per finding are not modelled yet.
- **Asset granularity is the engagement scope.** Per-finding assets (host,
  endpoint, file) are not stored separately.
- **No frontend UI yet.** The remediation workflow is API-first; the existing
  engagement detail view still creates reports as before. A remediation panel
  is the natural next UI increment.
- **Activity retention:** the detail endpoint returns the latest 200 events.
