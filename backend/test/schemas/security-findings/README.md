# security-findings v0.1 schemas (vendored for tests)

These three JSON Schema (Draft 2020-12) files are copied from the shared
[`security-findings`](https://github.com/wahidhendrawan/security-findings)
repository, pinned to commit `9a94773ea0db36d1396e589ea956f42dcb6ca2d3`
(schema version `0.1`, GPL-3.0). They are kept vendored so the export test can
validate a VulnBoard bundle against the exact published contract without a
network call or a second checkout in CI.

`test/helpers/securityFindings.ts` registers the local files under their `$id`
and also checks the bundle invariants that JSON Schema cannot express
(referential integrity, unique IDs, summary counters), mirroring
`scripts/validate.py` from the upstream repository.

Do not edit these files here. Update them by copying a newer schema release
from upstream and refreshing the commit in this README.
