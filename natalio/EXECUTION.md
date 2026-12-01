# Natalio Hassoun · Sprint II execution record

The [Linux run with Python 3.12 and Docker](https://github.com/ChrisGharfine/ChrisGharfine-NatalioHassoun-KarimHajjAli-435L/actions/runs/46770103338) built each package, ran the isolated suites, measured both revisions and exercised the three real HTTP services with PostgreSQL. The attached natalio-sprint2-execution archive contains the original output. These results describe the runner. Capture the local Postman and terminal screenshots required by the course next to the relevant explanations in Word.

| Service | Passed / failed / skipped in its new suite | Median for 40 operations before → after | SQL statements before → after | Peak sampled RSS (MiB) before → after |
|---|---|---|---|---|
| Users | 3 / 0 / 0 | 21.46 → 20.79 ms | 40 → 40 | 79.67 → 77.02 |
| Logs | 3 / 0 / 0 | 74.23 → 65.36 ms | 202 → 162 | 78.07 → 77.94 |
| Playbooks | 1 / 0 / 0 | 415.43 → 87.18 ms | 1680 → 120 | 77.51 → 77.62 |

Each timing is the median of five repetitions on an in-process SQLite workload. Users' timing distributions overlap. Its projection reads fewer fields, while the query count stays constant. Logs avoids one receipt read on each new event. Its totals include two cleanup statements. Playbooks batches history for forty actions per detail request. Its lower time and query count came with a small increase in sampled process memory. No production latency claim follows from these measurements.

The live demo confirmed all six required HTTP error statuses on each service. During the database outage each health endpoint returned 503. All three returned to service after the database and containers restarted. The MFA demo returned 403 on an unenrolled deletion, 201 on enrollment, 403 on invalid confirmation, 200 on valid confirmation, 403 on code reuse and 200 on deletion with a fresh code. The SDK delivered a Logs event with a diagnostic stack frame to the local collector, and the synthetic secret string was absent. Legacy, v1 and v2 Playbooks detail requests each returned 200. The demo asserted equality for legacy/v1 and verified the Pending count on v2.

See the [service guide](README.md) for build targets, workload details, local reproduction, and report captions.
