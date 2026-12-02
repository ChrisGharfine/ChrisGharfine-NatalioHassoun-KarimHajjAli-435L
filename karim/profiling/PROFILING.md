# Profiling and optimization

Tools: cProfile (CPU by function), line_profiler (time per line of the hot functions), memory_profiler (memory over the run and per line), and coverage through pytest-cov in the build.

## How it was measured

`profile_service.py` runs a fixed workload against each service in-process through Flask's test client, on the isolated `karim_pytest` database, with Users and Assets replaced by doubles so the numbers are only my code and PostgreSQL. Each workload is run 5 times and the median is used. cProfile, line_profiler and memory_profiler each get a separate pass so they don't skew the timing run.

| Service | Data | Requests per run |
|---|---|---|
| Incidents | 150 incidents, 3 notes each | 100 incident detail GETs + 10 list GETs |
| Vulnerabilities | 150 vulnerabilities | 100 PUTs (CVSS update) + 9 searches |
| Notifications | 20,000 notifications | 60 inbox GETs + 10 searches |

Machine: Windows 11 laptop, Python 3.13.2, PostgreSQL 17 in Docker. Absolute numbers depend on the machine; the before/after comparison is what matters.

## What the profiles showed

**Incidents.** Most of the time went to `psycopg` opening connections (`_connect_gen`, `select.select`), not to queries. `get_incident_with_notes` called `get_incident_by_id` and `get_notes_for_incident`, and each opened its own connection, so every detail GET paid for two connections.

**Vulnerabilities.** Same pattern on PUT: the handler checked that the vulnerability existed using one connection, then opened a second connection for the update and its audit event.

**Notifications.** Here connections were not the problem. The top function by own time was `jsonify_row`: about 466,000 calls per run, each doing an `isinstance` check on every value of the row (around 8 million `isinstance` calls in total) just to find the two or three timestamp columns.

## The three optimizations

1. **Incidents: one connection per detail request.** `get_incident_with_notes` now runs both queries inside one `db.transaction()`. Same SQL, same response.
2. **Vulnerabilities: check and update in one transaction.** The existence check is now a `SELECT ... FOR UPDATE` inside the update transaction. One connection instead of two, and as a side benefit, two concurrent status changes can no longer both pass the workflow check against the same old status.
3. **Notifications: convert only the columns that need it.** `jsonify_rows` now works out once per result set which columns hold datetimes or Decimals, then converts only those in each row. A column that is NULL in early rows (like `read_date`) is still detected from the first row that has a value. The output is identical.

## Results

| Service | Before (median) | After (median) | Change |
|---|---|---|---|
| Incidents | 4.282 s (38.9 ms/request) | 2.119 s (19.3 ms/request) | 50.5% faster |
| Vulnerabilities | 4.425 s (40.6 ms/request) | 2.303 s (21.1 ms/request) | 48.0% faster |
| Notifications | 6.910 s (98.7 ms/request) | 6.068 s (86.7 ms/request) | 12.2% faster |

For notifications, the serializer itself went from 4.83 s to 1.96 s of cumulative time under cProfile. The whole request only improved by 12% because the rest is fetching the rows from PostgreSQL and Flask encoding the JSON, which this change does not touch.

Memory barely moved (peak about 69 MiB for incidents and vulnerabilities, about 99 MiB for notifications before and after). Nothing here was memory bound, so I didn't try to optimize memory.

All three test suites and the Sprint I integration tests pass after the changes.

## What I would do next

* A connection pool (`psycopg_pool`) would remove the per-request connection cost everywhere, not only on these two endpoints. I left it out for now because it adds a dependency and pool sizing has to match the gunicorn thread count.
* The notifications inbox returns every notification a user has. Pagination would help more than any serializer change, but it changes the API response, so it needs to be agreed with the team first.

Coverage from the builds: incidents 86%, vulnerabilities 84%, notifications 77%.
