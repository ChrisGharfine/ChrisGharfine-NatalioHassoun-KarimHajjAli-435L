# Karim's services, Sprint II

This folder holds my Sprint II work for my three services:

| Service | Port | Base path |
|---|---|---|
| 3. Incidents | 8003 | `/api/karim-hajj-ali` |
| 7. Vulnerabilities | 8007 | `/api/karim-hajj-ali` |
| 8. Notifications | 8008 | `/api/karim-hajj-ali` |

The service code itself is still in the shared places it was in Sprint I (`services/`, `apps/`, `security/`, `outbox/`, ...). This folder adds the build, tests, Docker setup and profiling around it, plus the new `resilience/` package at the repo root for two of the enhancements.

Everything below is run from inside `karim/` unless it says otherwise. The commands assume the project venv at `../venv` (Windows paths shown with forward slashes, Git Bash style).

## Layout

```
karim/
  testkit.py               shared pytest fixtures and the controlled test database
  buildkit.py              shared PyBuilder helpers (staging sources, pytest task)
  incidents/               build.py, Makefile, Dockerfile, tests/
  vulnerabilities/         same
  notifications/           same
  mock_provider/           the fake email/SMS provider (enhancement 3)
  docker/make_docker_env.py  writes karim/.env.docker from ../.env.team
  docker-compose.yml       all my containers on the sirms-net network
  profiling/               profile_service.py and the write-up in PROFILING.md
```

## 1. Build (PyBuilder + Makefile)

Each service has its own `build.py` and `Makefile`. From a service folder:

```
make install     # runtime, test and build dependencies
make build       # clean, stage sources, run tests with coverage, build sdist + wheel
make test        # just the tests
make coverage    # tests plus line coverage report
make package     # just the distributions
make clean
make help        # everything else
```

`make build` is the same as running `pyb` in the folder. The default PyBuilder tasks are `clean pytest publish`. Because my code lives next to Natalio's and Chris's in the repo root, the build first copies only the modules that service needs into `staging/src`, so the wheel never picks up a teammate's file. The output lands in `target/dist/karim-<service>-service-2.0.0/dist/` and the coverage HTML in `target/reports/`.

Note for Windows: the Makefile sets `MSYS_NO_PATHCONV=1`, otherwise Git Bash rewrites `/api/...` into a Windows path.

## 2. Tests (pytest)

```
cd incidents && ../../venv/Scripts/python.exe -m pytest
```

(or `make test`). The suites never touch the team database. `testkit.py` creates a separate database called `karim_pytest` on the same PostgreSQL server, adds small stand-in `users` and `assets` tables, seeds known rows, and runs my migrations on it. Every test starts from truncated tables through the `clean_db` fixture. If PostgreSQL is not reachable the database tests are skipped with a clear reason instead of erroring, and pytest's `-ra` summary shows the pass/fail/skip counts.

Calls to Natalio's Users and Chris's Assets are replaced with in-memory doubles (the `upstream` fixture), so the tests do not need their services running and can also simulate them being down.

Current counts: incidents 76, vulnerabilities 61, notifications 41, all passing.

## 3. Docker

One-time setup, from `karim/`:

```
../venv/Scripts/python.exe docker/make_docker_env.py
```

This reads `../.env.team` and writes `karim/.env.docker` (gitignored). It points database and teammate URLs at `host.docker.internal`, and generates a random API key for the mock provider. No secret is written in any Dockerfile or in the compose file.

Then:

```
docker compose -f docker-compose.yml up -d --build      # start everything
docker compose -f docker-compose.yml ps                 # status and health
docker compose -f docker-compose.yml logs -f incidents  # logs
docker compose -f docker-compose.yml restart notifications
docker compose -f docker-compose.yml stop
docker compose -f docker-compose.yml run --rm karim-migrate   # apply migrations
```

What runs:

* `karim-incidents`, `karim-vulnerabilities`, `karim-notifications` on 8003/8007/8008, gunicorn, non-root user, with a HEALTHCHECK on `/health`.
* `karim-worker` delivers my three outboxes (audit events to Logs, notifications, provider messages).
* `karim-mock-provider` on 8090, with its messages kept in the named volume `karim-provider-data` so they survive a restart.

All containers join the network `sirms-net`. When Natalio and Chris containerize, they can join the same network by name. There is also an optional `standalone` profile with its own PostgreSQL on port 5433 for running without the team database.

Each service Makefile also has `docker-build`, `docker-run`, `docker-logs`, `docker-stop` and `docker-restart` for working on one container at a time.

## 4. Profiling

```
../venv/Scripts/python.exe profiling/profile_service.py incidents --label before
```

It runs a fixed workload against the service in-process, on the `karim_pytest` database, five times, and records cProfile, line_profiler, memory_profiler and the median time. Results go to `profiling/results/<service>/<label>/`. Coverage comes from the test run (`make coverage`). The findings, the three optimizations and the before/after numbers are in [profiling/PROFILING.md](profiling/PROFILING.md).

## 5. Error handling

Every error from my services has the same JSON shape:

```json
{"status": "error", "code": "NOT_FOUND", "message": "No incident with id 99 exists"}
```

| Status | When |
|---|---|
| 400 | bad or missing input |
| 401 | no token, or a token that does not verify |
| 403 | valid user, wrong role or not their record |
| 404 | the record does not exist |
| 429 | rate limit hit (see below) |
| 500 | anything unexpected. The client gets a generic message and an `error_id`; the real traceback only goes to the server log under that id |
| 503 | the database, Users or Assets is unreachable, or a circuit is open. Comes with `Retry-After` |

To see the 500 path safely, start a service with `KARIM_ENABLE_FAULT_ROUTE=1` and call `GET /api/karim-hajj-ali/diagnostics/fault` as an admin. The route raises an exception containing a fake password, and the response shows that none of it leaks. The route does not exist unless that flag is set.

## 6. Enhancements

### Circuit breaker

`resilience/circuit_breaker.py`. Every outgoing call (Users, Assets, Logs, Notifications, the provider) goes through a breaker per dependency. After 3 failures in a row (timeouts, connection errors or 5xx) the circuit opens, and for the next 20 seconds calls fail straight away with a 503 instead of each request waiting on a dead service. After that, one trial call is let through: success closes it, failure opens it again. Both numbers are configurable (`KARIM_BREAKER_FAILURE_THRESHOLD`, `KARIM_BREAKER_RESET_SECONDS`).

Demo: stop Chris's Assets service, create a vulnerability a few times, and watch the 503 message change to "circuit open". The current state of every breaker is at `GET /api/karim-hajj-ali/circuit-breakers` (admin or auditor).

### Rate limiting

`resilience/rate_limit.py`. A sliding window per user for the endpoints that are expensive or easy to abuse:

| Rule | Default |
|---|---|
| create incident | 10 per minute |
| assign incident | 5 per minute |
| create vulnerability | 10 per minute |
| search (vulnerabilities, notifications) | 30 per minute |
| internal notification endpoint | 60 per minute per calling service |

Going over returns `429` with `Retry-After`, and every limited response carries `X-RateLimit-Limit` and `X-RateLimit-Remaining`. Limits can be changed with `KARIM_RATE_LIMITS`, for example `incident_create=3/60`. The counters are in process memory, which is fine for one container per service but would need something like Redis with several replicas.

### Third-party notification provider

High and Critical notifications are also sent out through an external email/SMS provider. Since we don't have a real one, `mock_provider/` plays that role with the same kind of API (API key header, message ids, failures).

The delivery is queued in the same transaction as the notification (table `karim_provider_deliveries`, migration 005), and the worker sends it. Temporary failures are retried with backoff; a rejected request (400/401/403/422) or 5 failed attempts marks it as failed, and it stays visible. Delivery history for a notification is at `GET /api/karim-hajj-ali/notifications/<id>/deliveries`.

Demo the failure handling by switching the mock's mode:

```
curl -X PUT localhost:8090/v1/mode -H "X-Api-Key: <key from .env.docker>" -H "Content-Type: application/json" -d "{\"mode\": \"fail\"}"
```

Modes are `ok`, `fail` (500s, so retries and eventually the breaker), `slow` (timeouts) and `reject` (401, permanent failure). `GET /v1/messages` lists what the provider received.

Turning it off is just leaving `KARIM_PROVIDER_URL` empty; notifications then work exactly as in Sprint I.
