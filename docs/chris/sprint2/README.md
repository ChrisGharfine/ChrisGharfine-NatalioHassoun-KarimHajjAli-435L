# Chris Gharfine · Sprint 2

Chris owns Assets (8002), Threat Intelligence (8004), and Security Reports (8006). Each service retains the `/api/chris-gharfine` prefix. Results below come from a Windows host with Python 3.12.14, Docker Desktop and PostgreSQL 17. The HTTP demonstration uses real Chris containers and PostgreSQL with a local Users and Incidents fixture. Live integration with the team's current services is a separate check.

## Enhancements

| Owner | Service | Enhancement | Demonstration |
|---|---|---|---|
| Chris Gharfine | Assets | Database indexing | Alembic revision `chris_0004` adds `(status, id)`. Search by status retains ascending ID order. The before/after PostgreSQL plans are in the Assets profile summaries. |
| Chris Gharfine | Threat Intelligence | Security response recommendations | Authorized readers call `GET /threats/{id}/recommendation`. High and critical indicators trigger escalation. Lower severities enter the analyst queue. Each indicator type selects a distinct investigation step. An unknown ID returns 404 and an employee receives 403. |
| Chris Gharfine | Reports | Security data analytics | `GET /reports/incident-workload` joins severity and lifecycle status in a count matrix for administrators and auditors. Its priority count includes high or critical open incidents and those under investigation. Every combination appears even when empty. The optional `severity` filter narrows the counts. Results depend on a complete response from Incidents. |

## Build and test

From the repository root, create the local Python 3.12 environment, then install the build dependencies.

```powershell
py -3.12 -m venv .venv-chris
.\.venv-chris\Scripts\python -m pip install -r tools/chris/sprint-requirements.txt
```

Set `CHRIS_TEST_DATABASE_URL` to a disposable PostgreSQL database named `chris_test*`. The fixtures create a unique schema for each database test and remove it afterward. Without this setting, database tests skip. From each of `services/assets`, `services/threats`, and `services/reports`, run:

```sh
make install
make build
make test
make package
make profile
make clean
```

The service's PyBuilder configuration declares its name, owner, version, dependency pins, and default test and packaging tasks. Make's install target installs the tooling, build invokes PyBuilder, test writes JUnit and coverage XML, package creates the installable runtime wheel, profile measures a repeatable workload, and clean removes the service's generated build directory. Wheels are under `build/dist`. Use `python -m uvicorn services.<service>.main:app` in an environment with the wheel installed and the team configuration set. Database migrations are run from the source checkout. On Unix, activate the project virtual environment before running Make.

| Build | Passed | Failed | Skipped | Service statement coverage |
|---|---:|---:|---:|---:|
| Assets | 163 | 0 | 0 | 88% |
| Threat Intelligence | 138 | 0 | 0 | 88% |
| Reports | 181 | 0 | 0 | 92% |

The service builds share regression tests. A single full run of `python -m pytest --confcutdir=tests/chris -q tests/chris` passed 434 tests and 30 subtests. The sole warning came from FastAPI's test client dependency. New cases exercise indexed result ordering, priority selection, missing indicators, role denials, empty analytics, filtering and source outages. [Build and test outputs](evidence/build-and-tests.md)

To use the disposable Docker instance below for tests, first start its PostgreSQL service. On first setup, create the separate test database. Set the URL in the shell used for Make and profiling.

```powershell
docker @demo exec -T postgres createdb -U security chris_test_sprint2
$setting = Get-Content .chris-runtime/sprint2/demo.env | Where-Object { $_.StartsWith('CHRIS_POSTGRES_PASSWORD=') }
$demoPassword = $setting.Split('=', 2)[1]
$env:CHRIS_TEST_DATABASE_URL = "postgresql+psycopg://security:$demoPassword@127.0.0.1:55436/chris_test_sprint2"
```

## Profiling

The runner warms the workload and times five separate runs. It then repeats the workload under cProfile, line_profiler and memory_profiler. Timings below are medians. Peak RSS includes the Python process and its libraries. Each profile contains the individual times, CPU tables, line timings, memory measurements and any query plans. [Assets](profiles/assets.md) · [Threat Intelligence](profiles/threats.md) · [Reports](profiles/reports.md)

| Service and workload | Before | After | Peak RSS before / after |
|---|---:|---:|---:|
| Assets, 40 searches for 20 inactive rows among 100,000 assets | 349.16 ms | 44.86 ms | 78.10 / 76.56 MiB |
| Threats, 16,000 domain validations cycling through 128 distinct inputs | 181.38 ms | 10.64 ms | 37.50 / 37.46 MiB |
| Reports, select 10 recent threats and group 45,000 deterministically shuffled records | 24.27 ms | 16.22 ms | 54.27 / 51.25 MiB |

Assets replaced the sequential scan and sort with an ordered index scan. Selectivity drives the benefit, and the extra index adds write and storage cost. Threats now reuses IDNA conversion for up to 1,024 domain spellings per process. A stream of unique domains will see fewer hits. Reports uses bounded top-K selection with the original timestamp and ID tie-breaker. Grouping and fetching the full upstream dataset still consume resources. The Reports workload measures aggregation on already validated records. The Assets workload uses a session-local temporary PostgreSQL table. Timings describe these workloads and are not end-to-end API latency measurements. Small RSS differences are sensitive to allocator and sampling behavior.

To repeat the measurements, run the same profiling script twice with the same interpreter, database and service argument. Extract the `services/` tree from the common Sprint 1 commit `86f99be` into a separate directory and set `CHRIS_PROFILE_SOURCE` to the absolute path of the directory containing `services`. That commit contains the same three service implementations used for the recorded baseline. Then unset the variable to run against the current code. Give the runs separate output paths.

```powershell
.\.venv-chris\Scripts\python tools/chris/profile_sprint2.py assets .chris-runtime/profiles/assets/before
# Clear CHRIS_PROFILE_SOURCE before measuring the optimized implementation.
Remove-Item Env:CHRIS_PROFILE_SOURCE
.\.venv-chris\Scripts\python tools/chris/profile_sprint2.py assets .chris-runtime/profiles/assets/after
```

## Container deployment and Postman

For normal team deployment use `compose.chris.yaml` plus `compose.chris.sprint2.yaml` with the team configuration. The overlay builds one runtime image per service. All three join the Compose project network. The optional PostgreSQL container uses a named volume. Apply Chris's Alembic migrations after the real Users table exists. The checked normal image entry points respond on ports 8002, 8004 and 8006.

For the isolated demonstration, run the following PowerShell commands from the repository root. Use the demo project and its generated private environment file. The fixture supplies local identities and two incidents. It also supports a simulated identity outage. The demo overlay mounts a controlled fault route in the demo processes for the 500 examples.

```powershell
$python = (Resolve-Path .venv-chris/Scripts/python.exe).Path
& $python tools/chris/demo_environment.py
$demo = @('compose','-p','chris-sprint2-check','--env-file','.chris-runtime/sprint2/demo.env','-f','compose.chris.yaml','-f','compose.chris.sprint2.yaml','-f','compose.chris.demo.yaml')
docker @demo --profile database up -d --wait postgres
docker @demo exec -T postgres psql -U security -d security -v ON_ERROR_STOP=1 -c 'CREATE TABLE IF NOT EXISTS users (id integer PRIMARY KEY); INSERT INTO users VALUES (1),(2),(3),(4) ON CONFLICT DO NOTHING'
docker @demo --profile tools run --rm --build migrate
docker @demo build assets threats reports
docker @demo up -d --wait fixture assets threats reports
docker @demo ps
docker @demo logs --tail 12 assets threats reports
docker @demo stop assets threats reports
docker @demo up -d --wait assets threats reports
```

Import `postman/chris-sprint2.postman_collection.json` and the generated `.chris-runtime/sprint2/postman.local.json` environment into Postman. Re-run the environment generator when the one-hour fixture tokens expire. The collection includes all six required statuses on each service, plus an indexed search, an urgent recommendation and a workload report. Newman ran 23 live HTTP requests with 26 passing assertions and zero failures. [Request inputs and response bodies](evidence/postman-responses.json) · [Docker builds, lifecycle and service logs](evidence/docker.md)

| HTTP status | Demonstrated operation |
|---|---|
| 400 | An invalid status or severity fails request validation. |
| 401 | A request to a protected endpoint omits credentials. |
| 403 | An authenticated employee requests an operation restricted by role. |
| 404 | The service receives an unknown resource ID or report path. |
| 500 | The isolated demo raises an unexpected exception. The client receives a generic error and the server logs the traceback. |
| 503 | The local identity dependency is unavailable and the service refuses the request. |

Use `docker @demo --profile database stop` to release the ports while preserving the demo data. For the later Word report, capture the actual service builds, pytest summaries, container state and restart, profiling output, and Postman requests with responses visible. Caption each with Chris Gharfine, service, requirement and operation.
