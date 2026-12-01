# Natalio Hassoun · Sprint II
Users 8001 · Logs 8005 · Playbooks 8009. Run the commands below from the repository root. The demo creates disposable accounts in its own PostgreSQL volume. The local error collector receives Sentry SDK events on the Compose network. For an external tracker, override the Logs SENTRY_DSN. Only the exception class, application frame filenames, functions, line numbers, event ID, service and environment belong in diagnostic events. Keep auth headers, enrollment URIs, passwords, and one-time codes out of screenshots.

## Start the isolated stack (PowerShell)
```powershell
python natalio/init_demo.py
$d = @('compose','--env-file','.env.natalio','-f','compose.natalio.sprint2.yaml')
docker @d up -d --build
docker @d ps
docker @d run --rm users python -m security_backend create-admin
docker @d cp natalio/live_demo.py users:/tmp/live_demo.py
docker @d exec -T users python /tmp/live_demo.py
docker @d logs collector
docker @d restart users logs playbooks
docker @d ps
```
Start the services before running the demo. The script exercises the protected operations with disposable accounts and verifies the responses. Each run creates a fresh administrator for enrollment. Manual demonstration: log in, enroll with the current password, import the returned URI in an authenticator, confirm a code, then supply a fresh code in X-MFA-Code when deleting a disposable account. A verified code is single-use. Five consecutive failures trigger a five-minute cooldown. Store the encryption key with the database backups. Demo fault routes require an administrator and NATALIO_DEMO_FAULTS=1. Disable this flag outside the demo.

## Build and test each service
Use Python 3.12, GNU Make and the active Python environment. Install with `python -m pip install -r natalio/requirements.txt`. In each of natalio/users, natalio/logs and natalio/playbooks run `make install`, `make build`, `make test`, `make package`, and finally `make clean`. Build invokes PyBuilder, runs the service tests and packages a ZIP of its container build context. Test reports coverage and pass/fail/skip counts. The unit suites use an isolated in-memory SQLite database with the upstream identity lookup stubbed. The live demo exercises PostgreSQL locking and real HTTP authentication. Record these runs separately.

## Profile
Create an isolated baseline checkout with `git worktree add --detach ../natalio-baseline 86f99be`. In PowerShell run the following after installing dependencies. Both runs use the same driver, SQLite dataset, 40 operations and five timed repetitions. This measures service logic and SQL query counts, excluding network and PostgreSQL deployment costs.
```powershell
New-Item -ItemType Directory -Force .runtime/natalio | Out-Null
foreach ($label in 'before','after') {
    $env:NATALIO_PROFILE_ROOT = if ($label -eq 'before') { (Resolve-Path ../natalio-baseline).Path } else { (Resolve-Path .).Path }
    foreach ($svc in 'users','logs','playbooks') {
        python natalio/profile_service.py $svc | Tee-Object ".runtime/natalio/$svc-$label.txt"
    }
}
Remove-Item Env:NATALIO_PROFILE_ROOT
```
Profile reports contain CPU, line timings and RSS samples. Capture coverage separately with pytest-cov. For baseline coverage, run the original Sprint I tests against a dedicated test DB following docs/team/SETUP.md. State the suite and covered modules for each result.

| Service | Implemented optimization | Two additional candidates to evaluate |
|---|---|---|
| Users | Select just ID, role and status during local identity verification. | Paginate the administrator's listing to bound memory. Measure audit delivery latency after mutations before changing the outbox schedule. |
| Logs | Reuse the receipt lookup during ingestion of a new event. | Measure common multi-filter queries for a composite index. Paginate broad searches to bound response size. |
| Playbooks | Batch the action history query while retaining step and history order. | Paginate large history responses. Evaluate list projections if descriptions dominate payload size. |

## API compatibility
The original Playbooks detail URL and /v1/playbooks/{id} return full ordered actions and history. /v2/playbooks/{id} returns counts for every action status. All three enforce the same roles and resource checks. Advertise v2 to summary consumers. Announce a future sunset only after clients have migrated.

## Report evidence
Import postman/natalio-sprint2.postman_collection.json. Set private local variables for administrator and employee tokens, password, current OTP, disposable user ID and playbook ID. For each service capture 400 (invalid JSON fields), 401 (missing token), 403 (employee role), 404 (missing record), 500 (controlled exception). To capture 503, stop only the demo db, run each health request, then start db and verify recovery. Keep screenshots of each request, status and response. Capture container build, port mappings, logs, stop/restart and package contents. Place each screenshot beside its explanation and include **Natalio Hassoun, service, requirement and operation** in each caption. Include actual measurements and limitations. For team integration use the shared database and service keys and run migrations Natalio, Chris, Karim.
