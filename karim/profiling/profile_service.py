"""Profile one of my services with a fixed, repeatable workload.

Sprint II, requirement 4. Owner: Karim Hajj Ali.

Usage, from the ``karim`` folder::

    python profiling/profile_service.py incidents --label before
    python profiling/profile_service.py incidents --label after

Each run does the same thing:

1. Reset the dedicated ``karim_pytest`` database and seed a fixed dataset
   (the team database is never used, so profiling cannot disturb demo data).
2. Warm up, then time the workload several times and keep the median, so a
   one-off hiccup on the laptop does not decide the result.
3. Profile the workload with cProfile (CPU time per function), line_profiler
   (time per line in the hottest functions) and memory_profiler (memory over
   time, and per line in the heaviest function).

The workload goes through the real Flask app, the real JWT check and the
real SQL. Only Natalio's Users and Chris's Assets are replaced by in-process
doubles, so their network time does not hide the cost of my own code.

Results land in ``profiling/results/<service>/<label>/``.

:author: Karim Hajj Ali
"""

import argparse
import cProfile
import io
import json
import os
import pstats
import statistics
import sys
import time
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

KARIM_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KARIM_DIR))

import testkit  # noqa: E402  (sets the test configuration first)
from testkit import ADMIN, ANALYST, ASSETS, USERS, auth  # noqa: E402

RESULTS = KARIM_DIR / "profiling" / "results"
REPEATS = 5


# ---------------------------------------------------------------------------
# Environment: database and upstream doubles
# ---------------------------------------------------------------------------

def prepare_database():
    """Create, migrate and empty the profiling database.

    :return: ``None``
    :rtype: NoneType
    """
    testkit.setup_database()
    import db
    db.execute("TRUNCATE %s RESTART IDENTITY CASCADE" % testkit.MY_TABLES)


def doubles():
    """Patch Users and Assets with in-process doubles, as in the tests.

    :return: A list of started patchers, to stop afterwards.
    :rtype: list
    """
    def verify(user_jwt, calling_service):
        from security.jwt_auth import verify_access_token
        user = USERS[verify_access_token(user_jwt)["sub_id"]]
        return {"id": user["id"], "role": user["role"],
                "account_status": user["account_status"]}

    patches = [mock.patch("security.guard.verify_current_identity", verify)]
    for module in ("services.incidents_api", "services.vulnerabilities_api",
                   "services.notifications_api"):
        mod = __import__(module, fromlist=["x"])
        if hasattr(mod, "lookup_user"):
            patches.append(mock.patch.object(
                mod, "lookup_user", lambda uid, s: dict(USERS[int(uid)])))
        if hasattr(mod, "lookup_asset"):
            patches.append(mock.patch.object(
                mod, "lookup_asset", lambda aid, s: dict(ASSETS[int(aid)])))
    for p in patches:
        p.start()
    return patches


# ---------------------------------------------------------------------------
# Workloads: seeding is not measured, only the workload is
# ---------------------------------------------------------------------------

def incidents_case(client):
    """Read-heavy incident traffic: details with notes, and the full list.

    :param client: Test client for the incidents service.
    :type client: flask.testing.FlaskClient
    :return: ``(workload function, requests per run, hot functions)``.
    :rtype: tuple
    """
    url = testkit.PREFIX + "/incidents"
    admin, analyst = auth(ADMIN), auth(ANALYST)
    ids = []
    for i in range(150):
        r = client.post(url, headers=admin, json={
            "title": "Seeded incident %d" % i,
            "description": "Profiling dataset entry %d." % i,
            "category": "Malware Infection",
            "severity": ("Low", "Medium", "High", "Critical")[i % 4],
            "affected_asset": 2})
        ids.append(r.get_json()["incident"]["incident_id"])
        for n in range(3):
            client.post(url + "/%d/notes" % ids[-1], headers=analyst,
                        json={"note_content": "Note %d on incident %d" % (n, i)})

    def workload():
        for incident_id in ids[:100]:
            assert client.get(url + "/%d" % incident_id,
                              headers=admin).status_code == 200
        for _ in range(10):
            assert client.get(url, headers=admin).status_code == 200

    from services import incidents_api, incidents_db
    hot = [incidents_api.api_get_incident, incidents_db.get_incident_with_notes,
           incidents_db.get_incident_by_id, incidents_db.get_notes_for_incident,
           incidents_db.get_incidents]
    return workload, 110, hot, incidents_db.get_incidents


def vulnerabilities_case(client):
    """Update-heavy vulnerability traffic, plus searches.

    :param client: Test client for the vulnerabilities service.
    :type client: flask.testing.FlaskClient
    :return: ``(workload function, requests per run, hot functions)``.
    :rtype: tuple
    """
    url = testkit.PREFIX + "/vulnerabilities"
    admin, analyst = auth(ADMIN), auth(ANALYST)
    ids = []
    for i in range(150):
        r = client.post(url, headers=admin, json={
            "title": "Seeded finding %d" % i,
            "description": "Profiling dataset entry %d." % i,
            "severity": ("Low", "Medium", "High")[i % 3],
            "affected_asset": 2, "cve_identifier": "CVE-2024-%04d" % (1000 + i),
            "cvss_score": round(1 + (i % 9), 1)})
        ids.append(r.get_json()["vulnerability"]["vulnerability_id"])

    state = {"score": 1.0}

    def workload():
        state["score"] = 3.0 if state["score"] == 1.0 else 1.0
        for vuln_id in ids[:100]:
            assert client.put(url + "/%d" % vuln_id, headers=analyst,
                              json={"cvss_score": state["score"]}).status_code == 200
        for query in ("severity=High", "cve=2024", "status=Open") * 3:
            assert client.get(url + "/search?" + query,
                              headers=analyst).status_code == 200

    from services import vulnerabilities_api, vulnerabilities_db
    hot = [vulnerabilities_api.api_update_vulnerability,
           vulnerabilities_db.get_vulnerability_by_id,
           vulnerabilities_db.update_vulnerability,
           vulnerabilities_db.search_vulnerabilities]
    return workload, 109, hot, vulnerabilities_db.search_vulnerabilities


def notifications_case(client):
    """Inbox reads for users with a lot of notifications.

    :param client: Test client for the notifications service.
    :type client: flask.testing.FlaskClient
    :return: ``(workload function, requests per run, hot functions)``.
    :rtype: tuple
    """
    import db
    url = testkit.PREFIX + "/notifications"
    admin = auth(ADMIN)
    # Bulk seed straight into the table: thousands of POSTs would take
    # minutes and seeding is not what is being measured.
    users = [2, 3, 4, 5]
    with db.transaction() as cur:
        cur.execute(
            "INSERT INTO notifications (user_id, title, message, "
            "notification_type, severity_level, status, creation_date) "
            "SELECT (ARRAY[2,3,4,5])[1 + (g % 4)], 'Seeded alert ' || g, "
            "'Profiling dataset entry ' || g, 'Security Alert', 'Low', "
            "CASE WHEN g % 3 = 0 THEN 'Read' ELSE 'Unread' END, "
            "now() - (g || ' seconds')::interval "
            "FROM generate_series(1, 20000) AS g")
        cur.execute("ANALYZE notifications")

    def workload():
        for _ in range(15):
            for user_id in users:
                assert client.get(url + "/user/%d" % user_id,
                                  headers=admin).status_code == 200
        for query in ("status=Unread", "severity=Low") * 5:
            assert client.get(url + "/search?" + query,
                              headers=admin).status_code == 200

    from services import notifications_api, notifications_db
    hot = [notifications_api.api_get_user_notifications,
           notifications_db.get_notifications_by_user,
           notifications_db.search_notifications]
    return workload, 70, hot, notifications_db.get_notifications_by_user


CASES = {"incidents": incidents_case,
         "vulnerabilities": vulnerabilities_case,
         "notifications": notifications_case}


# ---------------------------------------------------------------------------
# Measurements
# ---------------------------------------------------------------------------

def time_workload(workload, requests_per_run):
    """Run the workload several times and keep the median.

    :param workload: The workload function.
    :type workload: callable
    :param requests_per_run: HTTP requests in one run.
    :type requests_per_run: int
    :return: Timing summary.
    :rtype: dict
    """
    workload()  # warm up connections, caches and imports
    runs = []
    for _ in range(REPEATS):
        start = time.perf_counter()
        workload()
        runs.append(time.perf_counter() - start)
    median = statistics.median(runs)
    return {"runs_seconds": [round(r, 4) for r in runs],
            "median_seconds": round(median, 4),
            "requests_per_run": requests_per_run,
            "ms_per_request": round(median * 1000 / requests_per_run, 3)}


def cpu_profile(workload, out_dir):
    """Profile one run with cProfile and save the sorted statistics.

    :param workload: The workload function.
    :type workload: callable
    :param out_dir: Where to write results.
    :type out_dir: pathlib.Path
    :return: The top of the report, as text.
    :rtype: str
    """
    profiler = cProfile.Profile()
    profiler.enable()
    workload()
    profiler.disable()
    profiler.dump_stats(str(out_dir / "cpu.prof"))

    text = io.StringIO()
    stats = pstats.Stats(profiler, stream=text).strip_dirs()
    stats.sort_stats("cumulative").print_stats(25)
    text.write("\n\n===== sorted by own time (tottime) =====\n")
    stats.sort_stats("tottime").print_stats(15)
    (out_dir / "cpu_profile.txt").write_text(text.getvalue(), encoding="utf-8")
    return text.getvalue()


def line_profile(workload, functions, out_dir):
    """Time each line of the hottest functions with line_profiler.

    :param workload: The workload function.
    :type workload: callable
    :param functions: Functions to break down line by line.
    :type functions: list
    :param out_dir: Where to write results.
    :type out_dir: pathlib.Path
    :return: The report, as text.
    :rtype: str
    """
    from line_profiler import LineProfiler

    profiler = LineProfiler()
    for function in functions:
        profiler.add_function(getattr(function, "__wrapped__", function))
    profiler.runcall(workload)
    text = io.StringIO()
    profiler.print_stats(stream=text, output_unit=1e-3, stripzeros=True)
    (out_dir / "line_profile.txt").write_text(text.getvalue(), encoding="utf-8")
    return text.getvalue()


def memory_profile(workload, heavy_function, out_dir):
    """Measure memory over a workload run, and per line in one function.

    :param workload: The workload function.
    :type workload: callable
    :param heavy_function: Function to break down line by line.
    :type heavy_function: callable
    :param out_dir: Where to write results.
    :type out_dir: pathlib.Path
    :return: Peak and baseline memory in MiB.
    :rtype: dict
    """
    from memory_profiler import LineProfiler, memory_usage, show_results

    samples = memory_usage((workload, (), {}), interval=0.02,
                           include_children=False)
    summary = {"baseline_mib": round(samples[0], 2),
               "peak_mib": round(max(samples), 2),
               "growth_mib": round(max(samples) - samples[0], 2),
               "samples": len(samples)}

    profiler = LineProfiler()
    profiler.add_function(getattr(heavy_function, "__wrapped__", heavy_function))
    profiler.enable_by_count()
    try:
        workload()
    finally:
        profiler.disable_by_count()
    text = io.StringIO()
    with redirect_stdout(text):
        show_results(profiler, stream=text)
    (out_dir / "memory_lines.txt").write_text(text.getvalue(), encoding="utf-8")
    (out_dir / "memory_samples.json").write_text(json.dumps(samples), encoding="utf-8")
    return summary


def main(argv):
    """Run every profiler on one service.

    :param argv: Command line arguments.
    :type argv: list
    :return: Exit code.
    :rtype: int
    """
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("service", choices=sorted(CASES))
    parser.add_argument("--label", default="run",
                        help="before, after, or any name for this run")
    args = parser.parse_args(argv)

    out_dir = RESULTS / args.service / args.label
    out_dir.mkdir(parents=True, exist_ok=True)

    prepare_database()
    patches = doubles()
    try:
        client = testkit.make_client(args.service)
        workload, requests_per_run, hot, heavy = CASES[args.service](client)

        timing = time_workload(workload, requests_per_run)
        print("timing: %s" % json.dumps(timing))
        cpu = cpu_profile(workload, out_dir)
        line_profile(workload, hot, out_dir)
        memory = memory_profile(workload, heavy, out_dir)
        print("memory: %s" % json.dumps(memory))
    finally:
        for p in patches:
            p.stop()

    summary = {"service": args.service, "label": args.label,
               "python": sys.version.split()[0], "platform": sys.platform,
               "repeats": REPEATS, "timing": timing, "memory": memory}
    (out_dir / "summary.json").write_text(json.dumps(summary, indent=2),
                                          encoding="utf-8")
    print("\ncProfile, top functions by cumulative time:")
    print("\n".join(cpu.splitlines()[:40]))
    print("\nResults written to %s" % out_dir)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
