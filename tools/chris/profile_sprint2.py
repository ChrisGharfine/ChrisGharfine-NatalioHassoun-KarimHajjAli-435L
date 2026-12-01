"""Repeatable service workloads. CHRIS_TEST_DATABASE_URL is needed only for assets."""
import argparse
import cProfile
import io
import json
import os
import pstats
import random
import statistics
import sys
import time
from pathlib import Path
from types import SimpleNamespace

from line_profiler import LineProfiler
from memory_profiler import memory_usage

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, os.environ.get("CHRIS_PROFILE_SOURCE", str(ROOT)))


def asset_workload():
    from sqlalchemy import create_engine, text
    from sqlalchemy.engine import make_url
    from sqlalchemy.orm import Session
    from services.assets.models import Asset
    from services.assets.schemas import AssetFilters
    from services.assets.service import AssetService

    url = make_url(os.environ["CHRIS_TEST_DATABASE_URL"])
    if not (url.database or "").startswith("chris_test"):
        raise ValueError("Use a dedicated chris_test database")
    connection = create_engine(url).connect()
    # Session-local shadow table. No application data or persistent schema is used.
    connection.execute(text("""CREATE TEMP TABLE assets AS SELECT i::bigint id,
        'node' AS name, 'server' AS asset_type, '192.0.2.1' AS ip_address,
        NULL::text AS operating_system, 'lab' AS department, 1 AS owner_id,
        NULL::text AS location, 'low' AS criticality,
        CASE WHEN i % 5000 = 0 THEN 'inactive' ELSE 'active' END AS status
        FROM generate_series(1,100000) AS i"""))
    for index in Asset.__table__.indexes:
        index.create(connection)
    connection.execute(text("ANALYZE pg_temp.assets"))
    plan = connection.execute(text("EXPLAIN SELECT * FROM pg_temp.assets WHERE status='inactive' ORDER BY id")).scalars().all()
    session = Session(bind=connection)
    service = AssetService(session)
    filters = AssetFilters(status="inactive")

    def workload():
        for _ in range(40):
            assert len(service.search(filters)) == 20

    return workload, AssetService.search, plan, connection.close


def threat_workload():
    from services.threats.schemas import ThreatType, normalize_indicator

    def workload():
        for i in range(16000):
            assert normalize_indicator(ThreatType.DOMAIN, f"Host{i % 128}.example.") == f"host{i % 128}.example"

    return workload, normalize_indicator, [], lambda: None


def report_workload():
    from services.reports.service import ReportService
    from services.chris_support.schemas import Severity
    from services.threats.schemas import ThreatType
    ids = list(range(45000))
    random.Random(435).shuffle(ids)
    rows = [SimpleNamespace(id=i, date_added=i, severity=Severity.HIGH, threat_type=ThreatType.DOMAIN) for i in ids]
    service = ReportService(SimpleNamespace(fetch=lambda _: rows), SimpleNamespace(recent_limit=10))

    def workload():
        report = service.threats()
        assert [r.id for r in report["recent_threats"]] == list(range(44999, 44989, -1))

    return workload, ReportService.threats, [], lambda: None


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("service", choices=["assets", "threats", "reports"])
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    workload, hot, plan, close = {"assets": asset_workload, "threats": threat_workload, "reports": report_workload}[args.service]()
    try:
        workload()
        runs = []
        for _ in range(5):
            start = time.perf_counter()
            workload()
            runs.append(time.perf_counter() - start)
        cpu = cProfile.Profile()
        cpu.runcall(workload)
        stream = io.StringIO()
        pstats.Stats(cpu, stream=stream).strip_dirs().sort_stats("cumulative").print_stats(20)
        (args.output / "cpu.txt").write_text(stream.getvalue(), encoding="utf-8")
        lines = LineProfiler(hot)
        lines.runcall(workload)
        with (args.output / "lines.txt").open("w", encoding="utf-8") as output:
            lines.print_stats(stream=output)
        samples = memory_usage((workload, (), {}), interval=0.005, max_iterations=1)
        result = dict(seconds=runs, median_seconds=statistics.median(runs), peak_mib=max(samples),
                      rss_growth_mib=max(samples)-samples[0], plan=plan, python=sys.version.split()[0])
        (args.output / "summary.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
        print(json.dumps(result))
    finally:
        close()


if __name__ == "__main__":
    main()
