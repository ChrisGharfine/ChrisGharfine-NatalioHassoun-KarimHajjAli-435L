"""Run against either checkout. Set NATALIO_PROFILE_ROOT to the selected source tree."""
import argparse
import cProfile
import io
import os
from pathlib import Path
import pstats
import statistics
import sys
import time
import uuid
from unittest.mock import patch

root = Path(os.environ.get("NATALIO_PROFILE_ROOT", Path(__file__).resolve().parents[1])).resolve()
sys.path.insert(0, str(root))
from flask import Flask, g
from line_profiler import LineProfiler
from memory_profiler import memory_usage
from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session
from security_backend import logs, playbooks
from security_backend.models import Base, User, Playbook, ResponseAction, ActionHistory
from security_backend.shared.auth import local_identity


def main(service):
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    with Session(engine) as db:
        db.add(User(id=1, username="admin", full_name="Admin", email="demo@example.org",
                    department="IT", password_hash="fixture", role="security_administrator", account_status="active"))
        db.add(Playbook(id=1, name="Fixture", severity="Low", description="Sample", incident_category="access",created_by=1))
        db.flush()
        for i in range(1, 41):
            db.add(ResponseAction(id=i, playbook_id=1, description="Review", step_number=i, status="Pending"))
            db.add(ActionHistory(action_id=i, changed_by=1, current={"status":"Pending"}))
        db.commit()
    app = Flask(__name__)
    app.config["SERVICE_TOKENS"]={"users":"fixture"}
    targets={"users":local_identity, "playbooks":playbooks.retrieve_playbook.__wrapped__, "logs":logs.ingest}
    target=targets[service]
    count=0
    @event.listens_for(engine,"before_cursor_execute")
    def count_queries(*args):
        nonlocal count
        count+=1
    def workload():
        for i in range(40):
            headers={"X-Service-Name":"users","X-Service-Key":"fixture","Idempotency-Key":str(uuid.UUID(int=i+1))}
            payload=dict(user_id=None,action="demo",description="Sample",severity="Information",related_service="users")
            with app.test_request_context("/", method="POST", json=payload, headers=headers), Session(engine) as db:
                g.db=db
                if service=="users":
                    target("1")
                elif service=="playbooks":
                    target(1)
                else:
                    # Reset stored receipts between repetitions so every run inserts 40 fresh events.
                    target()
        if service=="logs":
            from security_backend.models import Log, LogReceipt
            with engine.begin() as conn:
                conn.execute(LogReceipt.__table__.delete())
                conn.execute(Log.__table__.delete())
    workload()
    durations=[]
    for i in range(5):
        count=0
        start=time.perf_counter()
        workload()
        durations.append(time.perf_counter()-start)
    print("source",root,"service",service,"40 requests per repetition; seconds",durations,
          "median",statistics.median(durations),"SQL statements",count)
    profiler=cProfile.Profile()
    profiler.runcall(workload)
    pstats.Stats(profiler).strip_dirs().sort_stats("cumulative").print_stats(15)
    lines=LineProfiler(target)
    lines.runcall(workload)
    lines.print_stats()
    print("RSS samples (MiB)",memory_usage((workload,),interval=0.02,max_iterations=1))

if __name__ == "__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("service",choices=["users","logs","playbooks"])
    main(parser.parse_args().service)
