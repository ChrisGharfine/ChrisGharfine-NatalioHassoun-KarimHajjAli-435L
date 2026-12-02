"""Allowlist diagnostic fields before sending a Logs exception to Sentry."""
import os
from pathlib import Path
import traceback
import uuid


def capture(error):
    import sentry_sdk
    frames = [{"filename": Path(f.filename).name, "function": f.name, "lineno": f.lineno}
              for f in traceback.extract_tb(error.__traceback__) if "security_backend" in f.filename]
    event = {"event_id": uuid.uuid4().hex, "level": "error", "platform": "python",
             "environment": os.getenv("NATALIO_ENV", "local"), "tags": {"service": "logs"},
             "exception": {"values": [{"type": type(error).__name__, "stacktrace": {"frames": frames}}]}}
    from flask import current_app
    current_app.extensions["natalio_tracker"].capture_event(event)
    return event["event_id"]


def configure(app):
    if os.getenv("SENTRY_DSN"):
        from sentry_sdk import Client
        app.extensions["natalio_tracker"] = Client(dsn=os.environ["SENTRY_DSN"], default_integrations=False,
                                                    auto_enabling_integrations=False, send_default_pii=False)
