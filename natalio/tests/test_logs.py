from unittest.mock import Mock
import pytest
from security_backend.logs import validate_payload
from security_backend.shared.errors import APIError

def test_controlled_event(service,monkeypatch):
    monkeypatch.setenv("NATALIO_DEMO_FAULTS","1")
    app,c,b,h = service("logs")
    tracker = app.extensions["natalio_tracker"] = Mock()
    result = c.get(b+"/diagnostics/fault",headers=h)
    assert result.status_code == 500
    event = tracker.capture_event.call_args.args[0]
    assert event["tags"]["service"] == "logs"
    assert event["exception"]["values"][0]["stacktrace"]["frames"]
    assert "synthetic-canary" not in str(event) + result.get_data(as_text=True)
    assert h["Authorization"] not in str(event)

def test_idempotency(service):
    import uuid
    app,c,b,h = service("logs")
    h={"X-Service-Name":"users","X-Service-Key":app.config["SERVICE_TOKENS"]["users"],"Idempotency-Key":str(uuid.uuid4())}
    payload=dict(user_id=None, action="demo",description="Demo",severity="Information",related_service="users")
    assert c.post(b+"/internal/logs",headers=h,json=payload).status_code == 201
    assert c.post(b+"/internal/logs",headers=h,json=payload).status_code == 200
    payload["description"]="different"
    assert c.post(b+"/internal/logs",headers=h,json=payload).status_code == 409

def test_secret_rejected():
    with pytest.raises(APIError):
        validate_payload(dict(user_id=None,action="demo",description="password=sample",severity="Information",related_service="logs"))
