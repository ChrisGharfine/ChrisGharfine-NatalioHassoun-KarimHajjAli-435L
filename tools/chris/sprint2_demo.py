"""HTTP fixtures mounted only by the disposable Sprint II demo overlay."""
import os
import secrets

import jwt
from fastapi import Depends, FastAPI, HTTPException, Request

from services.chris_support.app import create_app
from services.chris_support.auth import Role, allow
from services.chris_support.config import Settings

fixture = FastAPI()
roles = {1: Role.ADMIN, 2: Role.ANALYST, 3: Role.EMPLOYEE, 4: Role.AUDITOR}


def caller(request: Request):
    settings = Settings()
    name = request.headers.get("x-service-name")
    key = settings.service_tokens.get(name)
    if key is None or not secrets.compare_digest(key.get_secret_value(), request.headers.get("x-service-key", "")):
        raise HTTPException(401)
    return settings


def user_data(identifier):
    if identifier not in roles:
        raise HTTPException(404)
    return {"status": "success", "data": {"id": identifier, "role": roles[identifier],
            "account_status": "active", "deleted": False}}


@fixture.post("/internal/identity/verify")
def verify(request: Request):
    settings = caller(request)
    try:
        token = request.headers.get("authorization", "").removeprefix("Bearer ")
        claims = jwt.decode(token, settings.jwt_verification_key.get_secret_value(), algorithms=["HS256"],
                            audience=settings.jwt_audience, issuer=settings.jwt_issuer)
    except jwt.InvalidTokenError:
        raise HTTPException(401) from None
    # A signed subject reserved for this fixture simulates an identity outage.
    if claims["sub"] == "90":
        raise HTTPException(503)
    return user_data(int(claims["sub"]))


@fixture.get("/internal/users/{identifier}")
def reference(identifier: int, request: Request):
    caller(request)
    return user_data(identifier)


@fixture.get("/incidents")
def incidents(request: Request):
    caller(request)
    return {"status": "success", "count": 2, "incidents": [
        {"incident_id": 1, "severity": "Critical", "status": "Open"},
        {"incident_id": 2, "severity": "High", "status": "Closed"}]}


def demo_service():
    app = create_app(os.environ["DEMO_SERVICE"])

    @app.get(app.state.settings.api_prefix + "/demo/fault", dependencies=[Depends(allow(Role.ADMIN))])
    def controlled_error():
        raise RuntimeError("Deliberate local demonstration fault")

    return app
