import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from flask_jwt_extended import create_access_token
from security_backend.app import create_app
from security_backend.models import Base, User
from security_backend.shared.constants import ADMIN
from werkzeug.security import generate_password_hash


@pytest.fixture
def service(monkeypatch):
    def make(name):
        app = create_app(name, {"TESTING": True, "DATABASE_URL": "postgresql+psycopg://localhost/unused",
            "JWT_SECRET_KEY": "test-signing-" * 4, "SERVICE_TOKENS": {n: n * 12 for n in ("users","logs","playbooks")}})
        engine = create_engine("sqlite://")
        Base.metadata.create_all(engine)
        app.extensions["engine"].dispose()
        app.extensions.update(engine=engine, session_factory=sessionmaker(engine, expire_on_commit=False))
        with app.extensions["session_factory"]() as db:
            db.add(User(id=1, username="admin", department="IT", full_name="Test Admin", email="a@example.org",
                        password_hash=generate_password_hash("test-password"), role=ADMIN, account_status="active"))
            db.commit()
        monkeypatch.setattr("security_backend.app.drain_outbox", lambda **kw: 0)
        monkeypatch.setattr("security_backend.app.audit_denial", lambda: None)
        monkeypatch.setattr("security_backend.shared.auth.call_users", lambda *a, **kw: {"id": 1,"role": ADMIN,"account_status":"active"})
        with app.app_context():
            headers = {"Authorization": "Bearer " + create_access_token(identity="1")}
        return app, app.test_client(), app.config["API_PREFIX"], headers
    return make
