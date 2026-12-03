"""Shared pytest fixtures for my three services (Sprint II, requirement 2).

Each service folder (``karim/incidents``, ``karim/vulnerabilities``,
``karim/notifications``) has its own test suite and its own ``conftest.py``,
which pulls the fixtures in from here so the setup is written once.

How the tests stay controlled and safe:

* They run against a dedicated database, ``karim_pytest``, created on first
  use on the same server as the team database. My tables are truncated
  before every test. The team database and its demo data are never touched.
* Natalio's Users and Chris's Assets are replaced by in-process doubles
  (monkeypatched functions), so a test only exercises my code and does not
  depend on their services running. Real cross-service behaviour was proven
  in Sprint I against the live nine-service system.
* Tokens are real HS256 JWTs signed with a test-only secret, so the token
  verification itself is not faked.
* If PostgreSQL cannot be reached, database tests are skipped rather than
  failing, and the pure unit tests still run.

:author: Karim Hajj Ali
"""

import os
import sys
import time
import uuid
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

# -- test configuration, set before any of my modules is imported -----------

TEST_SECRET = "pytest-only-secret-not-used-anywhere-else-0123456789"
SERVICE_KEYS = {
    "incidents": "pytest-incidents-key",
    "vulnerabilities": "pytest-vulnerabilities-key",
    "notifications": "pytest-notifications-key",
    "threats": "pytest-threats-key",
}


def _team_database_url():
    """Find the team database URL, from the environment or ``.env.team``.

    :return: A libpq URL, or ``None`` when nothing is configured.
    :rtype: str or NoneType
    """
    if os.environ.get("KARIM_PYTEST_DATABASE_URL"):
        return os.environ["KARIM_PYTEST_DATABASE_URL"]
    url = os.environ.get("KARIM_DATABASE_URL")
    if not url:
        env_file = REPO_ROOT / ".env.team"
        if env_file.is_file():
            from dotenv import dotenv_values
            url = dotenv_values(env_file).get("KARIM_DATABASE_URL")
    if not url:
        return None
    base, _, _ = url.rpartition("/")
    return base + "/karim_pytest"


#: The only database these tests are ever allowed to write to or truncate.
TEST_DATABASE_NAME = "karim_pytest"


class UnsafeTestDatabase(RuntimeError):
    """Raised when the configured test database is not ``karim_pytest``."""


def check_test_database_url(url):
    """Refuse any database URL whose database is not ``karim_pytest``.

    The fixtures truncate tables, so pointing them at the team database by
    mistake (through ``KARIM_PYTEST_DATABASE_URL``, say) would wipe demo
    data. This only parses the URL and never connects.

    :param url: A ``postgresql://`` URL.
    :type url: str
    :raises UnsafeTestDatabase: If the database name is anything else, or
        cannot be read from the URL.
    :return: ``None``
    :rtype: NoneType
    """
    from urllib.parse import urlsplit

    parts = urlsplit(url or "")
    name = parts.path.lstrip("/")
    if parts.scheme not in ("postgresql", "postgres") or name != TEST_DATABASE_NAME:
        raise UnsafeTestDatabase(
            "refusing to run tests against database %r: only %r is allowed, "
            "because the tests truncate tables" % (name or url, TEST_DATABASE_NAME))


PYTEST_DB_URL = _team_database_url()
UNSAFE_DB_REASON = None
if PYTEST_DB_URL:
    try:
        check_test_database_url(PYTEST_DB_URL)
    except UnsafeTestDatabase as refusal:
        # Keep the unsafe URL away from config.database_url() entirely, so
        # not even a test that skips the fixtures can reach that database.
        UNSAFE_DB_REASON = str(refusal)
        PYTEST_DB_URL = None
        os.environ["KARIM_DATABASE_URL"] = "postgresql://refused.invalid/karim_pytest"

os.environ.update({
    "KARIM_API_PREFIX": "/api/karim-hajj-ali",
    "KARIM_JWT_VERIFICATION_KEY": TEST_SECRET,
    "KARIM_INCIDENTS_SERVICE_KEY": SERVICE_KEYS["incidents"],
    "KARIM_VULNERABILITIES_SERVICE_KEY": SERVICE_KEYS["vulnerabilities"],
    "KARIM_NOTIFICATIONS_SERVICE_KEY": SERVICE_KEYS["notifications"],
    "KARIM_SERVICE_TOKENS": ",".join("%s:%s" % kv for kv in SERVICE_KEYS.items()),
    # Generous limits so ordinary tests never trip them. The rate limit tests
    # set their own small limits explicitly.
    "KARIM_RATE_LIMITS": "incident_create=1000/60,incident_assign=1000/60,"
                         "vulnerability_create=1000/60,search=1000/60,"
                         "internal_notification=1000/60",
    "KARIM_HTTP_TIMEOUT_SECONDS": "2",
})
os.environ.pop("KARIM_PROVIDER_URL", None)
if PYTEST_DB_URL:
    os.environ["KARIM_DATABASE_URL"] = PYTEST_DB_URL

import jwt  # noqa: E402
import pytest  # noqa: E402

PREFIX = "/api/karim-hajj-ali"

# -- the people and assets the doubles know about ---------------------------

ADMIN, ANALYST, ANALYST_2, EMPLOYEE, AUDITOR, SUSPENDED, DELETED = 1, 2, 3, 4, 5, 6, 7

USERS = {
    ADMIN: {"id": ADMIN, "role": "security_administrator",
            "account_status": "active", "deleted": False},
    ANALYST: {"id": ANALYST, "role": "security_analyst",
              "account_status": "active", "deleted": False},
    ANALYST_2: {"id": ANALYST_2, "role": "security_analyst",
                "account_status": "active", "deleted": False},
    EMPLOYEE: {"id": EMPLOYEE, "role": "regular_employee",
               "account_status": "active", "deleted": False},
    AUDITOR: {"id": AUDITOR, "role": "auditor",
              "account_status": "active", "deleted": False},
    SUSPENDED: {"id": SUSPENDED, "role": "security_analyst",
                "account_status": "suspended", "deleted": False},
    DELETED: {"id": DELETED, "role": "regular_employee",
              "account_status": "inactive", "deleted": True},
}

ASSETS = {
    1: {"id": 1, "name": "Primary Domain Controller", "criticality": "critical",
        "owner_id": ADMIN},
    2: {"id": 2, "name": "Finance File Server", "criticality": "high",
        "owner_id": EMPLOYEE},
    3: {"id": 3, "name": "Unowned Lab Host", "criticality": "low",
        "owner_id": None},
}


def token_for(user_id, **claims):
    """Mint a real access token the way Natalio's Users service does.

    :param user_id: The ``sub`` claim.
    :type user_id: int
    :param claims: Claims to override, ``None`` removes one.
    :type claims: object
    :return: An encoded HS256 JWT.
    :rtype: str
    """
    now = int(time.time())
    body = {"sub": str(user_id), "iat": now, "exp": now + 1800,
            "iss": "security-sprint1-users",
            "aud": "security-sprint1-services", "type": "access"}
    for key, value in claims.items():
        if value is None:
            body.pop(key, None)
        else:
            body[key] = value
    return jwt.encode(body, TEST_SECRET, algorithm="HS256")


def auth(user_id):
    """Authorization header for a user.

    :param user_id: Who to authenticate as.
    :type user_id: int
    :return: Headers for the test client.
    :rtype: dict
    """
    return {"Authorization": "Bearer %s" % token_for(user_id)}


def service_headers(name="incidents", key=None, idempotency=None):
    """Headers for a call to an internal endpoint.

    :param name: Calling service name.
    :type name: str
    :param key: Override the key, defaults to the right one.
    :type key: str, optional
    :param idempotency: Idempotency key, defaults to a fresh UUID.
    :type idempotency: str, optional
    :return: Headers for the test client.
    :rtype: dict
    """
    return {"X-Service-Name": name,
            "X-Service-Key": key if key is not None else SERVICE_KEYS.get(name, ""),
            "Idempotency-Key": idempotency or str(uuid.uuid4())}


# -- database ---------------------------------------------------------------

STANDINS = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY, username TEXT, full_name TEXT, role TEXT,
    account_status TEXT, deleted BOOLEAN DEFAULT FALSE);
CREATE TABLE IF NOT EXISTS assets (
    id BIGINT PRIMARY KEY, name TEXT, asset_type TEXT, criticality TEXT,
    status TEXT DEFAULT 'active', owner_id INTEGER REFERENCES users(id));
"""

MY_TABLES = ("karim_provider_deliveries, karim_notification_receipts, "
             "karim_notification_outbox, karim_audit_outbox, "
             "investigation_notes, notifications, vulnerabilities, incidents")


class DatabaseUnavailable(Exception):
    """Raised when the test database cannot be prepared."""


def setup_database():
    """Create and migrate the dedicated ``karim_pytest`` database.

    A plain function so the profiling scripts can reuse it outside pytest.

    :raises UnsafeTestDatabase: If the configured database is not
        ``karim_pytest``. Checked before any connection is opened.
    :raises DatabaseUnavailable: If no database is configured or reachable.
    :return: ``None``
    :rtype: NoneType
    """
    if UNSAFE_DB_REASON:
        raise UnsafeTestDatabase(UNSAFE_DB_REASON)
    if not PYTEST_DB_URL:
        raise DatabaseUnavailable("no database configured (set KARIM_DATABASE_URL)")
    check_test_database_url(PYTEST_DB_URL)
    import psycopg

    admin_url = PYTEST_DB_URL.rpartition("/")[0] + "/postgres"
    try:
        with psycopg.connect(admin_url, autocommit=True,
                             connect_timeout=3) as conn:
            exists = conn.execute("SELECT 1 FROM pg_database "
                                  "WHERE datname = 'karim_pytest'").fetchone()
            if not exists:
                conn.execute("CREATE DATABASE karim_pytest")
    except psycopg.OperationalError:
        raise DatabaseUnavailable("PostgreSQL is not reachable")

    import db
    import migrate
    with db.transaction() as cur:
        cur.execute(STANDINS)
        for user in USERS.values():
            cur.execute(
                "INSERT INTO users (id, username, full_name, role, "
                "account_status, deleted) VALUES (%s,%s,%s,%s,%s,%s) "
                "ON CONFLICT (id) DO NOTHING",
                (user["id"], "user%d" % user["id"], "User %d" % user["id"],
                 user["role"], user["account_status"], user["deleted"]))
        for asset in ASSETS.values():
            cur.execute(
                "INSERT INTO assets (id, name, asset_type, criticality, "
                "owner_id) VALUES (%s,%s,'server',%s,%s) "
                "ON CONFLICT (id) DO NOTHING",
                (asset["id"], asset["name"], asset["criticality"],
                 asset["owner_id"]))
    migrate.main([])


@pytest.fixture(scope="session")
def database():
    """Session fixture: prepare the database once, or skip DB tests.

    :return: ``None``
    :rtype: NoneType
    """
    try:
        setup_database()
    except UnsafeTestDatabase as refusal:
        # A misconfiguration, not a missing database: fail loudly instead of
        # skipping, so nobody mistakes it for a clean run.
        pytest.fail(str(refusal), pytrace=False)
    except DatabaseUnavailable as reason:
        pytest.skip(str(reason))


@pytest.fixture
def clean_db(database):
    """Empty my tables before a test so every test starts the same way.

    :param database: Session fixture that prepared the database.
    :type database: NoneType
    :return: ``None``
    :rtype: NoneType
    """
    import db
    db.execute("TRUNCATE %s RESTART IDENTITY CASCADE" % MY_TABLES)


@pytest.fixture(autouse=True)
def reset_resilience():
    """Close every circuit and clear every rate counter between tests.

    :return: ``None``
    :rtype: NoneType
    """
    from resilience.circuit_breaker import reset_all
    from resilience.rate_limit import LIMITER
    reset_all()
    LIMITER.reset()
    yield
    reset_all()
    LIMITER.reset()


class Upstream:
    """Switches the doubles use, so a test can simulate an outage."""

    def __init__(self):
        self.users_down = False
        self.assets_down = False


@pytest.fixture
def upstream(monkeypatch):
    """Replace Users and Assets with in-process doubles.

    :param monkeypatch: pytest's monkeypatch fixture.
    :type monkeypatch: pytest.MonkeyPatch
    :return: Switches to simulate outages.
    :rtype: Upstream
    """
    from clients.assets_client import AssetsUnavailable
    from security.identity import IdentityRejected, IdentityUnavailable
    from security.jwt_auth import verify_access_token

    state = Upstream()

    def verify_current_identity(user_jwt, calling_service):
        if state.users_down:
            raise IdentityUnavailable("The identity service is unreachable")
        user = USERS.get(verify_access_token(user_jwt)["sub_id"])
        if user is None or user["deleted"] or user["account_status"] != "active":
            raise IdentityRejected("This account is not permitted to authenticate")
        return {"id": user["id"], "role": user["role"],
                "account_status": user["account_status"]}

    def lookup_user(user_id, calling_service):
        if state.users_down:
            raise IdentityUnavailable("The users service is unreachable")
        user = USERS.get(int(user_id))
        return dict(user) if user else None

    def lookup_asset(asset_id, calling_service):
        if state.assets_down:
            raise AssetsUnavailable("The assets service is unreachable")
        asset = ASSETS.get(int(asset_id))
        return dict(asset) if asset else None

    import security.guard
    monkeypatch.setattr(security.guard, "verify_current_identity",
                        verify_current_identity)
    for module in ("services.incidents_api", "services.vulnerabilities_api",
                   "services.notifications_api"):
        mod = __import__(module, fromlist=["x"])
        if hasattr(mod, "lookup_user"):
            monkeypatch.setattr(mod, "lookup_user", lookup_user)
        if hasattr(mod, "lookup_asset"):
            monkeypatch.setattr(mod, "lookup_asset", lookup_asset)
    return state


def make_client(service):
    """Build a Flask test client for one of my services.

    :param service: ``incidents``, ``vulnerabilities`` or ``notifications``.
    :type service: str
    :return: A test client.
    :rtype: flask.testing.FlaskClient
    """
    from app_factory import create_app
    blueprints = {
        "incidents": ("services.incidents_api", "incidents_bp"),
        "vulnerabilities": ("services.vulnerabilities_api", "vulnerabilities_bp"),
        "notifications": ("services.notifications_api", "notifications_bp"),
    }
    module, name = blueprints[service]
    bp = getattr(__import__(module, fromlist=[name]), name)
    app = create_app(service, bp)
    app.config["TESTING"] = True
    return app.test_client()


def query(sql, params=()):
    """Run a read query against the test database.

    :param sql: SQL with ``%s`` placeholders.
    :type sql: str
    :param params: Values.
    :type params: tuple
    :return: Rows as dictionaries.
    :rtype: list
    """
    import db
    return db.query_all(sql, params)
