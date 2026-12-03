"""The test setup must never touch a database other than karim_pytest.

The fixtures truncate tables, so if someone points the tests at the team
database by mistake, the setup has to refuse before it even connects.

:author: Karim Hajj Ali
"""

import psycopg
import pytest

import testkit
from testkit import UnsafeTestDatabase, check_test_database_url


@pytest.mark.parametrize("url", [
    "postgresql://app:pw@127.0.0.1:5432/security_incidents",
    "postgresql://app:pw@127.0.0.1:5432/postgres",
    "postgresql://app:pw@127.0.0.1:5432/karim_pytest_old",
    "postgresql://app:pw@127.0.0.1:5432/",
    "host=127.0.0.1 dbname=karim_pytest",
    "",
])
def test_anything_but_karim_pytest_is_refused(url):
    with pytest.raises(UnsafeTestDatabase):
        check_test_database_url(url)


def test_karim_pytest_is_accepted():
    check_test_database_url("postgresql://app:pw@127.0.0.1:5432/karim_pytest")
    check_test_database_url(
        "postgresql://app:pw@127.0.0.1:5432/karim_pytest?sslmode=disable")


def test_setup_refuses_demo_database_without_connecting(monkeypatch):
    def no_connection(*args, **kwargs):
        raise AssertionError("setup connected to a database it should refuse")

    monkeypatch.setattr(psycopg, "connect", no_connection)
    monkeypatch.setattr(testkit, "UNSAFE_DB_REASON", None)
    monkeypatch.setattr(testkit, "PYTEST_DB_URL",
                        "postgresql://app:pw@127.0.0.1:5432/security_incidents")

    with pytest.raises(UnsafeTestDatabase):
        testkit.setup_database()


def test_unsafe_override_never_reaches_the_app_config(monkeypatch):
    """Run the import-time logic again with a bad override in place."""
    import importlib
    import os

    import config

    monkeypatch.setenv("KARIM_PYTEST_DATABASE_URL",
                       "postgresql://app:pw@127.0.0.1:5432/security_incidents")
    saved = os.environ["KARIM_DATABASE_URL"]
    try:
        reloaded = importlib.reload(testkit)
        assert reloaded.PYTEST_DB_URL is None
        assert "security_incidents" in reloaded.UNSAFE_DB_REASON
        assert "security_incidents" not in config.database_url()
    finally:
        monkeypatch.delenv("KARIM_PYTEST_DATABASE_URL")
        os.environ["KARIM_DATABASE_URL"] = saved
        importlib.reload(testkit)
