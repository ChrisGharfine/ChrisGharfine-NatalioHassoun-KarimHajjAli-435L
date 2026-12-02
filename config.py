"""Configuration for Karim's three services under team-integration-v1.0.0.

Everything here comes from the environment. No secret has a usable default:
the JWT verification key and the service keys must be supplied, and the
process refuses to start a protected service without them rather than
falling back to something guessable.

See ``.env.example`` for a secret-free template.

:author: Karim Hajj Ali
"""

import os
import math

API_PREFIX = os.environ.get("KARIM_API_PREFIX", "/api/karim-hajj-ali").rstrip("/")
if not API_PREFIX.startswith("/api/") or "karim-hajj-ali" not in API_PREFIX.split("/"):
    raise ValueError("KARIM_API_PREFIX must include /api/ and karim-hajj-ali")

# ---------------------------------------------------------------------------
# Service identity
# ---------------------------------------------------------------------------

#: The three service names I own, as registered in section 2 of the spec.
SERVICE_INCIDENTS = "incidents"
SERVICE_VULNERABILITIES = "vulnerabilities"
SERVICE_NOTIFICATIONS = "notifications"

MY_SERVICES = (SERVICE_INCIDENTS, SERVICE_VULNERABILITIES,
               SERVICE_NOTIFICATIONS)

#: Every service name in the system, used to validate inbound service keys.
ALL_SERVICES = ("users", "assets", "incidents", "threats", "logs", "reports",
                "vulnerabilities", "notifications", "playbooks")

#: Default development ports from section 2.
DEFAULT_PORTS = {
    SERVICE_INCIDENTS: 8003,
    SERVICE_VULNERABILITIES: 8007,
    SERVICE_NOTIFICATIONS: 8008,
}


# ---------------------------------------------------------------------------
# Database
# ---------------------------------------------------------------------------

def database_url():
    """Return the PostgreSQL connection string.

    :raises RuntimeError: If ``KARIM_DATABASE_URL`` is not set.
    :return: A libpq connection URI.
    :rtype: str
    """
    url = os.environ.get("KARIM_DATABASE_URL")
    if not url:
        raise RuntimeError(
            "KARIM_DATABASE_URL is not set. Example: "
            "postgresql://postgres:PASSWORD@127.0.0.1:5432/sirms_integration")
    return url


# ---------------------------------------------------------------------------
# JWT verification (section 4.1)
# ---------------------------------------------------------------------------

#: HS256 is the only algorithm accepted. The algorithm is never read from an
#: untrusted token header.
JWT_ALGORITHM = "HS256"

JWT_ISSUER = os.environ.get("KARIM_JWT_ISSUER", "security-sprint1-users")
JWT_AUDIENCE = os.environ.get("KARIM_JWT_AUDIENCE",
                              "security-sprint1-services")


def jwt_verification_key():
    """Return the shared HS256 verification key.

    :raises RuntimeError: If the key is missing or shorter than 32 bytes.
    :return: The verification key.
    :rtype: str
    """
    key = os.environ.get("KARIM_JWT_VERIFICATION_KEY")
    if not key:
        raise RuntimeError(
            "KARIM_JWT_VERIFICATION_KEY is not set. It must match the secret "
            "Natalio's Users service signs with, and be at least 32 bytes.")
    if len(key.encode("utf-8")) < 32:
        raise RuntimeError(
            "KARIM_JWT_VERIFICATION_KEY must be at least 32 bytes.")
    return key


# ---------------------------------------------------------------------------
# Upstream service base URLs (section 2)
# ---------------------------------------------------------------------------
# Each value is the COMPLETE base URL including any path prefix. The resource
# path is appended exactly once. Every owner uses their own full-name prefix.

USERS_BASE_URL = os.environ.get(
    "KARIM_USERS_URL", "http://127.0.0.1:8001/api/natalio-hassoun")
ASSETS_BASE_URL = os.environ.get(
    "KARIM_ASSETS_URL", "http://127.0.0.1:8002/api/chris-gharfine")
LOGS_BASE_URL = os.environ.get(
    "KARIM_LOGS_URL", "http://127.0.0.1:8005/api/natalio-hassoun")
NOTIFICATIONS_BASE_URL = os.environ.get(
    "KARIM_NOTIFICATIONS_URL", "http://127.0.0.1:8008/api/karim-hajj-ali")

#: Finite per-call timeout. Section 5 caps this at five seconds.
HTTP_TIMEOUT_SECONDS = float(os.environ.get("KARIM_HTTP_TIMEOUT_SECONDS", "5"))
if not math.isfinite(HTTP_TIMEOUT_SECONDS) or not 0 < HTTP_TIMEOUT_SECONDS <= 5:
    raise ValueError("KARIM_HTTP_TIMEOUT_SECONDS must be finite and between 0 and 5 seconds")


# ---------------------------------------------------------------------------
# Service-to-service keys (section 4.2)
# ---------------------------------------------------------------------------

def my_service_key(service_name):
    """Return the outbound key this process presents as its own identity.

    :param service_name: One of :data:`MY_SERVICES`.
    :type service_name: str
    :raises RuntimeError: If the key for that service is not configured.
    :return: The service key.
    :rtype: str
    """
    variable = "KARIM_%s_SERVICE_KEY" % service_name.upper()
    key = os.environ.get(variable)
    if not key:
        raise RuntimeError(
            "%s is not set. Each of my three services needs its own distinct "
            "key, separate from the JWT secret." % variable)
    return key


def trusted_service_tokens():
    """Return the inbound service keys this process will accept.

    Used by the Notifications internal endpoint to authenticate callers.
    Configured as ``KARIM_SERVICE_TOKENS`` in ``name:key`` pairs separated by
    commas, for example ``incidents:abc,vulnerabilities:def``.

    :return: Mapping of service name to key. Empty when unset.
    :rtype: dict
    """
    raw = os.environ.get("KARIM_SERVICE_TOKENS", "")
    tokens = {}
    for pair in raw.split(","):
        pair = pair.strip()
        if not pair or ":" not in pair:
            continue
        name, _, key = pair.partition(":")
        name = name.strip()
        key = key.strip()
        if name and key:
            tokens[name] = key
    return tokens


# ---------------------------------------------------------------------------
# Delivery worker
# ---------------------------------------------------------------------------

#: How many outbox rows one flush pass claims.
OUTBOX_BATCH_SIZE = int(os.environ.get("KARIM_OUTBOX_BATCH_SIZE", "50"))

#: Exponential backoff ceiling, in seconds (section 6).
OUTBOX_MAX_BACKOFF_SECONDS = int(
    os.environ.get("KARIM_OUTBOX_MAX_BACKOFF_SECONDS", "300"))

#: Seconds the worker sleeps between passes when running continuously.
WORKER_POLL_SECONDS = float(os.environ.get("KARIM_WORKER_POLL_SECONDS", "5"))


# ---------------------------------------------------------------------------
# Sprint II: running in containers
# ---------------------------------------------------------------------------

#: Address the services listen on. 127.0.0.1 for local runs; the Docker
#: images set 0.0.0.0 so the port mapping can reach them.
BIND_HOST = os.environ.get("KARIM_BIND_HOST", "127.0.0.1")

#: Registers an admin-only route that raises on purpose, so a 500 response
#: can be demonstrated safely. Off unless explicitly switched on.
ENABLE_FAULT_ROUTE = os.environ.get("KARIM_ENABLE_FAULT_ROUTE", "0") == "1"


# ---------------------------------------------------------------------------
# Sprint II: circuit breaker (enhancement 1)
# ---------------------------------------------------------------------------

#: Consecutive failures that open a dependency's circuit.
BREAKER_FAILURE_THRESHOLD = int(
    os.environ.get("KARIM_BREAKER_FAILURE_THRESHOLD", "3"))

#: Seconds an open circuit waits before letting one trial call through.
BREAKER_RESET_SECONDS = float(
    os.environ.get("KARIM_BREAKER_RESET_SECONDS", "20"))


# ---------------------------------------------------------------------------
# Sprint II: third-party notification provider (enhancement 3)
# ---------------------------------------------------------------------------

#: Base URL of the email/SMS provider. Empty disables external delivery.
PROVIDER_URL = os.environ.get("KARIM_PROVIDER_URL", "").rstrip("/")

#: Severities that are also pushed to the provider, not just stored.
PROVIDER_SEVERITIES = tuple(
    s.strip() for s in
    os.environ.get("KARIM_PROVIDER_SEVERITIES", "High,Critical").split(",")
    if s.strip())

#: Attempts before a delivery is marked failed for good.
PROVIDER_MAX_ATTEMPTS = int(os.environ.get("KARIM_PROVIDER_MAX_ATTEMPTS", "5"))


def provider_api_key():
    """Return the provider credential.

    Read on every call rather than at import time, so the key can be
    replaced by updating the environment and restarting, without a rebuild.

    :raises RuntimeError: If the key is not configured.
    :return: The API key.
    :rtype: str
    """
    key = os.environ.get("KARIM_PROVIDER_API_KEY")
    if not key:
        raise RuntimeError("KARIM_PROVIDER_API_KEY is not set")
    return key
