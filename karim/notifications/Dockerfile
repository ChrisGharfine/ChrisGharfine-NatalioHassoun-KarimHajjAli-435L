# Service 8: Notification and Alert Management. Owner: Karim Hajj Ali.
# Sprint II, requirement 3.
#
# Build from the repository root (the compose file does this):
#   docker compose -f karim/docker-compose.yml build notifications
#
# Only this service's modules are copied in, the same list its PyBuilder
# build uses, so none of Natalio's or Chris's code ends up in the image.
# No secret is baked in: keys and passwords arrive as environment
# variables when the container starts.

FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1     PYTHONUNBUFFERED=1     KARIM_BIND_HOST=0.0.0.0

WORKDIR /app

# Dependencies first, so editing code does not reinstall them on rebuild.
COPY requirements-karim.txt .
RUN pip install --no-cache-dir -r requirements-karim.txt gunicorn==23.0.0

COPY app_factory.py config.py constants.py db.py models.py serialization.py ./
COPY security/ security/
COPY outbox/ outbox/
COPY resilience/ resilience/
# The delivery worker and the migrations ship in this image too,
# so the compose file can run them from it.
COPY worker.py migrate.py ./
COPY migrations/ migrations/
COPY apps/__init__.py apps/notifications_app.py apps/
COPY services/__init__.py services/notifications_api.py services/notifications_db.py services/

# Run as an ordinary user rather than root.
RUN useradd --create-home --uid 10001 karim
USER karim

EXPOSE 8008

HEALTHCHECK --interval=15s --timeout=4s --start-period=10s --retries=3   CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8008/api/karim-hajj-ali/health', timeout=3)"

# One worker with threads: the rate limiter and circuit breaker keep their
# state in memory, so a single process keeps them consistent.
CMD ["gunicorn", "--bind", "0.0.0.0:8008", "--workers", "1", "--threads", "8",      "--access-logfile", "-", "apps.notifications_app:app"]
