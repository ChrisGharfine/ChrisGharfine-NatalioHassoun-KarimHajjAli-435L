# Service 7: Vulnerability Management. Owner: Karim Hajj Ali.
# Sprint II, requirement 3.
#
# Build from the repository root (the compose file does this):
#   docker compose -f karim/docker-compose.yml build vulnerabilities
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
COPY clients/ clients/
COPY apps/__init__.py apps/vulnerabilities_app.py apps/
COPY services/__init__.py services/vulnerabilities_api.py services/vulnerabilities_db.py services/

# Run as an ordinary user rather than root.
RUN useradd --create-home --uid 10001 karim
USER karim

EXPOSE 8007

HEALTHCHECK --interval=15s --timeout=4s --start-period=10s --retries=3   CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8007/api/karim-hajj-ali/health', timeout=3)"

# One worker with threads: the rate limiter and circuit breaker keep their
# state in memory, so a single process keeps them consistent.
CMD ["gunicorn", "--bind", "0.0.0.0:8007", "--workers", "1", "--threads", "8",      "--access-logfile", "-", "apps.vulnerabilities_app:app"]
