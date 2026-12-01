FROM python:3.12-slim
WORKDIR /app
COPY requirements-chris.txt .
RUN pip install --no-cache-dir -r requirements-chris.txt && useradd --uid 10001 --create-home app
COPY services/chris_support services/chris_support
COPY services/reports services/reports
COPY services/assets/schemas.py services/assets/schemas.py
COPY services/threats/schemas.py services/threats/schemas.py
USER app
EXPOSE 8000
CMD ["uvicorn", "services.reports.main:app", "--host", "0.0.0.0", "--port", "8000"]
