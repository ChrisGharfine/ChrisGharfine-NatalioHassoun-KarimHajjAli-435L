FROM python:3.12-slim
WORKDIR /app
COPY requirements-chris.txt .
RUN pip install --no-cache-dir -r requirements-chris.txt && useradd --uid 10001 --create-home app
COPY services/chris_support services/chris_support
COPY services/threats services/threats
USER app
EXPOSE 8000
CMD ["uvicorn", "services.threats.main:app", "--host", "0.0.0.0", "--port", "8000"]
