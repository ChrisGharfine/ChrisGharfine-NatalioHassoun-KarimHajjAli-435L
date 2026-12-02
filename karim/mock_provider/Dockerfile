# Mock email/SMS provider for enhancement 3. Owner: Karim Hajj Ali.
FROM python:3.13-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1     MOCK_PROVIDER_HOST=0.0.0.0 MOCK_PROVIDER_PORT=8090     MOCK_PROVIDER_DATA_DIR=/data
WORKDIR /app
RUN pip install --no-cache-dir Flask==3.1.3
COPY karim/mock_provider/app.py .
RUN useradd --create-home --uid 10001 provider && mkdir /data && chown provider /data
USER provider
VOLUME ["/data"]
EXPOSE 8090
CMD ["python", "app.py"]
