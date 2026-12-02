FROM python:3.12-slim
WORKDIR /srv
COPY requirements.txt .
COPY natalio/requirements.txt natalio/requirements.txt
RUN pip install --no-cache-dir -r natalio/requirements.txt
COPY security_backend security_backend
COPY database database
COPY natalio/collector.py collector.py
USER 65534:65534
EXPOSE 8005
CMD ["gunicorn","--bind","0.0.0.0:8005","security_backend.app:create_app('logs')"]
