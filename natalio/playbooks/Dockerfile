FROM python:3.12-slim
WORKDIR /srv
COPY requirements.txt .
COPY natalio/requirements.txt natalio/requirements.txt
RUN pip install --no-cache-dir -r natalio/requirements.txt
COPY security_backend security_backend
COPY database database
USER 65534:65534
EXPOSE 8009
CMD ["gunicorn","--bind","0.0.0.0:8009","security_backend.app:create_app('playbooks')"]
