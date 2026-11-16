FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends git && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY secretsentry ./secretsentry
ENV SECRETSENTRY_DB=/data/secretsentry.db SECRETSENTRY_SCAN_ROOTS=/scan
VOLUME ["/data", "/scan"]
EXPOSE 8000
CMD ["python", "-m", "secretsentry", "serve", "--host", "0.0.0.0"]
