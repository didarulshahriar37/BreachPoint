
FROM python:3.12-slim

WORKDIR /app

# Install basic security assessment utilities
RUN apt-get update && \
    apt-get install -y --no-install-recommends \
    nmap \
    curl \
    ca-certificates && \
    rm -rf /var/lib/apt/lists/*

# Install Python dependencies
# The project code is NOT copied in: docker-compose.yml mounts ../scanner
# read-only at /app/scanner, so edits on the host apply immediately.
RUN pip install --no-cache-dir \
    httpx \
    requests \
    python-nmap \
    "pydantic>=2"

# The code mount is read-only, so don't try to write __pycache__ into it
ENV PYTHONDONTWRITEBYTECODE=1

CMD ["sleep", "infinity"]
