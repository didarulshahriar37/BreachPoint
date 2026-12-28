FROM python:3.12-slim

WORKDIR /app

# Install nmap for run_nmap_assessment() and curl for healthchecks
RUN apt-get update && \
    apt-get install -y --no-install-recommends \
    nmap \
    curl \
    ca-certificates && \
    rm -rf /var/lib/apt/lists/*

# Install scanner and backend Python dependencies (backend/requirements.txt includes -r ../requirements.txt)
COPY requirements.txt /app/requirements.txt
COPY backend/requirements.txt /app/backend/requirements.txt
RUN pip install --no-cache-dir -r /app/backend/requirements.txt

# Copy scanner and backend packages for standalone image runs
COPY scanner /app/scanner
COPY backend /app/backend

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app:/app/backend

WORKDIR /app/backend

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8000/health || exit 1

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
