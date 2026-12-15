# syntax=docker/dockerfile:1
FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7 AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    ENV=prod \
    PORT=8080 \
    HITL_DB_PATH=/tmp/hitl_audit_vault.db

WORKDIR /app

# Install pinned dependencies first for optimal layer caching
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

# Copy application source & static Concierge Workbench UI
COPY sheet_llm_bridge.py venue_directory.py whatsapp_drafter.py hitl_governance.py reliability_evals.py security_shield.py concierge_mcp_gateway.py .env.example ./
COPY static ./static

# Create dedicated non-root user and drop privileges
RUN groupadd --gid 10001 appgroup \
    && useradd --uid 10001 --gid appgroup --shell /usr/sbin/nologin --create-home appuser \
    && chown -R appuser:appgroup /app

USER appuser

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import os, urllib.request; urllib.request.urlopen(f'http://127.0.0.1:{os.getenv(\"PORT\", \"8080\")}/healthz', timeout=3)" || exit 1

CMD ["sh", "-c", "exec uvicorn concierge_mcp_gateway:app --host 0.0.0.0 --port ${PORT:-8080} --proxy-headers --forwarded-allow-ips='*' --timeout-graceful-shutdown 15"]
