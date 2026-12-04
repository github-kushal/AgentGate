FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    DISABLE_SQLALCHEMY_CEXT_RUNTIME=1

WORKDIR /app

# Install dependencies
COPY requirements.txt .
RUN pip install --upgrade pip && pip install -r requirements.txt

# Copy application source
COPY backend ./backend
COPY scripts ./scripts
COPY run.py .

# Create non-root user and persistent data/workspace directories
RUN useradd --create-home --shell /bin/bash agentgate \
    && mkdir -p /app/data /app/demo_workspace/sample_files \
    && chown -R agentgate:agentgate /app

USER agentgate

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health')" || exit 1

CMD ["uvicorn", "backend.main:app", "--host", "0.0.0.0", "--port", "8000"]
