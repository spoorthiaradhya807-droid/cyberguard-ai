# CyberGuard AI - one image, two roles (SERVICE_ROLE=api or ui). See docs/DEPLOYMENT.md.
# Stage 1: install the Python packages (build tools live only here).
FROM python:3.13-slim AS builder
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
RUN apt-get update && apt-get install -y --no-install-recommends build-essential \
    && rm -rf /var/lib/apt/lists/*
RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"
COPY requirements.txt .
RUN pip install -r requirements.txt

# Stage 2: the small runtime image.
FROM python:3.13-slim
# ENVIRONMENT=production makes the API refuse to start with unsafe settings (see app/core/startup_checks.py).
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 PATH="/opt/venv/bin:$PATH" ENVIRONMENT=production \
    ANONYMIZED_TELEMETRY=False
RUN useradd --create-home --uid 10001 app
WORKDIR /app
COPY --from=builder /opt/venv /opt/venv
COPY --chown=app:app app ./app
COPY --chown=app:app ui ./ui
COPY --chown=app:app scripts ./scripts
COPY --chown=app:app data ./data
USER app
# Download the official MITRE ATT&CK data and build the search index INTO the image, then delete the raw 55 MB file.
RUN python -m scripts.download_attack && python -m scripts.build_attack_index && rm -rf data/raw/mitre
EXPOSE 8001 8501
CMD ["python", "-m", "scripts.start"]
