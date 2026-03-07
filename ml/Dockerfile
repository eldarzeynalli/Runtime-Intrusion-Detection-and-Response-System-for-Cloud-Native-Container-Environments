# ml/Dockerfile
# Single-stage build — avoids slow cross-stage COPY on Docker Desktop / WSL2.
# Multi-stage was originally used to strip build tools (gcc/g++) from the runtime
# image, but Python wheels for torch/sklearn ship pre-compiled, so gcc is not
# actually needed. Single-stage with python:3.11-slim is sufficient and much
# faster to build on Windows + WSL2.

FROM python:3.11-slim

WORKDIR /app

# Install pip packages directly into the runtime image
COPY ml/requirements-inference.txt requirements.txt
RUN pip install --no-cache-dir -r requirements.txt && \
    rm requirements.txt

# Copy application code
COPY ml/inference/ /app/inference/
COPY ml/training/dataset.py /app/training/dataset.py
COPY ml/training/ft_transformer.py /app/training/ft_transformer.py

# Bake trained model into image (self-contained for demo/thesis deployment)
# In production: replace with a PVC populated by an initContainer or CI pipeline
COPY ml/models/fine_tuned/ /app/models/fine_tuned/

# Environment defaults (override at runtime)
ENV MODEL_PATH=/app/models/fine_tuned \
    DEVICE=cpu \
    MAX_BATCH=64 \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

# Non-root user for security
RUN useradd -r -u 1000 -s /bin/false ids && \
    chown -R ids:ids /app
USER ids

EXPOSE 8000

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=15s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/health')"

CMD ["uvicorn", "inference.api:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1"]
