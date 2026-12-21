FROM python:3.11-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PORT=8080

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

RUN addgroup --system appgroup \
    && adduser --system --ingroup appgroup --no-create-home appuser

COPY --chown=appuser:appgroup config.py api.py ./
COPY --chown=appuser:appgroup core/ ./core/
COPY --chown=appuser:appgroup modules/ ./modules/
COPY --chown=appuser:appgroup routers/ ./routers/
COPY --chown=appuser:appgroup services/ ./services/
COPY --chown=appuser:appgroup frontend/ ./frontend/

USER appuser

EXPOSE 8080

CMD ["sh", "-c", "uvicorn api:app --host 0.0.0.0 --port ${PORT:-8080}"]
