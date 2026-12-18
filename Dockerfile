FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends curl \
    && rm -rf /var/lib/apt/lists/*

COPY pyproject.toml requirements.txt ./
RUN pip install --upgrade pip \
    && pip install -r requirements.txt "psycopg[binary]>=3.1.0"

COPY failradar ./failradar
COPY web ./web
COPY action ./action
COPY README.md ./

RUN pip install --no-deps .

RUN useradd -m -u 1000 failradar && chown -R failradar:failradar /app
USER failradar

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD sh -c 'curl -f http://localhost:${PORT:-8000}/health || exit 1'

CMD ["sh", "-c", "uvicorn failradar.api.app:app --host 0.0.0.0 --port ${PORT:-8000}"]
