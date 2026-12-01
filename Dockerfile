FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8000 \
    FLIGHTREC_RUN_DIR=/data/flightrec \
    FLIGHTREC_RUN_ID=operator-live

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir -r requirements.txt

COPY flightrec ./flightrec
COPY demo ./demo

RUN mkdir -p /data/flightrec

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import os, urllib.request; urllib.request.urlopen(f'http://127.0.0.1:{os.environ.get(\"PORT\", \"8000\")}/healthz', timeout=3)"

CMD ["sh", "-c", "python -m flightrec.operator_server --host 0.0.0.0 --port ${PORT:-8000} --run-dir ${FLIGHTREC_RUN_DIR:-/data/flightrec} --run-id ${FLIGHTREC_RUN_ID:-operator-live}"]