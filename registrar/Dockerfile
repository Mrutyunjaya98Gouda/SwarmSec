FROM python:3.12-slim

WORKDIR /app

COPY pyproject.toml requirements.txt README.md ./
COPY src ./src

RUN pip install --no-cache-dir --require-hashes -r requirements.txt \
    && pip install --no-cache-dir --no-deps . \
    && useradd --create-home --shell /bin/sh swarmsec \
    && mkdir -p /app/registrar-data \
    && chown -R swarmsec:swarmsec /app/registrar-data

ENV PORT=8000
ENV SWARMSEC_REGISTRAR_KEY_DIR=/app/registrar-data

USER swarmsec
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import os, urllib.request; urllib.request.urlopen(f'http://127.0.0.1:{os.environ.get(\"PORT\", \"8000\")}/health')"

CMD ["sh", "-c", "uvicorn swarmsec.registrar.app:app --host 0.0.0.0 --port ${PORT:-8000}"]
