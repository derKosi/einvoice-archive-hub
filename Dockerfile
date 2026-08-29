FROM python:3.12-slim

WORKDIR /app

COPY pyproject.toml README.md LICENSE NOTICE.md ./
COPY src ./src
COPY data ./data
COPY third_party ./third_party
COPY openapi.json ./

RUN pip install --no-cache-dir .

# Archivdaten als Volume
ENV EAH_ROOT=/data/archive
VOLUME ["/data/archive"]

EXPOSE 8731

HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8731/')" || exit 1

CMD ["sh", "-c", "eah serve --root ${EAH_ROOT} --host 0.0.0.0 --port 8731"]
