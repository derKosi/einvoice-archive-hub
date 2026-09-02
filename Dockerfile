FROM python:3.12-slim

WORKDIR /app

# Lockfile zuerst (Layer-Caching): deterministische ==-Pins aus
# requirements-lock.txt (erzeugt mit `pip-compile --extra dev`),
# danach das Paket selbst OHNE erneutes Abhängigkeits-Auflösen
# (--no-deps), damit der Image-Build exakt die gelockten Versionen
# verwendet. Alle Pins besitzen cp312/abi3-Wheels (saxonche 13.0.0
# cp312, lxml 6.1.2, cryptography abi3 — gegen PyPI verifiziert).
COPY requirements-lock.txt ./
RUN pip install --no-cache-dir -r requirements-lock.txt

COPY pyproject.toml README.md LICENSE NOTICE.md ./
COPY src ./src
COPY data ./data
COPY third_party ./third_party
COPY openapi.json ./

RUN pip install --no-cache-dir --no-deps .

# Archivdaten als Volume
ENV EAH_ROOT=/data/archive
# stdout ungepuffert: Startup-/Lizenz-Banner erscheinen sofort in docker logs
ENV PYTHONUNBUFFERED=1
VOLUME ["/data/archive"]

EXPOSE 8731

# /healthz ist die einzige auth-freie Route (Liveness-Probe): Mit
# gesetztem EAH_TOKEN antwortet / mit 401 und der Container würde
# fälschlich als unhealthy gelten.
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8731/healthz')" || exit 1

CMD ["sh", "-c", "eah serve --root ${EAH_ROOT} --host 0.0.0.0 --port 8731"]
