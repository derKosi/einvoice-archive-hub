FROM python:3.12-slim

WORKDIR /app

# Non-root-Betrieb (Top-10-Punkt 5): dedizierter User mit festem UID/GID 1000.
# Feste UID, damit Bind-Mounts hostseitig vorhersagbar mit chown 1000:1000
# versehen werden können (siehe docs/deploy-docker.md, Abschnitt
# "Volume-Berechtigungen"). Home-Verzeichnis für Bibliotheken, die $HOME
# erwarten. Das Volume-Ziel wird VOR dem VOLUME-Statement vorbereitet:
# Named/Anonymous-Volumes erben bei Erstanlage Ownership+Rechte aus dem Image;
# die Reihenfolge ist chown (root) -> ... -> USER (unten, vor CMD).
RUN groupadd --gid 1000 eah \
    && useradd --uid 1000 --gid 1000 --create-home --home-dir /home/eah \
       --shell /usr/sbin/nologin eah \
    && mkdir -p /data/archive \
    && chown eah:eah /data/archive

# Lockfile zuerst (Layer-Caching): deterministische ==-Pins aus
# requirements-lock.txt (erzeugt mit `pip-compile`, NUR Runtime-Abhängigkeiten;
# für Tests/Entwicklung gibt es requirements-dev-lock.txt mit dev-Extra),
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

# Archivdaten als Volume (Ownership eah:eah siehe oben)
ENV EAH_ROOT=/data/archive
# stdout ungepuffert: Startup-/Lizenz-Banner erscheinen sofort in docker logs
ENV PYTHONUNBUFFERED=1
VOLUME ["/data/archive"]

EXPOSE 8731

# Ab hier unprivilegiert: serve-Prozess UND Healthcheck laufen als User `eah`
# (HEALTHCHECK erbt den USER; urllib benötigt keine Privilegien).
USER eah

# /healthz ist die einzige auth-freie Route (Liveness-Probe): Mit
# gesetztem EAH_TOKEN antwortet / mit 401 und der Container würde
# fälschlich als unhealthy gelten.
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8731/healthz')" || exit 1

CMD ["sh", "-c", "eah serve --root ${EAH_ROOT} --host 0.0.0.0 --port 8731"]
