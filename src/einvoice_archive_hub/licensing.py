"""Lizenzprüfung für On-Prem-Deployment (v1.0: Docker Compose + Lizenzschlüssel).

Modell (docs/licensing.md): Offline-verifizierbare, Ed25519-signierte
Lizenzdatei. Der Public Key ist hier eingebettet, der private Signing-Key
liegt ausschließlich beim Herausgeber (~/.eah-licenses/, siehe
scripts/license-keygen.py / license-sign.py) und ist NIEMALS Teil des Repos.

Bewusst nicht-brickend (GoBD-Verfügbarkeit geht vor): Eine fehlende,
abgelaufene oder sogar ungültige Lizenz blockiert niemals Lese-/Schreib-
zugriff auf das Archiv. Die Lizenz steuert

  1. die Anzahl der Mandanten (max_tenants; Evaluationsmodus: 1),
  2. den sichtbaren Status (Startup-Banner, Web-UI-Fußzeile, /healthz).

Lizenzdateiformat (Text, PEM-artig):

    -----BEGIN EAH LICENSE-----
    <base64url(payload-JSON)>.<base64url(Ed25519-Signatur über payload-Bytes)>
    -----END EAH LICENSE-----

Payload-JSON (Felder wie im Beispiel; issued_at rein informativ):

    {"product": "einvoice-archive-hub", "license_id": "EAH-…",
     "licensee": "Muster GmbH", "tier": "standard",
     "issued_at": "2026-09-02", "expires_at": "2027-09-01" | null,
     "max_tenants": 1 | null}
"""
from __future__ import annotations

import base64
import json
import os
import sys
from dataclasses import dataclass
from datetime import date
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

PRODUCT = "einvoice-archive-hub"
LICENSE_FILENAME = "license.txt"
ENV_LICENSE_PATH = "EAH_LICENSE"

# Ohne Lizenz gültig: genau ein Mandant (Evaluationsmodus, volle Funktion).
EVALUATION_MAX_TENANTS = 1

_ARMOR_BEGIN = "-----BEGIN EAH LICENSE-----"
_ARMOR_END = "-----END EAH LICENSE-----"

# Eingebetteter Verifikations-Key (Gegenstück: ~/.eah-licenses/…pem beim
# Herausgeber). Tests überschreiben ihn per Parameter, nicht per Patch.
PUBLIC_KEY_PEM = """-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEABaxdXcB6Satt/Z1SVKaqbOsnQDJWQSNDXZ5dWedsm3Y=
-----END PUBLIC KEY-----"""


class LicenseError(ValueError):
    """Lizenzdatei ist lesbar, aber ungültig (Signatur, Produkt, Format)."""


@dataclass
class License:
    """Verifizierte Lizenz (Signatur/Produkt geprüft, Ablauf separat abfragbar)."""

    license_id: str
    licensee: str
    tier: str
    issued_at: str | None
    expires_at: str | None  # ISO-Datum oder None = unbefristet
    max_tenants: int | None  # None = unbegrenzt

    @property
    def expiry_state(self) -> str:
        """Ablauf-Status: 'ok' | 'expired' | 'unbekannt'.

        'unbekannt' = expires_at gesetzt, aber kein gültiges ISO-Datum
        (z. B. vom Lizenzgeber falsch signiert). Bewusst NICHT als
        'abgelaufen' gewertet (fail-open, nicht-brickend): Das
        Mandanten-Limit läuft unverändert weiter, nur der sichtbare
        Status unterscheidet sich von 'ok'. Beim Laden der Lizenz wird
        einmalig eine stderr-Warnung ausgegeben (siehe
        verify_license_bytes).
        """
        if not self.expires_at:
            return "ok"
        try:
            expired = date.fromisoformat(self.expires_at) < date.today()
        except ValueError:
            return "unbekannt"
        return "expired" if expired else "ok"

    @property
    def expired(self) -> bool:
        """Ablaufdatum (einschließlich) überschritten — Betrieb läuft weiter.

        Unparsbares expires_at ist 'unbekannt', nicht 'abgelaufen' — die
        Expires-Logik wird dadurch NIEMALS härter (nicht-brickend).
        """
        return self.expiry_state == "expired"

    @property
    def status(self) -> str:
        """'ok' | 'expired' | 'unbekannt' — für /healthz und Banner (keine PII in healthz)."""
        return self.expiry_state

    @property
    def effective_max_tenants(self) -> int | None:
        """Wirksames Mandanten-Limit; abgelaufene Lizenz → Evaluationslimit."""
        if self.expired:
            return EVALUATION_MAX_TENANTS
        return self.max_tenants

    def check_new_tenant(self, existing_count: int) -> str | None:
        """Fehlermeldung, wenn ein NEUER Mandant das Limit sprengt (sonst None).

        Bestehende Mandanten bleiben immer nutzbar (nur Neuanlage wird
        begrenzt) — kein Lockout, keine Datenverfügbarkeits-Verletzung.
        """
        return check_new_tenant_allowed_count(
            existing_count, self.effective_max_tenants, self._limit_label()
        )

    def check_new_tenant_claim(self, count_including_claim: int) -> str | None:
        """Limit-Prüfung NACH exklusivem Claim (siehe check_new_tenant_claimed).

        Der frisch per os.mkdir angelegte Mandanten-Ordner ist in der
        übergebenen Zählung bereits enthalten und wird hier wieder
        abgezogen — geprüft wird gegen die Bestandsmenge VOR der
        Neuanlage. (Der Claim selbst linearisiert die Neuanlage; der
        Abzug macht die Prüfung mit derselben Semantik wie
        check_new_tenant.)
        """
        return check_new_tenant_allowed_count(
            max(count_including_claim - 1, 0), self.effective_max_tenants, self._limit_label()
        )

    def _limit_label(self) -> str:
        return (
            f"Lizenz {self.license_id} ({self.licensee})"
            if not self.expired else "abgelaufene Lizenz (wirkt wie Evaluationsmodus)"
        )


def _b64url_decode(data: str) -> bytes:
    return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))


def parse_license_file(text: str) -> tuple[bytes, bytes]:
    """Extrahiert (payload_bytes, signature_bytes) aus der Armor-Textdatei.

    Tolerant gegenüber Whitespace/leeren Zeilen; die Nutzlast ist die Zeile
    bzw. der Block '<payload>.<sig>' zwischen den Armor-Markern (oder ohne,
    falls jemand die Marker weglässt).
    """
    body = text
    if _ARMOR_BEGIN in body:
        between = body.split(_ARMOR_BEGIN, 1)[1]
        body = between.split(_ARMOR_END, 1)[0]
    compact = "".join(body.split())
    if compact.count(".") != 1:
        raise LicenseError(
            "Lizenzformat unerwartet: erwartet '<payload>.<signatur>' "
            f"zwischen {_ARMOR_BEGIN}/{_ARMOR_END}."
        )
    payload_b64, sig_b64 = compact.split(".", 1)
    try:
        return _b64url_decode(payload_b64), _b64url_decode(sig_b64)
    except (ValueError, TypeError) as exc:
        raise LicenseError(f"Lizenz enthält ungültiges Base64: {exc}") from exc


def verify_license_bytes(data: bytes, public_key_pem: str | None = None) -> License:
    """Prüft Signatur + Produktfeld und liefert die License (kein Ablauf-Check).

    public_key_pem: überschreibt den eingebetteten Key (nur für Tests/
    Key-Rotation beim Herausgeber). Signatur wird über die exakten
    Payload-Bytes geprüft (keine Re-Serialisierung, keine
    Kanonisierungs-Fallstricke). Ablauf prüft der License.status-Property
    gegen das reale Datum — Tests arbeiten mit Datümvorgan-/nachlauf.
    """
    payload, sig = parse_license_file(data.decode("utf-8", errors="replace"))
    pem = public_key_pem or PUBLIC_KEY_PEM
    try:
        key = serialization.load_pem_public_key(pem.encode("utf-8"))
        if not isinstance(key, Ed25519PublicKey):
            raise LicenseError("Eingebetteter Public Key ist kein Ed25519-Key.")
        key.verify(sig, payload)
    except InvalidSignature as exc:
        raise LicenseError("Signaturprüfung fehlgeschlagen (Lizenz manipuliert oder falscher Key).") from exc
    except ValueError as exc:
        raise LicenseError(f"Public Key/Format unlesbar: {exc}") from exc

    try:
        doc = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise LicenseError(f"License-Payload ist kein gültiges JSON: {exc}") from exc
    if not isinstance(doc, dict) or doc.get("product") != PRODUCT:
        raise LicenseError(f"Lizenz gilt für ein anderes Produkt (expected product={PRODUCT!r}).")

    def _opt_str(field: str) -> str | None:
        v = doc.get(field)
        return str(v) if v not in (None, "") else None

    max_tenants = doc.get("max_tenants")
    if max_tenants is not None:
        # bool ist int-Subklasse — bewusst explizit abweisen (True würde als 1
        # zählen); negative Limits wären eine stille falsche Zählung.
        if isinstance(max_tenants, bool) or not isinstance(max_tenants, int) or max_tenants < 0:
            raise LicenseError(
                "Feld max_tenants muss eine nicht-negative Ganzzahl oder null sein "
                f"(0 = keine Neuanlage, null = unbegrenzt); erhalten: {max_tenants!r}."
            )
    licensee = _opt_str("licensee")
    if not licensee:
        raise LicenseError("Lizenz ohne licensee-Feld ist ungültig.")

    license_id = _opt_str("license_id") or "-"
    expires_at = _opt_str("expires_at")
    _warn_if_expiry_unparsable(license_id, expires_at)

    return License(
        license_id=license_id,
        licensee=licensee,
        tier=_opt_str("tier") or "standard",
        issued_at=_opt_str("issued_at"),
        expires_at=expires_at,
        max_tenants=max_tenants,
    )


# Einmal-Warnung pro Prozess: Die Lizenz wird im Dauerbetrieb (Web-UI,
# healthz, jedes put) wiederholt geladen — die stderr-Warnung zu unparsbarem
# expires_at soll nicht spammen, aber sichtbar bleiben.
_EXPIRY_UNKNOWN_WARNED = False


def _warn_if_expiry_unparsable(license_id: str, expires_at: str | None) -> None:
    """Eine stderr-Warnung (einmal pro Prozess) bei unparsbarem expires_at.

    Der Ablauf-Status wird 'unbekannt' (License.expiry_state) — Betrieb und
    Mandanten-Limit laufen unverändert weiter (nicht-brickend, fail-open).
    """
    global _EXPIRY_UNKNOWN_WARNED
    if expires_at is None or _EXPIRY_UNKNOWN_WARNED:
        return
    try:
        date.fromisoformat(expires_at)
    except ValueError:
        _EXPIRY_UNKNOWN_WARNED = True
        print(
            f"WARNUNG: Lizenz {license_id}: expires_at {expires_at!r} ist kein gültiges "
            "ISO-Datum — Ablauf-Status 'unbekannt' (nicht-brickend: Betrieb und "
            "Mandanten-Limit laufen unverändert weiter).",
            file=sys.stderr,
        )


def load_license_file(path: str | Path, public_key_pem: str | None = None) -> License:
    """Liest + verifiziert eine Lizenzdatei; LicenseError bei Ungültigkeit."""
    p = Path(path)
    try:
        data = p.read_bytes()
    except OSError as exc:
        raise LicenseError(f"Lizenzdatei nicht lesbar: {p} ({exc})") from exc
    if not data.strip():
        raise LicenseError(f"Lizenzdatei ist leer: {p}")
    return verify_license_bytes(data, public_key_pem=public_key_pem)


def find_license(root: str | Path) -> tuple[License | None, str]:
    """Lizenz zum Archiv-Root auflösen: EAH_LICENSE (Pfad) → <root>/license.txt.

    Rückgabe: (License | None, Statuszeile). Nie Exception: Ungültige/
    fehlende Lizenzen sind ein sichtbarer Zustand, kein Crash (fail-open,
    GoBD-Verfügbarkeit). Statuszeile ist für Banner/Logs gedacht.
    """
    env_path = (os.environ.get(ENV_LICENSE_PATH) or "").strip()
    if env_path:
        if not Path(env_path).is_file():
            # Bewusst unterscheidbar zum Ungültig-Fall: frische Deployment-
            # Umgebungen (leerer Compose-Lizenzordner) sind kein Fehler,
            # sondern normaler Evaluationsstart.
            return None, (
                f"{ENV_LICENSE_PATH} zeigt auf nicht vorhandene Datei ({env_path}) — "
                f"Evaluationsmodus: max. {EVALUATION_MAX_TENANTS} Mandant, volle Funktion."
            )
        try:
            return load_license_file(env_path), f"Lizenzdatei {env_path} (aus {ENV_LICENSE_PATH})"
        except LicenseError as exc:
            return None, f"{ENV_LICENSE_PATH} gesetzt ({env_path}), aber UNGÜLTIG: {exc}"
    root_file = Path(root) / LICENSE_FILENAME
    if root_file.is_file():
        try:
            return load_license_file(root_file), f"Lizenzdatei {root_file}"
        except LicenseError as exc:
            return None, f"Lizenzdatei {root_file} ist UNGÜLTIG: {exc}"
    return None, (
        f"Keine Lizenz gefunden ({ENV_LICENSE_PATH} oder {root_file}) — "
        f"Evaluationsmodus: max. {EVALUATION_MAX_TENANTS} Mandant, volle Funktion."
    )


def count_tenants(base_root: str | Path) -> int:
    """Zahl der existierenden Mandanten-Archive unter <root>/tenants/."""
    tenants_dir = Path(base_root) / "tenants"
    if not tenants_dir.is_dir():
        return 0
    return sum(1 for p in tenants_dir.iterdir() if p.is_dir())


def check_new_tenant_allowed(base_root: str | Path, license_: License | None) -> str | None:
    """Darf unter base_root ein weiterer Mandant NEU angelegt werden?

    Ohne Lizenz gilt das Evaluationslimit (EVALUATION_MAX_TENANTS).
    Rückgabe: Fehlermeldung oder None. (Aufrufkontext: 'put' auf einen
    noch nicht existierenden Mandanten-Root — Bestandsmandanten sind
    von der Prüfung ausgenommen, siehe License.check_new_tenant.)

    Diese Variante prüft VOR der Neuanlage (Zählung ohne den neuen
    Mandanten). Das exklusive Gate nutzt check_new_tenant_claimed.
    """
    if license_ is None:
        return check_new_tenant_allowed_count(
            count_tenants(base_root), EVALUATION_MAX_TENANTS, "Evaluationsmodus (keine Lizenz aktiv)"
        )
    return license_.check_new_tenant(count_tenants(base_root))


def check_new_tenant_claimed(base_root: str | Path, license_: License | None) -> str | None:
    """Limit-Prüfung NACH exklusivem Verzeichnis-Claim (TOCTOU-freies Gate).

    Der Aufrufer (cli._tenant_license_gate) hat das Mandanten-Verzeichnis
    bereits atomar per os.mkdir angelegt — der frische Ordner zählt in
    count_tenants schon mit und wird abgezogen; geprüft wird gegen die
    Bestandsmenge VOR der Neuanlage. Nur der Anleger prüft das Limit;
    FileExistsError beim Claim bedeutet Bestandsmandant (nie begrenzt).
    """
    total = count_tenants(base_root)
    if license_ is None:
        return check_new_tenant_allowed_count(
            max(total - 1, 0),
            EVALUATION_MAX_TENANTS,
            "Evaluationsmodus (keine Lizenz aktiv)",
        )
    return license_.check_new_tenant_claim(total)


def check_new_tenant_allowed_count(existing_count: int, limit: int | None, label: str) -> str | None:
    """Kernprüfung: Neuanlage erlaubt? (limit None = unbegrenzt)"""
    if limit is None or existing_count < limit:
        return None
    return (
        f"LIZENZ-LIMIT erreicht: Mandanten-Limit {limit} ({label}) — "
        "weitere Mandanten brauchen eine Lizenz mit höherem Limit "
        "(docs/licensing.md). Bestehende Mandanten bleiben nutzbar."
    )
