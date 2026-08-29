"""RFC 3161 Zeitstempel (TSA) für archivierte Dokumente.

Client-Funktionen zum Anfordern (http/https TSA) und Prüfen von
TimeStamp-Tokens. Bewusst beweisorientiert: Ein Token gilt nur als
gültig, wenn der Message-Imprint exakt dem SHA-256 des Dokuments
entspricht.
"""
from __future__ import annotations

import hashlib
import urllib.request
from dataclasses import dataclass
from datetime import datetime

from asn1crypto import tsp


DEFAULT_TSA_URL = "http://freetsa.org/tsr"


@dataclass
class TimestampResult:
    ok: bool
    status: str | None = None
    gen_time: datetime | None = None
    serial: str | None = None
    tsa: str | None = None
    imprint_matches: bool | None = None
    token_bytes: bytes | None = None
    error: str | None = None

    def to_dict(self) -> dict:
        return {
            "ok": self.ok,
            "status": self.status,
            "gen_time": self.gen_time.isoformat() if self.gen_time else None,
            "serial": self.serial,
            "tsa": self.tsa,
            "imprint_matches": self.imprint_matches,
            "error": self.error,
        }


def _build_request(xml_bytes: bytes) -> bytes:
    digest = hashlib.sha256(xml_bytes).digest()
    req = tsp.TimeStampReq(
        {
            "version": 1,
            "message_imprint": tsp.MessageImprint(
                {
                    "hash_algorithm": {"algorithm": "sha256"},
                    "hashed_message": digest,
                }
            ),
            "cert_req": True,
        }
    )
    return req.dump()


def request_timestamp(
    xml_bytes: bytes,
    tsa_url: str = DEFAULT_TSA_URL,
    timeout: int = 20,
) -> TimestampResult:
    """Fordert einen RFC-3161-Zeitstempel für den Dokument-Hash an."""
    try:
        req = _build_request(xml_bytes)
        http_req = urllib.request.Request(
            tsa_url,
            data=req,
            headers={"Content-Type": "application/timestamp-query"},
        )
        with urllib.request.urlopen(http_req, timeout=timeout) as resp:
            body = resp.read()
        return parse_timestamp_response(body, xml_bytes)
    except Exception as exc:  # noqa: BLE001
        return TimestampResult(ok=False, error=f"TSA-Anfrage fehlgeschlagen: {type(exc).__name__}: {exc}")


def parse_timestamp_response(token_bytes: bytes, xml_bytes: bytes) -> TimestampResult:
    """Parst eine TSR-Antwort und prüft den Imprint gegen das Dokument."""
    try:
        resp = tsp.TimeStampResp.load(token_bytes)
        status = resp["status"]["status"].native
        if status not in (0, "granted", "accepted"):
            return TimestampResult(
                ok=False,
                status=str(status),
                error=f"TSA hat nicht gewährt (status={status})",
                token_bytes=token_bytes,
            )
        token = resp["time_stamp_token"]
        tst = token["content"]["encap_content_info"]["content"].parsed
        imprint = bytes(tst["message_imprint"]["hashed_message"])
        matches = imprint == hashlib.sha256(xml_bytes).digest()
        return TimestampResult(
            ok=True,
            status=str(status),
            gen_time=tst["gen_time"].native,
            serial=hex(int(tst["serial_number"])),
            tsa=(tst["tsa"].native if tst["tsa"] else None),
            imprint_matches=matches,
            token_bytes=token_bytes,
        )
    except Exception as exc:  # noqa: BLE001
        return TimestampResult(ok=False, error=f"Token nicht parsbar: {type(exc).__name__}: {exc}")


def verify_token_against(token_bytes: bytes, xml_bytes: bytes) -> TimestampResult:
    """Prüft ein gespeichertes Token gegen die Dokument-Bytes (Imprint-Vergleich).

    Hinweis: Das prüft die Hash-Bindung, nicht die Signatur des TSAs
    (dafür wären Zertifikatskette + OCSP/CRL nötig — Roadmap v1.x).
    """
    try:
        resp = tsp.TimeStampResp.load(token_bytes)
        token = resp["time_stamp_token"]
        tst = token["content"]["encap_content_info"]["content"].parsed
        imprint = bytes(tst["message_imprint"]["hashed_message"])
        matches = imprint == hashlib.sha256(xml_bytes).digest()
        return TimestampResult(
            ok=matches,
            gen_time=tst["gen_time"].native,
            serial=hex(int(tst["serial_number"])),
            tsa=(tst["tsa"].native if tst["tsa"] else None),
            imprint_matches=matches,
            token_bytes=token_bytes,
            error=None if matches else "Imprint passt nicht zum Dokument",
        )
    except Exception as exc:  # noqa: BLE001
        return TimestampResult(ok=False, error=f"Token nicht parsbar: {type(exc).__name__}: {exc}")
