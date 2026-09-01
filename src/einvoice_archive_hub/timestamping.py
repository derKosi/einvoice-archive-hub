"""RFC 3161 Zeitstempel (TSA) für archivierte Dokumente.

Client-Funktionen zum Anfordern (http/https TSA) und Prüfen von
TimeStamp-Tokens. Bewusst beweisorientiert: Ein Token gilt nur als
gültig, wenn

1. die CMS-Signatur (RFC 5652 SignedData) kryptografisch mit dem im
   Token selbst enthaltenen TSA-Zertifikat verifizierbar ist
   (cryptography), und
2. der Message-Imprint exakt dem SHA-256 des Dokuments entspricht.

Prüfumfang bewusst begrenzt: Die vollständige Zertifikatskette bis zu
einer vertrauenswürdigen Wurzel sowie OCSP/CRL-Revokationsprüfung sind
NICHT Bestandteil (Roadmap v1.x) — die Prüfung belegt also, dass das
Token vom Inhaber des im Token mitgelieferten Zertifikats signiert
wurde und unverändert ist, nicht die Identität einer "offiziellen" TSA.
"""
from __future__ import annotations

import hashlib
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime

from asn1crypto import cms, tsp
from cryptography import x509 as crt_x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

DEFAULT_TSA_URL = "https://freetsa.org/tsr"

# Unterstützte Digest-Algorithmen für die CMS-Signaturprüfung
_HASH_ALGS: dict[str, Callable[[], hashes.HashAlgorithm]] = {
    "sha1": hashes.SHA1,
    "sha224": hashes.SHA224,
    "sha256": hashes.SHA256,
    "sha384": hashes.SHA384,
    "sha512": hashes.SHA512,
}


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
    # CMS-Signaturprüfung (seit 0.5): gegen das im Token enthaltene
    # TSA-Zertifikat; None, wenn das Token nicht als SignedData
    # verifiziert werden konnte (z. B. nicht parsbar).
    signature_ok: bool | None = None
    cert_subject: str | None = None
    cert_issuer: str | None = None

    def to_dict(self) -> dict:
        return {
            "ok": self.ok,
            "status": self.status,
            "gen_time": self.gen_time.isoformat() if self.gen_time else None,
            "serial": self.serial,
            "tsa": self.tsa,
            "imprint_matches": self.imprint_matches,
            "signature_ok": self.signature_ok,
            "cert_subject": self.cert_subject,
            "cert_issuer": self.cert_issuer,
            "error": self.error,
        }


@dataclass
class TokenVerification:
    """Strukturiertes Ergebnis der vollständigen Offline-Token-Prüfung.

    signature_ok: True, wenn die CMS-Signatur mit dem im Token
        enthaltenen TSA-Zertifikat kryptografisch verifiziert werden
        konnte; False bei InvalidSignature/strukturellen Problemen.
    hash_match: True, wenn der Message-Imprint dem SHA-256 der
        übergebenen Dokument-Bytes entspricht (None: nicht auswertbar).
    """

    signature_ok: bool
    hash_match: bool | None
    cert_subject: str | None = None
    cert_issuer: str | None = None
    gen_time: datetime | None = None
    serial: str | None = None
    tsa: str | None = None
    error: str | None = None

    def to_dict(self) -> dict:
        return {
            "signature_ok": self.signature_ok,
            "hash_match": self.hash_match,
            "cert_subject": self.cert_subject,
            "cert_issuer": self.cert_issuer,
            "gen_time": self.gen_time.isoformat() if self.gen_time else None,
            "serial": self.serial,
            "tsa": self.tsa,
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


def _find_signer_certificate(signed_data: cms.SignedData):
    """Sucht das Zertifikat des ersten SignerInfo im Token (None falls fehlend)."""
    signer_infos = signed_data["signer_infos"]
    if len(signer_infos) == 0:
        return None
    sid = signer_infos[0]["sid"]
    # SignerIdentifier ist ein Choice-Typ (asn1crypto): Zugriff über .chosen
    if sid.name == "issuer_and_serial_number":
        ias = sid.chosen
        for cert_choice in signed_data["certificates"]:
            if cert_choice.name != "certificate":
                continue  # z. B. Attribut-Zertifikate
            cert = cert_choice.chosen
            if (
                cert["tbs_certificate"]["issuer"] == ias["issuer"]
                and int(cert["tbs_certificate"]["serial_number"])
                == int(ias["serial_number"])
            ):
                return cert
    elif sid.name == "subject_key_identifier":
        ski = sid.chosen.native
        for cert_choice in signed_data["certificates"]:
            if cert_choice.name != "certificate":
                continue
            cert = cert_choice.chosen
            ski_ext = cert["tbs_certificate"]["extensions"].extension_value("subject_key_identifier")
            if ski_ext is not None and ski_ext.native == ski:
                return cert
    return None


def _hash_alg_obj(name: str) -> hashes.HashAlgorithm | None:
    factory = _HASH_ALGS.get(name)
    return factory() if factory is not None else None


def _verify_cms_signature(token_bytes: bytes) -> tuple[bool, str | None, str | None, str | None]:
    """Verifiziert die CMS-Signatur gegen das im Token enthaltene Zertifikat.

    Rückgabe: (signature_ok, cert_subject, cert_issuer, error).
    Der Prüfumfang ist das im Token mitgelieferte Zertifikat — eine
    Zertifikatskette bis zur Vertrauenswurzel/OCSP/CRL ist Roadmap.
    """
    try:
        resp = tsp.TimeStampResp.load(token_bytes)
        token = resp["time_stamp_token"]
        if token["content_type"].native != "signed_data":
            return (
                False,
                None,
                None,
                f"Kein SignedData-Token (content_type={token['content_type'].native})",
            )
        signed_data = token["content"]
        signer_infos = signed_data["signer_infos"]
        if len(signer_infos) == 0:
            return False, None, None, "Kein SignerInfo im Token"

        si = signer_infos[0]
        cert = _find_signer_certificate(signed_data)
        if cert is None:
            return False, None, None, "TSA-Zertifikat nicht im Token enthalten"

        subject = cert["tbs_certificate"]["subject"].human_friendly
        issuer = cert["tbs_certificate"]["issuer"].human_friendly

        crypto_cert = crt_x509.load_der_x509_certificate(cert.dump())
        pub_key = crypto_cert.public_key()

        digest_name = si["digest_algorithm"]["algorithm"].native
        hash_alg = _hash_alg_obj(digest_name)
        if hash_alg is None:
            return False, subject, issuer, f"Nicht unterstützter Digest-Algorithmus: {digest_name}"

        signature = si["signature"].native
        signed_attrs = si["signed_attrs"]
        if signed_attrs.native is not None:
            # RFC 5652 §5.4: Signiert wird die separate DER-Kodierung der
            # signedAttrs mit SET-OF-Tag (0x31) statt dem IMPLICIT [0]-Tag
            # (0xA0), wie es die Kodierung im Token enthält.
            data = signed_attrs.dump()
            if data[0] == 0xA0:
                data = b"\x31" + data[1:]
        else:
            # Ohne signedAttrs wird der Inhalt (TSTInfo-DER) direkt signiert.
            data = signed_data["encap_content_info"]["content"].parsed.dump()

        sig_alg = si["signature_algorithm"]["algorithm"].native
        if isinstance(pub_key, rsa.RSAPublicKey):
            if "pss" in sig_alg:
                params = si["signature_algorithm"]["parameters"]
                mgf_hash_name = (
                    params["mask_gen_algorithm"]["parameters"]["hash_algorithm"]["algorithm"].native
                )
                mgf_hash = _hash_alg_obj(mgf_hash_name)
                if mgf_hash is None:
                    return (
                        False,
                        subject,
                        issuer,
                        f"Nicht unterstützter MGF1-Hash: {mgf_hash_name}",
                    )
                pub_key.verify(
                    signature,
                    data,
                    padding.PSS(
                        mgf=padding.MGF1(mgf_hash),
                        salt_length=int(params["salt_length"].native),
                    ),
                    hash_alg,
                )
            else:
                pub_key.verify(signature, data, padding.PKCS1v15(), hash_alg)
        elif isinstance(pub_key, ec.EllipticCurvePublicKey):
            pub_key.verify(signature, data, ec.ECDSA(hash_alg))
        else:
            return (
                False,
                subject,
                issuer,
                f"Nicht unterstützter Public-Key-Typ: {type(pub_key).__name__}",
            )
        return True, subject, issuer, None
    except InvalidSignature:
        # Zertifikat ggf. noch ermitteln, um den Bericht zu vervollständigen
        try:
            cert = _find_signer_certificate(
                tsp.TimeStampResp.load(token_bytes)["time_stamp_token"]["content"]
            )
            subject = cert["tbs_certificate"]["subject"].human_friendly if cert else None
            issuer = cert["tbs_certificate"]["issuer"].human_friendly if cert else None
        except Exception:  # noqa: BLE001
            subject = issuer = None
        return False, subject, issuer, "CMS-Signatur ungültig (InvalidSignature)"
    except Exception as exc:  # noqa: BLE001
        return False, None, None, f"Signaturprüfung fehlgeschlagen: {type(exc).__name__}: {exc}"


def _tst_from_token(token_bytes: bytes) -> tsp.TSTInfo:
    resp = tsp.TimeStampResp.load(token_bytes)
    return resp["time_stamp_token"]["content"]["encap_content_info"]["content"].parsed


def verify_token(token_bytes: bytes, xml_bytes: bytes) -> TokenVerification:
    """Vollständige Offline-Prüfung eines Tokens: CMS-Signatur + Imprint.

    signature_ok=False bei manipulierten Token-Bytes oder nicht
    verifizierbarem Zertifikat; hash_match vergleicht den TSTInfo-Imprint
    mit dem SHA-256 der Dokument-Bytes.
    """
    signature_ok, subject, issuer, sig_error = _verify_cms_signature(token_bytes)
    try:
        tst = _tst_from_token(token_bytes)
        imprint = bytes(tst["message_imprint"]["hashed_message"])
        hash_match = imprint == hashlib.sha256(xml_bytes).digest()
        return TokenVerification(
            signature_ok=signature_ok,
            hash_match=hash_match,
            cert_subject=subject,
            cert_issuer=issuer,
            gen_time=tst["gen_time"].native,
            serial=hex(int(tst["serial_number"])),
            tsa=(tst["tsa"].native if tst["tsa"] else None),
            error=sig_error,
        )
    except Exception as exc:  # noqa: BLE001
        return TokenVerification(
            signature_ok=signature_ok,
            hash_match=None,
            cert_subject=subject,
            cert_issuer=issuer,
            error=sig_error or f"Token nicht parsbar: {type(exc).__name__}: {exc}",
        )


def parse_timestamp_response(token_bytes: bytes, xml_bytes: bytes) -> TimestampResult:
    """Parst eine TSR-Antwort, prüft den Imprint UND die CMS-Signatur."""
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
        signature_ok, subject, issuer, sig_error = _verify_cms_signature(token_bytes)
        return TimestampResult(
            ok=True,
            status=str(status),
            gen_time=tst["gen_time"].native,
            serial=hex(int(tst["serial_number"])),
            tsa=(tst["tsa"].native if tst["tsa"] else None),
            imprint_matches=matches,
            signature_ok=signature_ok,
            cert_subject=subject,
            cert_issuer=issuer,
            token_bytes=token_bytes,
            error=sig_error,
        )
    except Exception as exc:  # noqa: BLE001
        return TimestampResult(ok=False, error=f"Token nicht parsbar: {type(exc).__name__}: {exc}")


def verify_token_against(token_bytes: bytes, xml_bytes: bytes) -> TimestampResult:
    """Prüft ein gespeichertes Token gegen die Dokument-Bytes.

    Prüft (a) die Hash-Bindung (Imprint = SHA-256 des Dokuments) und
    (b) die CMS-Signatur gegen das im Token enthaltenen TSA-Zertifikat.
    ``ok`` trägt die Hash-Bindung (wie bisher); die Signaturprüfung
    steht separat in ``signature_ok``. Vollständige Zertifikatskette +
    OCSP/CRL bleiben Roadmap v1.x (siehe Modul-Doku).
    """
    try:
        resp = tsp.TimeStampResp.load(token_bytes)
        token = resp["time_stamp_token"]
        tst = token["content"]["encap_content_info"]["content"].parsed
        imprint = bytes(tst["message_imprint"]["hashed_message"])
        matches = imprint == hashlib.sha256(xml_bytes).digest()
        signature_ok, subject, issuer, sig_error = _verify_cms_signature(token_bytes)
        error = None if matches else "Imprint passt nicht zum Dokument"
        if error is None and not signature_ok:
            error = sig_error
        return TimestampResult(
            ok=matches,
            gen_time=tst["gen_time"].native,
            serial=hex(int(tst["serial_number"])),
            tsa=(tst["tsa"].native if tst["tsa"] else None),
            imprint_matches=matches,
            signature_ok=signature_ok,
            cert_subject=subject,
            cert_issuer=issuer,
            token_bytes=token_bytes,
            error=error,
        )
    except Exception as exc:  # noqa: BLE001
        return TimestampResult(ok=False, error=f"Token nicht parsbar: {type(exc).__name__}: {exc}")
