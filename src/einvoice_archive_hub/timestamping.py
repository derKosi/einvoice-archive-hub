"""RFC 3161 Zeitstempel (TSA) für archivierte Dokumente.

Client-Funktionen zum Anfordern (http/https TSA) und Prüfen von
TimeStamp-Tokens. Bewusst beweisorientiert: Ein Token gilt nur als
gültig, wenn

1. die CMS-Signatur (RFC 5652 SignedData) kryptografisch mit dem im
   Token selbst enthaltenen TSA-Zertifikat verifizierbar ist
   (cryptography), und
2. der Message-Imprint exakt dem SHA-256 des Dokuments entspricht.

Prüfumfang: Die CMS-Signatur wird gegen das im Token mitgelieferte
TSA-Zertifikat geprüft und der Message-Imprint gegen den Dokument-Hash
verglichen. Seit M3a optional erweiterbar (verify_token):

- ``trust_roots`` — Liste von Vertrauensankern (PEM/DER-Bytes, PEM-String
  oder Pfad). Damit wird ein Pfad vom Signer-Zertifikat über die im Token
  eingebetteten Zertifikate zum Anker validiert: kryptografische
  Signaturprüfung je Kettenglied, Issuer/Subject-Kettung, Validity-
  Fenster (gegen genTime) und Key-Usage (Endzertifikat
  digitalSignature/nonRepudiation, CAs keyCertSign). Ohne Anker bleibt
  das Ergebnis chain_ok=None ("unbekannt").
- ``check_revocation`` — opt-in Widerrufsprüfung per CRL
  (CRL-Distribution-Points) und OCSP (AIA-URL), HTTP-Timeout 10 s.
  Ergebnisse: "ok" | "revoked" | "unbekannt" (None = nicht geprüft).
  Fehler werden niemals still als "ok" gemeldet.
"""
from __future__ import annotations

import hashlib
import urllib.request
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from asn1crypto import cms, tsp
from cryptography import x509 as crt_x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, padding, rsa
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509 import ocsp as crt_ocsp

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
    chain_ok: True/False, wenn die Zertifikatskette gegen konfigurierte
        Trust-Anker (Parameter trust_roots) geprüft wurde; None, wenn
        keine Anker konfiguriert waren oder die Kette nicht auswertbar
        ist ("unbekannt").
    chain_detail: Menschengutachterliche Begründung des Chain-Ergebnis-
        ses (z. B. "bis Root 'CN=...' validiert", "Zertifikat
        abgelaufen: CN=..."); None, wenn nicht geprüft.
    revocation: "ok" | "revoked" | "unbekannt", wenn eine Widerrufs-
        prüfung angefordert wurde (Parameter check_revocation); None,
        wenn nicht geprüft. Fehler führen zu "unbekannt", niemals zu
        stillem "ok".
    revocation_detail: Begründung des Widerrufsstatus (Quelle, URL,
        Grund); None, wenn nicht geprüft.
    """

    signature_ok: bool
    hash_match: bool | None
    cert_subject: str | None = None
    cert_issuer: str | None = None
    gen_time: datetime | None = None
    serial: str | None = None
    tsa: str | None = None
    error: str | None = None
    chain_ok: bool | None = None
    chain_detail: str | None = None
    revocation: str | None = None
    revocation_detail: str | None = None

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
            "chain_ok": self.chain_ok,
            "chain_detail": self.chain_detail,
            "revocation": self.revocation,
            "revocation_detail": self.revocation_detail,
        }


def _build_request_for_digest(digest: bytes) -> bytes:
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


def _build_request(xml_bytes: bytes) -> bytes:
    return _build_request_for_digest(hashlib.sha256(xml_bytes).digest())


def request_timestamp(
    xml_bytes: bytes,
    tsa_url: str = DEFAULT_TSA_URL,
    timeout: int = 20,
) -> TimestampResult:
    """Fordert einen RFC-3161-Zeitstempel für den Dokument-Hash an."""
    return request_timestamp_for_digest(
        hashlib.sha256(xml_bytes).digest(), tsa_url=tsa_url, timeout=timeout
    )


def request_timestamp_for_digest(
    digest: bytes,
    tsa_url: str = DEFAULT_TSA_URL,
    timeout: int = 20,
) -> TimestampResult:
    """RFC-3161-Zeitstempel direkt über einen SHA-256-Digest (z. B. ERS-Merkle-Root).

    Digest- Variante für Beweisträger, die kein Dokument-Byte haben —
    request_timestamp ist der schlanke Dokument-Wrapper.
    """
    try:
        req = _build_request_for_digest(digest)
        http_req = urllib.request.Request(
            tsa_url,
            data=req,
            headers={"Content-Type": "application/timestamp-query"},
        )
        with urllib.request.urlopen(http_req, timeout=timeout) as resp:
            body = resp.read()
        return parse_timestamp_response_for_digest(body, digest)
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


# ---------------------------------------------------------------------------
# Zertifikatskette + Revocation (seit M3a, optional via verify_token-Parameter)
# ---------------------------------------------------------------------------

_REVOCATION_TIMEOUT = 10  # Sekunden für CRL-/OCSP-HTTP-Abrufe

# Schlüsseltypen, gegen die eine CRL-Signatur kryptografisch prüfbar ist
# (Union-Narrowing für CertificateRevocationList.is_signature_valid; alle
# anderen Typen führen bewusst zu "unbekannt" statt zu einem Laufzeitfehler).
_CRL_SIGNING_KEY_TYPES = (
    dsa.DSAPublicKey,
    rsa.RSAPublicKey,
    ec.EllipticCurvePublicKey,
    ed25519.Ed25519PublicKey,
    ed448.Ed448PublicKey,
)


def _http_get_bytes(url: str, timeout: int) -> bytes:
    """Lädt Bytes per HTTP-GET (Monkeypatch-Seam für Offline-Tests)."""
    req = urllib.request.Request(url, headers={"Accept": "application/pkix-crl, */*"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def _http_post_bytes(url: str, payload: bytes, content_type: str, timeout: int) -> bytes:
    """Sendet Bytes per HTTP-POST (Monkeypatch-Seam für Offline-Tests)."""
    req = urllib.request.Request(url, data=payload, headers={"Content-Type": content_type})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def _load_trust_roots(
    trust_roots: Sequence[bytes | str | Path],
) -> tuple[list[crt_x509.Certificate], list[str]]:
    """Lädt Trust-Anker (PEM/DER-Bytes, PEM-String oder Pfad).

    Rückgabe: (geladene Anker, Fehlermeldungen für nicht ladbare Einträge).
    """
    roots: list[crt_x509.Certificate] = []
    errors: list[str] = []
    for i, entry in enumerate(trust_roots):
        try:
            if isinstance(entry, bytes):
                data = entry
            else:
                text = str(entry)
                # PEM-String direkt annehmen, sonst als Dateipfad interpretieren
                data = text.encode("utf-8") if text.lstrip().startswith("-----BEGIN") else Path(text).read_bytes()
            try:
                roots.append(crt_x509.load_pem_x509_certificate(data))
            except ValueError:
                roots.append(crt_x509.load_der_x509_certificate(data))
        except Exception as exc:  # noqa: BLE001 — Konfigurationsfehler wird als Detail gemeldet
            errors.append(f"Trust-Anchor #{i} nicht ladbar: {type(exc).__name__}: {exc}")
    return roots, errors


def _verify_issued_by(child: crt_x509.Certificate, issuer: crt_x509.Certificate) -> bool:
    """True, wenn child kryptografisch von issuer signiert wurde (DN + Signatur)."""
    if child.issuer != issuer.subject:
        return False
    try:
        child.verify_directly_issued_by(issuer)
        return True
    except Exception:  # noqa: BLE001 — InvalidSignature, ValueError (Algorithmus), TypeError
        return False


def _is_self_signed(cert: crt_x509.Certificate) -> bool:
    return _verify_issued_by(cert, cert)


def _dn(cert: crt_x509.Certificate) -> str:
    return cert.subject.rfc4514_string()


def _token_certs(token_bytes: bytes) -> tuple[list[crt_x509.Certificate], crt_x509.Certificate | None]:
    """Extrahiert die eingebetteten Zertifikate + das Signer-Zertifikat.

    Wirft ValueError, wenn das Token kein SignedData enthält; das
    Signer-Zertifikat ist None, wenn es nicht im Token enthalten ist.
    """
    resp = tsp.TimeStampResp.load(token_bytes)
    token = resp["time_stamp_token"]
    if token["content_type"].native != "signed_data":
        raise ValueError(f"Kein SignedData-Token (content_type={token['content_type'].native})")
    signed_data = token["content"]
    certs: list[crt_x509.Certificate] = []
    for cert_choice in signed_data["certificates"]:
        if cert_choice.name != "certificate":
            continue  # z. B. Attribut-Zertifikate
        certs.append(crt_x509.load_der_x509_certificate(cert_choice.chosen.dump()))
    signer_asn1 = _find_signer_certificate(signed_data)
    signer = crt_x509.load_der_x509_certificate(signer_asn1.dump()) if signer_asn1 is not None else None
    return certs, signer


def _build_chain(
    signer: crt_x509.Certificate,
    candidates: list[crt_x509.Certificate],
) -> list[crt_x509.Certificate]:
    """Baut den Pfad vom Signer-Zertifikat aufwärts (kann unvollständig sein).

    Jedes Kettenglied wird kryptografisch gegen den jeweiligen Issuer
    verifiziert; Zirkel werden über Fingerprints ausgeschlossen.
    """
    path = [signer]
    seen = {signer.fingerprint(hashes.SHA256())}
    current = signer
    while not _is_self_signed(current):
        issuer = None
        for cand in candidates:
            if cand.fingerprint(hashes.SHA256()) in seen:
                continue
            if _verify_issued_by(current, cand):
                issuer = cand
                break
        if issuer is None:
            break
        path.append(issuer)
        seen.add(issuer.fingerprint(hashes.SHA256()))
        current = issuer
    return path


def _validity_error(cert: crt_x509.Certificate, at_time: datetime) -> str | None:
    not_before = cert.not_valid_before_utc
    not_after = cert.not_valid_after_utc
    if at_time < not_before:
        return f"Zertifikat noch nicht gültig: {_dn(cert)} (gültig ab {not_before.isoformat()})"
    if at_time > not_after:
        return f"Zertifikat abgelaufen: {_dn(cert)} (gültig bis {not_after.isoformat()})"
    return None


def _key_usage_error(cert: crt_x509.Certificate, is_end_entity: bool) -> str | None:
    """Key-Usage-Pflichten; eine fehlende KeyUsage-Extension wird toleriert."""
    try:
        ku = cert.extensions.get_extension_for_class(crt_x509.KeyUsage).value
    except crt_x509.ExtensionNotFound:
        return None
    if is_end_entity:
        if not (ku.digital_signature or ku.content_commitment):
            return f"Key-Usage erlaubt digitalSignature/nonRepudiation nicht: {_dn(cert)}"
    elif not ku.key_cert_sign:
        return f"Key-Usage der CA erlaubt keyCertSign nicht: {_dn(cert)}"
    return None


def _evaluate_chain(
    path: list[crt_x509.Certificate],
    roots: list[crt_x509.Certificate],
    at_time: datetime,
) -> tuple[bool, str]:
    """Bewertet den Pfad gegen die Trust-Anker. Rückgabe: (chain_ok, detail)."""
    for idx, cert in enumerate(path):
        error = _validity_error(cert, at_time)
        if error:
            return False, error
        error = _key_usage_error(cert, is_end_entity=(idx == 0))
        if error:
            return False, error
    top = path[-1]
    # Selbstsigniertes Top-Zertifikat: Anker per DER-Vergleich (fiat) ...
    if top.subject == top.issuer and any(root == top for root in roots):
        return True, f"bis Root '{_dn(top)}' validiert"
    # ... oder Signature-Verankerung (deckt auch nicht im Token enthaltene Anker ab)
    for root in roots:
        if _verify_issued_by(top, root):
            return True, f"bis Trust-Anchor '{_dn(root)}' validiert"
    return False, "kein Pfad zu Trust-Anchor"


def _distribution_point_urls(cert: crt_x509.Certificate) -> list[str]:
    """HTTP(S)-URLs aus den CRL-Distribution-Points (andere Schemata ignoriert)."""
    try:
        cdps = cert.extensions.get_extension_for_class(crt_x509.CRLDistributionPoints).value
    except crt_x509.ExtensionNotFound:
        return []
    urls: list[str] = []
    for dp in cdps:
        if dp.full_name is None:
            continue
        for name in dp.full_name:
            if isinstance(name, crt_x509.UniformResourceIdentifier) and name.value.startswith(("http://", "https://")):
                urls.append(name.value)
    return urls


def _ocsp_urls(cert: crt_x509.Certificate) -> list[str]:
    """HTTP(S)-OCSP-Responder-URLs aus der AIA-Extension."""
    try:
        aia = cert.extensions.get_extension_for_class(crt_x509.AuthorityInformationAccess).value
    except crt_x509.ExtensionNotFound:
        return []
    urls: list[str] = []
    for access in aia:
        if access.access_method == crt_x509.AuthorityInformationAccessOID.OCSP:
            loc = access.access_location
            if isinstance(loc, crt_x509.UniformResourceIdentifier) and loc.value.startswith(("http://", "https://")):
                urls.append(loc.value)
    return urls


def _check_crl(cert: crt_x509.Certificate, issuer: crt_x509.Certificate, now: datetime) -> tuple[str, str]:
    """Widerrufsstatus per CRL. Rückgabe: (status, begründung)."""
    urls = _distribution_point_urls(cert)
    if not urls:
        return "unbekannt", "keine HTTP-CRL-Distribution-Points vorhanden"
    last_error = ""
    for url in urls:
        try:
            data = _http_get_bytes(url, _REVOCATION_TIMEOUT)
        except Exception as exc:  # noqa: BLE001 — Netz-/Abruffehler → "unbekannt"
            last_error = f"{url}: {type(exc).__name__}: {exc}"
            continue
        try:
            try:
                crl = crt_x509.load_der_x509_crl(data)
            except ValueError:
                crl = crt_x509.load_pem_x509_crl(data)
        except Exception as exc:  # noqa: BLE001
            last_error = f"{url}: CRL nicht parsbar ({type(exc).__name__})"
            continue
        pub = issuer.public_key()
        if not isinstance(pub, _CRL_SIGNING_KEY_TYPES):
            return "unbekannt", f"CRL-Signatur nicht prüfbar: Schlüsseltyp {type(pub).__name__} ({url})"
        try:
            sig_ok = crl.is_signature_valid(pub)
        except Exception as exc:  # noqa: BLE001 — z. B. nicht unterstützter Signaturalgorithmus → "unbekannt"
            return "unbekannt", f"CRL-Signatur nicht prüfbar ({type(exc).__name__}, {url})"
        if not sig_ok:
            return "unbekannt", f"CRL-Signatur ungültig ({url})"
        next_update = crl.next_update_utc
        if next_update is not None and next_update < now:
            return "unbekannt", f"CRL abgelaufen (nextUpdate {next_update.isoformat()}, {url})"
        this_update = crl.last_update_utc
        if this_update is not None and this_update > now:
            return "unbekannt", f"CRL noch nicht gültig (lastUpdate {this_update.isoformat()}, {url})"
        if crl.get_revoked_certificate_by_serial_number(cert.serial_number) is not None:
            return "revoked", f"Seriennummer {cert.serial_number} in CRL widerrufen ({url})"
        return "ok", f"CRL geprüft, kein Widerruf ({url})"
    return "unbekannt", f"CRL nicht abrufbar ({last_error or urls[0]})"


def _ocsp_responder_cert(
    resp: crt_ocsp.OCSPResponse,
    issuer: crt_x509.Certificate,
) -> crt_x509.Certificate | None:
    """Ermittelt den OCSP-Responder (CA selbst oder von der CA delegiert)."""
    try:
        issuer_ski = issuer.extensions.get_extension_for_class(crt_x509.SubjectKeyIdentifier).value.digest
    except crt_x509.ExtensionNotFound:
        issuer_ski = None
    if resp.responder_key_hash is not None and issuer_ski is not None and resp.responder_key_hash == issuer_ski:
        return issuer
    if resp.responder_name is not None and resp.responder_name == issuer.subject:
        return issuer
    for cand in resp.certificates:
        if not _verify_issued_by(cand, issuer):
            continue  # Delegierter Responder muss von der CA signiert sein
        if resp.responder_key_hash is not None:
            try:
                cand_ski = cand.extensions.get_extension_for_class(crt_x509.SubjectKeyIdentifier).value.digest
            except crt_x509.ExtensionNotFound:
                cand_ski = None
            if cand_ski == resp.responder_key_hash:
                return cand
        if resp.responder_name is not None and cand.subject == resp.responder_name:
            return cand
    return None


def _verify_ocsp_signature(resp: crt_ocsp.OCSPResponse, issuer: crt_x509.Certificate) -> bool:
    """Prüft die OCSP-Response-Signatur (Responder = CA oder CA-delegiert)."""
    responder = _ocsp_responder_cert(resp, issuer)
    if responder is None:
        return False
    pub = responder.public_key()
    sig_hash = resp.signature_hash_algorithm
    if sig_hash is None:
        return False
    try:
        if isinstance(pub, rsa.RSAPublicKey):
            pub.verify(resp.signature, resp.tbs_response_bytes, padding.PKCS1v15(), sig_hash)
        elif isinstance(pub, ec.EllipticCurvePublicKey):
            pub.verify(resp.signature, resp.tbs_response_bytes, ec.ECDSA(sig_hash))
        else:
            return False
    except InvalidSignature:
        return False
    except Exception:  # noqa: BLE001 — nicht unterstützte Schlüssel/Strukturen → unverifizierbar
        return False
    return True


def _check_ocsp(cert: crt_x509.Certificate, issuer: crt_x509.Certificate, now: datetime) -> tuple[str, str]:
    """Widerrufsstatus per OCSP (AIA-URL). Rückgabe: (status, begründung)."""
    urls = _ocsp_urls(cert)
    if not urls:
        return "unbekannt", "keine HTTP-OCSP-URLs (AIA) vorhanden"
    try:
        req = crt_ocsp.OCSPRequestBuilder().add_certificate(cert, issuer, hashes.SHA256()).build()
        payload = req.public_bytes(Encoding.DER)
    except Exception as exc:  # noqa: BLE001
        return "unbekannt", f"OCSP-Request nicht erstellbar: {type(exc).__name__}: {exc}"
    last_error = ""
    for url in urls:
        try:
            data = _http_post_bytes(url, payload, "application/ocsp-request", _REVOCATION_TIMEOUT)
        except Exception as exc:  # noqa: BLE001 — Netz-/Abruffehler → "unbekannt"
            last_error = f"{url}: {type(exc).__name__}: {exc}"
            continue
        try:
            resp = crt_ocsp.load_der_ocsp_response(data)
        except Exception as exc:  # noqa: BLE001
            last_error = f"{url}: OCSP-Response nicht parsbar ({type(exc).__name__})"
            continue
        if resp.response_status != crt_ocsp.OCSPResponseStatus.SUCCESSFUL:
            return "unbekannt", f"OCSP-Response-Status {resp.response_status.name} ({url})"
        if resp.serial_number != cert.serial_number:
            return "unbekannt", f"OCSP-Antwort betrifft anderes Zertifikat ({url})"
        if not _verify_ocsp_signature(resp, issuer):
            return "unbekannt", f"OCSP-Signatur nicht gegen CA/delegierten Responder verifizierbar ({url})"
        next_update = resp.next_update_utc
        if next_update is not None and next_update < now:
            return "unbekannt", f"OCSP-Response abgelaufen (nextUpdate {next_update.isoformat()}, {url})"
        this_update = resp.this_update_utc
        if this_update is not None and this_update > now:
            return "unbekannt", f"OCSP-Response noch nicht gültig (thisUpdate {this_update.isoformat()}, {url})"
        status = resp.certificate_status
        if status == crt_ocsp.OCSPCertStatus.GOOD:
            return "ok", f"OCSP: good ({url})"
        if status == crt_ocsp.OCSPCertStatus.REVOKED:
            when = resp.revocation_time_utc.isoformat() if resp.revocation_time_utc else "unbekannter Zeitpunkt"
            return "revoked", f"OCSP: revoked am {when} ({url})"
        return "unbekannt", f"OCSP: unknown ({url})"
    return "unbekannt", f"OCSP nicht abrufbar ({last_error or urls[0]})"


def _check_revocation(path: list[crt_x509.Certificate], now: datetime) -> tuple[str, str]:
    """Prüft den Widerruf für alle Pfad-Zertifikate mit bekanntem Issuer.

    CRL zuerst. Ein CRL-"revoked" ist endgültig (kein weiterer Abruf);
    sagt die CRL "ok", dient OCSP als Zweitquelle ("revoked" per OCSP
    übersteuert). Ist die CRL nicht auswertbar (abgelaufen, Signatur
    ungültig, nicht abrufbar), liefert OCSP Zusatzinformation, kann das
    Ergebnis aber nicht zu "ok" aufwerten — beide Quellen werden per
    worst-of kombiniert ("revoked" übersteuert immer; Fehler führen zu
    "unbekannt", niemals zu stillem "ok", und die CRL-Begründung bleibt
    erhalten). Roots selbst werden nicht geprüft.
    """
    if not path:
        return "unbekannt", "keine Zertifikate geladen"
    severity = {"ok": 0, "unbekannt": 1, "revoked": 2}
    worst = "ok"
    details: list[str] = []
    for idx, cert in enumerate(path):
        if _is_self_signed(cert):
            continue
        issuer = path[idx + 1] if idx + 1 < len(path) else None
        subject = _dn(cert)
        if issuer is None:
            details.append(f"{subject}: Issuer nicht geladen — Widerruf nicht prüfbar")
            if severity["unbekannt"] > severity[worst]:
                worst = "unbekannt"
            continue
        status, detail = _check_crl(cert, issuer, now)
        # "revoked" per CRL ist endgültig — dann folgt kein OCSP-Abruf mehr.
        if status != "revoked" and _ocsp_urls(cert):
            ocsp_status, ocsp_detail = _check_ocsp(cert, issuer, now)
            if severity[ocsp_status] > severity[status]:
                # Eindeutiges, schwereres OCSP-Ergebnis ("revoked") übersteuert.
                status, detail = ocsp_status, ocsp_detail
            elif status == "ok" and ocsp_status == "unbekannt":
                detail = f"{detail}; OCSP-Zweitquelle: {ocsp_detail}"
            elif status == "unbekannt":
                # CRL nicht auswertbar: OCSP kann das nicht zu "ok" aufwerten —
                # die CRL-Begründung bleibt erhalten, das OCSP-Ergebnis wird ergänzt.
                detail = f"{detail}; OCSP-Fallback: {ocsp_detail}"
        if severity[status] > severity[worst]:
            worst = status
        details.append(f"{subject}: {detail}")
    if not details:
        # Nur selbstsignierte Zertifikate im Pfad — nichts Prüfbares
        return "unbekannt", "keine Zertifikate mit bekanntem Issuer im Pfad"
    return worst, "; ".join(details)


def _chain_and_revocation(
    token_bytes: bytes,
    trust_roots: Sequence[bytes | str | Path] | None,
    check_revocation: bool,
) -> tuple[bool | None, str | None, str | None, str | None]:
    """Kettenvalidierung + Widerrufsprüfung für verify_token.

    Rückgabe: (chain_ok, chain_detail, revocation, revocation_detail).
    Wird nur aufgerufen, wenn mindestens eine der beiden Prüfungen
    angefordert wurde; ohne valide Kette wird die Widerrufsprüfung
    pragmatisch nur entlang der im Token geladenen Zertifikate
    durchgeführt (chain_detail dokumentiert die Einschränkung).
    """
    revocation: str | None = "unbekannt" if check_revocation else None
    revocation_detail: str | None = None

    try:
        embedded, signer = _token_certs(token_bytes)
    except Exception as exc:  # noqa: BLE001
        detail = f"Kette nicht auswertbar — Token nicht parsbar ({type(exc).__name__}: {exc})"
        return None, detail, revocation, (detail if check_revocation else None)

    if signer is None:
        detail = "Signer-Zertifikat nicht im Token enthalten — Kette nicht aufbaubar"
        if check_revocation:
            revocation_detail = detail
        return (False if trust_roots is not None else None), detail, revocation, revocation_detail

    # Validity-Fenster werden gegen die Token-Erzeugungszeit (genTime) geprüft:
    # Ein TSA-Zertifikat muss zum Zeitstempel-Zeitpunkt gültig gewesen sein.
    try:
        at_time = _tst_from_token(token_bytes)["gen_time"].native
        if at_time.tzinfo is None:
            at_time = at_time.replace(tzinfo=timezone.utc)
    except Exception:  # noqa: BLE001 — ohne genTime: aktuelle Zeit als Fallback
        at_time = datetime.now(timezone.utc)

    path = _build_chain(signer, embedded)

    chain_detail: str | None
    if trust_roots is not None:
        roots, root_errors = _load_trust_roots(trust_roots)
        if not roots:
            chain_detail = "; ".join(root_errors) or "keine verwendbaren Trust-Anker konfiguriert"
            chain_ok = False
        else:
            chain_ok, chain_detail = _evaluate_chain(path, roots, at_time)
            if root_errors:
                chain_detail = f"{chain_detail} (Hinweis: {'; '.join(root_errors)})"
    else:
        chain_ok = None
        chain_detail = "keine Trust-Anker konfiguriert — Kette nicht geprüft"

    if check_revocation:
        revocation, revocation_detail = _check_revocation(path, datetime.now(timezone.utc))
        if chain_ok is not True:
            note = "Revocation nur entlang der im Token geladenen Zertifikate geprüft"
            chain_detail = f"{chain_detail}; {note}" if chain_detail else note

    return chain_ok, chain_detail, revocation, revocation_detail


def verify_token(
    token_bytes: bytes,
    xml_bytes: bytes,
    trust_roots: list[bytes | str | Path] | None = None,
    check_revocation: bool = False,
) -> TokenVerification:
    """Vollständige Offline-Prüfung eines Tokens: CMS-Signatur + Imprint.

    signature_ok=False bei manipulierten Token-Bytes oder nicht
    verifizierbarem Zertifikat; hash_match vergleicht den TSTInfo-Imprint
    mit dem SHA-256 der Dokument-Bytes.

    Optional (additiv, bestehende Aufrufer unverändert):
    trust_roots — Trust-Anker (PEM/DER-Bytes, PEM-String oder Pfad);
        aktiviert die Kettenvalidierung (chain_ok/chain_detail).
    check_revocation — opt-in Widerrufsprüfung per CRL/OCSP
        (revocation/revocation_detail); HTTP-Timeout 10 s.
    """
    return verify_token_for_digest(
        token_bytes, hashlib.sha256(xml_bytes).digest(),
        trust_roots=trust_roots, check_revocation=check_revocation,
    )


def verify_token_for_digest(
    token_bytes: bytes,
    digest: bytes,
    trust_roots: Sequence[bytes | str | Path] | None = None,
    check_revocation: bool = False,
) -> TokenVerification:
    """Digest-Variante von verify_token (z. B. Imprint = ERS-Merkle-Root)."""
    signature_ok, subject, issuer, sig_error = _verify_cms_signature(token_bytes)
    chain_ok: bool | None = None
    chain_detail: str | None = None
    revocation: str | None = None
    revocation_detail: str | None = None
    if trust_roots is not None or check_revocation:
        chain_ok, chain_detail, revocation, revocation_detail = _chain_and_revocation(
            token_bytes, trust_roots, check_revocation
        )
    try:
        tst = _tst_from_token(token_bytes)
        imprint = bytes(tst["message_imprint"]["hashed_message"])
        hash_match = imprint == digest
        return TokenVerification(
            signature_ok=signature_ok,
            hash_match=hash_match,
            cert_subject=subject,
            cert_issuer=issuer,
            gen_time=tst["gen_time"].native,
            serial=hex(int(tst["serial_number"])),
            tsa=(tst["tsa"].native if tst["tsa"] else None),
            error=sig_error,
            chain_ok=chain_ok,
            chain_detail=chain_detail,
            revocation=revocation,
            revocation_detail=revocation_detail,
        )
    except Exception as exc:  # noqa: BLE001
        return TokenVerification(
            signature_ok=signature_ok,
            hash_match=None,
            cert_subject=subject,
            cert_issuer=issuer,
            error=sig_error or f"Token nicht parsbar: {type(exc).__name__}: {exc}",
            chain_ok=chain_ok,
            chain_detail=chain_detail,
            revocation=revocation,
            revocation_detail=revocation_detail,
        )


def parse_timestamp_response(token_bytes: bytes, xml_bytes: bytes) -> TimestampResult:
    """Parst eine TSR-Antwort, prüft den Imprint UND die CMS-Signatur."""
    return parse_timestamp_response_for_digest(token_bytes, hashlib.sha256(xml_bytes).digest())


def parse_timestamp_response_for_digest(token_bytes: bytes, digest: bytes) -> TimestampResult:
    """Digest-Variante von parse_timestamp_response (Imprint vs. gegebenen Digest)."""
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
        matches = imprint == digest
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
