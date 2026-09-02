"""Offline-Tests: Zertifikatskette + Revocation in verify_token (M3a).

Komplett ohne Netz: Eine Mini-PKI (selbstsignierte Root-CA →
TSA-Endzertifikat) wird zur Laufzeit mit cryptography erzeugt und daraus
ein echtes RFC-3161-Token gebaut (TimeStampResp mit CMS SignedData via
asn1crypto; EncapsulatedContentInfo mit id-ct-TSTInfo + OCTET-STRING-
Wrapper, SignedData v3, signedAttrs contentType/messageDigest — identisch
zur freetsa-Struktur). Die HTTP-Abrufe für CRL/OCSP werden über die
Monkeypatch-Seams _http_get_bytes/_http_post_bytes lokal bedient; jeder
unerwartete Abrufversuch lässt den Test laut scheitern (Netz-Verbot).
"""
from __future__ import annotations

import hashlib
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from asn1crypto import cms, core, tsp
from asn1crypto import x509 as ax509
from cryptography import x509 as cx509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509 import ocsp as cx_ocsp
from cryptography.x509.oid import AuthorityInformationAccessOID, ExtendedKeyUsageOID, NameOID

from einvoice_archive_hub import timestamping
from einvoice_archive_hub.timestamping import verify_token

FIXTURES = Path(__file__).parent / "fixtures"

CRL_URL = "http://pki.eah-m3a.test/crl"
OCSP_URL = "http://pki.eah-m3a.test/ocsp"
DOC = b"m3a-chain-test-dokument"
TEN_YEARS = timedelta(days=3650)
TST_OID = "1.2.840.113549.1.9.16.1.4"


def _der(tag: int, payload: bytes) -> bytes:
    """Einzelnes DER-Element mit korrekter Längenkodierung (kurz/lang)."""
    if len(payload) < 0x80:
        length = bytes([len(payload)])
    else:
        raw = len(payload).to_bytes((len(payload).bit_length() + 7) // 8, "big")
        length = bytes([0x80 | len(raw)]) + raw
    return bytes([tag]) + length + payload


class MiniPKI:
    """Laufzeit-Mini-PKI: selbstsignierte Root-CA + TSA-Endzertifikat."""

    def __init__(self, *, expired: bool = False, root_cn: str = "M3A Test Root CA") -> None:
        now = datetime.now(timezone.utc)
        self.root_key = ec.generate_private_key(ec.SECP256R1())
        root_name = cx509.Name([cx509.NameAttribute(NameOID.COMMON_NAME, root_cn)])
        self.root_cert = (
            cx509.CertificateBuilder()
            .subject_name(root_name)
            .issuer_name(root_name)
            .public_key(self.root_key.public_key())
            .serial_number(cx509.random_serial_number())
            .not_valid_before(now - timedelta(hours=1))
            .not_valid_after(now + TEN_YEARS)
            .add_extension(cx509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(
                cx509.KeyUsage(
                    digital_signature=False, content_commitment=False, key_encipherment=False,
                    data_encipherment=False, key_agreement=False, key_cert_sign=True,
                    crl_sign=True, encipher_only=False, decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(cx509.SubjectKeyIdentifier.from_public_key(self.root_key.public_key()), critical=False)
            .sign(self.root_key, hashes.SHA256())
        )

        self.tsa_key = ec.generate_private_key(ec.SECP256R1())
        if expired:
            tsa_from, tsa_to = now - TEN_YEARS, now - timedelta(days=365)
        else:
            tsa_from, tsa_to = now - timedelta(hours=1), now + timedelta(days=365)
        self.tsa_cert = (
            cx509.CertificateBuilder()
            .subject_name(cx509.Name([cx509.NameAttribute(NameOID.COMMON_NAME, "M3A Test TSA")]))
            .issuer_name(root_name)
            .public_key(self.tsa_key.public_key())
            .serial_number(cx509.random_serial_number())
            .not_valid_before(tsa_from)
            .not_valid_after(tsa_to)
            .add_extension(cx509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(
                cx509.KeyUsage(
                    digital_signature=True, content_commitment=True, key_encipherment=False,
                    data_encipherment=False, key_agreement=False, key_cert_sign=False,
                    crl_sign=False, encipher_only=False, decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(cx509.ExtendedKeyUsage([ExtendedKeyUsageOID.TIME_STAMPING]), critical=False)
            .add_extension(cx509.SubjectKeyIdentifier.from_public_key(self.tsa_key.public_key()), critical=False)
            .add_extension(
                cx509.CRLDistributionPoints([
                    cx509.DistributionPoint(
                        full_name=[cx509.UniformResourceIdentifier(CRL_URL)],
                        relative_name=None,
                        reasons=None,
                        crl_issuer=None,
                    )
                ]),
                critical=False,
            )
            .add_extension(
                cx509.AuthorityInformationAccess([
                    cx509.AccessDescription(
                        AuthorityInformationAccessOID.OCSP,
                        cx509.UniformResourceIdentifier(OCSP_URL),
                    )
                ]),
                critical=False,
            )
            .sign(self.root_key, hashes.SHA256())
        )

    @property
    def root_der(self) -> bytes:
        return self.root_cert.public_bytes(Encoding.DER)

    def build_crl(
        self,
        revoked_serials: tuple[int, ...] = (),
        *,
        next_update: datetime | None = None,
        sign_key: ec.EllipticCurvePrivateKey | None = None,
    ) -> bytes:
        """CRL der Root; default: kein Widerruf, nextUpdate +5 Tage."""
        now = datetime.now(timezone.utc)
        key = sign_key or self.root_key
        # Der Builder verlangt next_update > last_update; bei einem bewusst
        # abgelaufenen nextUpdate rückt lastUpdate entsprechend nach.
        next_update = next_update if next_update is not None else now + timedelta(days=5)
        last_update = min(now - timedelta(hours=1), next_update - timedelta(hours=1))
        builder = (
            cx509.CertificateRevocationListBuilder()
            .issuer_name(self.root_cert.subject)
            .last_update(last_update)
            .next_update(next_update)
        )
        for serial in revoked_serials:
            builder = builder.add_revoked_certificate(
                cx509.RevokedCertificateBuilder()
                .serial_number(serial)
                .revocation_date(now - timedelta(hours=1))
                .add_extension(cx509.CRLReason(cx509.ReasonFlags.key_compromise), critical=False)
                .build()
            )
        return builder.sign(key, hashes.SHA256()).public_bytes(Encoding.DER)

    def build_ocsp(
        self,
        *,
        status: cx_ocsp.OCSPCertStatus = cx_ocsp.OCSPCertStatus.GOOD,
        next_update: datetime | None = None,
    ) -> bytes:
        """OCSP-Response der Root (Responder = Root via Key-Hash); default: good.

        Bewusst ohne sign_key-Parameter: cryptography erzwingt beim Signieren,
        dass der Private Key zum Responder-Zertifikat passt — eine mit einem
        Rogue-Key signierte Response ist über den High-Level-Builder nicht
        konstruierbar (genau das prüft _verify_ocsp_signature ja auch ab).
        """
        now = datetime.now(timezone.utc)
        # thisUpdate bleibt vor nextUpdate, auch wenn nextUpdate bewusst
        # abgelaufen gesetzt wird.
        next_update = next_update if next_update is not None else now + timedelta(days=1)
        this_update = min(now - timedelta(hours=1), next_update - timedelta(hours=1))
        builder = (
            cx_ocsp.OCSPResponseBuilder()
            .add_response(
                cert=self.tsa_cert,
                issuer=self.root_cert,
                algorithm=hashes.SHA256(),
                cert_status=status,
                this_update=this_update,
                next_update=next_update,
                revocation_time=(now - timedelta(hours=2)) if status == cx_ocsp.OCSPCertStatus.REVOKED else None,
                revocation_reason=(
                    cx509.ReasonFlags.key_compromise if status == cx_ocsp.OCSPCertStatus.REVOKED else None
                ),
            )
            .responder_id(cx_ocsp.OCSPResponderEncoding.HASH, self.root_cert)
        )
        return builder.sign(self.root_key, hashes.SHA256()).public_bytes(Encoding.DER)

    def build_token(
        self, doc: bytes = DOC, gen_time: datetime | None = None,
        imprint: bytes | None = None,
    ) -> bytes:
        """Echtes RFC-3161-Token (TimeStampResp/SignedData v3) mit dieser PKI.

        imprint: roher SHA-256-Digest als Imprint (z. B. ERS-Merkle-Root);
        Default: Imprint über den SHA-256 des doc-Bytes (wie echte TSA).
        """
        gen_time = gen_time or datetime.now(timezone.utc)
        tst = tsp.TSTInfo({
            "version": 1,
            "policy": "1.2.3.4.1",
            "message_imprint": {
                "hash_algorithm": {"algorithm": "sha256"},
                "hashed_message": imprint if imprint is not None else hashlib.sha256(doc).digest(),
            },
            "serial_number": 4711,
            "gen_time": gen_time,
            "tsa": ax509.GeneralName({"directory_name": ax509.Name.build({"common_name": "M3A Test TSA"})}),
        })
        tst_der = tst.dump()
        # RFC 3161: eContent ist ein OCTET STRING mit dem TSTInfo-DER; das
        # [0]-EXPLICIT-Wrapper-Element wird hier manuell mitkodiert, weil
        # asn1crypto beim Zuweisen eines Werts nicht selbst umverpackt.
        eci = cms.EncapsulatedContentInfo.load(
            _der(0x30, core.ObjectIdentifier(TST_OID).dump() + _der(0xA0, core.OctetString(tst_der).dump()))
        )
        tsa_asn1 = ax509.Certificate.load(self.tsa_cert.public_bytes(Encoding.DER))
        root_asn1 = ax509.Certificate.load(self.root_cert.public_bytes(Encoding.DER))
        attrs = [
            cms.CMSAttribute({"type": "content_type", "values": [TST_OID]}),
            cms.CMSAttribute({
                "type": "message_digest",
                "values": [core.OctetString(hashlib.sha256(tst_der).digest())],
            }),
        ]
        signature = self.tsa_key.sign(cms.CMSAttributes(attrs).dump(), ec.ECDSA(hashes.SHA256()))
        signed_data = cms.SignedData({
            "version": 3,
            "digest_algorithms": [{"algorithm": "sha256"}],
            "encap_content_info": eci,
            "certificates": [
                cms.CertificateChoices({"certificate": tsa_asn1}),
                cms.CertificateChoices({"certificate": root_asn1}),
            ],
            "signer_infos": [cms.SignerInfo({
                "version": 1,
                "sid": {
                    "issuer_and_serial_number": {
                        "issuer": tsa_asn1["tbs_certificate"]["issuer"],
                        "serial_number": self.tsa_cert.serial_number,
                    }
                },
                "digest_algorithm": {"algorithm": "sha256"},
                "signed_attrs": attrs,
                "signature_algorithm": {"algorithm": "sha256_ecdsa"},
                "signature": signature,
            })],
        })
        return tsp.TimeStampResp({
            "status": {"status": 0},
            "time_stamp_token": {"content_type": "signed_data", "content": signed_data},
        }).dump()


@pytest.fixture()
def pki() -> MiniPKI:
    return MiniPKI()


@pytest.fixture()
def expired_pki() -> MiniPKI:
    return MiniPKI(expired=True)


@pytest.fixture()
def other_pki() -> MiniPKI:
    return MiniPKI(root_cn="Andere M3A Root CA")


def _stub_http(monkeypatch: pytest.MonkeyPatch, pki: MiniPKI, *, crl: bytes | None = None, ocsp: bytes | None = None) -> None:
    """Bedeint die HTTP-Seams lokal; jeder andere Abruf = harter Testfehler."""

    def fake_get(url: str, timeout: int = 10) -> bytes:  # noqa: ARG001
        if crl is not None and url == CRL_URL:
            return crl
        raise AssertionError(f"Netz-Verbot verletzt: unerwarteter HTTP-GET {url}")

    def fake_post(url: str, payload: bytes, content_type: str, timeout: int = 10) -> bytes:  # noqa: ARG001
        if ocsp is not None and url == OCSP_URL:
            return ocsp
        raise AssertionError(f"Netz-Verbot verletzt: unerwarteter HTTP-POST {url}")

    monkeypatch.setattr(timestamping, "_http_get_bytes", fake_get)
    monkeypatch.setattr(timestamping, "_http_post_bytes", fake_post)


# ---------- (a) Kette zur eigenen Root ----------

def test_chain_validates_to_own_root(pki: MiniPKI, monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_http(monkeypatch, pki)  # Canary: ohne check_revocation kein HTTP-Abruf erwartet
    token = pki.build_token()
    v = verify_token(token, DOC, trust_roots=[pki.root_der])
    assert v.signature_ok is True
    assert v.error is None
    assert v.hash_match is True
    assert v.chain_ok is True
    assert v.chain_detail is not None and "M3A Test Root CA" in v.chain_detail
    assert v.revocation is None  # ohne opt-in nicht geprüft


# ---------- (b) falsche Root ----------

def test_chain_fails_with_unrelated_root(pki: MiniPKI, other_pki: MiniPKI) -> None:
    token = pki.build_token()
    v = verify_token(token, DOC, trust_roots=[other_pki.root_der])
    assert v.signature_ok is True  # CMS-Signatur bleibt unabhängig davon gültig
    assert v.chain_ok is False
    assert v.chain_detail is not None and "kein Pfad zu Trust-Anchor" in v.chain_detail


# ---------- (c) abgelaufenes TSA-Zertifikat ----------

def test_chain_fails_with_expired_tsa_cert(expired_pki: MiniPKI) -> None:
    token = expired_pki.build_token()
    v = verify_token(token, DOC, trust_roots=[expired_pki.root_der])
    assert v.signature_ok is True  # kryptografisch korrekt, aber zeitlich ungültig
    assert v.chain_ok is False
    assert v.chain_detail is not None and "abgelaufen" in v.chain_detail and "M3A Test TSA" in v.chain_detail


# ---------- (d) widerrufen (CRL mit widerrufener Serial) ----------

def test_revocation_revoked_via_crl(pki: MiniPKI, monkeypatch: pytest.MonkeyPatch) -> None:
    token = pki.build_token()
    crl = pki.build_crl(revoked_serials=(pki.tsa_cert.serial_number,))
    # Kein OCSP-Stub: "revoked" per CRL ist endgültig, es darf kein Abruf mehr folgen
    _stub_http(monkeypatch, pki, crl=crl)
    v = verify_token(token, DOC, trust_roots=[pki.root_der], check_revocation=True)
    assert v.chain_ok is True
    assert v.revocation == "revoked"
    assert v.revocation_detail is not None and "widerrufen" in v.revocation_detail


# ---------- (e) kein Widerruf, nextUpdate gültig ----------

def test_revocation_ok_with_fresh_crl_and_ocsp(pki: MiniPKI, monkeypatch: pytest.MonkeyPatch) -> None:
    token = pki.build_token()
    _stub_http(monkeypatch, pki, crl=pki.build_crl(), ocsp=pki.build_ocsp())
    v = verify_token(token, DOC, trust_roots=[pki.root_der], check_revocation=True)
    assert v.chain_ok is True
    assert v.revocation == "ok"
    assert v.revocation_detail is not None


# ---------- (f) check_revocation=False → revocation=None ----------

def test_revocation_none_by_default(pki: MiniPKI, monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_http(monkeypatch, pki)  # Canary: kein HTTP-Abruf ohne opt-in
    token = pki.build_token()
    v = verify_token(token, DOC, trust_roots=[pki.root_der])
    assert v.chain_ok is True
    assert v.revocation is None
    assert v.revocation_detail is None


# ---------- (g) keine trust_roots → chain unbekannt, Signatur ok ----------

def test_no_trust_roots_chain_unknown(pki: MiniPKI) -> None:
    token = pki.build_token()
    v = verify_token(token, DOC)
    assert v.signature_ok is True
    assert v.hash_match is True
    assert v.chain_ok is None
    assert v.revocation is None
    assert v.revocation_detail is None


def test_freetsa_fixture_signature_ok_chain_unknown() -> None:
    """freetsa-Fixture: bestehendes Verhalten unverändert (chain/revocation None)."""
    token = (FIXTURES / "freetsa-response.tsr").read_bytes()
    v = verify_token(token, b"andere daten")
    assert v.signature_ok is True
    assert v.error is None
    assert v.chain_ok is None
    assert v.chain_detail is None
    assert v.revocation is None
    assert v.cert_subject is not None and "freetsa" in v.cert_subject.lower()


# ---------- Revocation ohne valide Kette (pragmatische Einschränkung) ----------

def test_no_trust_roots_revocation_along_loaded_certs(pki: MiniPKI, monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_http(monkeypatch, pki, crl=pki.build_crl(), ocsp=pki.build_ocsp())
    token = pki.build_token()
    v = verify_token(token, DOC, check_revocation=True)
    assert v.chain_ok is None
    assert v.chain_detail is not None and "keine Trust-Anker konfiguriert" in v.chain_detail
    assert v.chain_detail is not None and "geladenen Zertifikate" in v.chain_detail
    assert v.revocation == "ok"  # Widerruf entlang der geladenen Zertifikate geprüft


def test_revocation_limited_note_with_unrelated_root(pki: MiniPKI, other_pki: MiniPKI, monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_http(monkeypatch, pki, crl=pki.build_crl(), ocsp=pki.build_ocsp())
    token = pki.build_token()
    v = verify_token(token, DOC, trust_roots=[other_pki.root_der], check_revocation=True)
    assert v.chain_ok is False
    assert v.chain_detail is not None and "kein Pfad zu Trust-Anchor" in v.chain_detail
    assert v.chain_detail is not None and "geladenen Zertifikate" in v.chain_detail
    assert v.revocation == "ok"


# ---------- nextUpdate / Signatur der Quellen → niemals still "ok" ----------

def test_revocation_unknown_when_crl_and_ocsp_stale(pki: MiniPKI, monkeypatch: pytest.MonkeyPatch) -> None:
    past = datetime.now(timezone.utc) - timedelta(days=1)
    _stub_http(
        monkeypatch,
        pki,
        crl=pki.build_crl(next_update=past),
        ocsp=pki.build_ocsp(next_update=past),
    )
    token = pki.build_token()
    v = verify_token(token, DOC, trust_roots=[pki.root_der], check_revocation=True)
    assert v.chain_ok is True  # Kette unabhängig davon gültig
    assert v.revocation == "unbekannt"
    assert v.revocation_detail is not None and "abgelaufen" in v.revocation_detail


def test_revocation_unknown_on_crl_with_bad_signature(pki: MiniPKI, monkeypatch: pytest.MonkeyPatch) -> None:
    rogue = ec.generate_private_key(ec.SECP256R1())
    # Rogue-CRL (nicht von der CA signiert) + gültige, positive OCSP-Antwort:
    # Selbst eine eindeutig gute Zweitquelle darf eine CRL mit ungültiger
    # CA-Signatur nicht still zu "ok" aufwerten (Semantik-Vorgabe M3a).
    _stub_http(monkeypatch, pki, crl=pki.build_crl(sign_key=rogue), ocsp=pki.build_ocsp())
    token = pki.build_token()
    v = verify_token(token, DOC, trust_roots=[pki.root_der], check_revocation=True)
    assert v.revocation == "unbekannt"
    assert v.revocation_detail is not None and "CRL-Signatur ungültig" in v.revocation_detail


def test_revocation_revoked_via_ocsp_despite_good_crl(pki: MiniPKI, monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_http(
        monkeypatch,
        pki,
        crl=pki.build_crl(),
        ocsp=pki.build_ocsp(status=cx_ocsp.OCSPCertStatus.REVOKED),
    )
    token = pki.build_token()
    v = verify_token(token, DOC, trust_roots=[pki.root_der], check_revocation=True)
    assert v.revocation == "revoked"
    assert v.revocation_detail is not None and "OCSP" in v.revocation_detail


# ---------- Trust-Anchor-Eingabeformate ----------

def test_trust_roots_accept_path_and_pem(tmp_path: Path, pki: MiniPKI) -> None:
    pem_path = tmp_path / "root.pem"
    pem_path.write_bytes(pki.root_cert.public_bytes(Encoding.PEM))
    token = pki.build_token()
    v = verify_token(token, DOC, trust_roots=[str(pem_path)])
    assert v.chain_ok is True
    v2 = verify_token(token, DOC, trust_roots=[pem_path])
    assert v2.chain_ok is True
    v3 = verify_token(token, DOC, trust_roots=[pem_path.read_text()])
    assert v3.chain_ok is True


def test_unloadable_trust_anchor_fails_closed(pki: MiniPKI) -> None:
    token = pki.build_token()
    v = verify_token(token, DOC, trust_roots=[b"kein-zertifikat"])
    assert v.chain_ok is False
    assert v.chain_detail is not None and "nicht ladbar" in v.chain_detail
    v2 = verify_token(token, DOC, trust_roots=[])
    assert v2.chain_ok is False
    assert v2.chain_detail is not None and "keine verwendbaren Trust-Anker" in v2.chain_detail
