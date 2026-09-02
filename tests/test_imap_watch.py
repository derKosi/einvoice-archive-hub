"""Tests für den IMAP-Watcher (ROADMAP v0.3: E-Mail als Ingest-Quelle).

Der IMAP-Layer wird über eine Fake-Implementierung ersetzt (gleiche
Schnittstelle wie imapwatch.MailClient) — getestet werden Anhangs-Extraktion
(pure), Ingest-Semantik (identisch zu `eah archive put`), Fortschritt über
\\Seen, Fail-open-Verhalten und die CLI-Verdrahtung inkl. Lizenz-Gate.
"""
from __future__ import annotations

import contextlib
import io
from email.message import EmailMessage
from pathlib import Path

from einvoice_archive_hub import imapwatch
from einvoice_archive_hub.cli import main
from einvoice_archive_hub.gobd import ArchiveStore
from einvoice_archive_hub.imapwatch import (
    MailConfig,
    extract_invoice_parts,
    ingest_parts,
    poll_once,
    watch,
)
from licensing_testkit import install_unlimited_license

REPO = Path(__file__).resolve().parents[1]
DATA = REPO / "data" / "kosuit-testsuite"
VALID_XML = DATA / "01.01a-INVOICE_ubl.xml"
ZUGFERD_PDF = REPO / "tests" / "fixtures" / "zugferd-sample.pdf"

CFG = MailConfig(host="imap.example", user="archiv@example", password="geheim")


def _mail(*attachments: tuple[str, str, bytes, str, str]) -> EmailMessage:
    """Mail mit Anhängen: (maintype, subtype, payload, filename)."""
    msg = EmailMessage()
    msg["From"] = "buchhaltung@firma.example"
    msg["Subject"] = "Rechnungen"
    msg.set_content("siehe Anhang")
    for maintype, subtype, payload, filename in attachments:
        msg.add_attachment(payload, maintype=maintype, subtype=subtype, filename=filename)
    return msg


def _xml_msg() -> EmailMessage:
    return _mail(("application", "xml", VALID_XML.read_bytes(), "rechnung.xml"))


# --- Anhänge extrahieren (pure) ---------------------------------------------

class TestExtractInvoiceParts:
    def test_xml_and_pdf_extracted_rest_ignored(self):
        png = b"\x89PNG fake"
        msg = _mail(
            ("application", "xml", VALID_XML.read_bytes(), "rechnung.xml"),
            ("application", "pdf", b"%PDF-1.7 fake", "beleg.pdf"),
            ("image", "png", png, "logo.png"),
        )
        parts = extract_invoice_parts(msg)
        assert [n for n, _ in parts] == ["rechnung.xml", "beleg.pdf"]
        assert parts[0][1] == VALID_XML.read_bytes()

    def test_octet_stream_with_xml_suffix(self):
        msg = _mail(("application", "octet-stream", VALID_XML.read_bytes(), "x.xml"))
        assert [n for n, _ in extract_invoice_parts(msg)] == ["x.xml"]

    def test_duplicate_filenames_made_unique(self):
        msg = _mail(
            ("application", "xml", VALID_XML.read_bytes(), "r.xml"),
            ("application", "xml", VALID_XML.read_bytes(), "r.xml"),
        )
        assert [n for n, _ in extract_invoice_parts(msg)] == ["r.xml", "r-2.xml"]

    def test_no_attachments(self):
        msg = EmailMessage()
        msg.set_content("nur Text, kein Anhang")
        assert extract_invoice_parts(msg) == []


# --- Ingest-Semantik (identisch zu 'eah archive put') -----------------------

class TestIngestParts:
    def test_valid_xml_archived(self, tmp_path):
        results = ingest_parts(tmp_path, [("rechnung.xml", VALID_XML.read_bytes())])
        assert results[0]["status"] == "ok" and results[0]["valid"] is True
        assert len(ArchiveStore(tmp_path).list_entries()) == 1

    def test_idempotent_second_ingest_no_new_entry(self, tmp_path):
        ingest_parts(tmp_path, [("rechnung.xml", VALID_XML.read_bytes())])
        ingest_parts(tmp_path, [("rechnung.xml", VALID_XML.read_bytes())])
        assert len(ArchiveStore(tmp_path).list_entries()) == 1

    def test_zugferd_pdf_persists_reader_pdf(self, tmp_path):
        pdf = ZUGFERD_PDF.read_bytes()
        results = ingest_parts(tmp_path, [("zugferd-sample.pdf", pdf)])
        assert results[0]["status"] == "ok"
        store = ArchiveStore(tmp_path)
        (entry,) = store.list_entries()
        assert entry.business.get("pdf_filename") == "zugferd-sample.pdf"

    def test_garbage_xml_archived_invalid_not_fatal(self, tmp_path):
        results = ingest_parts(tmp_path, [("kaputt.xml", b"<not-an-invoice/>")])
        assert results[0]["status"] == "ok" and results[0]["valid"] is False
        assert len(ArchiveStore(tmp_path).list_entries()) == 1

    def test_pdf_without_einvoice_xml_skipped(self, tmp_path):
        results = ingest_parts(tmp_path, [("leer.pdf", b"%PDF-1.4 kein xml")])
        assert results[0]["status"] == "skipped"
        assert ArchiveStore(tmp_path).list_entries() == []

    def test_one_bad_attachment_does_not_stop_the_rest(self, tmp_path):
        results = ingest_parts(tmp_path, [
            ("leer.pdf", b"%PDF-1.4 kein xml"),
            ("rechnung.xml", VALID_XML.read_bytes()),
        ])
        assert [r["status"] for r in results] == ["skipped", "ok"]


# --- Poll-Orchestrierung (Fake-IMAP) ----------------------------------------

class FakeClient:
    """Ersetzt imapwatch.MailClient: vorgegebene UNSEEN-Mails, \\Seen wird mitgeschrieben."""

    def __init__(self, mails: dict[bytes, EmailMessage | None], fail_mark_seen: bool = False):
        self.mails = mails
        self.marked: list[bytes] = []
        self.fail_mark_seen = fail_mark_seen
        self.closed = False

    def connect(self):
        pass

    def select(self):
        pass

    def unseen_uids(self):
        return sorted(self.mails)

    def fetch(self, uid):
        return self.mails.get(uid)

    def mark_seen(self, uid):
        if self.fail_mark_seen:
            raise RuntimeError("IMAP down")
        self.marked.append(uid)

    def close(self):
        self.closed = True


class TestPollOnce:
    def test_mail_with_xml_archived_and_marked_seen(self, tmp_path):
        client = FakeClient({b"1": _xml_msg()})
        s = poll_once(CFG, tmp_path, client=client)
        assert s.mails == 1 and s.archived == 1 and s.invalid == 0 and not s.errors
        assert client.marked == [b"1"]
        assert client.closed is False  # injizierte Clients schließt der Aufrufer

    def test_mail_without_attachments_marked_seen_empty(self, tmp_path):
        plain = EmailMessage()
        plain.set_content("hallo ohne anhang")
        s = poll_once(CFG, tmp_path, client=FakeClient({b"7": plain}))
        assert s.archived == 0 and not s.errors
        assert ArchiveStore(tmp_path).list_entries() == []

    def test_unfetchable_mail_reports_error_but_is_marked_seen(self, tmp_path):
        """Nicht abholbare Mail darf den Zeiger nicht blockieren (sonst Endlos-Poll)."""
        s = poll_once(CFG, tmp_path, client=FakeClient({b"3": None}))
        assert any("nicht abholbar" in e for e in s.errors)
        assert s.archived == 0

    def test_mark_seen_failure_is_visible_error_not_crash(self, tmp_path):
        s = poll_once(CFG, tmp_path, client=FakeClient({b"2": _xml_msg()}, fail_mark_seen=True))
        assert s.archived == 1
        assert any("Seen" in e for e in s.errors)

    def test_invalid_attachment_counts_as_invalid(self, tmp_path):
        msg = _mail(("application", "xml", b"<not-an-invoice/>", "kaputt.xml"))
        s = poll_once(CFG, tmp_path, client=FakeClient({b"9": msg}))
        assert s.archived == 1 and s.invalid == 1


# --- watch() / CLI-Verdrahtung ----------------------------------------------

class TestWatch:
    def test_once_ok_exit_0(self, tmp_path, monkeypatch):
        monkeypatch.setattr(imapwatch, "MailClient", lambda cfg: FakeClient({b"1": _xml_msg()}))
        assert watch(CFG, tmp_path, once=True) == 0

    def test_once_with_errors_exit_1_without_raise(self, tmp_path, monkeypatch):
        class Broken(FakeClient):
            def select(self):
                raise RuntimeError("Netz weg")

        monkeypatch.setattr(imapwatch, "MailClient", lambda cfg: Broken({}))
        assert watch(CFG, tmp_path, once=True) == 1

    def test_watch_own_client_failure_is_fail_open(self, tmp_path, monkeypatch):
        """Dauerbetrieb: Verbindungsfehler → Log + nächster Poll (kein Crash)."""
        class Dead:
            def __init__(self, cfg):
                pass

            def connect(self):
                raise ConnectionRefusedError("verweigert")

        monkeypatch.setattr(imapwatch, "MailClient", Dead)
        # once=True: Fehler → Exit 1, kein Raise
        assert watch(CFG, tmp_path, once=True) == 1


def _run(argv) -> tuple[int, str]:
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = main(argv)
    return rc, buf.getvalue()


class TestCliWatch:
    def _fake_client(self, monkeypatch, mails: dict | None = None):
        fake = FakeClient(mails or {})
        monkeypatch.setattr(imapwatch, "MailClient", lambda cfg: fake)
        return fake

    def test_missing_imap_config_clear_error(self, tmp_path, monkeypatch):
        monkeypatch.delenv("EAH_IMAP_HOST", raising=False)
        monkeypatch.delenv("EAH_IMAP_USER", raising=False)
        monkeypatch.delenv("EAH_IMAP_PASSWORD", raising=False)
        rc, out = _run(["watch", "--root", str(tmp_path), "--once"])
        assert rc == 2
        assert "EAH_IMAP_HOST" in out and "Passwort" in out

    def test_env_config_and_ingest(self, tmp_path, monkeypatch):
        monkeypatch.setenv("EAH_IMAP_HOST", "imap.example")
        monkeypatch.setenv("EAH_IMAP_USER", "archiv@example")
        monkeypatch.setenv("EAH_IMAP_PASSWORD", "geheim")
        fake = self._fake_client(monkeypatch, {b"1": _xml_msg()})
        rc, out = _run(["watch", "--root", str(tmp_path), "--once"])
        assert rc == 0
        assert len(ArchiveStore(tmp_path).list_entries()) == 1
        assert fake.marked == [b"1"]

    def test_flag_overrides_env(self, tmp_path, monkeypatch):
        monkeypatch.setenv("EAH_IMAP_HOST", "aus-der-umgebung.example")
        monkeypatch.setenv("EAH_IMAP_USER", "archiv@example")
        monkeypatch.setenv("EAH_IMAP_PASSWORD", "geheim")
        seen: dict = {}

        class Recording(FakeClient):
            def __init__(self, cfg):
                super().__init__({})
                seen["host"] = cfg.host
                seen["port"] = cfg.port
                seen["tls"] = cfg.use_tls

        monkeypatch.setattr(imapwatch, "MailClient", Recording)
        rc, _ = _run([
            "watch", "--root", str(tmp_path), "--once",
            "--imap-host", "flag.example", "--imap-port", "10993", "--imap-no-tls",
        ])
        assert rc == 0
        assert seen == {"host": "flag.example", "port": 10993, "tls": False}

    def test_password_file_wins_over_env(self, tmp_path, monkeypatch):
        monkeypatch.setenv("EAH_IMAP_HOST", "imap.example")
        monkeypatch.setenv("EAH_IMAP_USER", "archiv@example")
        monkeypatch.setenv("EAH_IMAP_PASSWORD", "aus-umgebung")
        pw = tmp_path / "pw.txt"
        pw.write_text("\n  \naus-datei\n", encoding="utf-8")
        seen: dict = {}

        class Recording(FakeClient):
            def __init__(self, cfg):
                super().__init__({})
                seen["password"] = cfg.password
                seen["folder"] = cfg.folder
                seen["interval"] = cfg.interval

        monkeypatch.setattr(imapwatch, "MailClient", Recording)
        rc, _ = _run([
            "watch", "--root", str(tmp_path), "--once",
            "--imap-password-file", str(pw), "--imap-folder", "Eingang",
            "--imap-interval", "42",
        ])
        assert rc == 0
        assert seen == {"password": "aus-datei", "folder": "Eingang", "interval": 42}

    def test_tenant_ingest_into_tenant_root(self, tmp_path, monkeypatch):
        install_unlimited_license(tmp_path, monkeypatch)
        monkeypatch.setenv("EAH_IMAP_HOST", "imap.example")
        monkeypatch.setenv("EAH_IMAP_USER", "archiv@example")
        monkeypatch.setenv("EAH_IMAP_PASSWORD", "geheim")
        self._fake_client(monkeypatch, {b"1": _xml_msg()})
        rc, _ = _run(["watch", "--root", str(tmp_path), "--tenant", "m1", "--once"])
        assert rc == 0
        assert len(ArchiveStore(tmp_path / "tenants" / "m1").list_entries()) == 1

    def test_tenant_limit_applies_to_watch(self, tmp_path, monkeypatch):
        """Ohne Lizenz erzeugt der Watcher höchstens einen neuen Mandanten."""
        monkeypatch.setenv("EAH_IMAP_HOST", "imap.example")
        monkeypatch.setenv("EAH_IMAP_USER", "archiv@example")
        monkeypatch.setenv("EAH_IMAP_PASSWORD", "geheim")
        self._fake_client(monkeypatch, {b"1": _xml_msg()})
        rc1, _ = _run(["watch", "--root", str(tmp_path), "--tenant", "a", "--once"])
        rc2, out = _run(["watch", "--root", str(tmp_path), "--tenant", "b", "--once"])
        assert rc1 == 0
        assert rc2 == 2 and "LIZENZ-LIMIT" in out
