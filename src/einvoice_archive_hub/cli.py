"""Kommandozeilen-Interface."""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path

from . import __version__
from .gobd import ArchiveStore


def _add_validate(p):
    p.add_argument("files", nargs="+", help="XML-Dateien (UBL/CII)")
    p.add_argument("--json", action="store_true", help="Maschinenlesbaren Report ausgeben")


def _cmd_validate(args) -> int:
    from .engine import ValidationEngine

    engine = ValidationEngine()
    rc = 0
    reports = []
    for f in args.files:
        res = engine.validate_file(f)
        reports.append(res.to_dict())
        if not res.valid:
            rc = 1
        if not args.json:
            status = "OK" if res.valid else "FEHLER"
            print(f"[{status}] {f}  ({res.scenario or 'kein Profil'}, {res.duration_ms} ms)")
            for fd in res.findings:
                if fd.severity in ("error", "fatal"):
                    rule = f" [{fd.rule_id}]" if fd.rule_id else ""
                    print(f"    ✗{rule} {fd.text[:180]}")
            warns = [fd for fd in res.findings if fd.severity == "warning"]
            if warns:
                print(f"    ({len(warns)} Warnung(en))")
    if args.json:
        print(json.dumps(reports, ensure_ascii=False, indent=2))
    return rc


def _add_archive(p):
    p.add_argument(
        "--root", default=None, help="Archiv-Verzeichnis. Alternative: "
        "Umgebungsvariable EAH_ROOT — das Flag hat Vorrang.",
    )
    _add_tenant_arg(p)
    sub = p.add_subparsers(dest="op", required=True)

    put = sub.add_parser(
        "put",
        help="Rechnung(en) archivieren (XML oder ZUGFeRD-PDF); "
             "Exit 0 nur wenn alle Belege valide, sonst Exit 1 "
             "(invalide Belege werden dennoch archiviert und ausgewiesen)",
    )
    put.add_argument("files", nargs="+")
    put.add_argument("--timestamp", action="store_true", help="RFC-3161-Zeitstempel je Dokument anfordern (TSA)")

    ls = sub.add_parser("list", help="Archiv-Einträge anzeigen")
    ls.add_argument("--buyer")
    ls.add_argument("--supplier")
    ls.add_argument("--invalid", action="store_true")
    ls.add_argument("--from", dest="date_from")
    ls.add_argument("--to", dest="date_to")
    ls.add_argument("--min-total", type=float)
    ls.add_argument("--currency")

    verify = sub.add_parser("verify", help="Hash-Chain prüfen")
    verify.add_argument(
        "--deep",
        action="store_true",
        help="Zusätzlich alle Content-Blobs neu hashen (XML-Blobs und "
             "referenzierte PDF-Blobs); fehlende/veränderte Blobs werden "
             "mit doc_id und erwartetem SHA-256 gemeldet",
    )
    verify.add_argument(
        "--tsa",
        action="store_true",
        help="Zusätzlich alle gespeicherten RFC-3161-Zeitstempel prüfen: "
             "Imprint-Abgleich und CMS-Signatur; mit Trust-Ankern "
             "(--tsa-trust-roots) auch die Zertifikatskette, mit "
             "--tsa-revocation auch CRL/OCSP. Fehlgeschlagene Prüfungen "
             "liefern Exit 1; nicht auswertbare Prüfungen werden als "
             "UNBEKANNT gemeldet (niemals still ok)",
    )
    verify.add_argument(
        "--tsa-trust-roots",
        nargs="+", default=None, metavar="PEM",
        help="Trust-Anker (PEM/DER-Dateien) für die Zeitstempel-"
             "Zertifikatskettenprüfung. Alternative: EAH_TSA_TRUST_ROOTS "
             "(Pfadliste, durch os.pathsep getrennt) — das Flag hat Vorrang. "
             "Ohne Anker bleibt das Ketten-Ergebnis 'unbekannt'.",
    )
    verify.add_argument(
        "--tsa-revocation",
        action="store_true",
        help="Widerrufsprüfung der TSA-Zertifikate aktivieren (CRL/OCSP, "
             "Netzabrufe mit Timeout 10 s). Alternative: "
             "EAH_TSA_CHECK_REVOCATION=1. Fehler führen zu 'unbekannt', "
             "niemals zu stillem 'ok'.",
    )
    verify.add_argument(
        "--ers",
        action="store_true",
        help="Zusätzlich alle Evidence Records prüfen (TR-ESOR-Anlehnung): "
             "Record-Kette, Positionen gegen Live-Index, Merkle-Root und "
             "TSA-Token (Imprint + CMS; Kette/Widerruf via --tsa-trust-roots/"
             "--tsa-revocation). Fehlgeschlagene Records → Exit 1. Am Ende "
             "wird immer der aktuelle ERS-Head-Hash ausgegeben (extern "
             "ablegen, siehe --expect-head).",
    )
    verify.add_argument(
        "--expect-head", default=None, metavar="SHA256",
        help="Extern abgelegten ERS-Head-Hash (SHA-256 des jüngsten Evidence-"
             "Records) gegen den Live-Stand vergleichen: Abweichung → Exit 1 "
             "(Records wurden gelöscht oder ergänzt — die interne Kette allein "
             "kann das Löschen des jüngsten Records nicht sehen). Der Leer-Head "
             "(keine Records) ist 64×'0'. Ungültiges Format → Exit 2.",
    )
    verify.add_argument(
        "--anchor-file", default=None, metavar="PFAD",
        help="Extern abgelegte ERS-Anker-JSONL (aus `ers --anchor-file`): "
             "liest automatisch den jüngsten ers_head als --expect-head.",
    )

    ers = sub.add_parser(
        "ers", help="Evidence Record erzeugen (TR-ESOR-Anlehnung): Merkle-Root "
        "über die Beleg-Hashes per RFC-3161 zeitstempeln, append-only in "
        "evidencerecords/ ablegen (Standard: inkrementell, nur neue Einträge)",
    )
    ers.add_argument(
        "--full", action="store_true",
        help="Nicht nur neue, sondern ALLE Indexeinträge in einen neuen Record nehmen",
    )
    ers.add_argument(
        "--tsa-url", default=None, metavar="URL",
        help="TSA-Endpunkt (Default: freetsa.org via HTTPS, wie --timestamp beim put)",
    )
    ers.add_argument(
        "--anchor-file", default=None, metavar="PFAD",
        help="ERS-Head automatisch append-only in externe JSONL-Datei ankernd ablegen.",
    )
    ers.add_argument(
        "--anchor-webhook", default=None, metavar="URL",
        help="ERS-Head automatisch per HTTP(S)-POST an externen Anker-Endpunkt senden.",
    )
    sub.add_parser("audit", help="Prüfungs-Bundle exportieren (chain-report + blobs)")

    vd = sub.add_parser("vdoku", help="Verfahrensdokumentation (GoBD) automatisch generieren")
    vd.add_argument("--out", default=None, help="Ausgabepfad (Markdown); Default: <root>/verfahrensdokumentation.md")

    z7 = sub.add_parser("export-z7", help="Z7/GDPdU-Export für die Betriebsprüfung (index.xml + CSV + Belege)")
    z7.add_argument("--out", default=None, help="Ausgabepfad; Default: <root>/z7-export")

    dv = sub.add_parser(
        "export-datev",
        help="DATEV-Weiterleitung valider Belege: Export-Bundle (belege/, manifest.csv, "
             "SHA256SUMS, chain-report.json); optional --push an DATEV accounting:documents",
    )
    dv.add_argument("--out", default=None, help="Ausgabepfad; Default: <root>/datev-export")
    dv.add_argument(
        "--include-pdf", action="store_true",
        help="ZUGFeRD-PDF-Blobs mitskopieren (Bundle) bzw. als zusätzliches Dokument übertragen (--push)",
    )
    dv.add_argument(
        "--push", action="store_true",
        help="Live-Übertragung an DATEV accounting:documents (Bearer-Token nötig; "
             "nur valide Belege; Upload-Namen sind SHA-256-basiert)",
    )
    dv.add_argument(
        "--dry-run", action="store_true",
        help="Nur anzeigen, was übertragen würde (PLAN/SKIP) — kein Netz, kein Log; "
             "ohne --push gleichbedeutend mit --push --dry-run",
    )
    dv.add_argument(
        "--all", action="store_true",
        help="Bereits übertragene Belege erneut übertragen (Default: gemäß "
             "datev-push-log.jsonl überspringen)",
    )
    dv.add_argument(
        "--client-id", default=None, metavar="ID",
        help="DATEV client-id (<BeraterNr>-<MandantNr>); überschreibt datev.json",
    )
    dv.add_argument(
        "--document-type", default=None, metavar="TYP",
        help="DATEV-Belegtyp für ALLE Belege; ersetzt die document_types-Zuordnung aus datev.json",
    )
    dv.add_argument(
        "--base-url", default=None, metavar="URL",
        help="Abweichende API-Basis (Sandbox/Test/Mock); überschreibt datev.json",
    )
    dv.add_argument(
        "--insecure-base-url", action="store_true",
        help="Nicht-HTTPS base_url (z. B. Sandbox/Mock) bewusst freigeben — "
             "ohne diese Freigabe bricht der Push vor dem ersten Netzaufruf "
             "ab (Exit 2). Alternative: EAH_DATEV_INSECURE_BASE_URL=1. "
             "Kaputte URLs (kein Schema/Host) bleiben immer ein Fehler.",
    )
    dv.add_argument(
        "--token-file", default=None, metavar="PFAD",
        help="Bearer-Token aus Datei (erste nicht-leere Zeile). Bewusst kein --token: "
             "Token erscheinen in Prozesslisten (ps). Alternative: EAH_DATEV_TOKEN — "
             "die Datei hat Vorrang.",
    )

    q = sub.add_parser("query", help="Strukturdaten-Abfrage (Aggregation)")
    q.add_argument("field", help="Feld, z. B. tax_amount, total_amount, net_amount")
    q.add_argument("--by", default="supplier_name", help="Gruppierungsfeld")
    q.add_argument("--supplier")
    q.add_argument("--from", dest="date_from")
    q.add_argument("--to", dest="date_to")
    q.add_argument("--currency")


def _add_tenant_arg(p):
    """--tenant: Mandanten-Root <root>/tenants/<name> unter einem Basispfad.

    Jeder Mandant erhält ein vollständig isoliertes Archiv (eigene Blobs,
    eigener Index, eigene Hash-Chain) — kein gemeinsamer Index, damit die
    append-only-Garantien je Mandant unangetastet bleiben.
    """
    p.add_argument(
        "--tenant", default=None, metavar="NAME",
        help="Mandant: löst das Archiv unter <root>/tenants/<NAME> auf "
             "(isolierte Blobs/Index/Chain je Mandant). NAME: 1–64 Zeichen "
             "aus Buchstaben, Ziffern, '.', '_' und '-' — kein Pfad-Trenner, "
             "kein führender Punkt, keine '..'-Sequenz. "
             "Alternative: EAH_TENANT — das Flag hat Vorrang.",
    )


# Hart geschlossener Name-Raum (Pfad-Traversal-Schutz für tenants_dir / tenant):
# kein Separator, kein führender Punkt, max. 64 Zeichen; '..' wird zusätzlich
# explizit abgelehnt (siehe _tenant_name_error).
_TENANT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


def _tenant_name_error(tenant: str) -> str | None:
    """Fehlertext für unsichere Mandanten-Namen, sonst None.

    Wird VOR jedem Dateisystem-Zugriff geprüft (Auflösung UND Lizenz-Gate):
    'tenants_dir / tenant' folgt sonst z. B. '../evil' — deshalb gilt:
    kein Pfad-Trenner, kein führender Punkt, keine '..'-Sequenz.
    """
    if not _TENANT_RE.match(tenant):
        return (
            f"ungültiger Mandanten-Name {tenant!r} — erlaubt sind 1–64 Zeichen aus "
            "Buchstaben, Ziffern, '.', '_' und '-' (kein Pfad-Trenner, kein führender Punkt)"
        )
    if ".." in tenant:
        return f"ungültiger Mandanten-Name {tenant!r} — '..' ist nicht erlaubt (Pfad-Traversal-Schutz)"
    return None


def _resolve_root(args) -> tuple[Path, int]:
    """Löst --root/EAH_ROOT und --tenant/EAH_TENANT zum effektiven Archiv-Root auf.

    Rückgabe: (root, Exit-Code). Exit-Code 0 = ok, sonst Fehler (Meldung ist
    bereits ausgegeben). Flag hat Vorrang vor Umgebungsvariable (gleicher
    Stil wie --token/EAH_TOKEN).

    Ohne Mandant verhält sich das Archiv exakt wie bisher; ein fehlendes
    Root-Verzeichnis wird (wie bisher) erst beim Schreiben angelegt. Mit
    Mandant wird bei Lese-Operationen ein fehlender Mandanten-Root als
    klarer Fehler gemeldet statt still ein leeres Archiv zu erzeugen —
    Tippfehler bei --tenant sollen nicht wie ein leeres Archiv aussehen.
    """
    root = args.root or os.environ.get("EAH_ROOT")
    if not root:
        print("FEHLER: kein Archiv-Root angegeben (--root oder EAH_ROOT).")
        return Path(), 2
    root_path = Path(root)
    tenant = args.tenant or os.environ.get("EAH_TENANT") or None
    if not tenant:
        return root_path, 0
    tenant_err = _tenant_name_error(tenant)
    if tenant_err:
        print(f"FEHLER: {tenant_err} — kein Dateisystem-Zugriff erfolgt.")
        return root_path, 2
    tenant_root = root_path / "tenants" / tenant
    op = getattr(args, "op", None)
    if op not in ("put", None) and not tenant_root.is_dir():
        print(
            f"FEHLER: Mandanten-Archiv existiert nicht: {tenant_root} — "
            "erst mit 'eah archive put --tenant …' anlegen oder --tenant prüfen."
        )
        return tenant_root, 1
    return tenant_root, 0


def _tsa_trust_roots_from(args) -> list[str] | None:
    """Trust-Anker für die TSA-Kettenprüfung: Flag hat Vorrang vor EAH_TSA_TRUST_ROOTS."""
    if args.tsa_trust_roots is not None:
        return list(args.tsa_trust_roots)
    env = os.environ.get("EAH_TSA_TRUST_ROOTS") or ""
    entries = [p for p in env.split(os.pathsep) if p.strip()]
    return entries or None


def _verify_timestamps_cmd(store, args) -> int:
    """Prüft gespeicherte Zeitstempel (Imprint, CMS, opt-in Kette/Widerruf).

    Exit 1, wenn mindestens eine Prüfung fehlgeschlagen ist; UNBEKANNT
    (nicht auswertbar) wird gemeldet, ist aber kein Exit-Code-Bruch —
    nie eine still durchgefallene Prüfung.
    """
    roots = _tsa_trust_roots_from(args)
    revocation = args.tsa_revocation or _env_flag("EAH_TSA_CHECK_REVOCATION")
    results = store.verify_timestamps(trust_roots=roots, check_revocation=revocation)
    if not results:
        print("TSA: keine Zeitstempel im Archiv")
        return 0

    marks = {"ok": "OK", "unbekannt": "UNBEKANNT", "failed": "FEHLER"}
    counts = {"ok": 0, "unbekannt": 0, "failed": 0}
    for r in results:
        status = r["status"]
        counts[status] += 1
        detail = f"  {r['detail'][:160]}" if r.get("detail") else (
            f"  {r['error'][:160]}" if r.get("error") else ""
        )
        print(f"[TSA {marks[status]:9}] {r['doc_id']}{detail}")

    n = len(results)
    chain_line = f"Kette {'OK' if roots else 'unbekannt (keine Trust-Anker konfiguriert)'}"
    print(
        f"TSA-Quote: {counts['ok']}/{n} OK, {counts['unbekannt']} unbekannt, "
        f"{counts['failed']} fehlgeschlagen; Signatur/Kette/Widerruf: {chain_line}"
        f"{'; Widerrufsprüfung aktiviert' if revocation else ''}"
    )
    return 1 if counts["failed"] else 0


# Lock-File der kritischen Gate-Sektion (Claim + Limit-Prüfung + Rollback);
# liegt unter tenants/ — count_tenants zählt nur Verzeichnisse, das File
# verzerrt die Mandanten-Zählung also nicht.
GATE_LOCK_NAME = ".gate.lock"


def _claim_new_tenant_dir(base_root: Path, tenant: str) -> bool:
    """Exklusiver Neuanlage-Claim per os.mkdir (atomar, ohne Check-then-Act-Fenster).

    Wird unter der kritischen Gate-Sektion (_tenant_license_gate,
    _exclusive_file_lock) aufgerufen. True = wir haben das Verzeichnis NEU
    angelegt (wir sind der Anleger und müssen das Lizenz-Limit prüfen).
    False = FileExistsError — es existierte bereits (Bestandsmandant → nie
    begrenzt); unter der Sektion kann das nur ein Bestand ODER der
    durchgelaufene Claim eines Siegers sein, niemals ein bald zurückgerollter.
    os.mkdir ist die einzige portabele exklusive Dateisystem-Primitive: Der
    bisherige is_dir()-Check hätte ein TOCTOU-Fenster, in dem zwei parallele
    Neuanlagen beide die Limit-Prüfung gegen denselben Zählstand passieren.
    """
    tenants_dir = base_root / "tenants"
    tenants_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.mkdir(tenants_dir / tenant)
    except FileExistsError:
        return False
    return True


def _tenant_license_gate(args) -> int:
    """Lizenz-Gate für die NEUANLAGE eines Mandanten (nur 'put').

    Muss VOR ArchiveStore(root) laufen: Der Store-Konstruktor legt blobs/
    views an — der Mandanten-Ordner wäre danach bereits "existierend" und
    die Neuanlage unauffindbar. Bestehende Mandanten bleiben immer
    beschreibbar (kein Lockout, keine GoBD-Verfügbarkeitsverletzung);
    Evaluationsmodus: 1 Mandant.

    Ablauf: Name-Validierung (Pfad-Traversal-Schutz), dann Claim + Limit-
    Prüfung + Rollback in EINER kurzen kritischen Sektion unter derselben
    flock-Primitiv wie store() (gobd._exclusive_file_lock, Lock-File
    <base>/tenants/.gate.lock): Gleichnamige Racer serialisieren sich —
    der FileExistsError-Pfad ("Bestandsmandant") sieht niemals einen
    Claim, der noch zurückgerollt werden könnte. Bewusst KEIN TSA/kein
    store() in der Sektion; der spätere store() nimmt seine eigene
    Mandanten-Sperre (anderes Lock-File → kein flock-Selbst-Deadlock,
    nichts verschachtelt). Claim selbst per os.mkdir (atomar, ohne
    Check-then-Act-Fenster): FileExistsError = Bestandsmandant → frei;
    nur der Anleger prüft das Limit — gegen die Bestandsmenge VOR seinem
    Claim (der frische Ordner zählt in der Zählung schon mit und wird
    abgezogen, siehe check_new_tenant_claimed). Bei Limit-Überschreitung
    wird der frische (noch leere) Ordner best-effort wieder entfernt —
    es bleibt kein halber Mandanten-Root zurück. Rückgabe: Exit-Code (0 = ok).
    """
    if getattr(args, "op", None) not in ("put", None):
        return 0  # Lese-Operationen (list/verify/…) begrenzen — nur erzeugende Pfade: put + watch (op=None)
    tenant = args.tenant or os.environ.get("EAH_TENANT") or None
    if not tenant:
        return 0
    tenant_err = _tenant_name_error(tenant)
    if tenant_err:
        print(f"FEHLER: {tenant_err}")
        return 2
    from .licensing import check_new_tenant_claimed, find_license

    base_root_arg = args.root or os.environ.get("EAH_ROOT")
    if not base_root_arg:
        return 0  # _resolve_root hätte ohne Root bereits mit Exit 2 abgebrochen
    base_root = Path(base_root_arg)
    tenants_dir = base_root / "tenants"
    tenants_dir.mkdir(parents=True, exist_ok=True)  # Lock-File braucht ein existierendes Verzeichnis
    from .gobd import _exclusive_file_lock

    with _exclusive_file_lock(tenants_dir / GATE_LOCK_NAME):
        if not _claim_new_tenant_dir(base_root, tenant):
            return 0  # Bestandsmandant — nie begrenzen
        lic, _quelle = find_license(base_root)
        err = check_new_tenant_claimed(base_root, lic)
        if err:
            try:
                os.rmdir(tenants_dir / tenant)  # best-effort; schlägt fehl, falls nicht leer
            except OSError:
                pass
            print(f"FEHLER: {err}")
            return 2
    return 0


def _verify_ers_cmd(store, args) -> int:
    """Prüft Evidence Records (--ers). Exit 1 bei mindestens einem 'failed'.

    Gleiches Ergebnismodell wie die TSA-Prüfung: failed wird laut
    ausgewiesen, niemals still übergangen; ohne Trust-Anker bleibt die
    Kettenebene 'unbekannt' (wie bei --tsa).

    Head-Externalisierung (M-A): Am Ende wird IMMER der aktuelle ERS-Head-
    Hash ausgegeben (SHA-256 des jüngsten Records; Leer-Head 64×'0' bei
    keinen Records) — der Betreiber legt ihn extern ab. --expect-head
    vergleicht den externen Wert: Abweichung → Exit 1, unlesbares Format
    → Exit 2.
    """
    from .evidencerecords import EMPTY_ERS_HEAD, read_latest_anchor_head, verify_evidence_records

    expect: str | None = None
    raw = getattr(args, "expect_head", None)
    if raw is None and getattr(args, "anchor_file", None):
        raw = read_latest_anchor_head(args.anchor_file)
        if raw is None:
            print(f"FEHLER: Kein gültiger ers_head in --anchor-file {args.anchor_file!r} gefunden.")
            return 2
    if raw is not None:
        candidate = raw.strip().lower()
        if len(candidate) != 64 or any(c not in "0123456789abcdef" for c in candidate):
            print(
                "FEHLER: --expect-head erwartet einen SHA-256-Hexwert (64 Zeichen); "
                f"der Leer-Head (keine Records) ist {EMPTY_ERS_HEAD}."
            )
            return 2
        expect = candidate

    report = verify_evidence_records(
        store,
        trust_roots=_tsa_trust_roots_from(args),
        check_revocation=bool(args.tsa_revocation or _env_flag("EAH_TSA_CHECK_REVOCATION")),
    )

    rc = 0
    if not report.results:
        print("ERS: keine Evidence Records im Archiv")
    else:
        for v in report.results:
            mark = "OK" if v.ok else "FEHLER"
            if v.ok:
                tsa_info = v.detail.get("tsa")
                tsa_txt = (
                    "TSA OK" if isinstance(tsa_info, dict) and tsa_info.get("signature_ok") is True
                    else "TSA unbekannt"
                )
                print(f"[ERS {mark:6}] {Path(v.record).name}  ({v.detail.get('imprint')}, {tsa_txt})")
            else:
                print(f"[ERS {mark:6}] {Path(v.record).name}  ({'; '.join(v.errors[:2])})")
        failed = sum(1 for v in report.results if not v.ok)
        print(f"ERS-Quote: {len(report.results) - failed}/{len(report.results)} OK, {failed} fehlgeschlagen")
        # Lücken-Semantik präzise ausweisen: unlesbare Records mit Token +
        # rekonstruierbarem Intervall sind gedeckt (bleiben aber FEHLER);
        # ohne Token bzw. ohne Rekonstruktion bleibt eine echte Lücke, die
        # der nächste ers-Lauf NEU deckt (Überdeckung möglich).
        if report.unreadable or report.unreadable_gaps:
            if report.unreadable_gaps:
                print(
                    f"ERS-Records: {report.readable} lesbar, {report.unreadable} unlesbar "
                    "(in der Quote als FEHLER ausgewiesen); "
                    f"{report.unreadable_gaps} davon gilt als LÜCKE (TSA-Token fehlt oder "
                    "Intervall nicht rekonstruierbar) — der nächste 'eah archive ers'-Lauf "
                    "deckt die Lücke neu."
                )
            else:
                print(
                    f"ERS-Records: {report.readable} lesbar, {report.unreadable} unlesbar "
                    "(in der Quote als FEHLER ausgewiesen); die betroffenen Cover sind "
                    "aus der Kette rekonstruiert und token-gedeckt (gedeckt-aber-flagged: "
                    "der Verify-Befund bleibt FEHLER)."
                )
        rc = 1 if failed else 0

    if report.head_error:
        # Fail-closed: ohne lesbares Head-File ist der Lösch-Nachweis
        # (--expect-head) nicht führbar — kein Leer-Head-Fehlbrauch, kein Traceback.
        print(f"ERS-Head: NICHT LESBAR — {report.head_error}")
        print(
            "  → Zugriffsrechte des ERS-Verzeichnisses prüfen; ohne Head-Hash ist der "
            "--expect-head-Vergleich nicht führbar."
        )
        return 1

    head = report.head_sha256 or EMPTY_ERS_HEAD
    head_kind = (
        "Leer-Head: keine Records" if report.head_sha256 is None
        else "SHA-256 des jüngsten Records"
    )
    print(f"ERS-Head: {head}  ({head_kind})")
    print(
        "  → Head-Hash extern ablegen (Tresor/Druck/Anlage zur Verfahrensdokumentation); "
        "gegen Löschen von Records prüfen mit: eah archive verify --ers --expect-head <ERS-Head>"
    )
    if expect is not None:
        if head != expect:
            print(
                f"FEHLER: ERS-Head stimmt NICHT mit --expect-head überein: "
                f"erwartet {expect}, live {head} — Records wurden nach Legung des "
                "Vergleichswerts gelöscht oder ergänzt."
            )
            rc = 1
        else:
            print("ERS-Head stimmt mit --expect-head überein.")
    return rc


def _cmd_archive(args) -> int:
    root, rc = _resolve_root(args)
    if rc:
        return rc
    gate_rc = _tenant_license_gate(args)
    if gate_rc:
        return gate_rc
    store = ArchiveStore(root)
    renderer = None

    if args.op == "put":
        from .engine import ValidationEngine
        from .indexer import extract_business
        from .viewer import HtmlRenderer

        engine = ValidationEngine()
        count = 0
        invalid = 0
        # Bereits archivierte SHA-256 merken: Idempotente Re-Uploads (Store
        # gibt den bestehenden Entry zurück) lösen keinen Webhook aus —
        # "invoice.archived" soll nur echte Neuzugänge melden.
        known_shas = {e.sha256 for e in store.list_entries()}
        for f in args.files:
            data = Path(f).read_bytes()
            # ZUGFeRD-PDF? -> XML extrahieren; PDF-Bytes werden von store()
            # als eigener SHA-256-Blob persistiert (gleicher Codepfad wie XML).
            pdf_bytes = None
            pdf_filename = None
            if f.lower().endswith(".pdf"):
                from .zugferd import extract_from_pdf

                zx = extract_from_pdf(data)
                if not zx.has_xml or zx.xml_bytes is None:
                    print(f"ÜBERSPRUNGEN {f}: {zx.errors[0] if zx.errors else 'keine XML im PDF'}")
                    continue
                pdf_bytes = data
                pdf_filename = Path(f).name
                data = zx.xml_bytes

            res = engine.validate_bytes(data, source=f)
            biz = extract_business(data)
            try:
                renderer = renderer or HtmlRenderer()
                entry = store.store(
                    data, res, business=biz, filename=Path(f).name,
                    render_view=True, engine=renderer,
                    timestamp=args.timestamp,
                    pdf_bytes=pdf_bytes, pdf_filename=pdf_filename,
                )
            except FileNotFoundError:
                entry = store.store(
                    data, res, business=biz, filename=Path(f).name,
                    render_view=False, engine=None, timestamp=args.timestamp,
                    pdf_bytes=pdf_bytes, pdf_filename=pdf_filename,
                )
            view = entry.business.get("view", "-") if entry.business else "-"
            ts = entry.business.get("ts_time", "-") if entry.business else "-"
            print(f"archiviert {entry.doc_id} ({entry.sha256[:12]}…) valid={entry.valid} view={view} ts={ts}")
            # Webhooks NACH dem Index-Append (fail-open): Fehler werden je
            # Ziel ausgewiesen, ändern aber weder Archivzustand noch Exit-Code.
            from .webhooks import dispatch as dispatch_webhooks

            if entry.sha256 not in known_shas:
                for wh in dispatch_webhooks(root, entry):
                    mark = "OK" if wh["status"] == "ok" else "FEHLER"
                    print(f"webhook [{mark:6}] {wh['url']}  {wh['detail']}")
            count += 1
            if not entry.valid:
                invalid += 1
        print(f"{count} Dokument(e) verarbeitet: {count - invalid} valid, {invalid} invalid.")
        # CI-Gate-Semantik: Exit 0 nur, wenn jeder Beleg valide archiviert
        # wurde; invalide Belege bleiben trotzdem im Archiv (append-only).
        # Übersprungene Dateien (PDF ohne XML) zählen nicht als invalid.
        return 1 if invalid else 0

    if args.op == "list":
        entries = store.query(
            buyer=args.buyer,
            supplier=args.supplier,
            valid=(False if args.invalid else None),
            date_from=args.date_from,
            date_to=args.date_to,
            min_total=args.min_total,
            currency=args.currency,
        )
        for e in entries:
            b = e.business or {}
            print(
                f"{e.doc_id}  {b.get('issue_date', '????-??-??')}  "
                f"{(b.get('supplier_name') or '?')[:28]:28}  "
                f"{(b.get('buyer_name') or '?')[:24]:24}  "
                f"{b.get('total_amount', '?'):>12} {b.get('currency', ''):3}  "
                f"{'OK' if e.valid else 'FEHLER'}  {(b.get('view') or '')}"
            )
        print(f"-- {len(entries)} Eintrag/Einträge")
        return 0

    if args.op == "verify":
        ok, err = store.verify_chain(deep=args.deep)
        print("Chain OK" if ok else f"CHAIN FEHLER: {err}")
        rc = 0 if ok else 1
        if args.tsa:
            rc = max(rc, _verify_timestamps_cmd(store, args))
        if args.ers:
            rc = max(rc, _verify_ers_cmd(store, args))
        return rc

    if args.op == "ers":
        from .evidencerecords import EMPTY_ERS_HEAD, build_evidence_record, ers_record_summary
        from .timestamping import DEFAULT_TSA_URL

        ers_res = build_evidence_record(store, tsa_url=args.tsa_url or DEFAULT_TSA_URL, full=args.full)
        if ers_res.status == "empty":
            print("ERS: Archiv ist leer — nichts zu belegen.")
            return 0
        if ers_res.status not in ("ok", "nothing_new"):
            print(f"ERS FEHLER: {ers_res.error}")
            return 1
        if ers_res.status == "nothing_new":
            print("ERS: keine neuen Einträge seit dem letzten Record (inkrementell; --full für alles).")
        else:
            start, end = ers_res.covers or (0, 0)
            print(
                f"ERS Record geschrieben: {ers_res.record_path} "
                f"(Einträge {start}–{end}, Root {(ers_res.merkle_root or '?')[:16]}…, TSA {ers_res.tsa_status})"
            )
            if ers_res.note:
                print(f"ERS-Hinweis: {ers_res.note}")
        # Head-Externalisierung: der neue Head gehört sofort extern abgelegt
        # (Tresor/Druck/Anlage zur VDoku) — nur gegen diesen Vergleichswert
        # erkennt verify --expect-head später das Löschen des Records.
        # Head-File unlesbar (z. B. Rechte) → laute Warnung statt Falsch-Ausgabe
        # des Leer-Heads (der Record selbst wurde fehlerfrei geschrieben).
        ers_summary = ers_record_summary(store)
        if ers_summary.get("head_error"):
            print(
                f"ERS-Head: UNLESBAR ({ers_summary['head_error']}) — externer Vergleichswert "
                "diesmal NICHT verfügbar; Zugriffsrechte prüfen und Lesen wiederholen."
            )
        else:
            head = ers_summary["head_sha256"] or EMPTY_ERS_HEAD
            print(
                f"ERS-Head: {head} — extern ablegen (Tresor/Druck/Anlage zur VDoku); "
                "Prüfung gegen Löschen: eah archive verify --ers --expect-head <ERS-Head>"
            )
            if args.anchor_file or args.anchor_webhook:
                from .evidencerecords import anchor_ers_head

                anch = anchor_ers_head(
                    head,
                    anchor_file=args.anchor_file,
                    anchor_webhook=args.anchor_webhook,
                )
                for kind in ("file", "webhook"):
                    if kind in anch:
                        st = anch[kind]
                        if st["status"] == "ok":
                            print(f"ERS-Anker ({kind}): OK ({st.get('path') or st.get('url')})")
                        else:
                            print(f"ERS-Anker ({kind}) FEHLER: {st.get('detail')}")
        return 0

    if args.op == "audit":
        out = store.export_audit_bundle(Path(root) / "audit-bundle")
        print(f"Prüfungs-Bundle: {out}")
        return 0

    if args.op == "vdoku":
        from .engine import ValidationEngine
        from .verfahrensdoku import generate_verfahrensdoku
        from .viewer import HtmlRenderer

        engine = ValidationEngine()
        out_path = args.out or (Path(root) / "verfahrensdokumentation.md")
        try:
            renderer = HtmlRenderer()
        except FileNotFoundError:
            renderer = None
        text = generate_verfahrensdoku(store, engine=engine, renderer=renderer, out_path=out_path)
        print(f"Verfahrensdokumentation geschrieben: {out_path} ({len(text)} Zeichen)")
        return 0

    if args.op == "export-z7":
        from .z7export import export_z7

        out = export_z7(store, args.out)
        print(f"Z7-Export: {out} (index.xml, rechnungen.csv, belege/, SHA256SUMS, chain-report.json)")
        return 0

    if args.op == "export-datev":
        from .datevexport import (
            INSECURE_BASE_URL_ENV,
            PUSH_LOG_NAME,
            base_url_preflight,
            export_datev,
            load_config,
            preflight,
            push_entries,
            select_entries,
        )

        cfg = load_config(root, client_id=args.client_id, document_type=args.document_type, base_url=args.base_url)
        out = export_datev(store, args.out, include_pdf=args.include_pdf, cfg=cfg)
        print(f"DATEV-Export: {out} (belege/, manifest.csv, SHA256SUMS, chain-report.json)")

        # Ohne --push/--dry-run endet der Auftrag hier beim Bundle.
        if not (args.push or args.dry_run):
            return 0

        entries = select_entries(store)
        if not entries:
            print("DATEV-Push: keine validen Belege im Archiv — nichts zu übertragen.")
            return 0

        # Preflight VOR dem ersten Netzaufruf: kein Teil-Push unter falschem
        # oder fehlendem Belegtyp; die base_url-Güte (https-Gate, kaputte
        # URLs) gehört in dieselbe Phase (Exit 2). ALLE Meldungen ausgeben
        # (nicht nur die erste) — eine Korrektur soll sämtliche Lücken sehen.
        allow_insecure = bool(args.insecure_base_url) or _env_flag(INSECURE_BASE_URL_ENV)
        problems = preflight(cfg, entries) + base_url_preflight(cfg, allow_insecure=allow_insecure)
        if problems:
            for msg in problems:
                print(f"FEHLER: {msg}")
            return 2

        token = _datev_token(args)
        if token is None and not args.dry_run:
            print("FEHLER: kein DATEV-Token angegeben (--token-file oder EAH_DATEV_TOKEN) — "
                  "bewusst kein --token-Flag: Token erscheinen in Prozesslisten (ps).")
            return 2

        log_path = Path(root) / PUSH_LOG_NAME
        report = push_entries(
            store, cfg, token or "",
            include_pdf=args.include_pdf, force_all=args.all, dry_run=bool(args.dry_run),
            log_path=log_path, allow_insecure=allow_insecure,
        )
        marks = {"pushed": "OK", "duplicate": "DUP", "skipped": "SKIP",
                 "error": "FEHLER", "would-push": "PLAN", "would-skip": "SKIP"}
        for it in report.items:
            print(f"[DATEV {marks[it.status]:6}] {it.doc_id}  {it.kind}  {it.upload_name}  {it.detail}")
        status_counts: dict = {}
        for it in report.items:
            status_counts[it.status] = status_counts.get(it.status, 0) + 1
        summary = ", ".join(f"{v} {k}" for k, v in sorted(status_counts.items()))
        print(f"DATEV-Push: {summary or 'nichts zu übertragen (bereits übertragen: --all zum Erzwingen)'}")
        # dry_run schreibt kein Log — den Pfad nur zeigen, wenn einer existiert/benutzt wurde.
        if not report.dry_run:
            print(f"Push-Log: {log_path} (append-only, dedupliziert künftige Läufe)")
        # duplicate/skipped sind kein Fehler (Idempotenz-Signal): Exit 1 nur
        # bei echten Übertragungsfehlern — analog zum put-Gate.
        return report.exit_code

    if args.op == "query":
        entries = store.query(supplier=args.supplier, date_from=args.date_from, date_to=args.date_to)
        groups: dict[str, float] = {}
        counts: dict[str, int] = {}
        for e in entries:
            key = (e.business or {}).get(args.by) or "?"
            val = (e.business or {}).get(args.field)
            if isinstance(val, (int, float)):
                groups[key] = groups.get(key, 0.0) + float(val)
                counts[key] = counts.get(key, 0) + 1
        for key in sorted(groups, key=lambda k: -groups[k]):
            print(f"{key[:40]:40} n={counts[key]:<4} {args.field}={groups[key]:.2f}")
        return 0

    return 2


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="eah", description="E-Rechnungs-Archiv-Hub (XRechnung/EN16931)")
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    v = sub.add_parser("validate", help="Nur validieren")
    _add_validate(v)
    v.set_defaults(func=_cmd_validate)

    a = sub.add_parser("archive", help="GoBD-Archiv betreiben")
    _add_archive(a)
    a.set_defaults(func=_cmd_archive)

    web = sub.add_parser("serve", help="Web-UI starten")
    web.add_argument(
        "--root", default=None, help="Archiv-Verzeichnis. Alternative: "
        "Umgebungsvariable EAH_ROOT — das Flag hat Vorrang.",
    )
    _add_tenant_arg(web)
    web.add_argument("--host", default="127.0.0.1")
    web.add_argument("--port", type=int, default=8731)
    web.add_argument(
        "--token", default=None,
        help="Bearer-Token: aktiviert die Auth-Pflicht auf allen Endpunkten "
             "(401 ohne/falsches Token). Alternative: Umgebungsvariable "
             "EAH_TOKEN — das Flag hat Vorrang.",
    )
    web.add_argument(
        "--access-log", action="store_true",
        help="Zugriffsprotokoll access-log.jsonl im Archiv-Root schreiben "
             "(JSONL, append-only). Alternative: EAH_ACCESS_LOG=1.",
    )
    web.add_argument(
        "--multi-tenant", action="store_true",
        help="Dynamisches Multi-Tenant-Routing unter /t/<mandant>/… auf "
             "isolierte Archive unter <root>/tenants/<mandant>/ aktivieren. "
             "Alternative: EAH_MULTI_TENANT=1.",
    )
    web.add_argument(
        "--async-webhooks", action="store_true",
        help="Webhooks beim Ingest asynchron im Hintergrund versenden "
             "(HTTP-Response wartet nicht auf Zielsysteme). Alternative: EAH_ASYNC_WEBHOOKS=1.",
    )
    web.add_argument(
        "--log-format", choices=["text", "json"], default=None,
        help="Log-Ausgabeformat (text oder json). Alternative: EAH_LOG_FORMAT.",
    )
    web.set_defaults(func=_cmd_serve)

    lic = sub.add_parser("license", help="Lizenz installieren/anzeigen (On-Prem, docs/licensing.md)")
    _add_license(lic)
    lic.set_defaults(func=_cmd_license)

    w = sub.add_parser("watch", help="IMAP-Postfach pollen: XML/PDF-Anhänge automatisch archivieren (ROADMAP v0.3)")
    _add_watch(w)
    w.set_defaults(func=_cmd_watch)

    wh = sub.add_parser(
        "webhooks",
        help="Webhook-Zustellung: verlorene Events aus dem Journal nachsenden",
    )
    _add_webhooks(wh)
    wh.set_defaults(func=_cmd_webhooks)

    args = ap.parse_args(argv)
    return args.func(args)


def _license_root(args) -> Path:
    """Lizenz-Ablageort ist der Basis-Root (kein Mandanten-Pfad, bewusst ohne --tenant)."""
    return Path(args.root or os.environ.get("EAH_ROOT") or Path.cwd())


def _add_license(p):
    p.add_argument(
        "--root", default=None, help="Archiv-Basisverzeichnis für die Lizenz-Ablage. "
        "Alternative: Umgebungsvariable EAH_ROOT — das Flag hat Vorrang.",
    )
    sub = p.add_subparsers(dest="op", required=True)

    inst = sub.add_parser("install", help="Lizenzdatei prüfen und als <root>/license.txt ablegen")
    inst.add_argument("file", help="Signierte Lizenzdatei (-----BEGIN EAH LICENSE-----…)")
    inst.add_argument("--force", action="store_true", help="Bestehende Lizenz überschreiben")

    sub.add_parser("status", help="Aktive Lizenz anzeigen (EAH_LICENSE → <root>/license.txt)")

    show = sub.add_parser("show", help="Lizenzdatei nur prüfen/anzeigen, ohne sie zu installieren")
    show.add_argument("file", help="Signierte Lizenzdatei")


def _add_watch(p):
    p.add_argument(
        "--root", default=None, help="Archiv-Verzeichnis. Alternative: "
        "Umgebungsvariable EAH_ROOT — das Flag hat Vorrang.",
    )
    _add_tenant_arg(p)
    p.add_argument(
        "--imap-host", default=None,
        help="IMAP-Server-Hostname. Alternative: EAH_IMAP_HOST — das Flag hat Vorrang.",
    )
    p.add_argument(
        "--imap-port", type=int, default=None,
        help="IMAP-Port (Default: 993 mit TLS, 143 ohne). Alternative: EAH_IMAP_PORT.",
    )
    p.add_argument(
        "--imap-user", default=None,
        help="IMAP-Login. Alternative: EAH_IMAP_USER — das Flag hat Vorrang.",
    )
    p.add_argument(
        "--imap-folder", default=None, help="Postfach-Ordner (Default: INBOX). Alternative: EAH_IMAP_FOLDER.",
    )
    p.add_argument(
        "--imap-interval", type=int, default=None,
        help="Poll-Intervall in Sekunden (Default: 300, Minimum 10). Alternative: EAH_IMAP_INTERVAL.",
    )
    p.add_argument(
        "--imap-socket-timeout", type=float, default=None, metavar="SEKUNDEN",
        help="Socket-Timeout für IMAP-Verbindung/Operationen (Default: 60). "
             "Timeouts sind normale Poll-Fehler (fail-open). Alternative: EAH_IMAP_SOCKET_TIMEOUT.",
    )
    p.add_argument(
        "--imap-max-attachment-mb", type=float, default=None, metavar="MB",
        help="Maximale Anhangsgröße in MB (Default: 25, wie das API-Body-Limit); "
             "größere Anhänge werden übersprungen (Log-Zeile), die Mail gilt als bearbeitet. "
             "Alternative: EAH_IMAP_MAX_ATTACHMENT_MB.",
    )
    p.add_argument(
        "--imap-no-tls", action="store_true",
        help="TLS deaktivieren (z. B. lokaler Dovecot im Netz) — Port-Default wird 143. "
             "Alternative: EAH_IMAP_NO_TLS=1.",
    )
    p.add_argument(
        "--imap-password-file", default=None, metavar="PFAD",
        help="IMAP-Passwort aus Datei (erste nicht-leere Zeile). Bewusst kein "
             "--imap-password: Passwörter erscheinen in Prozesslisten (ps). "
             "Alternative: EAH_IMAP_PASSWORD — die Datei hat Vorrang.",
    )
    p.add_argument(
        "--imap-uid-state", action="store_true",
        help="Fortschritt über UIDVALIDITY/UIDNEXT in imap-state.json statt "
             "nur \\Seen-Flag (schützt vor Überspringen bei vorzeitig gelesenen Mails). "
             "Alternative: EAH_IMAP_UID_STATE=1.",
    )
    p.add_argument(
        "--imap-idle", action="store_true",
        help="IMAP IDLE (Push bei neuen Mails) statt blindem Polling-Sleep "
             "(Fallback auf Polling falls der Server kein IDLE unterstützt). "
             "Alternative: EAH_IMAP_IDLE=1.",
    )
    p.add_argument(
        "--once", action="store_true",
        help="Genau ein Durchlauf, dann Ende (cron-/systemd-tauglich); "
             "Exit 1 wenn während des Laufs Fehler auftraten (Alert-Signal).",
    )
    p.add_argument(
        "--log-format", choices=["text", "json"], default=None,
        help="Log-Ausgabeformat (text oder json). Alternative: EAH_LOG_FORMAT.",
    )


def _env_int(name: str) -> int | None:
    raw = (os.environ.get(name) or "").strip()
    if not raw:
        return None
    try:
        return int(raw)
    except ValueError:
        print(f"WARNUNG: {name}={raw!r} ist keine Zahl — Default wird verwendet.")
        return None


def _env_float(name: str) -> float | None:
    raw = (os.environ.get(name) or "").strip()
    if not raw:
        return None
    try:
        return float(raw)
    except ValueError:
        print(f"WARNUNG: {name}={raw!r} ist keine Zahl — Default wird verwendet.")
        return None


def _datev_token(args) -> str | None:
    """Bearer-Token für DATEV: --token-file hat Vorrang vor EAH_DATEV_TOKEN.

    Bewusst kein --token-Flag (gleiche Regel wie das IMAP-Passwort): Token
    erscheinen in Prozesslisten (ps). OSError beim Lesen → Meldung + None
    (Aufrufer beendet mit Exit 2, bevor ein Netzaufruf entsteht).
    """
    token = (os.environ.get("EAH_DATEV_TOKEN") or "").strip()
    if args.token_file:
        try:
            lines = [ln.strip() for ln in Path(args.token_file).read_text(encoding="utf-8").splitlines()]
        except OSError as exc:
            print(f"FEHLER: Token-Datei nicht lesbar: {exc}")
            return None
        token = next((ln for ln in lines if ln), "")
    return token or None


def _cmd_watch(args) -> int:
    from .imapwatch import DEFAULT_MAX_ATTACHMENT_MB, DEFAULT_SOCKET_TIMEOUT_S, MailConfig, watch

    host = args.imap_host or os.environ.get("EAH_IMAP_HOST")
    user = args.imap_user or os.environ.get("EAH_IMAP_USER")
    password = (os.environ.get("EAH_IMAP_PASSWORD") or "").strip()
    if args.imap_password_file:
        try:
            lines = [ln.strip() for ln in Path(args.imap_password_file).read_text(encoding="utf-8").splitlines()]
        except OSError as exc:
            print(f"FEHLER: Passwort-Datei nicht lesbar: {exc}")
            return 2
        password = next((ln for ln in lines if ln), "")

    if not (host and user and password):
        missing = [
            flag for flag, val in (
                ("--imap-host (EAH_IMAP_HOST)", host),
                ("--imap-user (EAH_IMAP_USER)", user),
                ("Passwort (--imap-password-file / EAH_IMAP_PASSWORD)", password),
            ) if not val
        ]
        print("FEHLER: IMAP-Zugang unvollständig — fehlt: " + "; ".join(missing))
        return 2

    if getattr(args, "log_format", None):
        os.environ["EAH_LOG_FORMAT"] = args.log_format

    no_tls = args.imap_no_tls or _env_flag("EAH_IMAP_NO_TLS")
    socket_timeout = (
        args.imap_socket_timeout if args.imap_socket_timeout is not None
        else _env_float("EAH_IMAP_SOCKET_TIMEOUT")
    )
    if socket_timeout is None:
        socket_timeout = DEFAULT_SOCKET_TIMEOUT_S
    max_attachment_mb = (
        args.imap_max_attachment_mb if args.imap_max_attachment_mb is not None
        else _env_float("EAH_IMAP_MAX_ATTACHMENT_MB")
    )
    if max_attachment_mb is None:
        max_attachment_mb = DEFAULT_MAX_ATTACHMENT_MB
    if socket_timeout <= 0:
        print(
            f"FEHLER: --imap-socket-timeout/EAH_IMAP_SOCKET_TIMEOUT muss positiv sein "
            f"(erhalten: {socket_timeout})."
        )
        return 2
    if max_attachment_mb <= 0:
        print(
            f"FEHLER: --imap-max-attachment-mb/EAH_IMAP_MAX_ATTACHMENT_MB muss positiv sein "
            f"(erhalten: {max_attachment_mb})."
        )
        return 2
    uid_state = bool(args.imap_uid_state or os.environ.get("EAH_IMAP_UID_STATE", "").strip() == "1")
    use_idle = bool(args.imap_idle or os.environ.get("EAH_IMAP_IDLE", "").strip() == "1")
    cfg = MailConfig(
        host=host,
        user=user,
        password=password,
        port=args.imap_port or _env_int("EAH_IMAP_PORT") or (143 if no_tls else 993),
        folder=args.imap_folder or os.environ.get("EAH_IMAP_FOLDER") or "INBOX",
        use_tls=not no_tls,
        interval=args.imap_interval or _env_int("EAH_IMAP_INTERVAL") or 300,
        socket_timeout=socket_timeout,
        max_attachment_mb=max_attachment_mb,
        use_uid_state=uid_state,
        use_idle=use_idle,
    )

    root, rc = _resolve_root(args)
    if rc:
        return rc
    gate_rc = _tenant_license_gate(args)
    if gate_rc:
        return gate_rc
    try:
        return watch(cfg, str(root), once=args.once)
    except KeyboardInterrupt:
        print("\nIMAP-Watcher beendet.")
        return 0


def _add_webhooks(p):
    """eah webhooks: Journal-basierte Nachzustellung (kein verlorenes Event).

    Layout wie license/archive (op-Subparser), damit künftige Operationen
    (z. B. ein Test-Versand) ohne Formatbruch ergänzt werden können.
    """
    p.add_argument(
        "--root", default=None, help="Archiv-Verzeichnis. Alternative: "
        "Umgebungsvariable EAH_ROOT — das Flag hat Vorrang.",
    )
    _add_tenant_arg(p)
    sub = p.add_subparsers(dest="op", required=True)

    rp = sub.add_parser(
        "replay",
        help="Pending-Einträge aus webhook-delivery-log.jsonl erneut versenden "
             "(Payload aus dem Archiv rekonstruiert, frisch signiert; Journal "
             "bleibt append-only). Exit 1, wenn ein bearbeiteter Eintrag "
             "weiterhin pending ist.",
    )
    rp.add_argument(
        "--limit", type=int, default=50, metavar="N",
        help="Maximale Anzahl pending-Einträge je Lauf (Default 50); übrige "
             "Einträge bleiben für den nächsten Lauf offen. --all hebt das Limit auf.",
    )
    rp.add_argument(
        "--target", default=None, metavar="URL",
        help="Nur pending-Einträge für dieses Ziel bearbeiten (Default: alle Ziele).",
    )
    rp.add_argument(
        "--all", action="store_true",
        help="Alle pending-Einträge bearbeiten (ohne Limit; --limit wird ignoriert).",
    )


def _cmd_webhooks(args) -> int:
    root, rc = _resolve_root(args)
    if rc:
        return rc
    gate_rc = _tenant_license_gate(args)
    if gate_rc:
        return gate_rc
    if args.op == "replay":
        return _webhooks_replay(args, root)
    print(f"FEHLER: unbekannte webhooks-Operation {args.op!r}")
    return 2


def _webhooks_replay(args, root: Path) -> int:
    """Replay: liest pending-Einträge und versendet sie frisch signiert.

    Die Payload wird ausschließlich aus dem Archiv-Entry rekonstruiert
    (doc_sha → Entry; das Journal enthält bewusst keine Payloads). Erfolg
    hängt resolved-Einträge ans append-only Journal, Fehlversuche neue
    pending-Einträge. Exit 0 = jeder bearbeitete Eintrag resolved (auch
    "nichts pending"; durch Limit/Filter übrige Einträge bleiben für den
    nächsten Lauf offen und berühren den Exit-Code nicht) — Exit 1 =
    mindestens ein bearbeiteter Eintrag bleibt pending (Ziel tot, Ziel
    nicht mehr konfiguriert, Entry fehlt): Cron-/Alert-Signal.
    """
    if not args.all and args.limit < 1:
        print("FEHLER: --limit muss ≥ 1 sein (oder --all verwenden).")
        return 2

    from .webhooks import (
        DELIVERY_LOG_NAME,
        attempt_counts,
        load_targets,
        next_attempt_number,
        pending_deliveries,
        replay_one,
    )

    open_items = pending_deliveries(root)
    if not open_items:
        print(f"Keine pending-Webhooks im Journal ({DELIVERY_LOG_NAME}).")
        return 0
    scope = open_items
    if args.target is not None:
        scope = [p for p in scope if p.get("target") == args.target]
    if not args.all:
        scope = scope[: args.limit]

    from .gobd import ArchiveStore

    entries = {e.sha256: e for e in ArchiveStore(root).list_entries()}
    by_url = {t["url"]: t for t in load_targets(root)}
    counts = attempt_counts(root)

    resolved = 0
    failed = 0
    for p in scope:
        target_url = p.get("target")
        doc_sha = p.get("doc_sha")
        key = p.get("event_key")
        if not (isinstance(target_url, str) and isinstance(doc_sha, str) and isinstance(key, str)):
            print(f"replay [FEHLER] {target_url}  doc {doc_sha}  inkonsistenter Journal-Eintrag — bleibt pending")
            failed += 1
            continue
        entry = entries.get(doc_sha)
        cfg = by_url.get(target_url)
        if entry is None:
            print(f"replay [FEHLER] {target_url}  doc {doc_sha}  Entry nicht im Archiv-Index — bleibt pending")
            failed += 1
            continue
        if cfg is None:
            print(f"replay [FEHLER] {target_url}  doc {doc_sha}  Ziel nicht (mehr) in webhooks.json konfiguriert — bleibt pending")
            failed += 1
            continue
        res = replay_one(root, p, cfg, entry, attempt=next_attempt_number(counts, key))
        mark = "OK" if res["resolved"] else "FEHLER"
        print(f"replay [{mark:6}] {res['url']}  doc {(doc_sha or '?')[:12]}…  {res['detail']}")
        if res["resolved"]:
            resolved += 1
        else:
            failed += 1
    print(
        f"{len(scope)} pending bearbeitet: {resolved} resolved, {failed} fehlgeschlagen; "
        f"{len(open_items) - resolved} pending offen."
    )
    return 1 if failed else 0


def _cmd_license(args) -> int:
    from .licensing import (
        LICENSE_FILENAME,
        count_tenants,
        find_license,
        load_license_file,
    )

    root = _license_root(args)

    if args.op == "install":
        try:
            lic = load_license_file(args.file)
        except ValueError as exc:
            print(f"FEHLER: Lizenz UNGÜLTIG — {exc}")
            return 1
        target = root / LICENSE_FILENAME
        if target.exists() and not args.force:
            print(f"FEHLER: {target} existiert bereits (--force zum Überschreiben).")
            return 2
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(Path(args.file).read_text(encoding="utf-8"), encoding="utf-8")
        abl = f"gültig bis {lic.expires_at}" if lic.expires_at else "unbefristet"
        limit = lic.max_tenants if lic.max_tenants is not None else "unbegrenzt"
        print(f"Lizenz installiert: {target}")
        print(f"  {lic.license_id} · {lic.licensee} · tier={lic.tier} · {abl} · Mandanten: {limit}")
        return 0

    if args.op == "status":
        active, quelle = find_license(root)
        print(f"Quelle: {quelle}")
        if active is None:
            tenants = count_tenants(root)
            print(f"Evaluationsmodus: Mandanten aktiv {tenants}, Limit 1, volle Funktion.")
            return 0
        abl = f"gültig bis {active.expires_at}" if active.expires_at else "unbefristet"
        zustand = "ABGELAUFEN (Betrieb läuft weiter, neues Mandanten-Limit wie Evaluationsmodus)" if active.expired else "OK"
        limit_now = active.effective_max_tenants
        print(f"Lizenz: {active.license_id} · {active.licensee} · tier={active.tier} · {abl} · Status: {zustand}")
        print(f"Mandanten: aktiv {count_tenants(root)}, Limit {limit_now if limit_now is not None else 'unbegrenzt'}")
        if active.expired:
            print("Erneuerung: neue Lizenzdatei mit 'eah license install --force …' einspielen.")
        return 0

    # show
    try:
        lic = load_license_file(args.file)
    except ValueError as exc:
        print(f"FEHLER: Lizenz UNGÜLTIG — {exc}")
        return 1
    abl = f"gültig bis {lic.expires_at}" if lic.expires_at else "unbefristet"
    limit = lic.max_tenants if lic.max_tenants is not None else "unbegrenzt"
    print(f"{lic.license_id} · {lic.licensee} · tier={lic.tier} · ausgestellt {lic.issued_at} · {abl} · Mandanten: {limit} · Status: {lic.status.upper()}")
    return 0


def _cmd_serve(args) -> int:
    from .webui import run_server

    if getattr(args, "log_format", None):
        os.environ["EAH_LOG_FORMAT"] = args.log_format

    # Flag hat Vorrang vor Umgebungsvariable; ohne beide verhält sich der
    # Server exakt wie bisher (keine Auth-Pflicht, kein Access-Log).
    token = args.token or os.environ.get("EAH_TOKEN") or None
    access_log = bool(args.access_log) or _env_flag("EAH_ACCESS_LOG")
    multi_tenant = bool(args.multi_tenant) or _env_flag("EAH_MULTI_TENANT")
    async_webhooks = bool(args.async_webhooks) or _env_flag("EAH_ASYNC_WEBHOOKS")

    root, rc = _resolve_root(args)
    if rc:
        return rc
    kwargs: dict[str, object] = {"token": token, "access_log": access_log}
    if multi_tenant:
        kwargs["multi_tenant"] = True
    if async_webhooks:
        kwargs["async_webhooks"] = True
    run_server(str(root), args.host, args.port, **kwargs)  # type: ignore[arg-type]
    return 0


def _env_flag(name: str) -> bool:
    return (os.environ.get(name) or "").strip().lower() in ("1", "true", "yes")


if __name__ == "__main__":
    sys.exit(main())
