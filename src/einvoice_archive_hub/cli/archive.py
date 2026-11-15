"""Validierungs- und GoBD-Archiv-Subkommandos (`validate`, `archive`)."""
from __future__ import annotations

import json
import os
from pathlib import Path

from ..gobd import ArchiveStore
from .tenants import _add_tenant_arg, _env_flag, _resolve_root, _tenant_license_gate


def _add_validate(p):
    p.add_argument("files", nargs="+", help="XML-Dateien (UBL/CII)")
    p.add_argument("--json", action="store_true", help="Maschinenlesbaren Report ausgeben")


def _cmd_validate(args) -> int:
    from ..engine import ValidationEngine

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

    ex = sub.add_parser(
        "explain",
        help="Fehler-Erklärungen, Praxis-Hinweise (Skonto/Textpositionen) & "
             "Rückmelde-Vorlage für einen archivierten Beleg ausgeben",
    )
    ex.add_argument("doc_id", help="doc_id (oder eindeutiges Präfix) des archivierten Belegs")
    ex.add_argument("--json", action="store_true", help="Ausgabe als JSON")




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
    from ..evidencerecords import EMPTY_ERS_HEAD, read_latest_anchor_head, verify_evidence_records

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
        from ..engine import ValidationEngine
        from ..indexer import extract_business
        from ..viewer import HtmlRenderer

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
                from ..zugferd import extract_from_pdf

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
            from ..webhooks import dispatch as dispatch_webhooks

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
        from ..evidencerecords import EMPTY_ERS_HEAD, build_evidence_record, ers_record_summary
        from ..timestamping import DEFAULT_TSA_URL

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
                from ..evidencerecords import anchor_ers_head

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
        from ..engine import ValidationEngine
        from ..verfahrensdoku import generate_verfahrensdoku
        from ..viewer import HtmlRenderer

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
        from ..z7export import export_z7

        out = export_z7(store, args.out)
        print(f"Z7-Export: {out} (index.xml, rechnungen.csv, belege/, SHA256SUMS, chain-report.json)")
        return 0

    if args.op == "export-datev":
        from ..datevexport import (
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

    if args.op == "explain":
        from ..advisor import analyze_invoice
        from ..engine import ValidationEngine

        matches = [e for e in store.list_entries() if e.doc_id == args.doc_id or e.doc_id.startswith(args.doc_id)]
        if not matches:
            print(f"FEHLER: Kein Eintrag mit doc_id {args.doc_id!r} gefunden.")
            return 1
        if len(matches) > 1:
            print(f"FEHLER: Präfix {args.doc_id!r} ist mehrdeutig ({len(matches)} Treffer).")
            return 2
        entry = matches[0]
        blob = store.get_blob(entry.sha256)
        if blob is None:
            print(f"FEHLER: XML-Blob für {entry.doc_id} fehlt.")
            return 1
        res = ValidationEngine().validate_bytes(blob, source=entry.doc_id)
        adv = analyze_invoice(blob, findings=res.findings, business=entry.business)
        if args.json:
            print(json.dumps({"doc_id": entry.doc_id, "valid": res.valid, **adv.to_dict()}, ensure_ascii=False, indent=2))
            return 0
        print(f"Beleg {entry.doc_id}  KoSIT-Status={'OK' if res.valid else 'FEHLER'}")
        if adv.explained_findings:
            print("\nFehler-Erklärungen:")
            for ef in adv.explained_findings:
                rule = f"[{ef.rule_id}] " if ef.rule_id else ""
                print(f"  - {rule}{ef.summary}")
                print(f"    -> {ef.issuer_action}")
        if adv.hints:
            print("\nPraxis-Hinweise (ohne Einfluss auf KoSIT-Status):")
            for h in adv.hints:
                print(f"  - {h.title} ({h.location or h.code}): {h.detail}")
                print(f"    -> {h.issuer_action}")
        print("\n--- Rückmelde-Vorlage für Rechnungssteller ---")
        print(adv.issuer_feedback)
        return 0

    return 2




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


