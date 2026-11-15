"""Mandanten-Auflösung, Lizenz-Gate und Env-Hilfsfunktionen für das CLI."""
from __future__ import annotations

import os
import re
from pathlib import Path

GATE_LOCK_NAME = ".gate.lock"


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
    from ..licensing import check_new_tenant_claimed, find_license

    base_root_arg = args.root or os.environ.get("EAH_ROOT")
    if not base_root_arg:
        return 0  # _resolve_root hätte ohne Root bereits mit Exit 2 abgebrochen
    base_root = Path(base_root_arg)
    tenants_dir = base_root / "tenants"
    tenants_dir.mkdir(parents=True, exist_ok=True)  # Lock-File braucht ein existierendes Verzeichnis
    from ..gobd import _exclusive_file_lock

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




def _env_flag(name: str) -> bool:
    return (os.environ.get(name) or "").strip().lower() in ("1", "true", "yes")


