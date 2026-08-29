"""Benchmark: Bulk-Ingest und Query-Performance auf synthetischem Korpus.

Erzeugt N synthetische XRechnung-UBL-Rechnungen (aus einer Baseline-Kopie
mit variierter Rechnungsnummer/Betrag/Datum), validiert+archiviert sie
und misst Durchsatz. Kein Netz außer TSA (optional deaktiviert).
"""
from __future__ import annotations

import argparse
import re
import shutil
import statistics
import time
from pathlib import Path

from .engine import ValidationEngine
from .gobd import ArchiveStore
from .indexer import extract_business


def make_variant(base_xml: bytes, i: int) -> bytes:
    """Erzeugt eine syntaktisch valide Variante (Nummer/Betrag/Datum)."""
    s = base_xml.decode("utf-8")
    s = re.sub(r"<cbc:ID>[^<]*</cbc:ID>", f"<cbc:ID>RE-2026-{i:06d}</cbc:ID>", s, count=1)
    s = re.sub(r"<cbc:IssueDate>[^<]*</cbc:IssueDate>", f"<cbc:IssueDate>2026-{(i % 12) + 1:02d}-{(i % 28) + 1:02d}</cbc:IssueDate>", s, count=1)
    return s.encode("utf-8")


def run(n: int, source: Path, tmp_root: Path, with_view: bool = False) -> dict:
    base_xml = source.read_bytes()
    engine = ValidationEngine()
    store = ArchiveStore(tmp_root / f"bench-{n}")

    # Kompilierungskosten separat messen (kalt)
    t0 = time.monotonic()
    engine.validate_bytes(base_xml, "warmup")
    compile_ms = int((time.monotonic() - t0) * 1000)

    durations: list[float] = []
    t0 = time.monotonic()
    for i in range(1, n + 1):
        variant = make_variant(base_xml, i)
        ta = time.monotonic()
        res = engine.validate_bytes(variant, f"bench-{i}")
        store.store(
            variant, res, business=extract_business(variant),
            filename=f"bench-{i}.xml", render_view=with_view,
        )
        durations.append(time.monotonic() - ta)
    total_s = time.monotonic() - t0

    tq0 = time.monotonic()
    hits = store.query(currency="EUR")
    query_ms = (time.monotonic() - tq0) * 1000

    tv0 = time.monotonic()
    ok, err = store.verify_chain()
    chain_ms = (time.monotonic() - tv0) * 1000

    return {
        "n": n,
        "compile_ms_cold": compile_ms,
        "ingest_total_s": round(total_s, 2),
        "ingest_per_doc_ms_median": round(statistics.median(durations) * 1000, 1),
        "ingest_per_doc_ms_p95": round(sorted(durations)[int(len(durations) * 0.95) - 1] * 1000, 1),
        "throughput_docs_per_min": round(n / total_s * 60),
        "query_ms_all": round(query_ms, 1),
        "query_hits": len(hits),
        "chain_verify_ms": round(chain_ms, 1),
        "chain_ok": ok,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=100)
    ap.add_argument("--source", type=Path, default=Path("data/kosuit-testsuite/01.01a-INVOICE_ubl.xml"))
    ap.add_argument("--out", type=Path, default=Path("docs/benchmark-results.md"))
    args = ap.parse_args()

    results = [run(args.n, args.source, Path(".openclaw-tmp/bench"), with_view=False)]
    print(results[-1])

    if args.out:
        lines = [
            "# Benchmark: Bulk-Ingest & Query",
            "",
            f"Korpus: {args.n} synthetische XRechnung-UBL-Varianten (basierend auf KoSIT-Testsuite 01.01a),",
            "jeweils vollständige Pipeline: Profil-Routing → XSD → 2× Schematron → Struktur-Extraktion → Store.",
            "Ohne View-Rendering, ohne TSA (reine Validierungs-/Archivlast).",
            "",
            "| Metrik | Wert |",
            "|---|---|",
        ]
        for k, v in results[-1].items():
            lines.append(f"| {k} | {v} |")
        args.out.write_text("\n".join(lines) + "\n", encoding="utf-8")
        print(f"geschrieben: {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
