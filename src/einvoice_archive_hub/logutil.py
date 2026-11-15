"""Strukturiertes Logging (Text oder JSON-Lines via EAH_LOG_FORMAT / --log-format)."""
from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timezone
from typing import Any, TextIO


def is_json_logging(log_format: str | None = None) -> bool:
    """True, wenn JSON-Logging per Parameter oder EAH_LOG_FORMAT=json aktiv ist."""
    fmt = (log_format if log_format is not None else os.environ.get("EAH_LOG_FORMAT") or "text").strip().lower()
    return fmt == "json"


def emit_log(
    component: str,
    message: str,
    *,
    level: str = "info",
    stream: TextIO | None = None,
    json_mode: bool | None = None,
    **fields: Any,
) -> None:
    """Schreibt eine Log-Zeile als Klartext ``[component] message`` oder JSON-Line."""
    out = stream if stream is not None else sys.stdout
    use_json = is_json_logging() if json_mode is None else json_mode
    if use_json:
        rec: dict[str, Any] = {
            "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            "level": level,
            "component": component,
            "msg": message,
        }
        for k, v in fields.items():
            if v is not None:
                rec[k] = v
        print(json.dumps(rec, ensure_ascii=False), file=out, flush=True)
    else:
        print(f"[{component}] {message}", file=out, flush=True)
