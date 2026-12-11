"""Run Sigma rules against JSON events with a real query engine.

Each rule is converted to SQL with the pySigma SQLite backend and executed
against an in-memory SQLite table, so the tests exercise the same compiled
logic a SIEM would run, not a hand-written matcher.
"""
from __future__ import annotations

import json
import sqlite3
import sys
import zipfile
from pathlib import Path
from typing import Iterable, Iterator

from sigma.backends.sqlite import sqliteBackend
from sigma.rule import SigmaDetection, SigmaDetectionItem, SigmaRule

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
from common import load_rule  # noqa: E402

SYSMON = "Microsoft-Windows-Sysmon/Operational"


def normalize(event: dict) -> tuple[str | None, dict]:
    """Map a raw Windows event onto the Sigma taxonomy.

    Returns (logsource category, event). Unknown events return (None, event).
    """
    channel = str(event.get("Channel", "")).lower()
    eid = event.get("EventID")
    try:
        eid = int(eid)
    except (TypeError, ValueError):
        return None, event
    if channel == SYSMON.lower():
        if eid == 1:
            return "process_creation", event
        if eid == 13:
            return "registry_set", event
    if channel == "security" and eid == 4688:
        # Windows Security 4688 uses different names for the same data.
        mapped = dict(event)
        mapped.setdefault("Image", event.get("NewProcessName"))
        mapped.setdefault("ParentImage", event.get("ParentProcessName"))
        return "process_creation", mapped
    return None, event


def iter_dataset(path: Path) -> Iterator[dict]:
    """Yield events from an OTRF Security-Datasets zip (JSON lines inside)."""
    with zipfile.ZipFile(path) as zf:
        for name in zf.namelist():
            if not name.endswith(".json") or name.startswith("__MACOSX"):
                continue
            with zf.open(name) as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        yield json.loads(line)
                    except json.JSONDecodeError:
                        continue


def _fields(rule: SigmaRule) -> set[str]:
    found: set[str] = set()

    def walk(item):
        if isinstance(item, SigmaDetection):
            for sub in item.detection_items:
                walk(sub)
        elif isinstance(item, SigmaDetectionItem) and item.field:
            found.add(item.field)

    for det in rule.detection.detections.values():
        walk(det)
    return found


def compile_rule(rule_path: Path) -> tuple[SigmaRule, str]:
    sql = sqliteBackend().convert_rule(load_rule(rule_path))[0]
    # Return a fresh copy, because conversion can modify the rule object.
    return load_rule(rule_path), sql


def match(rule_path: Path, events: Iterable[dict], normalized: bool = False) -> list[dict]:
    """Return the events the rule matches.

    With normalized=True, events are already in Sigma field names and are all
    treated as the rule's own log source (used by the unit fixtures).
    """
    rule, sql = compile_rule(rule_path)
    category = rule.logsource.category
    rows = []
    for ev in events:
        if normalized:
            rows.append(ev)
            continue
        cat, mapped = normalize(ev)
        if cat == category:
            rows.append(mapped)

    columns = sorted(_fields(rule) | {k for r in rows for k in r})
    db = sqlite3.connect(":memory:")
    # Sigma string matching is case-insensitive, so make every column NOCASE.
    col_sql = ", ".join(f'"{c}" COLLATE NOCASE' for c in ["__idx", *columns])
    db.execute(f"CREATE TABLE logs ({col_sql})")
    for i, r in enumerate(rows):
        vals = [i] + [None if r.get(c) is None else str(r.get(c)) for c in columns]
        db.execute(f"INSERT INTO logs VALUES ({','.join('?' * len(vals))})", vals)
    hits = db.execute(sql.replace("SELECT *", 'SELECT "__idx"', 1)).fetchall()
    db.close()
    return [rows[int(h[0])] for h in hits]


# ---------------------------------------------------------------------------
# Public dataset helpers
# ---------------------------------------------------------------------------
import os  # noqa: E402
import urllib.request  # noqa: E402

import yaml  # noqa: E402

TESTS_DIR = Path(__file__).resolve().parent
CACHE_DIR = Path(os.environ.get("DATASET_CACHE", TESTS_DIR.parent / ".cache" / "datasets"))


def dataset_config() -> dict:
    return yaml.safe_load((TESTS_DIR / "datasets.yml").read_text(encoding="utf-8"))


def fetch_dataset(rel_path: str) -> Path:
    """Download a dataset zip once and reuse it from the cache."""
    cfg = dataset_config()
    dest = CACHE_DIR / rel_path
    if not dest.exists():
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp = dest.with_suffix(".part")
        urllib.request.urlretrieve(f"{cfg['base_url']}/{rel_path}", tmp)
        tmp.replace(dest)
    return dest


def load_dataset(rel_path: str) -> list[dict]:
    return list(iter_dataset(fetch_dataset(rel_path)))
