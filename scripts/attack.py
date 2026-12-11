"""Load MITRE ATT&CK Enterprise data (STIX) for validation and coverage reports."""
from __future__ import annotations

import json
import os
import urllib.request
from functools import lru_cache
from pathlib import Path

from common import ROOT

ATTACK_URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
CACHE = Path(os.environ.get("ATTACK_CACHE", ROOT / ".cache" / "attack" / "enterprise-attack.json"))


@lru_cache(maxsize=1)
def _bundle() -> dict:
    if not CACHE.exists():
        CACHE.parent.mkdir(parents=True, exist_ok=True)
        urllib.request.urlretrieve(ATTACK_URL, CACHE)
    return json.loads(CACHE.read_text(encoding="utf-8"))


def version() -> str:
    """ATT&CK release of the cached data, e.g. '20.1'."""
    for obj in _bundle()["objects"]:
        if obj.get("type") == "x-mitre-collection":
            return obj.get("x_mitre_version", "")
    return ""


@lru_cache(maxsize=1)
def techniques() -> dict[str, dict]:
    """Return {technique_id: {name, tactics, url, deprecated}} for Enterprise ATT&CK."""
    bundle = _bundle()
    out: dict[str, dict] = {}
    for obj in bundle["objects"]:
        if obj.get("type") != "attack-pattern":
            continue
        ref = next(
            (r for r in obj.get("external_references", []) if r.get("source_name") == "mitre-attack"),
            None,
        )
        if not ref:
            continue
        out[ref["external_id"]] = {
            "name": obj["name"],
            "tactics": [p["phase_name"] for p in obj.get("kill_chain_phases", [])],
            "url": ref.get("url"),
            "deprecated": bool(obj.get("x_mitre_deprecated") or obj.get("revoked")),
        }
    return out
