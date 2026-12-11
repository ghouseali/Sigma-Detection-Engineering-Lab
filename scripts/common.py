"""Shared helpers for the detection-as-code scripts."""
from __future__ import annotations

import re
from pathlib import Path

import yaml
from sigma.collection import SigmaCollection
from sigma.rule import SigmaRule

ROOT = Path(__file__).resolve().parent.parent
RULES_DIR = ROOT / "rules"
QUERIES_DIR = ROOT / "queries"
DOCS_DIR = ROOT / "docs"
FIXTURES_DIR = ROOT / "tests" / "fixtures"


def rule_files() -> list[Path]:
    return sorted(RULES_DIR.rglob("*.yml"))


def load_rule(path: Path) -> SigmaRule:
    return SigmaRule.from_yaml(path.read_text(encoding="utf-8"))


def load_raw(path: Path) -> dict:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def load_collection() -> SigmaCollection:
    return SigmaCollection.load_ruleset([str(RULES_DIR)])


def attack_techniques(raw: dict) -> list[str]:
    """Return technique IDs like T1003.001 from a rule's tags."""
    return [
        tag[len("attack."):].upper()
        for tag in raw.get("tags", [])
        if re.fullmatch(r"attack\.t\d{4}(\.\d{3})?", tag)
    ]


# Enterprise ATT&CK tactics, in kill-chain order. Recent releases split the old
# Defense Evasion tactic into Stealth and Defense Impairment.
TACTICS = [
    "reconnaissance", "resource-development", "initial-access", "execution",
    "persistence", "privilege-escalation", "stealth", "defense-impairment",
    "credential-access", "discovery", "lateral-movement", "collection",
    "command-and-control", "exfiltration", "impact",
]


def attack_tactics(raw: dict) -> list[str]:
    """Return tactic names like credential-access from a rule's tags."""
    return [t[len("attack."):] for t in raw.get("tags", []) if t[len("attack."):] in TACTICS]
