#!/usr/bin/env python3
"""House-style checks for every Sigma rule, on top of `sigma check`.

- parses with pySigma
- required metadata is present and the id is a unique UUID
- at least one ATT&CK technique and tactic tag; techniques exist in current ATT&CK
  and are not deprecated, and each tactic tag fits one of the technique's tactics
- the file name follows <category>_<product>_<short_name>.yml
- every rule has unit-test fixtures and a public dataset mapping
"""
from __future__ import annotations

import sys
import uuid

import yaml

from attack import techniques
from common import FIXTURES_DIR, ROOT, attack_tactics, attack_techniques, load_raw, load_rule, rule_files

REQUIRED = [
    "title", "id", "status", "description", "references", "author", "date",
    "tags", "logsource", "detection", "falsepositives", "level",
]
LEVELS = {"informational", "low", "medium", "high", "critical"}
STATUSES = {"experimental", "test", "stable"}
PREFIX = {"process_creation": "proc_creation", "registry_set": "registry_set"}
PRODUCT = {"windows": "win"}


def check(path) -> list[str]:
    errs: list[str] = []
    try:
        load_rule(path)
    except Exception as exc:
        return [f"pySigma could not parse the rule: {exc}"]
    raw = load_raw(path)

    for key in REQUIRED:
        if not raw.get(key):
            errs.append(f"missing required field '{key}'")
    try:
        uuid.UUID(str(raw.get("id")))
    except ValueError:
        errs.append("id is not a UUID")
    if raw.get("level") not in LEVELS:
        errs.append(f"level must be one of {sorted(LEVELS)}")
    if raw.get("status") not in STATUSES:
        errs.append(f"status must be one of {sorted(STATUSES)}")

    techs, tactics = attack_techniques(raw), attack_tactics(raw)
    if not techs:
        errs.append("needs at least one ATT&CK technique tag, e.g. attack.t1003.001")
    if not tactics:
        errs.append("needs at least one ATT&CK tactic tag, e.g. attack.credential-access")
    attack = techniques()
    allowed_tactics: set[str] = set()
    for t in techs:
        info = attack.get(t)
        if info is None:
            errs.append(f"{t} is not an ATT&CK Enterprise technique")
        elif info["deprecated"]:
            errs.append(f"{t} is deprecated or revoked in ATT&CK")
        else:
            allowed_tactics.update(info["tactics"])
    for tac in tactics:
        if allowed_tactics and tac not in allowed_tactics:
            errs.append(f"tactic '{tac}' does not belong to any of {techs}")

    ls = raw.get("logsource", {})
    expected = f"{PREFIX.get(ls.get('category'), ls.get('category'))}_{PRODUCT.get(ls.get('product'), ls.get('product'))}_"
    if not path.name.startswith(expected):
        errs.append(f"file name should start with '{expected}'")

    if not (FIXTURES_DIR / f"{path.stem}.yml").exists():
        errs.append(f"no unit-test fixtures at tests/fixtures/{path.stem}.yml")
    datasets = yaml.safe_load((ROOT / "tests" / "datasets.yml").read_text(encoding="utf-8"))
    if path.stem not in datasets["rules"]:
        errs.append("no public dataset mapping in tests/datasets.yml")
    return errs


def main() -> int:
    seen: dict[str, str] = {}
    failed = 0
    files = rule_files()
    for path in files:
        errs = check(path)
        rid = str(load_raw(path).get("id"))
        if rid in seen:
            errs.append(f"duplicate id, also used by {seen[rid]}")
        seen[rid] = path.name
        rel = path.relative_to(ROOT)
        if errs:
            failed += 1
            for e in errs:
                print(f"FAIL {rel}: {e}")
        else:
            print(f"ok   {rel}")
    print(f"\n{len(files) - failed}/{len(files)} rules passed validation")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
