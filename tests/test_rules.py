"""Unit tests: every rule must fire on its true positives and stay quiet on its true negatives."""
from __future__ import annotations

import pytest
import yaml

from common import FIXTURES_DIR, rule_files
from harness import match

RULES = rule_files()


def test_every_rule_has_fixtures():
    missing = [p.stem for p in RULES if not (FIXTURES_DIR / f"{p.stem}.yml").exists()]
    assert not missing, f"Rules without test fixtures: {missing}"


def _cases():
    for path in RULES:
        fx = FIXTURES_DIR / f"{path.stem}.yml"
        if not fx.exists():
            continue
        data = yaml.safe_load(fx.read_text(encoding="utf-8"))
        for i, case in enumerate(data.get("true_positives", [])):
            yield pytest.param(path, case, True, id=f"{path.stem}-tp{i}")
        for i, case in enumerate(data.get("true_negatives", [])):
            yield pytest.param(path, case, False, id=f"{path.stem}-tn{i}")


@pytest.mark.parametrize("rule_path,case,should_match", list(_cases()))
def test_fixture(rule_path, case, should_match):
    hits = match(rule_path, [case["event"]], normalized=True)
    verb = "match" if should_match else "not match"
    assert bool(hits) is should_match, f"Expected rule to {verb}: {case.get('description', case['event'])}"


def test_fixtures_have_both_kinds():
    for path in RULES:
        fx = FIXTURES_DIR / f"{path.stem}.yml"
        if fx.exists():
            data = yaml.safe_load(fx.read_text(encoding="utf-8"))
            assert data.get("true_positives"), f"{fx.name} needs at least one true positive"
            assert data.get("true_negatives"), f"{fx.name} needs at least one true negative"
