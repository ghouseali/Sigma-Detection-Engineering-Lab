"""Replay real attack recordings (OTRF Security-Datasets) through each rule.

These tests download data, so they are marked `dataset` and run as a separate
CI job:  pytest -m dataset
"""
from __future__ import annotations

import pytest

from common import RULES_DIR, rule_files
from harness import dataset_config, load_dataset, match

CFG = dataset_config()


def test_every_rule_has_a_dataset():
    missing = [p.stem for p in rule_files() if p.stem not in CFG["rules"]]
    assert not missing, f"Rules without a dataset mapping in tests/datasets.yml: {missing}"


@pytest.mark.dataset
@pytest.mark.parametrize("stem", sorted(CFG["rules"]))
def test_rule_fires_on_attack_dataset(stem):
    entry = CFG["rules"][stem]
    rule_path = next(RULES_DIR.rglob(f"{stem}.yml"))
    hits = match(rule_path, load_dataset(entry["dataset"]))
    assert len(hits) >= entry["min_hits"], (
        f"{stem} fired {len(hits)} time(s) on {entry['dataset']}, expected >= {entry['min_hits']}"
    )
