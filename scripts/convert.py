#!/usr/bin/env python3
"""Convert every Sigma rule into SIEM queries.

Outputs (one file per rule, committed to the repo so reviewers can read them):
  queries/splunk_sysmon/   Splunk SPL over raw Sysmon events
  queries/splunk_cim/      Splunk tstats over the CIM Endpoint data model
  queries/sentinel_asim/   Microsoft Sentinel KQL over ASIM parsers (imProcessCreate, imRegistry)
  queries/defender_xdr/    KQL for Defender XDR advanced hunting and Sentinel (Device* tables)

Run with --check in CI to fail when the committed queries are out of date.
"""
from __future__ import annotations

import argparse
import sys

from sigma.backends.kusto import KustoBackend
from sigma.backends.splunk import SplunkBackend
from sigma.pipelines.microsoftxdr import microsoft_xdr_pipeline
from sigma.pipelines.sentinelasim import sentinel_asim_pipeline
from sigma.pipelines.splunk import splunk_cim_data_model, splunk_windows_pipeline
from sigma.pipelines.sysmon import sysmon_pipeline
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import FieldMappingTransformation

from common import QUERIES_DIR, ROOT, load_rule, rule_files

# The ASIM pipeline does not map OriginalFileName correctly, so map it first.
asim_fixups = ProcessingPipeline(
    name="ASIM field fix-ups",
    priority=5,
    items=[
        ProcessingItem(
            identifier="asim_original_file_name",
            transformation=FieldMappingTransformation(
                {"OriginalFileName": "TargetProcessFileOriginalName"}
            ),
        )
    ],
)


def targets():
    return {
        "splunk_sysmon": (
            ".spl",
            lambda: SplunkBackend(sysmon_pipeline() + splunk_windows_pipeline()),
            "default",
        ),
        "splunk_cim": (
            ".spl",
            lambda: SplunkBackend(splunk_cim_data_model()),
            "data_model",
        ),
        "sentinel_asim": (
            ".kql",
            lambda: KustoBackend(asim_fixups + sentinel_asim_pipeline()),
            "default",
        ),
        "defender_xdr": (
            ".kql",
            lambda: KustoBackend(microsoft_xdr_pipeline()),
            "default",
        ),
    }


def render(rule_path, target):
    ext, make_backend, fmt = targets()[target]
    rule = load_rule(rule_path)
    queries = make_backend().convert_rule(rule, fmt)
    header_char = "//" if ext == ".kql" else "```"
    header = (
        f"{header_char} {rule.title}\n"
        f"{header_char} Sigma rule: {rule_path.relative_to(ROOT).as_posix()} ({rule.id})\n"
        f"{header_char} Level: {rule.level.name.lower() if rule.level else 'n/a'}"
    )
    if ext == ".spl":
        # SPL comments are wrapped in triple backticks on each line.
        header = "\n".join(line + " ```" for line in header.splitlines())
    return header + "\n" + "\n".join(queries).rstrip() + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="fail if committed queries are stale")
    args = parser.parse_args()

    stale, errors, written = [], [], 0
    expected = set()
    for target, (ext, _, _) in targets().items():
        out_dir = QUERIES_DIR / target
        out_dir.mkdir(parents=True, exist_ok=True)
        for path in rule_files():
            out = out_dir / (path.stem + ext)
            expected.add(out)
            try:
                text = render(path, target)
            except Exception as exc:  # report every failure, not just the first
                errors.append(f"{target}: {path.name}: {exc}")
                continue
            if args.check:
                if not out.exists() or out.read_text(encoding="utf-8") != text:
                    stale.append(out)
            else:
                out.write_text(text, encoding="utf-8")
                written += 1

    orphans = [p for p in QUERIES_DIR.rglob("*") if p.is_file() and p.suffix in (".spl", ".kql") and p not in expected]
    for err in errors:
        print(f"ERROR {err}", file=sys.stderr)
    if args.check:
        for p in stale + orphans:
            print(f"STALE {p.relative_to(ROOT)}", file=sys.stderr)
        if stale or orphans:
            print("Run `python scripts/convert.py` and commit the result.", file=sys.stderr)
    else:
        for p in orphans:
            p.unlink()
        print(f"Wrote {written} queries for {len(rule_files())} rules into {QUERIES_DIR.relative_to(ROOT)}/")
    return 1 if errors or (args.check and (stale or orphans)) else 0


if __name__ == "__main__":
    sys.exit(main())
